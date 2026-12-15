//! Shadowsocks AEAD Inbound & Outbound Proxy Protocol (`proxy/shadowsocks/**`).
//!
//! Features:
//! - `EVP_BytesToKey` MD5 password-to-key + `HKDF-SHA1` (`info = b"ss-subkey"`)
//! - `AES-128-GCM`, `AES-256-GCM`, `ChaCha20-Poly1305`, and `None`
//! - Little-endian 12B AEAD nonce starting from `0`
//! - Two-step AEAD stream chunks `[2B BE len + 16B tag][payload + 16B tag]`
//! - Address type masked with `atyp & 0x0F`, **Address BEFORE Port (2B BE)**
//! - UDP per-packet `[salt][AEAD(addr + port + payload)]` + Full-Cone `PacketAddr`
//! - 10-slot `BloomRing` salt anti-replay + `experiment_reduced_iv_head_entropy`
//! - Multi-user `UserManager` (`add_user` / `remove_user`) + V5 `simplified` converters

use crate::common::{
    parse_socks_address_port, read_socks_address_port, relay_stream_and_link,
    try_read_first_payload, write_socks_address_port, BloomRing, InboundUdpRelay,
    LittleEndianNonce12, PacketAddrLinkAdapter, PeekableStream, RoundRobinPicker,
    FIRST_PAYLOAD_TIMEOUT,
};
use crate::drainer::BehaviorSeedLimitedDrainer;
use aes_gcm::aead::AeadInPlace;
use aes_gcm::{Aes128Gcm, Aes256Gcm, KeyInit as GcmKeyInit, Nonce as GcmNonce};
use async_trait::async_trait;
use chacha20poly1305::{ChaCha20Poly1305, Nonce as ChaChaNonce};
use hkdf::Hkdf;
use md5::{Digest as Md5Digest, Md5};
use parking_lot::RwLock;
use prost_types::Any;
use rand::RngCore;
use sha1::Sha1;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;
use v2ray_common::{
    ActivityTimer, Address, ConnectionMeta, Destination, InboundSessionInfo, IoBuffer, Link,
    MultiBuffer, Network, SessionContext, V2Error, V2Result, BUF_SIZE,
};
use v2ray_core::{
    BoxedTransportStream, ComponentRegistry, Dialer, Dispatcher, InboundProxy, InstanceHandle,
    OutboundProxy, PolicyManager, ProxyEnv, SessionPolicy, UserManager,
};
use v2ray_proto::v2ray::core::common::protocol::{ServerEndpoint, User as ProtoUser};
use v2ray_proto::v2ray::core::net::packetaddr::PacketAddrType;
use v2ray_proto::v2ray::core::proxy::shadowsocks::{
    simplified::{
        ClientConfig as SimplifiedClientConfig, ServerConfig as SimplifiedServerConfig,
    },
    Account as SsProtoAccount, CipherType, ClientConfig, ServerConfig,
};
use v2ray_proto::{pack_any, unpack_any};

const SUPPORTED_TCP_ONLY: &[Network] = &[Network::Tcp];
const SUPPORTED_UDP_ONLY: &[Network] = &[Network::Udp];
const SUPPORTED_TCP_UDP: &[Network] = &[Network::Tcp, Network::Udp];

const PRINTABLE_CHARSET: &[u8] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!#$%&()*+,./:;<=>?@[]^_`{|}~\\\"";

// ============================================================================
// Key Derivation & Cipher Primitives
// ============================================================================

/// OpenSSL `EVP_BytesToKey` iterative MD5 password-to-key derivation (`shadowsocks/config.go:228-243`).
pub fn evp_bytes_to_key(password: &[u8], key_len: usize) -> Vec<u8> {
    if key_len == 0 {
        return Vec::new();
    }
    let mut key = Vec::with_capacity(key_len + 16);
    let mut prev: [u8; 16] = Md5::digest(password).into();
    key.extend_from_slice(&prev);
    while key.len() < key_len {
        let mut h = Md5::new();
        Md5Digest::update(&mut h, prev);
        Md5Digest::update(&mut h, password);
        prev = h.finalize().into();
        key.extend_from_slice(&prev);
    }
    key.truncate(key_len);
    key
}

/// Shadowsocks AEAD subkey derivation `HKDF-SHA1(secret=master_key, salt=iv, info="ss-subkey")`.
pub fn hkdf_sha1_subkey(master_key: &[u8], salt: &[u8], out: &mut [u8]) {
    let hk = Hkdf::<Sha1>::new(Some(salt), master_key);
    hk.expand(b"ss-subkey", out)
        .expect("ss-subkey length <= 32 is always valid for HKDF-SHA1");
}

/// Experimental IV head entropy reduction (`shadowsocks/protocol.go:336-342`).
pub fn remap_iv_head_to_printable(iv_head_6b: &mut [u8]) {
    let mut state = u64::from(crc32fast::hash(iv_head_6b));
    for b in iv_head_6b.iter_mut() {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1);
        let idx = ((state >> 33) as usize) % PRINTABLE_CHARSET.len();
        *b = PRINTABLE_CHARSET[idx];
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SsCipherKind {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
    None,
}

impl SsCipherKind {
    pub fn from_proto(ct: i32) -> V2Result<Self> {
        match CipherType::try_from(ct).unwrap_or(CipherType::Unknown) {
            CipherType::Aes128Gcm => Ok(Self::Aes128Gcm),
            CipherType::Aes256Gcm => Ok(Self::Aes256Gcm),
            CipherType::Chacha20Poly1305 => Ok(Self::ChaCha20Poly1305),
            CipherType::None => Ok(Self::None),
            CipherType::Unknown => Err(V2Error::config("unsupported Shadowsocks CipherType")),
        }
    }

    #[inline]
    pub const fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            Self::Aes256Gcm | Self::ChaCha20Poly1305 => 32,
            Self::None => 0,
        }
    }

    #[inline]
    pub const fn salt_len(self) -> usize {
        self.key_len()
    }

    #[inline]
    pub const fn tag_len(self) -> usize {
        match self {
            Self::None => 0,
            _ => 16,
        }
    }
}

pub enum SsAeadState {
    Aes128Gcm {
        aead: Box<Aes128Gcm>,
        nonce: LittleEndianNonce12,
    },
    Aes256Gcm {
        aead: Box<Aes256Gcm>,
        nonce: LittleEndianNonce12,
    },
    ChaCha20Poly1305 {
        aead: Box<ChaCha20Poly1305>,
        nonce: LittleEndianNonce12,
    },
    None,
}

impl SsAeadState {
    pub fn new(kind: SsCipherKind, master_key: &[u8], salt: &[u8]) -> Self {
        match kind {
            SsCipherKind::Aes128Gcm => {
                let mut subkey = [0u8; 16];
                hkdf_sha1_subkey(master_key, salt, &mut subkey);
                Self::Aes128Gcm {
                    aead: Box::new(Aes128Gcm::new_from_slice(&subkey).unwrap()),
                    nonce: LittleEndianNonce12::new(),
                }
            }
            SsCipherKind::Aes256Gcm => {
                let mut subkey = [0u8; 32];
                hkdf_sha1_subkey(master_key, salt, &mut subkey);
                Self::Aes256Gcm {
                    aead: Box::new(Aes256Gcm::new_from_slice(&subkey).unwrap()),
                    nonce: LittleEndianNonce12::new(),
                }
            }
            SsCipherKind::ChaCha20Poly1305 => {
                let mut subkey = [0u8; 32];
                hkdf_sha1_subkey(master_key, salt, &mut subkey);
                Self::ChaCha20Poly1305 {
                    aead: Box::new(ChaCha20Poly1305::new_from_slice(&subkey).unwrap()),
                    nonce: LittleEndianNonce12::new(),
                }
            }
            SsCipherKind::None => Self::None,
        }
    }

    pub fn seal_append(&mut self, plain: &[u8], out: &mut Vec<u8>) -> V2Result<()> {
        let start = out.len();
        out.extend_from_slice(plain);
        match self {
            Self::Aes128Gcm { aead, nonce } => {
                let n = nonce.next_nonce();
                let tag = aead
                    .encrypt_in_place_detached(GcmNonce::from_slice(&n), &[], &mut out[start..])
                    .map_err(|_| V2Error::crypto("SS AES-128-GCM seal failed"))?;
                out.extend_from_slice(&tag);
            }
            Self::Aes256Gcm { aead, nonce } => {
                let n = nonce.next_nonce();
                let tag = aead
                    .encrypt_in_place_detached(GcmNonce::from_slice(&n), &[], &mut out[start..])
                    .map_err(|_| V2Error::crypto("SS AES-256-GCM seal failed"))?;
                out.extend_from_slice(&tag);
            }
            Self::ChaCha20Poly1305 { aead, nonce } => {
                let n = nonce.next_nonce();
                let tag = aead
                    .encrypt_in_place_detached(ChaChaNonce::from_slice(&n), &[], &mut out[start..])
                    .map_err(|_| V2Error::crypto("SS ChaCha20-Poly1305 seal failed"))?;
                out.extend_from_slice(&tag);
            }
            Self::None => {}
        }
        Ok(())
    }

    pub fn open_in_place<'a>(&mut self, buf: &'a mut [u8]) -> V2Result<&'a [u8]> {
        match self {
            Self::Aes128Gcm { aead, nonce } => {
                if buf.len() < 16 {
                    return Err(V2Error::crypto("SS ciphertext < 16B"));
                }
                let n = nonce.next_nonce();
                let (ct, tag_b) = buf.split_at_mut(buf.len() - 16);
                aead.decrypt_in_place_detached(
                    GcmNonce::from_slice(&n),
                    &[],
                    ct,
                    aes_gcm::Tag::from_slice(tag_b),
                )
                .map_err(|_| V2Error::crypto("SS AES-128-GCM tag mismatch"))?;
                Ok(ct)
            }
            Self::Aes256Gcm { aead, nonce } => {
                if buf.len() < 16 {
                    return Err(V2Error::crypto("SS ciphertext < 16B"));
                }
                let n = nonce.next_nonce();
                let (ct, tag_b) = buf.split_at_mut(buf.len() - 16);
                aead.decrypt_in_place_detached(
                    GcmNonce::from_slice(&n),
                    &[],
                    ct,
                    aes_gcm::Tag::from_slice(tag_b),
                )
                .map_err(|_| V2Error::crypto("SS AES-256-GCM tag mismatch"))?;
                Ok(ct)
            }
            Self::ChaCha20Poly1305 { aead, nonce } => {
                if buf.len() < 16 {
                    return Err(V2Error::crypto("SS ciphertext < 16B"));
                }
                let n = nonce.next_nonce();
                let (ct, tag_b) = buf.split_at_mut(buf.len() - 16);
                aead.decrypt_in_place_detached(
                    ChaChaNonce::from_slice(&n),
                    &[],
                    ct,
                    chacha20poly1305::Tag::from_slice(tag_b),
                )
                .map_err(|_| V2Error::crypto("SS ChaCha20-Poly1305 tag mismatch"))?;
                Ok(ct)
            }
            Self::None => Ok(buf),
        }
    }

    /// Encode one two-step AEAD stream chunk: `[2B BE len + 16B tag][payload + 16B tag]`.
    pub fn seal_stream_chunk(&mut self, plain: &[u8], out: &mut Vec<u8>) -> V2Result<()> {
        if matches!(self, Self::None) {
            out.extend_from_slice(plain);
            return Ok(());
        }
        for piece in plain.chunks(0x3FFF.min(BUF_SIZE - 34)) {
            if piece.is_empty() {
                continue;
            }
            let len_be = (piece.len() as u16).to_be_bytes();
            self.seal_append(&len_be, out)?;
            self.seal_append(piece, out)?;
        }
        Ok(())
    }

    /// Read one two-step AEAD stream chunk from `reader`, returning `Ok(None)` on clean EOF.
    pub async fn read_stream_chunk<R: AsyncRead + Unpin>(
        &mut self,
        reader: &mut R,
    ) -> V2Result<Option<Vec<u8>>> {
        if matches!(self, Self::None) {
            let mut raw = vec![0u8; 4096];
            let n = reader.read(&mut raw).await?;
            if n == 0 {
                return Ok(None);
            }
            raw.truncate(n);
            return Ok(Some(raw));
        }

        let mut len_enc = [0u8; 2 + 16];
        match reader.read_exact(&mut len_enc).await {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(e) => return Err(V2Error::Io(e)),
        }
        let len_plain = self.open_in_place(&mut len_enc)?;
        let raw_len = u16::from_be_bytes([len_plain[0], len_plain[1]]);
        if raw_len == 0 || raw_len > 0x3FFF {
            return Err(V2Error::protocol(format!(
                "invalid Shadowsocks AEAD chunk length: {raw_len}"
            )));
        }
        let chunk_len = raw_len as usize;
        let mut payload_enc = vec![0u8; chunk_len + 16];
        reader.read_exact(&mut payload_enc).await?;
        let plain = self.open_in_place(&mut payload_enc)?.to_vec();
        Ok(Some(plain))
    }
}

pub struct SsUserEntry {
    pub email: String,
    pub level: u32,
    pub cipher: SsCipherKind,
    pub master_key: Vec<u8>,
    pub reduced_iv_entropy: bool,
    pub replay_filter: Option<BloomRing>,
}

impl SsUserEntry {
    pub fn from_proto_user(user: &ProtoUser) -> V2Result<Self> {
        let acc_any = user
            .account
            .as_ref()
            .ok_or_else(|| V2Error::config("Shadowsocks User missing account Any"))?;
        let acc: SsProtoAccount = unpack_any(acc_any)?;
        let cipher = SsCipherKind::from_proto(acc.cipher_type)?;
        let master_key = evp_bytes_to_key(acc.password.as_bytes(), cipher.key_len());
        let replay_filter = if acc.iv_check {
            Some(BloomRing::new())
        } else {
            None
        };
        Ok(Self {
            email: user.email.clone(),
            level: user.level,
            cipher,
            master_key,
            reduced_iv_entropy: acc.experiment_reduced_iv_head_entropy,
            replay_filter,
        })
    }

    pub fn check_salt(&self, salt: &[u8]) -> V2Result<()> {
        if let Some(ring) = &self.replay_filter {
            if !ring.check(salt) {
                return Err(V2Error::crypto("replayed Shadowsocks salt/IV rejected"));
            }
        }
        Ok(())
    }

    pub fn generate_salt(&self) -> V2Result<Vec<u8>> {
        let slen = self.cipher.salt_len();
        if slen == 0 {
            return Ok(Vec::new());
        }
        let mut salt = vec![0u8; slen];
        rand::thread_rng().fill_bytes(&mut salt);
        if self.reduced_iv_entropy && salt.len() >= 6 {
            remap_iv_head_to_printable(&mut salt[..6]);
        }
        Ok(salt)
    }
}

/// Encode a single Shadowsocks UDP datagram: `[salt][AEAD(SOCKS_Addr + Port + payload)]`.
pub fn encode_ss_udp_packet(
    user: &SsUserEntry,
    dest: &Destination,
    payload: &[u8],
) -> V2Result<Vec<u8>> {
    let salt = user.generate_salt()?;
    let mut plain = Vec::with_capacity(24 + payload.len());
    write_socks_address_port(&mut plain, &dest.address, dest.port)?;
    plain.extend_from_slice(payload);

    let mut out = Vec::with_capacity(salt.len() + plain.len() + user.cipher.tag_len());
    out.extend_from_slice(&salt);
    let mut aead = SsAeadState::new(user.cipher, &user.master_key, &salt);
    aead.seal_append(&plain, &mut out)?;
    Ok(out)
}

/// Decode a single Shadowsocks UDP datagram against `user`, applying `atyp & 0x0F`.
/// Matches Go `proxy/shadowsocks/protocol.go`: `iv_check` anti-replay is TCP-only (NOT UDP).
pub fn decode_ss_udp_packet(
    user: &SsUserEntry,
    raw_packet: &[u8],
) -> V2Result<(Destination, Vec<u8>)> {
    let slen = user.cipher.salt_len();
    if raw_packet.len() < slen + user.cipher.tag_len() + 4 {
        return Err(V2Error::protocol("Shadowsocks UDP packet too short"));
    }
    let salt = &raw_packet[..slen];
    let mut body = raw_packet[slen..].to_vec();
    let mut aead = SsAeadState::new(user.cipher, &user.master_key, salt);
    let plain = aead.open_in_place(&mut body)?;
    let ((addr, port), used) = parse_socks_address_port(plain, true)?;
    Ok((Destination::udp(addr, port), plain[used..].to_vec()))
}

// ============================================================================
// ShadowsocksInbound & ShadowsocksOutbound
// ============================================================================

pub struct ShadowsocksInbound {
    users: RwLock<Vec<Arc<SsUserEntry>>>,
    networks: &'static [Network],
    packet_encoding: PacketAddrType,
    instance: InstanceHandle,
}

impl ShadowsocksInbound {
    #[allow(deprecated)]
    pub fn new(cfg: &ServerConfig, instance: InstanceHandle) -> V2Result<Self> {
        let mut users = Vec::new();
        if let Some(u) = &cfg.user {
            users.push(Arc::new(SsUserEntry::from_proto_user(u)?));
        }
        let mut has_tcp = false;
        let mut has_udp = cfg.udp_enabled;
        for &n in &cfg.network {
            match Network::from_proto(n) {
                Some(Network::Tcp) => has_tcp = true,
                Some(Network::Udp) => has_udp = true,
                _ => {}
            }
        }
        if cfg.network.is_empty() {
            has_tcp = true;
        }
        let networks = match (has_tcp, has_udp) {
            (true, true) => SUPPORTED_TCP_UDP,
            (false, true) => SUPPORTED_UDP_ONLY,
            _ => SUPPORTED_TCP_ONLY,
        };
        let packet_encoding =
            PacketAddrType::try_from(cfg.packet_encoding).unwrap_or(PacketAddrType::None);
        Ok(Self {
            users: RwLock::new(users),
            networks,
            packet_encoding,
            instance,
        })
    }

    fn policy_for(&self, level: u32) -> SessionPolicy {
        self.instance
            .get_feature::<dyn PolicyManager>()
            .map_or_else(SessionPolicy::default, |pm| pm.for_level(level))
    }

    async fn handle_tcp(
        &self,
        mut ctx: SessionContext,
        mut conn: BoxedTransportStream,
        meta: ConnectionMeta,
        dispatcher: Arc<dyn Dispatcher>,
    ) -> V2Result<()> {
        let snapshot: Vec<Arc<SsUserEntry>> = self.users.read().clone();
        if snapshot.is_empty() {
            return Err(V2Error::config("Shadowsocks inbound has no configured users"));
        }
        let initial_policy = self.policy_for(snapshot[0].level);
        let mut drainer = BehaviorSeedLimitedDrainer::for_shadowsocks(&snapshot[0].master_key);

        // Read enough bytes to trial-authenticate `[salt][2B len + 16B tag]` across registered users.
        // Note: if any user uses `CipherType::None`, fall back to direct plain address read.
        if snapshot.len() == 1 && snapshot[0].cipher == SsCipherKind::None {
            let _user = Arc::clone(&snapshot[0]);
            let (addr, port) = tokio::time::timeout(
                initial_policy.timeouts.handshake,
                read_socks_address_port(&mut conn, true),
            )
            .await
            .map_err(|_| V2Error::Timeout)??;
            let dest = Destination::tcp(addr, port);
            let link = dispatcher.dispatch(ctx.clone(), dest).await?;
            return relay_stream_and_link(&ctx, conn, link, initial_policy, true).await;
        }

        let max_probe = snapshot
            .iter()
            .map(|u| u.cipher.salt_len() + 18)
            .max()
            .unwrap_or(50);
        let min_probe = snapshot
            .iter()
            .map(|u| u.cipher.salt_len() + 18)
            .min()
            .unwrap_or(34);

        let mut head_buf = Vec::with_capacity(max_probe);
        let mut tmp = [0u8; 128];
        while head_buf.len() < min_probe {
            let n = tokio::time::timeout(
                initial_policy.timeouts.handshake,
                conn.read(&mut tmp[..max_probe - head_buf.len()]),
            )
            .await
            .map_err(|_| V2Error::Timeout)??;
            if n == 0 {
                return drainer
                    .with_error(&mut conn, V2Error::protocol("EOF reading SS TCP header"))
                    .await;
            }
            drainer.acknowledge_receive(n);
            head_buf.extend_from_slice(&tmp[..n]);
        }

        let mut matched: Option<(Arc<SsUserEntry>, SsAeadState, usize, usize)> = None;
        for u in &snapshot {
            if u.cipher == SsCipherKind::None {
                continue;
            }
            let needed = u.cipher.salt_len() + 18;
            while head_buf.len() < needed {
                let n = tokio::time::timeout(
                    initial_policy.timeouts.handshake,
                    conn.read(&mut tmp[..needed - head_buf.len()]),
                )
                .await
                .map_err(|_| V2Error::Timeout)??;
                if n == 0 {
                    break;
                }
                drainer.acknowledge_receive(n);
                head_buf.extend_from_slice(&tmp[..n]);
            }
            if head_buf.len() < needed {
                continue;
            }
            let salt = &head_buf[..u.cipher.salt_len()];
            let mut trial_len = [0u8; 18];
            trial_len.copy_from_slice(&head_buf[u.cipher.salt_len()..needed]);
            let mut state = SsAeadState::new(u.cipher, &u.master_key, salt);
            if let Ok(len_plain) = state.open_in_place(&mut trial_len) {
                let raw_len = u16::from_be_bytes([len_plain[0], len_plain[1]]);
                if raw_len == 0 || raw_len > 0x3FFF {
                    continue;
                }
                matched = Some((Arc::clone(u), state, needed, raw_len as usize));
                break;
            }
        }

        let Some((user, mut c2s_aead, consumed_prefix, first_chunk_len)) = matched else {
            return drainer
                .with_error(&mut conn, V2Error::crypto("Shadowsocks AEAD auth failed"))
                .await;
        };

        let salt_slice = head_buf[..user.cipher.salt_len()].to_vec();
        if let Err(e) = user.check_salt(&salt_slice) {
            return drainer.with_error(&mut conn, e).await;
        }

        let leftover = head_buf.split_off(consumed_prefix);
        let mut stream = PeekableStream::new(leftover, conn);

        let mut first_payload_enc = vec![0u8; first_chunk_len + 16];
        tokio::time::timeout(
            initial_policy.timeouts.handshake,
            stream.read_exact(&mut first_payload_enc),
        )
        .await
        .map_err(|_| V2Error::Timeout)??;
        drainer.acknowledge_receive(first_payload_enc.len());

        let first_plain = match c2s_aead.open_in_place(&mut first_payload_enc) {
            Ok(p) => p.to_vec(),
            Err(e) => {
                let (_, mut raw_conn) = stream.into_parts();
                return drainer.with_error(&mut raw_conn, e).await;
            }
        };

        // Note: address might span across the first two chunks in pathological fragmented clients,
        // though standard clients always place the full target address in chunk #0.
        let mut plain_acc = first_plain;
        let ((addr, port), addr_used) = loop {
            match parse_socks_address_port(&plain_acc, true) {
                Ok(res) => break res,
                Err(_) if plain_acc.len() < 260 => {
                    let Some(next_chunk) = c2s_aead.read_stream_chunk(&mut stream).await? else {
                        return Err(V2Error::protocol("EOF before complete SS target address"));
                    };
                    plain_acc.extend_from_slice(&next_chunk);
                }
                Err(e) => return Err(e),
            }
        };
        let initial_app_bytes = plain_acc[addr_used..].to_vec();
        let dest = Destination::tcp(addr, port);

        let inb = ctx
            .inbound
            .get_or_insert_with(|| InboundSessionInfo::new(""));
        if inb.source.is_none() {
            inb.source = meta
                .remote_addr
                .map(|sa| Destination::from_socket_addr(Network::Tcp, sa));
        }
        inb.user_level = user.level;
        if !user.email.is_empty() {
            inb.user_email = Some(Arc::from(user.email.as_str()));
        }

        let policy = self.policy_for(user.level);
        let link = dispatcher.dispatch(ctx.clone(), dest).await?;
        if !initial_app_bytes.is_empty() {
            link.writer
                .write_multi_buffer(v2ray_common::multi_buffer_from_slice(&initial_app_bytes))
                .await?;
        }

        let cancel = CancellationToken::new();
        let timer = ActivityTimer::spawn(policy.timeouts.connection_idle, cancel.clone());
        let half_closed = Arc::new(AtomicBool::new(false));
        let (mut s_read, mut s_write) = tokio::io::split(stream);
        let l_reader = link.reader.clone();
        let l_writer = link.writer.clone();

        let t1 = timer.clone();
        let hc1 = Arc::clone(&half_closed);
        let uplink = async {
            while let Some(chunk) = c2s_aead.read_stream_chunk(&mut s_read).await? {
                t1.update();
                if !chunk.is_empty() {
                    l_writer
                        .write_multi_buffer(v2ray_common::multi_buffer_from_slice(&chunk))
                        .await?;
                }
            }
            l_writer.close();
            hc1.store(true, Ordering::Release);
            t1.set_timeout(policy.timeouts.downlink_only);
            Ok::<(), V2Error>(())
        };

        let t2 = timer.clone();
        let hc2 = Arc::clone(&half_closed);
        let user_s2c = Arc::clone(&user);
        let downlink = async {
            let mut resp_salt_sent = false;
            let mut s2c_aead_opt: Option<SsAeadState> = None;
            let mut out_buf = Vec::with_capacity(4096);

            while let Some(mb) = l_reader.read_multi_buffer().await? {
                t2.update();
                out_buf.clear();
                if !resp_salt_sent {
                    let resp_salt = user_s2c.generate_salt()?;
                    user_s2c.check_salt(&resp_salt)?;
                    s2c_aead_opt = Some(SsAeadState::new(
                        user_s2c.cipher,
                        &user_s2c.master_key,
                        &resp_salt,
                    ));
                    out_buf.extend_from_slice(&resp_salt);
                    resp_salt_sent = true;
                }
                let s2c = s2c_aead_opt.as_mut().unwrap();
                for b in mb {
                    if !b.is_empty() {
                        s2c.seal_stream_chunk(b.as_slice(), &mut out_buf)?;
                    }
                }
                if !out_buf.is_empty() {
                    s_write.write_all(&out_buf).await?;
                    s_write.flush().await?;
                }
            }
            s_write.flush().await?;
            hc2.store(true, Ordering::Release);
            t2.set_timeout(policy.timeouts.uplink_only);
            Ok::<(), V2Error>(())
        };

        let outcome = tokio::select! {
            () = ctx.cancel.cancelled() => Err(V2Error::Canceled),
            () = cancel.cancelled() => {
                if half_closed.load(Ordering::Acquire) {
                    Ok(())
                } else {
                    Err(V2Error::Timeout)
                }
            }
            r = async { tokio::try_join!(uplink, downlink) } => r.map(|_| ()),
        };
        timer.cancel();
        if outcome.is_err() {
            link.reader.interrupt();
            link.writer.interrupt();
        } else {
            link.writer.close();
            link.reader.interrupt();
        }
        outcome
    }

    async fn handle_udp(
        &self,
        ctx: SessionContext,
        conn: BoxedTransportStream,
        dispatcher: Arc<dyn Dispatcher>,
    ) -> V2Result<()> {
        let snapshot: Vec<Arc<SsUserEntry>> = self.users.read().clone();
        if snapshot.is_empty() {
            return Err(V2Error::config("Shadowsocks inbound has no configured users"));
        }
        let policy = self.policy_for(snapshot[0].level);
        let cancel = CancellationToken::new();
        let timer = ActivityTimer::spawn(policy.timeouts.connection_idle, cancel.clone());
        let half_closed = Arc::new(AtomicBool::new(false));
        let (mut c_read, mut c_write) = tokio::io::split(conn);

        // Track which user authenticated on this UDP stream so return packets use their key.
        let active_user = Arc::new(RwLock::new(Arc::clone(&snapshot[0])));
        let active_for_down = Arc::clone(&active_user);

        let (relay, mut resp_rx) =
            InboundUdpRelay::new_bounded(ctx.clone(), dispatcher, self.packet_encoding);

        let t1 = timer.clone();
        let hc1 = Arc::clone(&half_closed);
        let uplink = async {
            let mut buf = vec![0u8; 65536];
            loop {
                let n = c_read.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                t1.update();
                for u in &snapshot {
                    if let Ok((dest, plain)) = decode_ss_udp_packet(u, &buf[..n]) {
                        *active_user.write() = Arc::clone(u);
                        let _ = relay.dispatch_packet(dest, &plain).await;
                        break;
                    }
                }
            }
            relay.close_uplinks().await;
            hc1.store(true, Ordering::Release);
            t1.set_timeout(policy.timeouts.downlink_only);
            Ok::<(), V2Error>(())
        };

        let t2 = timer.clone();
        let hc2 = Arc::clone(&half_closed);
        let downlink = async {
            while let Some((src_dest, payload)) = resp_rx.recv().await {
                t2.update();
                let u = active_for_down.read().clone();
                if let Ok(pkt) = encode_ss_udp_packet(&u, &src_dest, &payload) {
                    c_write.write_all(&pkt).await?;
                    c_write.flush().await?;
                }
            }
            hc2.store(true, Ordering::Release);
            t2.set_timeout(policy.timeouts.uplink_only);
            Ok::<(), V2Error>(())
        };

        let res = tokio::select! {
            () = ctx.cancel.cancelled() => Err(V2Error::Canceled),
            () = cancel.cancelled() => {
                if half_closed.load(Ordering::Acquire) {
                    Ok(())
                } else {
                    Err(V2Error::Timeout)
                }
            }
            r = async { tokio::try_join!(uplink, downlink) } => r.map(|_| ()),
        };
        timer.cancel();
        drop(relay);
        res
    }
}

impl UserManager for ShadowsocksInbound {
    fn add_user(&self, user: &ProtoUser) -> V2Result<()> {
        let entry = SsUserEntry::from_proto_user(user)?;
        let mut g = self.users.write();
        if !entry.email.is_empty()
            && g.iter()
                .any(|u| u.email.eq_ignore_ascii_case(&entry.email))
        {
            return Err(V2Error::config(format!(
                "Shadowsocks user `{}` already exists",
                entry.email
            )));
        }
        g.push(Arc::new(entry));
        Ok(())
    }

    fn remove_user(&self, email: &str) -> V2Result<()> {
        if email.is_empty() {
            return Err(V2Error::config("Shadowsocks email must not be empty"));
        }
        let mut g = self.users.write();
        let before = g.len();
        g.retain(|u| !u.email.eq_ignore_ascii_case(email));
        if g.len() == before {
            return Err(V2Error::NotFound(format!(
                "Shadowsocks user `{email}` not found"
            )));
        }
        Ok(())
    }
}

#[async_trait]
impl InboundProxy for ShadowsocksInbound {
    fn supported_networks(&self) -> &'static [Network] {
        self.networks
    }

    fn user_manager(&self) -> Option<&dyn UserManager> {
        Some(self)
    }

    async fn process(
        &self,
        ctx: SessionContext,
        network: Network,
        conn: BoxedTransportStream,
        meta: ConnectionMeta,
        dispatcher: Arc<dyn Dispatcher>,
    ) -> V2Result<()> {
        match network {
            Network::Tcp | Network::Unix => self.handle_tcp(ctx, conn, meta, dispatcher).await,
            Network::Udp => self.handle_udp(ctx, conn, dispatcher).await,
        }
    }
}

struct SsServerSpec {
    dest: Destination,
    users: RoundRobinPicker<Arc<SsUserEntry>>,
}

pub struct ShadowsocksOutbound {
    servers: RoundRobinPicker<SsServerSpec>,
    instance: InstanceHandle,
}

impl ShadowsocksOutbound {
    pub fn new(cfg: &ClientConfig, instance: InstanceHandle) -> V2Result<Self> {
        let mut specs = Vec::with_capacity(cfg.server.len());
        for ep in &cfg.server {
            let addr = match &ep.address {
                Some(a) => Address::from_proto(a)?,
                None => return Err(V2Error::config("Shadowsocks ServerEndpoint missing address")),
            };
            let port = u16::try_from(ep.port)
                .map_err(|_| V2Error::config("Shadowsocks server port out of range"))?;
            let mut users = Vec::with_capacity(ep.user.len());
            for u in &ep.user {
                users.push(Arc::new(SsUserEntry::from_proto_user(u)?));
            }
            specs.push(SsServerSpec {
                dest: Destination::tcp(addr, port),
                users: RoundRobinPicker::new(users)?,
            });
        }
        Ok(Self {
            servers: RoundRobinPicker::new(specs)?,
            instance,
        })
    }

    fn policy_for(&self, level: u32) -> SessionPolicy {
        self.instance
            .get_feature::<dyn PolicyManager>()
            .map_or_else(SessionPolicy::default, |pm| pm.for_level(level))
    }
}

#[async_trait]
impl OutboundProxy for ShadowsocksOutbound {
    async fn process(
        &self,
        ctx: &mut SessionContext,
        link: Link,
        dialer: &dyn Dialer,
    ) -> V2Result<()> {
        let target = ctx
            .outbound
            .as_ref()
            .map(|o| o.target.clone())
            .ok_or_else(|| V2Error::protocol("Shadowsocks outbound target not specified"))?;

        let server = self.servers.pick();
        let user = Arc::clone(server.users.pick());
        let policy = self.policy_for(user.level);

        let is_pa = v2ray_common::packetaddr::is_packet_addr_destination(&target);
        let dial_net = if is_pa || target.network == Network::Udp {
            Network::Udp
        } else {
            Network::Tcp
        };
        let server_dest = Destination::new(dial_net, server.dest.address.clone(), server.dest.port);
        let (conn, _meta) = dialer.dial(ctx, server_dest).await?;

        // 1. PacketAddr Full-Cone UDP
        if let Some(pa) = PacketAddrLinkAdapter::try_from_link(&link, &target) {
            let cancel = CancellationToken::new();
            let timer = ActivityTimer::spawn(policy.timeouts.connection_idle, cancel.clone());
            let half_closed = Arc::new(AtomicBool::new(false));
            let (mut c_read, mut c_write) = tokio::io::split(conn);
            let pa_down = pa.clone();
            let u_up = Arc::clone(&user);
            let u_down = Arc::clone(&user);

            let t1 = timer.clone();
            let hc1 = Arc::clone(&half_closed);
            let uplink = async {
                while let Some((sa, payload)) = pa.recv_packet().await? {
                    t1.update();
                    let d = Destination::from_socket_addr(Network::Udp, sa);
                    let pkt = encode_ss_udp_packet(&u_up, &d, &payload)?;
                    c_write.write_all(&pkt).await?;
                    c_write.flush().await?;
                }
                hc1.store(true, Ordering::Release);
                t1.set_timeout(policy.timeouts.downlink_only);
                Ok::<(), V2Error>(())
            };

            let t2 = timer.clone();
            let hc2 = Arc::clone(&half_closed);
            let downlink = async {
                let mut buf = vec![0u8; 65536];
                loop {
                    let n = c_read.read(&mut buf).await?;
                    if n == 0 {
                        break;
                    }
                    t2.update();
                    if let Ok((src_dest, plain)) = decode_ss_udp_packet(&u_down, &buf[..n]) {
                        if let Some(sa) = src_dest.to_socket_addr() {
                            pa_down.send_packet(sa, &plain).await?;
                        }
                    }
                }
                link.writer.close();
                hc2.store(true, Ordering::Release);
                t2.set_timeout(policy.timeouts.uplink_only);
                Ok::<(), V2Error>(())
            };

            let outcome = tokio::select! {
                () = ctx.cancel.cancelled() => Err(V2Error::Canceled),
                () = cancel.cancelled() => {
                    if half_closed.load(Ordering::Acquire) {
                        Ok(())
                    } else {
                        Err(V2Error::Timeout)
                    }
                }
                r = async { tokio::try_join!(uplink, downlink) } => r.map(|_| ()),
            };
            timer.cancel();
            if outcome.is_err() {
                link.reader.interrupt();
                link.writer.interrupt();
            } else {
                link.writer.close();
                link.reader.interrupt();
            }
            return outcome;
        }

        // 2. Single-destination UDP
        if target.network == Network::Udp {
            let cancel = CancellationToken::new();
            let timer = ActivityTimer::spawn(policy.timeouts.connection_idle, cancel.clone());
            let half_closed = Arc::new(AtomicBool::new(false));
            let (mut c_read, mut c_write) = tokio::io::split(conn);
            let l_reader = link.reader.clone();
            let l_writer = link.writer.clone();
            let u_up = Arc::clone(&user);
            let u_down = Arc::clone(&user);

            let t1 = timer.clone();
            let hc1 = Arc::clone(&half_closed);
            let uplink = async {
                while let Some(mb) = l_reader.read_multi_buffer().await? {
                    t1.update();
                    for b in mb {
                        if !b.is_empty() {
                            let d = b.endpoint.as_ref().unwrap_or(&target);
                            let pkt = encode_ss_udp_packet(&u_up, d, b.as_slice())?;
                            c_write.write_all(&pkt).await?;
                            c_write.flush().await?;
                        }
                    }
                }
                hc1.store(true, Ordering::Release);
                t1.set_timeout(policy.timeouts.downlink_only);
                Ok::<(), V2Error>(())
            };

            let t2 = timer.clone();
            let hc2 = Arc::clone(&half_closed);
            let downlink = async {
                let mut buf = vec![0u8; 65536];
                loop {
                    let n = c_read.read(&mut buf).await?;
                    if n == 0 {
                        break;
                    }
                    t2.update();
                    if let Ok((src_dest, plain)) = decode_ss_udp_packet(&u_down, &buf[..n]) {
                        let mut ob = IoBuffer::from_slice(&plain);
                        ob.endpoint = Some(src_dest);
                        let mut mb = MultiBuffer::new();
                        mb.push(ob);
                        l_writer.write_multi_buffer(mb).await?;
                    }
                }
                l_writer.close();
                hc2.store(true, Ordering::Release);
                t2.set_timeout(policy.timeouts.uplink_only);
                Ok::<(), V2Error>(())
            };

            let outcome = tokio::select! {
                () = ctx.cancel.cancelled() => Err(V2Error::Canceled),
                () = cancel.cancelled() => {
                    if half_closed.load(Ordering::Acquire) {
                        Ok(())
                    } else {
                        Err(V2Error::Timeout)
                    }
                }
                r = async { tokio::try_join!(uplink, downlink) } => r.map(|_| ()),
            };
            timer.cancel();
            if outcome.is_err() {
                link.reader.interrupt();
                link.writer.interrupt();
            } else {
                link.writer.close();
                link.reader.interrupt();
            }
            return outcome;
        }

        // 3. TCP Stream
        if user.cipher == SsCipherKind::None {
            let mut conn = conn;
            let mut hdr = Vec::with_capacity(32);
            write_socks_address_port(&mut hdr, &target.address, target.port)?;
            conn.write_all(&hdr).await?;
            return relay_stream_and_link(ctx, conn, link, policy, false).await;
        }

        let cancel = CancellationToken::new();
        let timer = ActivityTimer::spawn(policy.timeouts.connection_idle, cancel.clone());
        let half_closed = Arc::new(AtomicBool::new(false));
        let (mut c_read, mut c_write) = tokio::io::split(conn);
        let l_reader = link.reader.clone();
        let l_writer = link.writer.clone();
        let u_up = Arc::clone(&user);
        let u_down = Arc::clone(&user);

        let t1 = timer.clone();
        let hc1 = Arc::clone(&half_closed);
        let uplink = async {
            let req_salt = u_up.generate_salt()?;
            u_up.check_salt(&req_salt)?;
            let mut c2s = SsAeadState::new(u_up.cipher, &u_up.master_key, &req_salt);

            let mut addr_plain = Vec::with_capacity(256);
            write_socks_address_port(&mut addr_plain, &target.address, target.port)?;
            if let Some(first) = try_read_first_payload(&l_reader, FIRST_PAYLOAD_TIMEOUT).await? {
                addr_plain.extend_from_slice(&first);
            }

            let mut wire = Vec::with_capacity(req_salt.len() + addr_plain.len() + 64);
            wire.extend_from_slice(&req_salt);
            c2s.seal_stream_chunk(&addr_plain, &mut wire)?;
            c_write.write_all(&wire).await?;
            c_write.flush().await?;

            while let Some(mb) = l_reader.read_multi_buffer().await? {
                t1.update();
                wire.clear();
                for b in mb {
                    if !b.is_empty() {
                        c2s.seal_stream_chunk(b.as_slice(), &mut wire)?;
                    }
                }
                if !wire.is_empty() {
                    c_write.write_all(&wire).await?;
                    c_write.flush().await?;
                }
            }
            c_write.flush().await?;
            hc1.store(true, Ordering::Release);
            t1.set_timeout(policy.timeouts.downlink_only);
            Ok::<(), V2Error>(())
        };

        let t2 = timer.clone();
        let hc2 = Arc::clone(&half_closed);
        let downlink = async {
            let mut drainer = BehaviorSeedLimitedDrainer::for_shadowsocks(&u_down.master_key);
            let mut resp_salt = vec![0u8; u_down.cipher.salt_len()];
            if let Err(e) = c_read.read_exact(&mut resp_salt).await {
                if e.kind() == io::ErrorKind::UnexpectedEof {
                    l_writer.close();
                    hc2.store(true, Ordering::Release);
                    t2.set_timeout(policy.timeouts.uplink_only);
                    return Ok::<(), V2Error>(());
                }
                return Err(V2Error::Io(e));
            }
            drainer.acknowledge_receive(resp_salt.len());
            if let Err(e) = u_down.check_salt(&resp_salt) {
                return drainer.with_error(&mut c_read, e).await;
            }
            let mut s2c = SsAeadState::new(u_down.cipher, &u_down.master_key, &resp_salt);
            while let Some(chunk) = s2c.read_stream_chunk(&mut c_read).await? {
                t2.update();
                if !chunk.is_empty() {
                    l_writer
                        .write_multi_buffer(v2ray_common::multi_buffer_from_slice(&chunk))
                        .await?;
                }
            }
            l_writer.close();
            hc2.store(true, Ordering::Release);
            t2.set_timeout(policy.timeouts.uplink_only);
            Ok(())
        };

        let outcome = tokio::select! {
            () = ctx.cancel.cancelled() => Err(V2Error::Canceled),
            () = cancel.cancelled() => {
                if half_closed.load(Ordering::Acquire) {
                    Ok(())
                } else {
                    Err(V2Error::Timeout)
                }
            }
            r = async { tokio::try_join!(uplink, downlink) } => r.map(|_| ()),
        };
        timer.cancel();
        if outcome.is_err() {
            link.reader.interrupt();
            link.writer.interrupt();
        } else {
            link.writer.close();
            link.reader.interrupt();
        }
        outcome
    }
}

pub fn register(reg: &mut ComponentRegistry) {
    reg.register_inbound_proxy(
        <ServerConfig as prost::Name>::full_name(),
        |any: &Any, _env: ProxyEnv, handle: InstanceHandle| {
            let cfg: ServerConfig = unpack_any(any)?;
            Ok(Arc::new(ShadowsocksInbound::new(&cfg, handle)?))
        },
    );

    reg.register_outbound_proxy(
        <ClientConfig as prost::Name>::full_name(),
        |any: &Any, _env: ProxyEnv, handle: InstanceHandle| {
            let cfg: ClientConfig = unpack_any(any)?;
            Ok(Arc::new(ShadowsocksOutbound::new(&cfg, handle)?))
        },
    );

    reg.register_simplified_converter(
        <SimplifiedServerConfig as prost::Name>::full_name(),
        |any: &Any| {
            let sim: SimplifiedServerConfig = unpack_any(any)?;
            let cipher_type = sim.method.map_or(CipherType::Unknown as i32, |m| m.value);
            let network = sim.networks.map_or_else(Vec::new, |nl| nl.network);
            #[allow(deprecated)]
            let full = ServerConfig {
                udp_enabled: false,
                user: Some(ProtoUser {
                    level: 0,
                    email: String::new(),
                    account: Some(pack_any(&SsProtoAccount {
                        password: sim.password,
                        cipher_type,
                        iv_check: false,
                        experiment_reduced_iv_head_entropy: false,
                    })),
                }),
                network,
                packet_encoding: sim.packet_encoding,
            };
            Ok(pack_any(&full))
        },
    );

    reg.register_simplified_converter(
        <SimplifiedClientConfig as prost::Name>::full_name(),
        |any: &Any| {
            let sim: SimplifiedClientConfig = unpack_any(any)?;
            let cipher_type = sim.method.map_or(CipherType::Unknown as i32, |m| m.value);
            Ok(pack_any(&ClientConfig {
                server: vec![ServerEndpoint {
                    address: sim.address,
                    port: sim.port,
                    user: vec![ProtoUser {
                        level: 0,
                        email: String::new(),
                        account: Some(pack_any(&SsProtoAccount {
                            password: sim.password,
                            cipher_type,
                            iv_check: false,
                            experiment_reduced_iv_head_entropy: sim
                                .experiment_reduced_iv_head_entropy,
                        })),
                    }],
                }],
            }))
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use v2ray_common::{link_pair, LinkAsyncStream, OutboundSessionInfo, PipeOptions};
    use v2ray_core::Feature;
    use v2ray_proto::v2ray::core::common::net::{ip_or_domain, IpOrDomain};

    struct SsTestDispatcher;
    impl Feature for SsTestDispatcher {
        fn name(&self) -> &'static str {
            "ss-test-disp"
        }
    }
    #[async_trait]
    impl Dispatcher for SsTestDispatcher {
        async fn dispatch(&self, _ctx: SessionContext, dest: Destination) -> V2Result<Link> {
            let (c_link, s_link) = link_pair(PipeOptions::default());
            if dest.network == Network::Udp {
                tokio::spawn(async move {
                    while let Ok(Some(mb)) = s_link.reader.read_multi_buffer().await {
                        let mut out = MultiBuffer::new();
                        for b in mb {
                            let mut echoed = b"SS_UDP:".to_vec();
                            echoed.extend_from_slice(b.as_slice());
                            let mut ob = IoBuffer::from_slice(&echoed);
                            ob.endpoint = Some(dest.clone());
                            out.push(ob);
                        }
                        if s_link.writer.write_multi_buffer(out).await.is_err() {
                            break;
                        }
                    }
                    s_link.writer.close();
                });
            } else {
                tokio::spawn(async move {
                    let mut s = LinkAsyncStream::new(s_link);
                    let mut buf = vec![0u8; 4096];
                    while let Ok(n) = s.read(&mut buf).await {
                        if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                    let _ = s.shutdown().await;
                });
            }
            Ok(c_link)
        }
    }

    struct MemSsDialer {
        inbound: Arc<ShadowsocksInbound>,
    }
    #[async_trait]
    impl Dialer for MemSsDialer {
        async fn dial(
            &self,
            _ctx: &SessionContext,
            dest: Destination,
        ) -> V2Result<(BoxedTransportStream, ConnectionMeta)> {
            let (c, s) = tokio::io::duplex(65536);
            let inb = Arc::clone(&self.inbound);
            let net = dest.network;
            tokio::spawn(async move {
                let _ = inb
                    .process(
                        SessionContext::with_inbound_tag("ss-in"),
                        net,
                        Box::new(s),
                        ConnectionMeta::default(),
                        Arc::new(SsTestDispatcher),
                    )
                    .await;
            });
            Ok((Box::new(c), ConnectionMeta::default()))
        }
    }

    #[tokio::test]
    async fn shadowsocks_tcp_udp_all_aead_ciphers_and_salt_antireplay() {
        let inst = v2ray_core::Instance::new(
            v2ray_proto::v2ray::core::Config::default(),
            Arc::new(ComponentRegistry::new()),
        )
        .await
        .unwrap();
        let handle = inst.handle();

        for ct in [
            CipherType::Aes128Gcm,
            CipherType::Aes256Gcm,
            CipherType::Chacha20Poly1305,
        ] {
            let user = ProtoUser {
                level: 0,
                email: "ss@v2fly.org".into(),
                account: Some(pack_any(&SsProtoAccount {
                    password: "my-strong-ss-password".into(),
                    cipher_type: ct as i32,
                    iv_check: true,
                    experiment_reduced_iv_head_entropy: true,
                })),
            };
            #[allow(deprecated)]
            let inbound = Arc::new(
                ShadowsocksInbound::new(
                    &ServerConfig {
                        udp_enabled: true,
                        user: Some(user.clone()),
                        network: Vec::new(),
                        packet_encoding: PacketAddrType::None as i32,
                    },
                    handle.clone(),
                )
                .unwrap(),
            );
            let outbound = ShadowsocksOutbound::new(
                &ClientConfig {
                    server: vec![ServerEndpoint {
                        address: Some(IpOrDomain {
                            address: Some(ip_or_domain::Address::Ip(vec![127, 0, 0, 1])),
                        }),
                        port: 8388,
                        user: vec![user.clone()],
                    }],
                },
                handle.clone(),
            )
            .unwrap();

            // Salt anti-replay unit check on `SsUserEntry`.
            let entry = SsUserEntry::from_proto_user(&user).unwrap();
            let test_salt = vec![0x42u8; entry.cipher.salt_len()];
            entry.check_salt(&test_salt).unwrap();
            assert!(entry.check_salt(&test_salt).is_err());

            // TCP roundtrip
            {
                let dialer = MemSsDialer {
                    inbound: Arc::clone(&inbound),
                };
                let (app_l, proxy_l) = link_pair(PipeOptions::default());
                let mut ctx = SessionContext::new();
                ctx.outbound = Some(OutboundSessionInfo::new(Destination::tcp(
                    Address::parse("shadowsocks.org"),
                    443,
                )));
                let fut =
                    tokio::spawn(async move { outbound.process(&mut ctx, proxy_l, &dialer).await });
                let mut s = LinkAsyncStream::new(app_l);
                s.write_all(b"hello-shadowsocks-aead").await.unwrap();
                s.shutdown().await.unwrap();
                let mut out = Vec::new();
                s.read_to_end(&mut out).await.unwrap();
                fut.await.unwrap().unwrap();
                assert_eq!(out, b"hello-shadowsocks-aead");
            }

            // UDP roundtrip
            let outbound_udp = ShadowsocksOutbound::new(
                &ClientConfig {
                    server: vec![ServerEndpoint {
                        address: Some(IpOrDomain {
                            address: Some(ip_or_domain::Address::Ip(vec![127, 0, 0, 1])),
                        }),
                        port: 8388,
                        user: vec![user],
                    }],
                },
                handle.clone(),
            )
            .unwrap();
            {
                let dialer = MemSsDialer { inbound };
                let (app_l, proxy_l) = link_pair(PipeOptions::default());
                let mut ctx = SessionContext::new();
                ctx.outbound = Some(OutboundSessionInfo::new(Destination::udp(
                    Address::parse("1.1.1.1"),
                    53,
                )));
                let fut = tokio::spawn(async move {
                    outbound_udp.process(&mut ctx, proxy_l, &dialer).await
                });
                let mut mb = MultiBuffer::new();
                mb.push(IoBuffer::from_slice(b"dns-query"));
                app_l.writer.write_multi_buffer(mb).await.unwrap();
                let rmb = app_l.reader.read_multi_buffer().await.unwrap().unwrap();
                assert_eq!(rmb[0].as_slice(), b"SS_UDP:dns-query");
                app_l.writer.close();
                drop(fut);
            }
        }
    }

    #[tokio::test]
    async fn shadowsocks_iv_check_applies_only_to_tcp_and_rejects_invalid_chunk_lengths() {
        let user = ProtoUser {
            level: 0,
            email: "ivtest@v2fly.org".into(),
            account: Some(pack_any(&SsProtoAccount {
                password: "iv-test-password".into(),
                cipher_type: CipherType::Aes128Gcm as i32,
                iv_check: true,
                experiment_reduced_iv_head_entropy: false,
            })),
        };
        let entry = SsUserEntry::from_proto_user(&user).unwrap();
        let dest = Destination::udp(Address::parse("8.8.8.8"), 53);

        // UDP decode MUST NOT reject repeated salt even when `iv_check = true` (`REV-P0-21`)!
        let udp_pkt = encode_ss_udp_packet(&entry, &dest, b"dns-payload").unwrap();
        let (d1, p1) = decode_ss_udp_packet(&entry, &udp_pkt).unwrap();
        let (d2, p2) = decode_ss_udp_packet(&entry, &udp_pkt).unwrap();
        assert_eq!(d1, dest);
        assert_eq!(d2, dest);
        assert_eq!(p1, b"dns-payload");
        assert_eq!(p2, b"dns-payload");

        // `read_stream_chunk` MUST reject invalid AEAD lengths `0` and `> 0x3FFF` (`REV-P0-24`)!
        for bad_len in [0u16, 0x4000u16, 0xFFFFu16] {
            let salt = vec![0x33u8; entry.cipher.salt_len()];
            let mut enc = SsAeadState::new(entry.cipher, &entry.master_key, &salt);
            let mut dec = SsAeadState::new(entry.cipher, &entry.master_key, &salt);
            let mut bad_wire = Vec::new();
            enc.seal_append(&bad_len.to_be_bytes(), &mut bad_wire).unwrap();
            let mut cursor = std::io::Cursor::new(bad_wire);
            assert!(
                dec.read_stream_chunk(&mut cursor).await.is_err(),
                "must reject invalid SS AEAD chunk length 0x{bad_len:04x}"
            );
        }
    }
}
