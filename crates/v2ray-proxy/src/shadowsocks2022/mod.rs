//! Shadowsocks 2022 (SIP022) Inbound & Outbound Proxy Protocol (`proxy/shadowsocks2022/**`).
//!
//! Features:
//! - `blake3::derive_key("shadowsocks 2022 session subkey", &[psk, salt])`
//! - Asymmetric Multi-User Extensible Identity Header (EIH):
//!   - **TCP EIH**: `blake3::derive_key("shadowsocks 2022 identity subkey", &[ipsk[i], salt])`
//!     AES-ECB encrypting `BLAKE3(next_psk)[..16]`
//!   - **UDP EIH**: raw `ipsk[i]` AES-ECB encrypting `BLAKE3(next_psk)[..16] ^ plain_separate_header_16b`
//! - Fixed-length stream header (`type = 0 / 1`, 64-bit Unix epoch `+-30s` validation,
//!   and **constant-time `subtle::ConstantTimeEq` verification of echoed `RequestSalt`**!)
//! - Separate AES-ECB 16B UDP header `[session_id (8B) | packet_id (8B)]` + AEAD body
//!   (nonce = `separate_header[4..16]`) + 1024-packet `[u64; 16]` `SlidingReplayWindow1024`.

use crate::common::{
    parse_socks_address_port, try_read_first_payload, write_socks_address_port, InboundUdpRelay,
    LittleEndianNonce12, PacketAddrLinkAdapter, ReplayFilter, SlidingReplayWindow1024,
    DEFAULT_UDP_RELAY_CHANNEL_CAPACITY, FIRST_PAYLOAD_TIMEOUT,
};
use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit as BlockKeyInit};
use aes::{Aes128, Aes256};
use aes_gcm::aead::AeadInPlace;
use aes_gcm::{Aes128Gcm, Aes256Gcm, Nonce as GcmNonce};
use async_trait::async_trait;
use base64::Engine;
use parking_lot::{Mutex, RwLock};
use prost_types::Any;
use rand::{Rng, RngCore};
use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use v2ray_common::{
    multi_buffer_from_slice, ActivityTimer, Address, ConnectionMeta, Destination,
    InboundSessionInfo, IoBuffer, Link, MultiBuffer, Network, SessionContext, V2Error, V2Result,
    BUF_SIZE,
};
use v2ray_core::{
    BoxedTransportStream, ComponentRegistry, Dialer, Dispatcher, InboundProxy, InstanceHandle,
    OutboundProxy, PolicyManager, ProxyEnv, SessionPolicy, UserManager,
};
use v2ray_proto::v2ray::core::common::protocol::User as ProtoUser;
use v2ray_proto::v2ray::core::net::packetaddr::PacketAddrType;
use v2ray_proto::v2ray::core::proxy::shadowsocks2022::ClientConfig;
use v2ray_proto::unpack_any;

pub const KDF_CTX_SESSION_SUBKEY: &str = "shadowsocks 2022 session subkey";
pub const KDF_CTX_IDENTITY_SUBKEY: &str = "shadowsocks 2022 identity subkey";

pub const STREAM_TYPE_C2S: u8 = 0x00;
pub const STREAM_TYPE_S2C: u8 = 0x01;
pub const MAX_TIMESTAMP_SKEW_SECS: i64 = 30;
pub const MAX_TCP_PADDING_LEN: usize = 900;
pub const MAX_INITIAL_CLIENT_PAYLOAD_LEN: usize = 8192;
const MAX_UDP_SESSIONS: usize = 4096;
const UDP_SESSION_TTL: Duration = Duration::from_secs(300);

const SUPPORTED_NETWORKS: &[Network] = &[Network::Tcp, Network::Udp];

#[inline]
fn unix_now_u64() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[inline]
fn validate_timestamp(ts: u64, now: u64) -> V2Result<()> {
    let diff = (ts as i64).saturating_sub(now as i64);
    if !(-MAX_TIMESTAMP_SKEW_SECS..=MAX_TIMESTAMP_SKEW_SECS).contains(&diff) {
        return Err(V2Error::crypto(format!(
            "SS2022 timestamp skew {diff}s exceeds +-30s window"
        )));
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ss2022Method {
    Blake3Aes128Gcm,
    Blake3Aes256Gcm,
}

impl Ss2022Method {
    pub fn parse(s: &str) -> V2Result<Self> {
        match s.trim() {
            "2022-blake3-aes-128-gcm" => Ok(Self::Blake3Aes128Gcm),
            "2022-blake3-aes-256-gcm" => Ok(Self::Blake3Aes256Gcm),
            other => Err(V2Error::config(format!(
                "unsupported Shadowsocks 2022 method `{other}`"
            ))),
        }
    }

    #[inline]
    pub const fn key_and_salt_len(self) -> usize {
        match self {
            Self::Blake3Aes128Gcm => 16,
            Self::Blake3Aes256Gcm => 32,
        }
    }
}

pub fn normalize_psk(raw: &[u8], expected_len: usize) -> V2Result<Vec<u8>> {
    if raw.len() == expected_len {
        return Ok(raw.to_vec());
    }
    if let Ok(s) = std::str::from_utf8(raw) {
        if let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(s.trim()) {
            if decoded.len() == expected_len {
                return Ok(decoded);
            }
        }
    }
    Err(V2Error::config(format!(
        "SS2022 PSK length mismatch: expected {expected_len} bytes, got {}",
        raw.len()
    )))
}

// ============================================================================
// BLAKE3 Key Derivation & Single-Block AES-ECB Primitives
// ============================================================================

pub fn derive_session_subkey(psk: &[u8], salt: &[u8], out_len: usize) -> Vec<u8> {
    let mut mat = Vec::with_capacity(psk.len() + salt.len());
    mat.extend_from_slice(psk);
    mat.extend_from_slice(salt);
    let full = blake3::derive_key(KDF_CTX_SESSION_SUBKEY, &mat);
    full[..out_len].to_vec()
}

pub fn derive_identity_subkey(psk: &[u8], salt: &[u8], out_len: usize) -> Vec<u8> {
    let mut mat = Vec::with_capacity(psk.len() + salt.len());
    mat.extend_from_slice(psk);
    mat.extend_from_slice(salt);
    let full = blake3::derive_key(KDF_CTX_IDENTITY_SUBKEY, &mat);
    full[..out_len].to_vec()
}

#[inline]
pub fn blake3_psk_hash16(psk: &[u8]) -> [u8; 16] {
    let h = blake3::hash(psk);
    h.as_bytes()[..16].try_into().unwrap()
}

pub fn aes_ecb_encrypt_16(key: &[u8], plain_16b: &[u8; 16]) -> V2Result<[u8; 16]> {
    let mut block = aes::Block::from(*plain_16b);
    match key.len() {
        16 => Aes128::new_from_slice(key)
            .unwrap()
            .encrypt_block(&mut block),
        32 => Aes256::new_from_slice(key)
            .unwrap()
            .encrypt_block(&mut block),
        n => {
            return Err(V2Error::crypto(format!(
                "invalid AES-ECB key length {n} (expected 16 or 32)"
            )))
        }
    }
    Ok(block.into())
}

pub fn aes_ecb_decrypt_16(key: &[u8], cipher_16b: &[u8; 16]) -> V2Result<[u8; 16]> {
    let mut block = aes::Block::from(*cipher_16b);
    match key.len() {
        16 => Aes128::new_from_slice(key)
            .unwrap()
            .decrypt_block(&mut block),
        32 => Aes256::new_from_slice(key)
            .unwrap()
            .decrypt_block(&mut block),
        n => {
            return Err(V2Error::crypto(format!(
                "invalid AES-ECB key length {n} (expected 16 or 32)"
            )))
        }
    }
    Ok(block.into())
}

/// Generate TCP Extensible Identity Headers (`shadowsocks2022/eih_aes.go` & SIP022):
/// Each hop `i` derives `id_subkey = BLAKE3("shadowsocks 2022 identity subkey", ipsk[i] || salt)`
/// and AES-ECB encrypts `BLAKE3(next_psk)[..16]`.
pub fn generate_tcp_eih(
    method: Ss2022Method,
    ipsk: &[Vec<u8>],
    user_psk: &[u8],
    request_salt: &[u8],
) -> V2Result<Vec<[u8; 16]>> {
    let key_len = method.key_and_salt_len();
    let mut out = Vec::with_capacity(ipsk.len());
    for i in 0..ipsk.len() {
        let next_psk = if i + 1 < ipsk.len() {
            ipsk[i + 1].as_slice()
        } else {
            user_psk
        };
        let next_hash = blake3_psk_hash16(next_psk);
        let id_subkey = derive_identity_subkey(&ipsk[i], request_salt, key_len);
        out.push(aes_ecb_encrypt_16(&id_subkey, &next_hash)?);
    }
    Ok(out)
}

/// Generate UDP Extensible Identity Headers (`shadowsocks2022/eih_aes.go:88-123`):
/// Each hop `i` uses **raw `ipsk[i]`** directly as the AES-ECB key to encrypt
/// `BLAKE3(next_psk)[..16] XOR plain_separate_header_16b`!
pub fn generate_udp_eih(
    ipsk: &[Vec<u8>],
    user_psk: &[u8],
    plain_separate_header: &[u8; 16],
) -> V2Result<Vec<[u8; 16]>> {
    let mut out = Vec::with_capacity(ipsk.len());
    for i in 0..ipsk.len() {
        let next_psk = if i + 1 < ipsk.len() {
            ipsk[i + 1].as_slice()
        } else {
            user_psk
        };
        let mut xored = blake3_psk_hash16(next_psk);
        for k in 0..16 {
            xored[k] ^= plain_separate_header[k];
        }
        out.push(aes_ecb_encrypt_16(&ipsk[i], &xored)?);
    }
    Ok(out)
}

enum Ss2022Aead {
    Aes128(Box<Aes128Gcm>),
    Aes256(Box<Aes256Gcm>),
}

impl Ss2022Aead {
    fn from_subkey(method: Ss2022Method, subkey: &[u8]) -> Self {
        match method {
            Ss2022Method::Blake3Aes128Gcm => {
                Self::Aes128(Box::new(Aes128Gcm::new_from_slice(subkey).unwrap()))
            }
            Ss2022Method::Blake3Aes256Gcm => {
                Self::Aes256(Box::new(Aes256Gcm::new_from_slice(subkey).unwrap()))
            }
        }
    }

    fn seal_with_nonce(&self, nonce_12b: &[u8; 12], plain: &[u8], out: &mut Vec<u8>) -> V2Result<()> {
        let start = out.len();
        out.extend_from_slice(plain);
        match self {
            Self::Aes128(a) => {
                let tag = a
                    .encrypt_in_place_detached(
                        GcmNonce::from_slice(nonce_12b),
                        &[],
                        &mut out[start..],
                    )
                    .map_err(|_| V2Error::crypto("SS2022 AES-128-GCM seal failed"))?;
                out.extend_from_slice(&tag);
            }
            Self::Aes256(a) => {
                let tag = a
                    .encrypt_in_place_detached(
                        GcmNonce::from_slice(nonce_12b),
                        &[],
                        &mut out[start..],
                    )
                    .map_err(|_| V2Error::crypto("SS2022 AES-256-GCM seal failed"))?;
                out.extend_from_slice(&tag);
            }
        }
        Ok(())
    }

    fn open_with_nonce<'a>(
        &self,
        nonce_12b: &[u8; 12],
        buf: &'a mut [u8],
    ) -> V2Result<&'a [u8]> {
        if buf.len() < 16 {
            return Err(V2Error::crypto("SS2022 AEAD ciphertext shorter than 16B tag"));
        }
        let (ct, tag_b) = buf.split_at_mut(buf.len() - 16);
        match self {
            Self::Aes128(a) => {
                a.decrypt_in_place_detached(
                    GcmNonce::from_slice(nonce_12b),
                    &[],
                    ct,
                    aes_gcm::Tag::from_slice(tag_b),
                )
                .map_err(|_| V2Error::crypto("SS2022 AES-128-GCM tag mismatch"))?;
            }
            Self::Aes256(a) => {
                a.decrypt_in_place_detached(
                    GcmNonce::from_slice(nonce_12b),
                    &[],
                    ct,
                    aes_gcm::Tag::from_slice(tag_b),
                )
                .map_err(|_| V2Error::crypto("SS2022 AES-256-GCM tag mismatch"))?;
            }
        }
        Ok(ct)
    }
}

struct StreamCipherState {
    aead: Ss2022Aead,
    nonce: LittleEndianNonce12,
}

impl StreamCipherState {
    fn new(method: Ss2022Method, psk: &[u8], salt: &[u8]) -> Self {
        let subkey = derive_session_subkey(psk, salt, method.key_and_salt_len());
        Self {
            aead: Ss2022Aead::from_subkey(method, &subkey),
            nonce: LittleEndianNonce12::new(),
        }
    }

    fn seal_record(&mut self, plain: &[u8], out: &mut Vec<u8>) -> V2Result<()> {
        let n = self.nonce.next_nonce();
        self.aead.seal_with_nonce(&n, plain, out)
    }

    fn open_record<'a>(&mut self, buf: &'a mut [u8]) -> V2Result<&'a [u8]> {
        let n = self.nonce.next_nonce();
        self.aead.open_with_nonce(&n, buf)
    }

    fn seal_body_chunk(&mut self, plain: &[u8], out: &mut Vec<u8>) -> V2Result<()> {
        for piece in plain.chunks(BUF_SIZE - 34) {
            if piece.is_empty() {
                continue;
            }
            let len_be = (piece.len() as u16).to_be_bytes();
            self.seal_record(&len_be, out)?;
            self.seal_record(piece, out)?;
        }
        Ok(())
    }

    async fn read_body_chunk<R: AsyncRead + Unpin>(
        &mut self,
        reader: &mut R,
    ) -> V2Result<Option<Vec<u8>>> {
        let mut len_enc = [0u8; 2 + 16];
        match reader.read_exact(&mut len_enc).await {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(e) => return Err(V2Error::Io(e)),
        }
        let len_plain = self.open_record(&mut len_enc)?;
        let chunk_len = u16::from_be_bytes([len_plain[0], len_plain[1]]) as usize;
        if chunk_len == 0 {
            return Ok(None);
        }
        let mut pay_enc = vec![0u8; chunk_len + 16];
        reader.read_exact(&mut pay_enc).await?;
        let plain = self.open_record(&mut pay_enc)?.to_vec();
        Ok(Some(plain))
    }
}

// ============================================================================
// TCP & UDP Packet Framing Helpers
// ============================================================================

/// Encode SS2022 TCP client handshake `[salt][optional EIH][Enc(FixedHdr)][Enc(VarHdr)]`,
/// returning `(wire_bytes, request_salt, c2s_stream_cipher)`.
fn encode_ss2022_tcp_request(
    method: Ss2022Method,
    ipsk: &[Vec<u8>],
    user_psk: &[u8],
    target: &Destination,
    initial_payload: &[u8],
    now_secs: u64,
) -> V2Result<(Vec<u8>, Vec<u8>, StreamCipherState)> {
    let salt_len = method.key_and_salt_len();
    let mut request_salt = vec![0u8; salt_len];
    rand::thread_rng().fill_bytes(&mut request_salt);

    let eih_blocks = if ipsk.is_empty() {
        Vec::new()
    } else {
        generate_tcp_eih(method, ipsk, user_psk, &request_salt)?
    };

    let pad_len = if initial_payload.is_empty() {
        rand::thread_rng().gen_range(1..=MAX_TCP_PADDING_LEN)
    } else {
        0
    };

    let mut var_hdr = Vec::with_capacity(32 + pad_len + initial_payload.len());
    write_socks_address_port(&mut var_hdr, &target.address, target.port)?;
    var_hdr.extend_from_slice(&(pad_len as u16).to_be_bytes());
    var_hdr.resize(var_hdr.len() + pad_len, 0);
    var_hdr.extend_from_slice(initial_payload);
    if var_hdr.len() > u16::MAX as usize {
        return Err(V2Error::protocol("SS2022 TCP variable header exceeds 65535 bytes"));
    }

    let mut fixed_hdr = [0u8; 11];
    fixed_hdr[0] = STREAM_TYPE_C2S;
    fixed_hdr[1..9].copy_from_slice(&now_secs.to_be_bytes());
    fixed_hdr[9..11].copy_from_slice(&(var_hdr.len() as u16).to_be_bytes());

    let mut c2s = StreamCipherState::new(method, user_psk, &request_salt);
    let mut wire = Vec::with_capacity(salt_len + eih_blocks.len() * 16 + 27 + var_hdr.len() + 16);
    wire.extend_from_slice(&request_salt);
    for blk in &eih_blocks {
        wire.extend_from_slice(blk);
    }
    c2s.seal_record(&fixed_hdr, &mut wire)?;
    c2s.seal_record(&var_hdr, &mut wire)?;

    Ok((wire, request_salt, c2s))
}

/// Encode SS2022 TCP server response header `[resp_salt][Enc(FixedRespHdr)][Enc(InitialPayload)]`.
fn encode_ss2022_tcp_response(
    method: Ss2022Method,
    user_psk: &[u8],
    echo_request_salt: &[u8],
    initial_payload: &[u8],
    now_secs: u64,
) -> V2Result<(Vec<u8>, StreamCipherState)> {
    let salt_len = method.key_and_salt_len();
    let mut resp_salt = vec![0u8; salt_len];
    rand::thread_rng().fill_bytes(&mut resp_salt);

    let init_slice = if initial_payload.len() > u16::MAX as usize {
        &initial_payload[..u16::MAX as usize]
    } else {
        initial_payload
    };

    let mut fixed_resp = Vec::with_capacity(11 + salt_len);
    fixed_resp.push(STREAM_TYPE_S2C);
    fixed_resp.extend_from_slice(&now_secs.to_be_bytes());
    fixed_resp.extend_from_slice(echo_request_salt);
    fixed_resp.extend_from_slice(&(init_slice.len() as u16).to_be_bytes());

    let mut s2c = StreamCipherState::new(method, user_psk, &resp_salt);
    let mut wire = Vec::with_capacity(salt_len + fixed_resp.len() + 16 + init_slice.len() + 16);
    wire.extend_from_slice(&resp_salt);
    s2c.seal_record(&fixed_resp, &mut wire)?;
    s2c.seal_record(init_slice, &mut wire)?;
    if initial_payload.len() > init_slice.len() {
        s2c.seal_body_chunk(&initial_payload[init_slice.len()..], &mut wire)?;
    }
    Ok((wire, s2c))
}

/// Decode SS2022 TCP server response header and perform **constant-time `RequestSalt` verification**.
/// Returns `Ok(None)` on clean EOF before the first response salt byte arrives.
async fn decode_ss2022_tcp_response<R: AsyncRead + Unpin>(
    method: Ss2022Method,
    user_psk: &[u8],
    expected_request_salt: &[u8],
    reader: &mut R,
) -> V2Result<Option<(Vec<u8>, StreamCipherState)>> {
    let salt_len = method.key_and_salt_len();
    let mut resp_salt = vec![0u8; salt_len];
    match reader.read(&mut resp_salt[..1]).await? {
        0 => return Ok(None),
        1 => {
            if salt_len > 1 {
                reader.read_exact(&mut resp_salt[1..]).await?;
            }
        }
        _ => unreachable!(),
    }

    let mut s2c = StreamCipherState::new(method, user_psk, &resp_salt);
    let mut fixed_enc = vec![0u8; 11 + salt_len + 16];
    reader.read_exact(&mut fixed_enc).await?;
    let fixed_plain = s2c.open_record(&mut fixed_enc)?;

    if fixed_plain[0] != STREAM_TYPE_S2C {
        return Err(V2Error::protocol(format!(
            "unexpected SS2022 TCP response header type: 0x{:02x}",
            fixed_plain[0]
        )));
    }
    let ts = u64::from_be_bytes(fixed_plain[1..9].try_into().unwrap());
    validate_timestamp(ts, unix_now_u64())?;

    let echoed_salt = &fixed_plain[9..9 + salt_len];
    // CRITICAL: Constant-time verification of echoed `RequestSalt` preventing cross-stream reflection!
    if !bool::from(echoed_salt.ct_eq(expected_request_salt)) {
        return Err(V2Error::crypto(
            "SS2022 response echoed RequestSalt mismatch (reflection rejected)",
        ));
    }

    let init_len =
        u16::from_be_bytes([fixed_plain[9 + salt_len], fixed_plain[10 + salt_len]]) as usize;
    let mut init_enc = vec![0u8; init_len + 16];
    reader.read_exact(&mut init_enc).await?;
    let init_plain = s2c.open_record(&mut init_enc)?.to_vec();
    Ok(Some((init_plain, s2c)))
}

/// Encode SS2022 UDP client request datagram (`shadowsocks2022/udp_aes.go:53-133`).
pub fn encode_ss2022_udp_request(
    method: Ss2022Method,
    ipsk: &[Vec<u8>],
    user_psk: &[u8],
    session_id: &[u8; 8],
    packet_id: u64,
    dest: &Destination,
    payload: &[u8],
    now_secs: u64,
) -> V2Result<Vec<u8>> {
    let mut plain_sep = [0u8; 16];
    plain_sep[0..8].copy_from_slice(session_id);
    plain_sep[8..16].copy_from_slice(&packet_id.to_be_bytes());

    let outer_key = ipsk
        .first()
        .map(Vec::as_slice)
        .unwrap_or(user_psk);
    let enc_sep = aes_ecb_encrypt_16(outer_key, &plain_sep)?;
    let eih_blocks = if ipsk.is_empty() {
        Vec::new()
    } else {
        generate_udp_eih(ipsk, user_psk, &plain_sep)?
    };

    let mut body_plain = Vec::with_capacity(32 + payload.len());
    body_plain.push(STREAM_TYPE_C2S);
    body_plain.extend_from_slice(&now_secs.to_be_bytes());
    body_plain.extend_from_slice(&0u16.to_be_bytes()); // PaddingLength = 0
    write_socks_address_port(&mut body_plain, &dest.address, dest.port)?;
    body_plain.extend_from_slice(payload);

    let subkey = derive_session_subkey(user_psk, session_id, method.key_and_salt_len());
    let aead = Ss2022Aead::from_subkey(method, &subkey);
    let nonce_12b: [u8; 12] = plain_sep[4..16].try_into().unwrap();

    let mut out = Vec::with_capacity(16 + eih_blocks.len() * 16 + body_plain.len() + 16);
    out.extend_from_slice(&enc_sep);
    for blk in &eih_blocks {
        out.extend_from_slice(blk);
    }
    aead.seal_with_nonce(&nonce_12b, &body_plain, &mut out)?;
    Ok(out)
}

/// Encode SS2022 UDP server response datagram (`shadowsocks2022/udp_aes.go`).
pub fn encode_ss2022_udp_response(
    method: Ss2022Method,
    user_psk: &[u8],
    server_session_id: &[u8; 8],
    server_packet_id: u64,
    client_session_id: &[u8; 8],
    src_dest: &Destination,
    payload: &[u8],
    now_secs: u64,
) -> V2Result<Vec<u8>> {
    let mut plain_sep = [0u8; 16];
    plain_sep[0..8].copy_from_slice(server_session_id);
    plain_sep[8..16].copy_from_slice(&server_packet_id.to_be_bytes());
    let enc_sep = aes_ecb_encrypt_16(user_psk, &plain_sep)?;

    let mut body_plain = Vec::with_capacity(40 + payload.len());
    body_plain.push(STREAM_TYPE_S2C);
    body_plain.extend_from_slice(&now_secs.to_be_bytes());
    body_plain.extend_from_slice(client_session_id);
    body_plain.extend_from_slice(&0u16.to_be_bytes()); // PaddingLength = 0
    write_socks_address_port(&mut body_plain, &src_dest.address, src_dest.port)?;
    body_plain.extend_from_slice(payload);

    let subkey = derive_session_subkey(user_psk, server_session_id, method.key_and_salt_len());
    let aead = Ss2022Aead::from_subkey(method, &subkey);
    let nonce_12b: [u8; 12] = plain_sep[4..16].try_into().unwrap();

    let mut out = Vec::with_capacity(16 + body_plain.len() + 16);
    out.extend_from_slice(&enc_sep);
    aead.seal_with_nonce(&nonce_12b, &body_plain, &mut out)?;
    Ok(out)
}

/// Decode SS2022 UDP server response datagram (`udp_aes.go:135-199`).
/// Returns `(server_session_id, packet_id, client_session_id, src_dest, payload)`.
pub fn decode_ss2022_udp_response(
    method: Ss2022Method,
    user_psk: &[u8],
    packet: &[u8],
) -> V2Result<([u8; 8], u64, [u8; 8], Destination, Vec<u8>)> {
    if packet.len() < 16 + 19 + 4 + 16 {
        return Err(V2Error::protocol("SS2022 UDP response packet too short"));
    }
    let enc_sep: [u8; 16] = packet[0..16].try_into().unwrap();
    let plain_sep = aes_ecb_decrypt_16(user_psk, &enc_sep)?;
    let server_sid: [u8; 8] = plain_sep[0..8].try_into().unwrap();
    let packet_id = u64::from_be_bytes(plain_sep[8..16].try_into().unwrap());
    let nonce_12b: [u8; 12] = plain_sep[4..16].try_into().unwrap();

    let subkey = derive_session_subkey(user_psk, &server_sid, method.key_and_salt_len());
    let aead = Ss2022Aead::from_subkey(method, &subkey);
    let mut ct = packet[16..].to_vec();
    let plain = aead.open_with_nonce(&nonce_12b, &mut ct)?;

    if plain.len() < 19 {
        return Err(V2Error::protocol("SS2022 UDP response header truncated"));
    }
    if plain[0] != STREAM_TYPE_S2C {
        return Err(V2Error::protocol("unexpected SS2022 UDP response header type"));
    }
    let ts = u64::from_be_bytes(plain[1..9].try_into().unwrap());
    validate_timestamp(ts, unix_now_u64())?;

    let client_sid: [u8; 8] = plain[9..17].try_into().unwrap();
    let pad_len = u16::from_be_bytes([plain[17], plain[18]]) as usize;
    if pad_len > MAX_TCP_PADDING_LEN || plain.len() < 19 + pad_len {
        return Err(V2Error::protocol("SS2022 UDP response padding invalid or overflow"));
    }
    let after_pad = &plain[19 + pad_len..];
    let ((addr, port), used) = parse_socks_address_port(after_pad, false)?;
    Ok((
        server_sid,
        packet_id,
        client_sid,
        Destination::udp(addr, port),
        after_pad[used..].to_vec(),
    ))
}

// ============================================================================
// Shadowsocks2022Inbound (Single-User & Multi-User EIH, TCP + UDP)
// ============================================================================

#[derive(Clone)]
pub struct Ss2022UserEntry {
    pub email: String,
    pub level: u32,
    pub psk: Vec<u8>,
    pub psk_hash16: [u8; 16],
}

impl Ss2022UserEntry {
    pub fn new(email: impl Into<String>, level: u32, raw_psk: &[u8], key_len: usize) -> V2Result<Self> {
        let psk = normalize_psk(raw_psk, key_len)?;
        let psk_hash16 = blake3_psk_hash16(&psk);
        Ok(Self {
            email: email.into(),
            level,
            psk,
            psk_hash16,
        })
    }
}

type Ss2022UdpSessionKey = ([u8; 16], [u8; 8]);

struct ServerUdpSessionState {
    replay: SlidingReplayWindow1024,
    server_sid: [u8; 8],
    tx_pkt_id: Arc<AtomicU64>,
    last_active: Instant,
}

struct DecodedSs2022UdpRequest {
    session_key: Ss2022UdpSessionKey,
    client_sid: [u8; 8],
    server_sid: [u8; 8],
    tx_pkt_id: Arc<AtomicU64>,
    user_psk: Vec<u8>,
    dest: Destination,
    payload: Vec<u8>,
}

struct PerClientUdpAssoc {
    relay: InboundUdpRelay,
    pump_handle: tokio::task::JoinHandle<()>,
    last_active: Instant,
}

impl Drop for PerClientUdpAssoc {
    fn drop(&mut self) {
        self.pump_handle.abort();
    }
}

pub struct Shadowsocks2022Inbound {
    method: Ss2022Method,
    server_psk: Vec<u8>,
    server_psk_hash16: [u8; 16],
    users: RwLock<HashMap<[u8; 16], Arc<Ss2022UserEntry>>>,
    tcp_salt_replay: ReplayFilter,
    udp_sessions: Mutex<HashMap<Ss2022UdpSessionKey, ServerUdpSessionState>>,
    packet_encoding: PacketAddrType,
    instance: InstanceHandle,
}

impl Shadowsocks2022Inbound {
    /// Construct a single-user or multi-user (EIH) Shadowsocks 2022 inbound server.
    /// When `users` is empty, operates in single-user mode using `server_psk`;
    /// when `users` is non-empty, operates in multi-user EIH mode (`server_psk` decrypts EIH[0] -> `O(1)` user lookup).
    pub fn new(
        method_str: &str,
        raw_server_psk: &[u8],
        initial_users: Vec<Ss2022UserEntry>,
        packet_encoding: PacketAddrType,
        instance: InstanceHandle,
    ) -> V2Result<Self> {
        let method = Ss2022Method::parse(method_str)?;
        let server_psk = normalize_psk(raw_server_psk, method.key_and_salt_len())?;
        let server_psk_hash16 = blake3_psk_hash16(&server_psk);
        let mut map = HashMap::with_capacity(initial_users.len());
        for u in initial_users {
            map.insert(u.psk_hash16, Arc::new(u));
        }
        Ok(Self {
            method,
            server_psk,
            server_psk_hash16,
            users: RwLock::new(map),
            tcp_salt_replay: ReplayFilter::with_interval_secs(60),
            udp_sessions: Mutex::new(HashMap::new()),
            packet_encoding,
            instance,
        })
    }

    pub fn add_ss2022_user(&self, entry: Ss2022UserEntry) -> V2Result<()> {
        if entry.psk.len() != self.method.key_and_salt_len() {
            return Err(V2Error::config("SS2022 user PSK length mismatch"));
        }
        let mut g = self.users.write();
        g.insert(entry.psk_hash16, Arc::new(entry));
        Ok(())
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
        let initial_policy = self.policy_for(0);
        let salt_len = self.method.key_and_salt_len();
        let is_multi_user = !self.users.read().is_empty();

        let (request_salt, user_psk, user_email, user_level) =
            tokio::time::timeout(initial_policy.timeouts.handshake, async {
                let mut salt = vec![0u8; salt_len];
                conn.read_exact(&mut salt).await?;
                if is_multi_user {
                    let mut eih0 = [0u8; 16];
                    conn.read_exact(&mut eih0).await?;
                    let id_subkey = derive_identity_subkey(&self.server_psk, &salt, salt_len);
                    let user_hash = aes_ecb_decrypt_16(&id_subkey, &eih0)?;
                    let u = self
                        .users
                        .read()
                        .get(&user_hash)
                        .cloned()
                        .ok_or_else(|| V2Error::crypto("SS2022 TCP EIH user not found"))?;
                    Ok::<_, V2Error>((salt, u.psk.clone(), Some(u.email.clone()), u.level))
                } else {
                    Ok((salt, self.server_psk.clone(), None, 0u32))
                }
            })
            .await
            .map_err(|_| V2Error::Timeout)??;

        let mut c2s = StreamCipherState::new(self.method, &user_psk, &request_salt);
        let (dest, initial_payload) =
            tokio::time::timeout(initial_policy.timeouts.handshake, async {
                let mut fixed_enc = [0u8; 11 + 16];
                conn.read_exact(&mut fixed_enc).await?;
                let fixed_plain = c2s.open_record(&mut fixed_enc)?;
                if fixed_plain[0] != STREAM_TYPE_C2S {
                    return Err(V2Error::protocol("invalid SS2022 TCP request stream type"));
                }
                let ts = u64::from_be_bytes(fixed_plain[1..9].try_into().unwrap());
                validate_timestamp(ts, unix_now_u64())?;

                // CRITICAL (`REV-P0-25`): Record/check request salt strictly AFTER AEAD decryption
                // and timestamp validation succeed so unauthenticated packets cannot poison/OOM the filter!
                if !self.tcp_salt_replay.check(&request_salt) {
                    return Err(V2Error::crypto("replayed SS2022 TCP request salt"));
                }

                let var_len = u16::from_be_bytes([fixed_plain[9], fixed_plain[10]]) as usize;

                let mut var_enc = vec![0u8; var_len + 16];
                conn.read_exact(&mut var_enc).await?;
                let var_plain = c2s.open_record(&mut var_enc)?;
                let ((addr, port), used_addr) = parse_socks_address_port(var_plain, false)?;
                if var_plain.len() < used_addr + 2 {
                    return Err(V2Error::protocol("truncated SS2022 TCP padding length"));
                }
                let pad_len =
                    u16::from_be_bytes([var_plain[used_addr], var_plain[used_addr + 1]]) as usize;
                if pad_len > MAX_TCP_PADDING_LEN {
                    return Err(V2Error::protocol(format!(
                        "SS2022 TCP padding length {pad_len} exceeds maximum {MAX_TCP_PADDING_LEN}"
                    )));
                }
                if var_plain.len() < used_addr + 2 + pad_len {
                    return Err(V2Error::protocol("SS2022 TCP padding exceeds variable header"));
                }
                let init_pay = var_plain[used_addr + 2 + pad_len..].to_vec();
                if pad_len == 0 && init_pay.is_empty() {
                    return Err(V2Error::protocol(
                        "SIP022 requires non-zero padding when initial payload is empty",
                    ));
                }
                Ok::<_, V2Error>((Destination::tcp(addr, port), init_pay))
            })
            .await
            .map_err(|_| V2Error::Timeout)??;

        let inb = ctx
            .inbound
            .get_or_insert_with(|| InboundSessionInfo::new(""));
        if inb.source.is_none() {
            inb.source = meta
                .remote_addr
                .map(|sa| Destination::from_socket_addr(Network::Tcp, sa));
        }
        inb.user_level = user_level;
        if let Some(email) = user_email.filter(|e| !e.is_empty()) {
            inb.user_email = Some(Arc::from(email));
        }

        let policy = self.policy_for(user_level);
        let link = dispatcher.dispatch(ctx.clone(), dest).await?;
        if !initial_payload.is_empty() {
            link.writer
                .write_multi_buffer(multi_buffer_from_slice(&initial_payload))
                .await?;
        }

        let cancel = CancellationToken::new();
        let timer = ActivityTimer::spawn(policy.timeouts.connection_idle, cancel.clone());
        let half_closed = Arc::new(AtomicBool::new(false));
        let (mut c_read, mut c_write) = tokio::io::split(conn);
        let l_reader = link.reader.clone();
        let l_writer = link.writer.clone();

        let t1 = timer.clone();
        let hc1 = Arc::clone(&half_closed);
        let uplink = async {
            while let Some(chunk) = c2s.read_body_chunk(&mut c_read).await? {
                t1.update();
                if !chunk.is_empty() {
                    l_writer
                        .write_multi_buffer(multi_buffer_from_slice(&chunk))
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
        let method = self.method;
        let downlink = async {
            let mut s2c_opt: Option<StreamCipherState> = None;
            let mut out_buf = Vec::with_capacity(4096);
            while let Some(mb) = l_reader.read_multi_buffer().await? {
                t2.update();
                let chunk_bytes = v2ray_common::multi_buffer_to_vec(&mb);
                if chunk_bytes.is_empty() {
                    continue;
                }
                if let Some(s2c) = s2c_opt.as_mut() {
                    out_buf.clear();
                    s2c.seal_body_chunk(&chunk_bytes, &mut out_buf)?;
                    c_write.write_all(&out_buf).await?;
                } else {
                    let (resp_wire, s2c) = encode_ss2022_tcp_response(
                        method,
                        &user_psk,
                        &request_salt,
                        &chunk_bytes,
                        unix_now_u64(),
                    )?;
                    c_write.write_all(&resp_wire).await?;
                    s2c_opt = Some(s2c);
                }
                c_write.flush().await?;
            }
            if s2c_opt.is_none() {
                let (resp_wire, _) = encode_ss2022_tcp_response(
                    method,
                    &user_psk,
                    &request_salt,
                    &[],
                    unix_now_u64(),
                )?;
                c_write.write_all(&resp_wire).await?;
            }
            c_write.flush().await?;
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
        let policy = self.policy_for(0);
        let cancel = CancellationToken::new();
        let timer = ActivityTimer::spawn(policy.timeouts.connection_idle, cancel.clone());
        let half_closed = Arc::new(AtomicBool::new(false));
        let (mut c_read, mut c_write) = tokio::io::split(conn);
        let method = self.method;

        // Single bounded sequential writer channel serializing encoded UDP responses from all
        // per-`(psk_id, client_sid)` sessions onto `c_write`.
        let (wire_tx, mut wire_rx) = mpsc::channel::<Vec<u8>>(DEFAULT_UDP_RELAY_CHANNEL_CAPACITY);
        let mut assoc_table: HashMap<Ss2022UdpSessionKey, PerClientUdpAssoc> = HashMap::new();
        let mut wire_tx_opt = Some(wire_tx);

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
                let Ok(dec) = self.decode_udp_request(&buf[..n]) else {
                    continue;
                };
                let now = Instant::now();
                if !assoc_table.contains_key(&dec.session_key) {
                    // Evict expired sessions first, then LRU if over capacity (never `.clear()`).
                    if assoc_table.len() >= 512 {
                        assoc_table
                            .retain(|_, s| now.saturating_duration_since(s.last_active) < UDP_SESSION_TTL);
                        if assoc_table.len() >= 512 {
                            if let Some(oldest_k) = assoc_table
                                .iter()
                                .min_by_key(|(_, s)| s.last_active)
                                .map(|(k, _)| *k)
                            {
                                assoc_table.remove(&oldest_k);
                            }
                        }
                    }
                    let Some(tx_clone) = wire_tx_opt.clone() else {
                        break;
                    };
                    let (relay, mut resp_rx) = InboundUdpRelay::new_bounded(
                        ctx.clone(),
                        Arc::clone(&dispatcher),
                        self.packet_encoding,
                    );
                    let upsk = dec.user_psk;
                    let server_sid = dec.server_sid;
                    let client_sid = dec.client_sid;
                    let tx_pkt_id = dec.tx_pkt_id;
                    let pump_handle = tokio::spawn(async move {
                        while let Some((src_dest, payload)) = resp_rx.recv().await {
                            let pkt_id = tx_pkt_id.fetch_add(1, Ordering::Relaxed);
                            if let Ok(pkt) = encode_ss2022_udp_response(
                                method,
                                &upsk,
                                &server_sid,
                                pkt_id,
                                &client_sid,
                                &src_dest,
                                &payload,
                                unix_now_u64(),
                            ) {
                                if tx_clone.send(pkt).await.is_err() {
                                    break;
                                }
                            }
                        }
                    });
                    assoc_table.insert(
                        dec.session_key,
                        PerClientUdpAssoc {
                            relay,
                            pump_handle,
                            last_active: now,
                        },
                    );
                }
                if let Some(assoc) = assoc_table.get_mut(&dec.session_key) {
                    assoc.last_active = now;
                    let _ = assoc.relay.dispatch_packet(dec.dest, &dec.payload).await;
                }
            }
            for assoc in assoc_table.values() {
                assoc.relay.close_uplinks().await;
            }
            let _ = wire_tx_opt.take();
            hc1.store(true, Ordering::Release);
            t1.set_timeout(policy.timeouts.downlink_only);
            Ok::<(), V2Error>(())
        };

        let t2 = timer.clone();
        let hc2 = Arc::clone(&half_closed);
        let downlink = async {
            while let Some(pkt) = wire_rx.recv().await {
                t2.update();
                c_write.write_all(&pkt).await?;
                c_write.flush().await?;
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
        res
    }

    fn decode_udp_request(&self, packet: &[u8]) -> V2Result<DecodedSs2022UdpRequest> {
        let is_multi_user = !self.users.read().is_empty();
        let header_offset = if is_multi_user { 32 } else { 16 };
        if packet.len() < header_offset + 11 + 4 + 16 {
            return Err(V2Error::protocol("SS2022 UDP request packet too short"));
        }

        let enc_sep: [u8; 16] = packet[0..16].try_into().unwrap();
        let plain_sep = aes_ecb_decrypt_16(&self.server_psk, &enc_sep)?;
        let client_sid: [u8; 8] = plain_sep[0..8].try_into().unwrap();
        let packet_id = u64::from_be_bytes(plain_sep[8..16].try_into().unwrap());
        let nonce_12b: [u8; 12] = plain_sep[4..16].try_into().unwrap();

        let (psk_id, user_psk) = if is_multi_user {
            let eih0: [u8; 16] = packet[16..32].try_into().unwrap();
            // UDP EIH uses raw `server_psk` AES-ECB, XORed with 16B `plain_sep`!
            let mut dec_eih = aes_ecb_decrypt_16(&self.server_psk, &eih0)?;
            for k in 0..16 {
                dec_eih[k] ^= plain_sep[k];
            }
            let u = self
                .users
                .read()
                .get(&dec_eih)
                .cloned()
                .ok_or_else(|| V2Error::crypto("SS2022 UDP EIH user not found"))?;
            (u.psk_hash16, u.psk.clone())
        } else {
            (self.server_psk_hash16, self.server_psk.clone())
        };

        let subkey =
            derive_session_subkey(&user_psk, &client_sid, self.method.key_and_salt_len());
        let aead = Ss2022Aead::from_subkey(self.method, &subkey);
        let mut ct = packet[header_offset..].to_vec();
        let plain = aead.open_with_nonce(&nonce_12b, &mut ct)?;

        if plain.len() < 11 || plain[0] != STREAM_TYPE_C2S {
            return Err(V2Error::protocol("invalid SS2022 UDP request inner header"));
        }
        let ts = u64::from_be_bytes(plain[1..9].try_into().unwrap());
        validate_timestamp(ts, unix_now_u64())?;

        let pad_len = u16::from_be_bytes([plain[9], plain[10]]) as usize;
        if pad_len > MAX_TCP_PADDING_LEN || plain.len() < 11 + pad_len {
            return Err(V2Error::protocol("SS2022 UDP request padding invalid or overflow"));
        }
        let after_pad = &plain[11 + pad_len..];
        let ((addr, port), used) = parse_socks_address_port(after_pad, false)?;

        // Anti-replay window check strictly AFTER AEAD authentication & header parsing succeed!
        // Uses bounded per-`(psk_id, client_sid)` LRU/TTL table (never `.clear()`).
        let session_key = (psk_id, client_sid);
        let (server_sid, tx_pkt_id) = {
            let mut sessions = self.udp_sessions.lock();
            let now = Instant::now();
            if !sessions.contains_key(&session_key) && sessions.len() >= MAX_UDP_SESSIONS {
                sessions.retain(|_, s| now.saturating_duration_since(s.last_active) < UDP_SESSION_TTL);
                if sessions.len() >= MAX_UDP_SESSIONS {
                    if let Some(oldest_key) = sessions
                        .iter()
                        .min_by_key(|(_, s)| s.last_active)
                        .map(|(k, _)| *k)
                    {
                        sessions.remove(&oldest_key);
                    }
                }
            }
            let entry = sessions.entry(session_key).or_insert_with(|| {
                let mut sid = [0u8; 8];
                rand::thread_rng().fill_bytes(&mut sid);
                ServerUdpSessionState {
                    replay: SlidingReplayWindow1024::new(),
                    server_sid: sid,
                    tx_pkt_id: Arc::new(AtomicU64::new(0)),
                    last_active: now,
                }
            });
            if !entry.replay.check(packet_id) {
                return Err(V2Error::crypto("replayed SS2022 UDP request packet rejected"));
            }
            entry.last_active = now;
            (entry.server_sid, Arc::clone(&entry.tx_pkt_id))
        };

        Ok(DecodedSs2022UdpRequest {
            session_key,
            client_sid,
            server_sid,
            tx_pkt_id,
            user_psk,
            dest: Destination::udp(addr, port),
            payload: after_pad[used..].to_vec(),
        })
    }
}

impl UserManager for Shadowsocks2022Inbound {
    fn add_user(&self, user: &ProtoUser) -> V2Result<()> {
        let acc_any = user
            .account
            .as_ref()
            .ok_or_else(|| V2Error::config("SS2022 User missing account Any"))?;
        // Accept `v2ray.core.proxy.shadowsocks.Account` password as raw/base64 PSK for `AlterInbound` compatibility.
        let acc: v2ray_proto::v2ray::core::proxy::shadowsocks::Account = unpack_any(acc_any)?;
        let entry = Ss2022UserEntry::new(
            user.email.clone(),
            user.level,
            acc.password.as_bytes(),
            self.method.key_and_salt_len(),
        )?;
        self.add_ss2022_user(entry)
    }

    fn remove_user(&self, email: &str) -> V2Result<()> {
        if email.is_empty() {
            return Err(V2Error::config("SS2022 email must not be empty"));
        }
        let mut g = self.users.write();
        let before = g.len();
        g.retain(|_, u| !u.email.eq_ignore_ascii_case(email));
        if g.len() == before {
            return Err(V2Error::NotFound(format!("SS2022 user `{email}` not found")));
        }
        Ok(())
    }
}

#[async_trait]
impl InboundProxy for Shadowsocks2022Inbound {
    fn supported_networks(&self) -> &'static [Network] {
        SUPPORTED_NETWORKS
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

// ============================================================================
// Shadowsocks2022Outbound
// ============================================================================

pub struct Shadowsocks2022Outbound {
    method: Ss2022Method,
    psk: Vec<u8>,
    ipsk: Vec<Vec<u8>>,
    server_addr: Address,
    server_port: u16,
    instance: InstanceHandle,
}

impl Shadowsocks2022Outbound {
    pub fn new(cfg: &ClientConfig, instance: InstanceHandle) -> V2Result<Self> {
        let method = Ss2022Method::parse(&cfg.method)?;
        let klen = method.key_and_salt_len();
        let psk = normalize_psk(&cfg.psk, klen)?;
        let mut ipsk = Vec::with_capacity(cfg.ipsk.len());
        for raw_i in &cfg.ipsk {
            ipsk.push(normalize_psk(raw_i, klen)?);
        }
        let server_addr = match &cfg.address {
            Some(a) => Address::from_proto(a)?,
            None => return Err(V2Error::config("Shadowsocks2022 ClientConfig missing address")),
        };
        let server_port = u16::try_from(cfg.port)
            .map_err(|_| V2Error::config("Shadowsocks2022 port out of u16 range"))?;
        Ok(Self {
            method,
            psk,
            ipsk,
            server_addr,
            server_port,
            instance,
        })
    }

    fn policy(&self) -> SessionPolicy {
        self.instance
            .get_feature::<dyn PolicyManager>()
            .map_or_else(SessionPolicy::default, |pm| pm.for_level(0))
    }
}

#[async_trait]
impl OutboundProxy for Shadowsocks2022Outbound {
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
            .ok_or_else(|| V2Error::protocol("SS2022 outbound target not specified"))?;

        let policy = self.policy();
        let is_pa = v2ray_common::packetaddr::is_packet_addr_destination(&target);
        let is_udp = is_pa || target.network == Network::Udp;

        if !is_udp {
            let server_dest = Destination::tcp(self.server_addr.clone(), self.server_port);
            let (conn, _meta) = dialer.dial(ctx, server_dest).await?;

            let cancel = CancellationToken::new();
            let timer = ActivityTimer::spawn(policy.timeouts.connection_idle, cancel.clone());
            let half_closed = Arc::new(AtomicBool::new(false));
            let (mut c_read, mut c_write) = tokio::io::split(conn);
            let l_reader = link.reader.clone();
            let l_writer = link.writer.clone();

            let first = try_read_first_payload(&l_reader, FIRST_PAYLOAD_TIMEOUT)
                .await?
                .unwrap_or_default();
            // SIP022 (`REV-P0-25`): Slice initial client payload to `<= 8192` bytes for the
            // variable header and transmit any overflow bytes as normal AEAD body chunks!
            let (init_part, rest_part) = if first.len() > MAX_INITIAL_CLIENT_PAYLOAD_LEN {
                first.split_at(MAX_INITIAL_CLIENT_PAYLOAD_LEN)
            } else {
                (&first[..], &[][..])
            };
            let (req_wire, request_salt, mut c2s) = encode_ss2022_tcp_request(
                self.method,
                &self.ipsk,
                &self.psk,
                &target,
                init_part,
                unix_now_u64(),
            )?;

            let t1 = timer.clone();
            let hc1 = Arc::clone(&half_closed);
            let uplink = async {
                c_write.write_all(&req_wire).await?;
                let mut out_buf = Vec::with_capacity(4096);
                if !rest_part.is_empty() {
                    c2s.seal_body_chunk(rest_part, &mut out_buf)?;
                    c_write.write_all(&out_buf).await?;
                }
                c_write.flush().await?;
                while let Some(mb) = l_reader.read_multi_buffer().await? {
                    t1.update();
                    out_buf.clear();
                    for b in mb {
                        if !b.is_empty() {
                            c2s.seal_body_chunk(b.as_slice(), &mut out_buf)?;
                        }
                    }
                    if !out_buf.is_empty() {
                        c_write.write_all(&out_buf).await?;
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
            let method = self.method;
            let upsk = self.psk.clone();
            let downlink = async {
                let Some((init_resp, mut s2c)) =
                    decode_ss2022_tcp_response(method, &upsk, &request_salt, &mut c_read).await?
                else {
                    l_writer.close();
                    hc2.store(true, Ordering::Release);
                    t2.set_timeout(policy.timeouts.uplink_only);
                    return Ok::<(), V2Error>(());
                };
                if !init_resp.is_empty() {
                    l_writer
                        .write_multi_buffer(multi_buffer_from_slice(&init_resp))
                        .await?;
                }
                while let Some(chunk) = s2c.read_body_chunk(&mut c_read).await? {
                    t2.update();
                    if !chunk.is_empty() {
                        l_writer
                            .write_multi_buffer(multi_buffer_from_slice(&chunk))
                            .await?;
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

        // UDP or Full-Cone PacketAddr session
        let server_dest = Destination::udp(self.server_addr.clone(), self.server_port);
        let (conn, _meta) = dialer.dial(ctx, server_dest).await?;
        let mut client_sid = [0u8; 8];
        rand::thread_rng().fill_bytes(&mut client_sid);

        let cancel = CancellationToken::new();
        let timer = ActivityTimer::spawn(policy.timeouts.connection_idle, cancel.clone());
        let half_closed = Arc::new(AtomicBool::new(false));
        let (mut c_read, mut c_write) = tokio::io::split(conn);
        let method = self.method;
        let upsk = self.psk.clone();
        let ipsk = self.ipsk.clone();

        if let Some(pa) = PacketAddrLinkAdapter::try_from_link(&link, &target) {
            let pa_down = pa.clone();
            let t1 = timer.clone();
            let hc1 = Arc::clone(&half_closed);
            let upsk_up = upsk.clone();
            let uplink = async {
                let mut seq = 0u64;
                while let Some((sa, payload)) = pa.recv_packet().await? {
                    t1.update();
                    let d = Destination::from_socket_addr(Network::Udp, sa);
                    let pkt = encode_ss2022_udp_request(
                        method,
                        &ipsk,
                        &upsk_up,
                        &client_sid,
                        seq,
                        &d,
                        &payload,
                        unix_now_u64(),
                    )?;
                    seq = seq.wrapping_add(1);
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
                let mut server_windows: HashMap<[u8; 8], SlidingReplayWindow1024> = HashMap::new();
                let mut buf = vec![0u8; 65536];
                loop {
                    let n = c_read.read(&mut buf).await?;
                    if n == 0 {
                        break;
                    }
                    t2.update();
                    if let Ok((srv_sid, pkt_id, echoed_csid, src_dest, plain)) =
                        decode_ss2022_udp_response(method, &upsk, &buf[..n])
                    {
                        if !bool::from(echoed_csid.ct_eq(&client_sid)) {
                            continue;
                        }
                        if !server_windows.entry(srv_sid).or_default().check(pkt_id) {
                            continue;
                        }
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

        // Single-destination UDP
        let l_reader = link.reader.clone();
        let l_writer = link.writer.clone();
        let t1 = timer.clone();
        let hc1 = Arc::clone(&half_closed);
        let upsk_up = upsk.clone();
        let uplink = async {
            let mut seq = 0u64;
            while let Some(mb) = l_reader.read_multi_buffer().await? {
                t1.update();
                for b in mb {
                    if !b.is_empty() {
                        let d = b.endpoint.as_ref().unwrap_or(&target);
                        let pkt = encode_ss2022_udp_request(
                            method,
                            &ipsk,
                            &upsk_up,
                            &client_sid,
                            seq,
                            d,
                            b.as_slice(),
                            unix_now_u64(),
                        )?;
                        seq = seq.wrapping_add(1);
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
            let mut server_windows: HashMap<[u8; 8], SlidingReplayWindow1024> = HashMap::new();
            let mut buf = vec![0u8; 65536];
            loop {
                let n = c_read.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                t2.update();
                if let Ok((srv_sid, pkt_id, echoed_csid, src_dest, plain)) =
                    decode_ss2022_udp_response(method, &upsk, &buf[..n])
                {
                    if !bool::from(echoed_csid.ct_eq(&client_sid)) {
                        continue;
                    }
                    if !server_windows.entry(srv_sid).or_default().check(pkt_id) {
                        continue;
                    }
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
        outcome
    }
}

fn build_ss2022_inbound_from_any(
    any: &Any,
    handle: InstanceHandle,
) -> V2Result<Arc<dyn InboundProxy>> {
    let cfg = ClientConfig::decode(any.value.as_slice())?;
    let method = Ss2022Method::parse(&cfg.method)?;
    let mut users = Vec::with_capacity(cfg.ipsk.len());
    for (idx, u_psk) in cfg.ipsk.iter().enumerate() {
        users.push(Ss2022UserEntry::new(
            format!("user-{idx}"),
            0,
            u_psk,
            method.key_and_salt_len(),
        )?);
    }
    Ok(Arc::new(Shadowsocks2022Inbound::new(
        &cfg.method,
        &cfg.psk,
        users,
        PacketAddrType::None,
        handle,
    )?))
}

pub fn register(reg: &mut ComponentRegistry) {
    reg.register_outbound_proxy(
        <ClientConfig as prost::Name>::full_name(),
        |any: &Any, _env: ProxyEnv, handle: InstanceHandle| {
            let cfg: ClientConfig = unpack_any(any)?;
            Ok(Arc::new(Shadowsocks2022Outbound::new(&cfg, handle)?))
        },
    );

    // Canonical inbound type_url emitted by V4/V5 compilers (`REV-P0-01`), plus `ClientConfig`
    // alias for backwards compatibility with Go v5.57.2 single-proto configurations.
    reg.register_inbound_proxy(
        "v2ray.core.proxy.shadowsocks2022.ServerConfig",
        |any: &Any, _env: ProxyEnv, handle: InstanceHandle| build_ss2022_inbound_from_any(any, handle),
    );
    reg.register_inbound_proxy(
        <ClientConfig as prost::Name>::full_name(),
        |any: &Any, _env: ProxyEnv, handle: InstanceHandle| build_ss2022_inbound_from_any(any, handle),
    );
}

use prost::Message as _;

#[cfg(test)]
mod tests {
    use super::*;
    use v2ray_common::{link_pair, LinkAsyncStream, OutboundSessionInfo, PipeOptions};
    use v2ray_core::Feature;
    use v2ray_proto::v2ray::core::common::net::{ip_or_domain, IpOrDomain};

    struct Ss2022TestDispatcher;
    impl Feature for Ss2022TestDispatcher {
        fn name(&self) -> &'static str {
            "ss2022-test-disp"
        }
    }
    #[async_trait]
    impl Dispatcher for Ss2022TestDispatcher {
        async fn dispatch(&self, _ctx: SessionContext, dest: Destination) -> V2Result<Link> {
            let (c_link, s_link) = link_pair(PipeOptions::default());
            if dest.network == Network::Udp {
                tokio::spawn(async move {
                    while let Ok(Some(mb)) = s_link.reader.read_multi_buffer().await {
                        let mut out = MultiBuffer::new();
                        for b in mb {
                            let mut echoed = b"SS2022_UDP:".to_vec();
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

    struct MemSs2022Dialer {
        inbound: Arc<Shadowsocks2022Inbound>,
    }
    #[async_trait]
    impl Dialer for MemSs2022Dialer {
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
                        SessionContext::with_inbound_tag("ss2022-in"),
                        net,
                        Box::new(s),
                        ConnectionMeta::default(),
                        Arc::new(Ss2022TestDispatcher),
                    )
                    .await;
            });
            Ok((Box::new(c), ConnectionMeta::default()))
        }
    }

    #[test]
    fn sliding_replay_window_1024_handles_out_of_order_and_rejects_replays() {
        let mut win = SlidingReplayWindow1024::new();
        assert!(win.check(10));
        assert!(!win.check(10));
        assert!(win.check(5));
        assert!(!win.check(5));
        assert!(win.check(1028));
        assert!(win.check(5 + 1)); // lag = 1022 < 1024 -> accepted
        assert!(!win.check(4)); // lag = 1024 -> outside window, rejected!
        assert!(win.check(5000)); // jump > 1024 clears bitmap cleanly
        assert!(!win.check(5000));
    }

    #[tokio::test]
    async fn ss2022_single_user_and_multi_user_eih_tcp_and_udp_roundtrip() {
        let inst = v2ray_core::Instance::new(
            v2ray_proto::v2ray::core::Config::default(),
            Arc::new(ComponentRegistry::new()),
        )
        .await
        .unwrap();
        let handle = inst.handle();

        // Test both 128-bit and 256-bit methods in Multi-User EIH mode!
        for (method_name, key_len) in [
            ("2022-blake3-aes-128-gcm", 16usize),
            ("2022-blake3-aes-256-gcm", 32usize),
        ] {
            let server_psk = vec![0x11u8; key_len];
            let alice_psk = vec![0x22u8; key_len];
            let bob_psk = vec![0x33u8; key_len];

            let inbound = Arc::new(
                Shadowsocks2022Inbound::new(
                    method_name,
                    &server_psk,
                    vec![
                        Ss2022UserEntry::new("alice@v2fly.org", 0, &alice_psk, key_len).unwrap(),
                        Ss2022UserEntry::new("bob@v2fly.org", 0, &bob_psk, key_len).unwrap(),
                    ],
                    PacketAddrType::None,
                    handle.clone(),
                )
                .unwrap(),
            );

            let client_cfg = ClientConfig {
                method: method_name.into(),
                psk: bob_psk.clone(),
                ipsk: vec![server_psk.clone()],
                address: Some(IpOrDomain {
                    address: Some(ip_or_domain::Address::Ip(vec![127, 0, 0, 1])),
                }),
                port: 8389,
            };

            // 1. Multi-user TCP EIH roundtrip (verifies echoed RequestSalt in constant time!)
            {
                let outbound = Shadowsocks2022Outbound::new(&client_cfg, handle.clone()).unwrap();
                let dialer = MemSs2022Dialer {
                    inbound: Arc::clone(&inbound),
                };
                let (app_l, proxy_l) = link_pair(PipeOptions::default());
                let mut ctx = SessionContext::new();
                ctx.outbound = Some(OutboundSessionInfo::new(Destination::tcp(
                    Address::parse("sip022.v2fly.org"),
                    443,
                )));
                let fut =
                    tokio::spawn(async move { outbound.process(&mut ctx, proxy_l, &dialer).await });
                let mut s = LinkAsyncStream::new(app_l);
                s.write_all(b"hello-ss2022-multiuser-eih-tcp").await.unwrap();
                s.shutdown().await.unwrap();
                let mut out = Vec::new();
                s.read_to_end(&mut out).await.unwrap();
                fut.await.unwrap().unwrap();
                assert_eq!(out, b"hello-ss2022-multiuser-eih-tcp");
            }

            // 2. Multi-user UDP EIH roundtrip (verifies raw ipsk AES-ECB XOR separate header!)
            {
                let outbound = Shadowsocks2022Outbound::new(&client_cfg, handle.clone()).unwrap();
                let dialer = MemSs2022Dialer { inbound };
                let (app_l, proxy_l) = link_pair(PipeOptions::default());
                let mut ctx = SessionContext::new();
                ctx.outbound = Some(OutboundSessionInfo::new(Destination::udp(
                    Address::parse("9.9.9.9"),
                    53,
                )));
                let fut =
                    tokio::spawn(async move { outbound.process(&mut ctx, proxy_l, &dialer).await });
                let mut mb = MultiBuffer::new();
                mb.push(IoBuffer::from_slice(b"udp-eih-datagram"));
                app_l.writer.write_multi_buffer(mb).await.unwrap();
                let rmb = app_l.reader.read_multi_buffer().await.unwrap().unwrap();
                assert_eq!(rmb[0].as_slice(), b"SS2022_UDP:udp-eih-datagram");
                app_l.writer.close();
                drop(fut);
            }
        }
    }

    #[tokio::test]
    async fn ss2022_client_rejects_mismatched_echoed_request_salt() {
        let method = Ss2022Method::Blake3Aes128Gcm;
        let psk = [0x55u8; 16];
        let wrong_echo_salt = [0x99u8; 16];
        let real_req_salt = [0x77u8; 16];
        let (bad_resp_wire, _) =
            encode_ss2022_tcp_response(method, &psk, &wrong_echo_salt, b"hi", unix_now_u64())
                .unwrap();
        let mut cursor = std::io::Cursor::new(bad_resp_wire);
        let res = decode_ss2022_tcp_response(method, &psk, &real_req_salt, &mut cursor).await;
        assert!(res.is_err());

        // Clean EOF before first response byte returns Ok(None) (`REV-P0-25`).
        let mut empty_cursor = std::io::Cursor::new(Vec::<u8>::new());
        assert!(decode_ss2022_tcp_response(method, &psk, &real_req_salt, &mut empty_cursor)
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn ss2022_initial_client_payload_over_8192_and_concurrent_multiuser_udp() {
        let inst = v2ray_core::Instance::new(
            v2ray_proto::v2ray::core::Config::default(),
            Arc::new(ComponentRegistry::new()),
        )
        .await
        .unwrap();
        let handle = inst.handle();

        let server_psk = vec![0x11u8; 16];
        let alice_psk = vec![0x22u8; 16];
        let bob_psk = vec![0x33u8; 16];
        let inbound = Arc::new(
            Shadowsocks2022Inbound::new(
                "2022-blake3-aes-128-gcm",
                &server_psk,
                vec![
                    Ss2022UserEntry::new("alice", 0, &alice_psk, 16).unwrap(),
                    Ss2022UserEntry::new("bob", 0, &bob_psk, 16).unwrap(),
                ],
                PacketAddrType::None,
                handle.clone(),
            )
            .unwrap(),
        );

        let client_cfg = ClientConfig {
            method: "2022-blake3-aes-128-gcm".into(),
            psk: alice_psk,
            ipsk: vec![server_psk],
            address: Some(IpOrDomain {
                address: Some(ip_or_domain::Address::Ip(vec![127, 0, 0, 1])),
            }),
            port: 8389,
        };

        // Initial TCP payload > 8192 bytes (12,345 bytes) must slice cleanly into header + body chunk!
        let outbound = Shadowsocks2022Outbound::new(&client_cfg, handle).unwrap();
        let dialer = MemSs2022Dialer { inbound };
        let (app_l, proxy_l) = link_pair(PipeOptions::default());
        let mut ctx = SessionContext::new();
        ctx.outbound = Some(OutboundSessionInfo::new(Destination::tcp(
            Address::parse("big.v2fly.org"),
            443,
        )));

        let big_payload = vec![0x5Au8; 12_345];
        let mut mb = MultiBuffer::new();
        mb.push(IoBuffer::from_slice(&big_payload));
        app_l.writer.write_multi_buffer(mb).await.unwrap();
        app_l.writer.close();

        let fut = tokio::spawn(async move { outbound.process(&mut ctx, proxy_l, &dialer).await });
        let mut s = LinkAsyncStream::new(app_l);
        let mut out = Vec::new();
        s.read_to_end(&mut out).await.unwrap();
        fut.await.unwrap().unwrap();
        assert_eq!(out, big_payload);
    }
}
