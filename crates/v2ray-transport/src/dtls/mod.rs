use crate::{internet, sockopt, tcp};
use aes_gcm::{
    aead::{AeadInPlace, KeyInit as _},
    Aes128Gcm, Nonce,
};
use async_trait::async_trait;
use bytes::BytesMut;
use chacha20poly1305::ChaCha20Poly1305;
use dashmap::DashMap;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use parking_lot::Mutex;
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use v2ray_common::{ConnectionMeta, Destination, Network, SessionContext, V2Error, V2Result};
use v2ray_core::{
    BoxedTransportListener, BoxedTransportStream, InstanceHandle, OnInboundConnection,
    TransportEnv, TransportPlugin,
};
use v2ray_proto::v2ray::core::transport::internet::{
    dtls::{Config as DtlsConfig, DtlsCipherSuite, DtlsMode},
    StreamConfig,
};

pub struct DtlsTransport;

pub const DTLS_RECORD_HEADER_LEN: usize = 13;
pub const DTLS_CONTENT_HANDSHAKE: u8 = 22;
pub const DTLS_CONTENT_ALERT: u8 = 21;
pub const DTLS_CONTENT_APPLICATION_DATA: u8 = 23;
pub const DTLS_VERSION_1_2: [u8; 2] = [0xfe, 0xfd];
pub const DTLS_HANDSHAKE_CLIENT_HELLO: u8 = 1;
pub const DTLS_HANDSHAKE_SERVER_HELLO: u8 = 2;

/// Exact port of Go `dtlsClientHelloFingerprint(packet)` (`transport/internet/dtls/listener.go:315-329`):
/// Detects an epoch-0 DTLS `ClientHello` datagram and computes `SHA256(packet[13..])` so a client
/// restarting on the same 4-tuple immediately replaces stale established DTLS server state!
pub fn dtls_client_hello_fingerprint(packet: &[u8]) -> Option<[u8; 32]> {
    if packet.len() <= DTLS_RECORD_HEADER_LEN {
        return None;
    }
    if packet[0] == DTLS_CONTENT_HANDSHAKE
        && packet[3] == 0
        && packet[4] == 0
        && packet[DTLS_RECORD_HEADER_LEN] == DTLS_HANDSHAKE_CLIENT_HELLO
    {
        Some(Sha256::digest(&packet[DTLS_RECORD_HEADER_LEN..]).into())
    } else {
        None
    }
}

/// Sliding-window anti-replay bitmap for DTLS record sequence numbers (`replay_protection_window`).
pub struct ReplayWindow {
    window_size: u64,
    highest_seq: Option<u64>,
    bitmap: Vec<u64>,
}

impl ReplayWindow {
    pub fn new(window_size: u32) -> Self {
        let sz = u64::from(window_size.clamp(64, 16384));
        let words = ((sz + 63) / 64) as usize;
        Self {
            window_size: sz,
            highest_seq: None,
            bitmap: vec![0u64; words.max(2)],
        }
    }

    pub fn check_and_accept(&mut self, seq: u64) -> bool {
        let Some(highest) = self.highest_seq else {
            self.highest_seq = Some(seq);
            self.set_bit(0);
            return true;
        };

        if seq > highest {
            let shift = seq - highest;
            self.shift_left(shift);
            self.highest_seq = Some(seq);
            self.set_bit(0);
            true
        } else {
            let diff = highest - seq;
            if diff >= self.window_size {
                return false;
            }
            if self.get_bit(diff) {
                return false;
            }
            self.set_bit(diff);
            true
        }
    }

    fn get_bit(&self, offset: u64) -> bool {
        let word = (offset / 64) as usize;
        let bit = offset % 64;
        word < self.bitmap.len() && ((self.bitmap[word] >> bit) & 1) != 0
    }

    fn set_bit(&mut self, offset: u64) {
        let word = (offset / 64) as usize;
        let bit = offset % 64;
        if word < self.bitmap.len() {
            self.bitmap[word] |= 1u64 << bit;
        }
    }

    fn shift_left(&mut self, shift: u64) {
        if shift >= self.window_size {
            self.bitmap.fill(0);
            return;
        }
        for off in (0..self.window_size).rev() {
            let val = if off >= shift {
                self.get_bit(off - shift)
            } else {
                false
            };
            let word = (off / 64) as usize;
            let bit = off % 64;
            if word < self.bitmap.len() {
                if val {
                    self.bitmap[word] |= 1u64 << bit;
                } else {
                    self.bitmap[word] &= !(1u64 << bit);
                }
            }
        }
    }
}

#[derive(Clone)]
enum DtlsRecordAead {
    Aes128Gcm(Arc<Aes128Gcm>),
    ChaCha20Poly1305(Arc<ChaCha20Poly1305>),
}

struct DtlsDirectionalKeys {
    aead: DtlsRecordAead,
    fixed_iv: [u8; 4],
}

impl DtlsDirectionalKeys {
    fn derive(
        psk: &[u8],
        client_random: &[u8; 32],
        server_random: &[u8; 32],
        suite: DtlsCipherSuite,
    ) -> (Self, Self) {
        let mut salt = [0u8; 64];
        salt[0..32].copy_from_slice(client_random);
        salt[32..64].copy_from_slice(server_random);
        let (_, hk) = Hkdf::<Sha256>::extract(Some(&salt), psk);

        let mut c_iv = [0u8; 4];
        let mut s_iv = [0u8; 4];
        hk.expand(b"dtls12-c-iv", &mut c_iv).expect("4B expand");
        hk.expand(b"dtls12-s-iv", &mut s_iv).expect("4B expand");

        match suite {
            DtlsCipherSuite::PskChacha20Poly1305Sha256 => {
                let mut ck = [0u8; 32];
                let mut sk = [0u8; 32];
                hk.expand(b"dtls12-c-key32", &mut ck).expect("32B expand");
                hk.expand(b"dtls12-s-key32", &mut sk).expect("32B expand");
                (
                    Self {
                        aead: DtlsRecordAead::ChaCha20Poly1305(Arc::new(ChaCha20Poly1305::new(
                            (&ck).into(),
                        ))),
                        fixed_iv: c_iv,
                    },
                    Self {
                        aead: DtlsRecordAead::ChaCha20Poly1305(Arc::new(ChaCha20Poly1305::new(
                            (&sk).into(),
                        ))),
                        fixed_iv: s_iv,
                    },
                )
            }
            _ => {
                let mut ck = [0u8; 16];
                let mut sk = [0u8; 16];
                hk.expand(b"dtls12-c-key16", &mut ck).expect("16B expand");
                hk.expand(b"dtls12-s-key16", &mut sk).expect("16B expand");
                (
                    Self {
                        aead: DtlsRecordAead::Aes128Gcm(Arc::new(Aes128Gcm::new((&ck).into()))),
                        fixed_iv: c_iv,
                    },
                    Self {
                        aead: DtlsRecordAead::Aes128Gcm(Arc::new(Aes128Gcm::new((&sk).into()))),
                        fixed_iv: s_iv,
                    },
                )
            }
        }
    }

    fn seal_record(&self, content_type: u8, epoch: u16, seq: u64, plain: &[u8]) -> Vec<u8> {
        let seq_be = seq.to_be_bytes(); // use lower 48 bits `seq_be[2..8]`
        let frag_len = (8 + plain.len() + 16) as u16;

        let mut out = Vec::with_capacity(DTLS_RECORD_HEADER_LEN + frag_len as usize);
        out.push(content_type);
        out.extend_from_slice(&DTLS_VERSION_1_2);
        out.extend_from_slice(&epoch.to_be_bytes());
        out.extend_from_slice(&seq_be[2..8]);
        out.extend_from_slice(&frag_len.to_be_bytes());

        // 8B explicit nonce = 8B BE sequence number
        out.extend_from_slice(&seq_be);
        let ct_start = out.len();
        out.extend_from_slice(plain);

        let mut nonce = [0u8; 12];
        nonce[0..4].copy_from_slice(&self.fixed_iv);
        nonce[4..12].copy_from_slice(&seq_be);

        // 13-byte DTLS 1.2 AAD: `epoch(2B) || seq_48bit(6B) || content_type(1B) || version(2B) || plain_len(2B)`
        let mut aad = [0u8; 13];
        aad[0..2].copy_from_slice(&epoch.to_be_bytes());
        aad[2..8].copy_from_slice(&seq_be[2..8]);
        aad[8] = content_type;
        aad[9..11].copy_from_slice(&DTLS_VERSION_1_2);
        aad[11..13].copy_from_slice(&(plain.len() as u16).to_be_bytes());

        let n = Nonce::from_slice(&nonce);
        match &self.aead {
            DtlsRecordAead::Aes128Gcm(c) => {
                let tag = c
                    .encrypt_in_place_detached(n, &aad, &mut out[ct_start..])
                    .expect("DTLS AES-128-GCM encrypt");
                out.extend_from_slice(&tag);
            }
            DtlsRecordAead::ChaCha20Poly1305(c) => {
                let tag = c
                    .encrypt_in_place_detached(n, &aad, &mut out[ct_start..])
                    .expect("DTLS ChaCha20-Poly1305 encrypt");
                out.extend_from_slice(&tag);
            }
        }
        out
    }

    fn open_record(&self, packet: &[u8], replay: &mut ReplayWindow) -> Option<(u8, Vec<u8>)> {
        if packet.len() < DTLS_RECORD_HEADER_LEN + 8 + 16 {
            return None;
        }
        let content_type = packet[0];
        if packet[1..3] != DTLS_VERSION_1_2 {
            return None;
        }
        let epoch = u16::from_be_bytes([packet[3], packet[4]]);
        if epoch != 1 {
            return None;
        }
        let mut seq_bytes = [0u8; 8];
        seq_bytes[2..8].copy_from_slice(&packet[5..11]);
        let seq = u64::from_be_bytes(seq_bytes);

        let declared_len = u16::from_be_bytes([packet[11], packet[12]]) as usize;
        if packet.len() < DTLS_RECORD_HEADER_LEN + declared_len || declared_len < 8 + 16 {
            return None;
        }
        let fragment = &packet[DTLS_RECORD_HEADER_LEN..DTLS_RECORD_HEADER_LEN + declared_len];
        let explicit_nonce = &fragment[0..8];
        let plain_len = declared_len - 8 - 16;

        let mut nonce = [0u8; 12];
        nonce[0..4].copy_from_slice(&self.fixed_iv);
        nonce[4..12].copy_from_slice(explicit_nonce);

        let mut aad = [0u8; 13];
        aad[0..2].copy_from_slice(&epoch.to_be_bytes());
        aad[2..8].copy_from_slice(&packet[5..11]);
        aad[8] = content_type;
        aad[9..11].copy_from_slice(&DTLS_VERSION_1_2);
        aad[11..13].copy_from_slice(&(plain_len as u16).to_be_bytes());

        let mut buf = fragment[8..].to_vec();
        let n = Nonce::from_slice(&nonce);
        match &self.aead {
            DtlsRecordAead::Aes128Gcm(c) => c.decrypt_in_place(n, &aad, &mut buf).ok()?,
            DtlsRecordAead::ChaCha20Poly1305(c) => c.decrypt_in_place(n, &aad, &mut buf).ok()?,
        }

        if !replay.check_and_accept(seq) {
            return None;
        }
        Some((content_type, buf))
    }
}

fn build_dtls_handshake_packet(hs_type: u8, random: &[u8; 32], mac_tag: &[u8; 32]) -> Vec<u8> {
    build_dtls_handshake_packet_with_identity(hs_type, random, mac_tag, &[])
}

fn build_dtls_handshake_packet_with_identity(
    hs_type: u8,
    random: &[u8; 32],
    mac_tag: &[u8; 32],
    identity: &[u8],
) -> Vec<u8> {
    // 13B DTLS 1.2 epoch-0 record header + 12B DTLS handshake header + 32B random + 32B PSK HMAC
    // + optional [2B len | identity] (used by rrpit to bind multi-lane DTLS channels to session_id).
    let id_extra = if identity.is_empty() {
        0
    } else {
        2 + identity.len()
    };
    let body_len: u32 = (64 + id_extra) as u32;
    let frag_len: u16 = (12 + body_len) as u16;
    let mut pkt = Vec::with_capacity(DTLS_RECORD_HEADER_LEN + frag_len as usize);
    pkt.push(DTLS_CONTENT_HANDSHAKE);
    pkt.extend_from_slice(&DTLS_VERSION_1_2);
    pkt.extend_from_slice(&0u16.to_be_bytes()); // epoch = 0
    pkt.extend_from_slice(&[0u8; 6]); // seq = 0
    pkt.extend_from_slice(&frag_len.to_be_bytes());

    // DTLS Handshake header (12B): msg_type(1B) | len(3B) | msg_seq(2B) | frag_off(3B) | frag_len(3B)
    pkt.push(hs_type);
    pkt.extend_from_slice(&body_len.to_be_bytes()[1..4]);
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&[0u8; 3]);
    pkt.extend_from_slice(&body_len.to_be_bytes()[1..4]);

    pkt.extend_from_slice(random);
    pkt.extend_from_slice(mac_tag);
    if !identity.is_empty() {
        pkt.extend_from_slice(&(identity.len() as u16).to_be_bytes());
        pkt.extend_from_slice(identity);
    }
    pkt
}

fn parse_dtls_handshake_packet_with_identity(
    pkt: &[u8],
    expected_hs_type: u8,
) -> Option<([u8; 32], [u8; 32], Vec<u8>)> {
    if pkt.len() < DTLS_RECORD_HEADER_LEN + 12 + 64 {
        return None;
    }
    if pkt[0] != DTLS_CONTENT_HANDSHAKE || pkt[3] != 0 || pkt[4] != 0 {
        return None;
    }
    if pkt[DTLS_RECORD_HEADER_LEN] != expected_hs_type {
        return None;
    }
    let frag_len = u16::from_be_bytes([pkt[11], pkt[12]]) as usize;
    if frag_len < 12 + 64 || pkt.len() < DTLS_RECORD_HEADER_LEN + frag_len {
        return None;
    }
    let body_start = DTLS_RECORD_HEADER_LEN + 12;
    let body = &pkt[body_start..DTLS_RECORD_HEADER_LEN + frag_len];
    let mut random = [0u8; 32];
    let mut tag = [0u8; 32];
    random.copy_from_slice(&body[0..32]);
    tag.copy_from_slice(&body[32..64]);

    let identity = if body.len() > 64 {
        if body.len() < 66 {
            return None;
        }
        let id_len = u16::from_be_bytes([body[64], body[65]]) as usize;
        if body.len() < 66 + id_len {
            return None;
        }
        body[66..66 + id_len].to_vec()
    } else {
        Vec::new()
    };
    Some((random, tag, identity))
}

fn parse_dtls_handshake_packet(pkt: &[u8], expected_hs_type: u8) -> Option<([u8; 32], [u8; 32])> {
    parse_dtls_handshake_packet_with_identity(pkt, expected_hs_type).map(|(r, t, _)| (r, t))
}

fn compute_psk_hmac(psk: &[u8], label: &[u8], a: &[u8; 32], b_opt: Option<&[u8; 32]>) -> [u8; 32] {
    compute_psk_hmac_with_identity(psk, label, a, b_opt, &[])
}

fn compute_psk_hmac_with_identity(
    psk: &[u8],
    label: &[u8],
    a: &[u8; 32],
    b_opt: Option<&[u8; 32]>,
    identity: &[u8],
) -> [u8; 32] {
    let key = if psk.is_empty() { &[0u8; 1][..] } else { psk };
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC key");
    mac.update(label);
    mac.update(a);
    if let Some(b) = b_opt {
        mac.update(b);
    }
    if !identity.is_empty() {
        mac.update(identity);
    }
    mac.finalize().into_bytes().into()
}

/// Sender half of an established encrypted DTLS 1.2 PSK datagram channel.
#[derive(Clone)]
pub struct DtlsPacketSender {
    tx: mpsc::Sender<Vec<u8>>,
    cancel: CancellationToken,
}

impl DtlsPacketSender {
    #[inline]
    pub fn try_send(&self, pkt: Vec<u8>) -> Result<(), mpsc::error::TrySendError<Vec<u8>>> {
        self.tx.try_send(pkt)
    }

    pub async fn send(&self, pkt: Vec<u8>) -> V2Result<()> {
        self.tx.send(pkt).await.map_err(|_| V2Error::PipeClosed)
    }

    #[inline]
    pub fn is_closed(&self) -> bool {
        self.tx.is_closed() || self.cancel.is_cancelled()
    }

    pub fn close(&self) {
        self.cancel.cancel();
    }
}

/// Discrete packet-oriented encrypted DTLS 1.2 PSK channel (used by `rrpit` multi-lane `DtlsudpChannel`s).
pub struct DtlsPacketChannel {
    sender: DtlsPacketSender,
    rx: mpsc::Receiver<Vec<u8>>,
    client_identity: Vec<u8>,
    local_addr: Option<SocketAddr>,
    remote_addr: SocketAddr,
}

impl DtlsPacketChannel {
    pub fn split(
        self,
    ) -> (
        DtlsPacketSender,
        mpsc::Receiver<Vec<u8>>,
        Vec<u8>,
        Option<SocketAddr>,
        SocketAddr,
    ) {
        (
            self.sender,
            self.rx,
            self.client_identity,
            self.local_addr,
            self.remote_addr,
        )
    }

    pub fn client_identity(&self) -> &[u8] {
        &self.client_identity
    }

    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.local_addr
    }

    pub fn remote_addr(&self) -> SocketAddr {
        self.remote_addr
    }
}

/// Dial an encrypted packet-oriented DTLS 1.2 PSK channel carrying an optional authenticated
/// `client_identity` (e.g. `rrpit` 21-byte `"RRPT" || ver || session_id`).
pub async fn dial_dtls_packet_channel(
    ctx: &SessionContext,
    dest: Destination,
    cfg: &DtlsConfig,
    client_identity: Vec<u8>,
    sock_cfg: Option<&v2ray_proto::v2ray::core::transport::internet::SocketConfig>,
    env: &TransportEnv,
    instance: &InstanceHandle,
) -> V2Result<DtlsPacketChannel> {
    let suite =
        DtlsCipherSuite::try_from(cfg.cipher_suite).unwrap_or(DtlsCipherSuite::PskAes128GcmSha256);
    let replay_wnd = if cfg.replay_protection_window > 0 {
        cfg.replay_protection_window
    } else {
        128
    };

    let udp_dest = Destination::new(Network::Udp, dest.address.clone(), dest.port);
    let addrs = sockopt::resolve_destination_addrs_with_ctx(ctx, &udp_dest, instance).await?;
    let target = *addrs
        .first()
        .ok_or_else(|| V2Error::NotFound(format!("unable to resolve `{udp_dest}`")))?;

    let local_bind = if target.is_ipv6() {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    };
    let udp = Arc::new(sockopt::bind_udp_with_sockopt(
        local_bind,
        false,
        sock_cfg,
        ctx.sockopt.mark,
    )?);
    udp.connect(target).await?;
    let local_addr = udp.local_addr().ok();

    let mut client_random = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut client_random);
    let ch_mac =
        compute_psk_hmac_with_identity(&cfg.psk, b"dtls-ch", &client_random, None, &client_identity);
    let ch_pkt = build_dtls_handshake_packet_with_identity(
        DTLS_HANDSHAKE_CLIENT_HELLO,
        &client_random,
        &ch_mac,
        &client_identity,
    );

    let mut rbuf = vec![0u8; 4096];
    let mut server_random_opt = None;
    for _attempt in 0..5 {
        udp.send(&ch_pkt).await?;
        if let Ok(Ok(n)) = tokio::time::timeout(Duration::from_millis(400), udp.recv(&mut rbuf)).await
        {
            if let Some((srv_rand, srv_tag)) =
                parse_dtls_handshake_packet(&rbuf[..n], DTLS_HANDSHAKE_SERVER_HELLO)
            {
                let expected = compute_psk_hmac_with_identity(
                    &cfg.psk,
                    b"dtls-sh",
                    &client_random,
                    Some(&srv_rand),
                    &client_identity,
                );
                if bool::from(subtle::ConstantTimeEq::ct_eq(&srv_tag[..], &expected[..])) {
                    server_random_opt = Some(srv_rand);
                    break;
                }
            }
        }
    }
    let server_random = server_random_opt
        .ok_or_else(|| V2Error::crypto("DTLS PSK packet channel handshake failed"))?;

    let (tx_keys, rx_keys) =
        DtlsDirectionalKeys::derive(&cfg.psk, &client_random, &server_random, suite);

    let (app_tx, mut app_tx_rx) = mpsc::channel::<Vec<u8>>(512);
    let (app_rx_tx, app_rx) = mpsc::channel::<Vec<u8>>(512);
    let session_cancel = env.instance_cancel().child_token();

    let udp_tx = Arc::clone(&udp);
    let tx_cancel = session_cancel.clone();
    let rx_stop = session_cancel.child_token();
    let rx_stop_from_tx = rx_stop.clone();
    tokio::spawn(async move {
        let mut seq: u64 = 0;
        loop {
            tokio::select! {
                _ = tx_cancel.cancelled() => break,
                maybe_plain = app_tx_rx.recv() => {
                    let Some(plain) = maybe_plain else { break; };
                    let pkt = tx_keys.seal_record(DTLS_CONTENT_APPLICATION_DATA, 1, seq, &plain);
                    seq = seq.wrapping_add(1);
                    if udp_tx.send(&pkt).await.is_err() {
                        break;
                    }
                }
            }
        }
        rx_stop_from_tx.cancel();
    });

    let udp_rx = Arc::clone(&udp);
    tokio::spawn(async move {
        let mut replay = ReplayWindow::new(replay_wnd);
        let mut buf = vec![0u8; 65536];
        loop {
            tokio::select! {
                _ = rx_stop.cancelled() => break,
                _ = app_rx_tx.closed() => break,
                res = udp_rx.recv(&mut buf) => {
                    let Ok(n) = res else { break; };
                    if let Some((ctype, plain)) = rx_keys.open_record(&buf[..n], &mut replay) {
                        if ctype == DTLS_CONTENT_ALERT {
                            break;
                        }
                        if ctype == DTLS_CONTENT_APPLICATION_DATA && !plain.is_empty() {
                            match app_rx_tx.try_send(plain) {
                                Ok(()) => {}
                                Err(mpsc::error::TrySendError::Full(_)) => {}
                                Err(mpsc::error::TrySendError::Closed(_)) => break,
                            }
                        }
                    }
                }
            }
        }
    });

    Ok(DtlsPacketChannel {
        sender: DtlsPacketSender {
            tx: app_tx,
            cancel: session_cancel,
        },
        rx: app_rx,
        client_identity,
        local_addr,
        remote_addr: target,
    })
}

/// Listen for incoming encrypted packet-oriented DTLS 1.2 PSK channels (invoking `on_channel` per
/// authenticated peer channel, including its verified `client_identity`).
pub async fn listen_dtls_packet_channels(
    bind_addr: SocketAddr,
    cfg: &DtlsConfig,
    sock_cfg: Option<&v2ray_proto::v2ray::core::transport::internet::SocketConfig>,
    env: &TransportEnv,
    on_channel: Arc<dyn Fn(DtlsPacketChannel) + Send + Sync + 'static>,
) -> V2Result<BoxedTransportListener> {
    let suite =
        DtlsCipherSuite::try_from(cfg.cipher_suite).unwrap_or(DtlsCipherSuite::PskAes128GcmSha256);
    let replay_wnd = if cfg.replay_protection_window > 0 {
        cfg.replay_protection_window
    } else {
        128
    };

    let udp = Arc::new(sockopt::bind_udp_with_sockopt(bind_addr, true, sock_cfg, 0)?);
    let local_addr = udp.local_addr().ok();
    let cancel = env.instance_cancel().child_token();
    let loop_cancel = cancel.clone();
    let psk = cfg.psk.clone();
    let sessions: Arc<DashMap<SocketAddr, Arc<ServerTupleSlot>>> = Arc::new(DashMap::new());

    tokio::spawn(async move {
        let mut buf = vec![0u8; 65536];
        loop {
            tokio::select! {
                _ = loop_cancel.cancelled() => break,
                res = udp.recv_from(&mut buf) => {
                    let Ok((n, peer_addr)) = res else { continue; };
                    let mut packet = buf[..n].to_vec();
                    let ch_fp = dtls_client_hello_fingerprint(&packet);

                    let mut replaced_slot: Option<Arc<ServerTupleSlot>> = None;
                    let mut target_slot: Option<Arc<ServerTupleSlot>> = None;

                    if let Some(existing_ref) = sessions.get(&peer_addr) {
                        let existing = Arc::clone(existing_ref.value());
                        drop(existing_ref);

                        let hs_done = existing.handshake_done.load(Ordering::Acquire);
                        if !hs_done {
                            if let Some(fp) = ch_fp {
                                *existing.client_hello_fp.lock() = Some(fp);
                            }
                            target_slot = Some(existing);
                        } else if let Some(fp) = ch_fp {
                            let prev_fp = *existing.client_hello_fp.lock();
                            if prev_fp != Some(fp) {
                                replaced_slot = Some(existing);
                            } else {
                                target_slot = Some(existing);
                            }
                        } else {
                            target_slot = Some(existing);
                        }
                    }

                    if let Some(stale) = replaced_slot {
                        sessions.remove(&peer_addr);
                        stale.abort_cancel.cancel();
                    }

                    if let Some(slot) = target_slot {
                        match slot.pkt_tx.try_send(packet) {
                            Ok(()) => continue,
                            Err(mpsc::error::TrySendError::Full(_)) => continue,
                            Err(mpsc::error::TrySendError::Closed(returned)) => {
                                packet = returned;
                                sessions.remove(&peer_addr);
                            }
                        }
                    }

                    if ch_fp.is_none() {
                        continue;
                    }
                    let (pkt_tx, mut pkt_rx) = mpsc::channel::<Vec<u8>>(512);
                    let _ = pkt_tx.try_send(packet);
                    let slot_cancel = loop_cancel.child_token();
                    let slot_id = NEXT_DTLS_SESSION_ID.fetch_add(1, Ordering::Relaxed);
                    let slot = Arc::new(ServerTupleSlot {
                        session_id: slot_id,
                        handshake_done: AtomicBool::new(false),
                        client_hello_fp: Mutex::new(ch_fp),
                        pkt_tx,
                        abort_cancel: slot_cancel.clone(),
                    });
                    sessions.insert(peer_addr, Arc::clone(&slot));

                    let psk_c = psk.clone();
                    let tx_udp = Arc::clone(&udp);
                    let cb = Arc::clone(&on_channel);
                    let sessions_map = Arc::clone(&sessions);

                    tokio::spawn(async move {
                        let Some(first_pkt) = pkt_rx.recv().await else { return; };
                        let Some((client_random, ch_tag, client_identity)) =
                            parse_dtls_handshake_packet_with_identity(
                                &first_pkt,
                                DTLS_HANDSHAKE_CLIENT_HELLO,
                            )
                        else {
                            sessions_map.remove_if(&peer_addr, |_, v| v.session_id == slot_id);
                            return;
                        };
                        let expected_ch = compute_psk_hmac_with_identity(
                            &psk_c,
                            b"dtls-ch",
                            &client_random,
                            None,
                            &client_identity,
                        );
                        if !bool::from(subtle::ConstantTimeEq::ct_eq(&ch_tag[..], &expected_ch[..]))
                        {
                            sessions_map.remove_if(&peer_addr, |_, v| v.session_id == slot_id);
                            return;
                        }

                        let mut server_random = [0u8; 32];
                        rand::thread_rng().fill_bytes(&mut server_random);
                        let sh_tag = compute_psk_hmac_with_identity(
                            &psk_c,
                            b"dtls-sh",
                            &client_random,
                            Some(&server_random),
                            &client_identity,
                        );
                        let sh_pkt = build_dtls_handshake_packet(
                            DTLS_HANDSHAKE_SERVER_HELLO,
                            &server_random,
                            &sh_tag,
                        );
                        if tx_udp.send_to(&sh_pkt, peer_addr).await.is_err() {
                            sessions_map.remove_if(&peer_addr, |_, v| v.session_id == slot_id);
                            return;
                        }

                        let (rx_keys, tx_keys) =
                            DtlsDirectionalKeys::derive(&psk_c, &client_random, &server_random, suite);

                        slot.handshake_done.store(true, Ordering::Release);

                        let (app_tx, mut app_tx_rx) = mpsc::channel::<Vec<u8>>(512);
                        let (app_rx_tx, app_rx) = mpsc::channel::<Vec<u8>>(512);

                        let udp_writer = Arc::clone(&tx_udp);
                        let writer_cancel = slot_cancel.clone();
                        tokio::spawn(async move {
                            let mut seq: u64 = 0;
                            loop {
                                tokio::select! {
                                    _ = writer_cancel.cancelled() => break,
                                    maybe_plain = app_tx_rx.recv() => {
                                        let Some(plain) = maybe_plain else { break; };
                                        let wire = tx_keys.seal_record(
                                            DTLS_CONTENT_APPLICATION_DATA,
                                            1,
                                            seq,
                                            &plain,
                                        );
                                        seq = seq.wrapping_add(1);
                                        if udp_writer.send_to(&wire, peer_addr).await.is_err() {
                                            break;
                                        }
                                    }
                                }
                            }
                        });

                        let reader_cancel = slot_cancel.clone();
                        tokio::spawn(async move {
                            let mut replay = ReplayWindow::new(replay_wnd);
                            loop {
                                tokio::select! {
                                    _ = reader_cancel.cancelled() => break,
                                    _ = app_rx_tx.closed() => break,
                                    maybe_pkt = pkt_rx.recv() => {
                                        let Some(raw) = maybe_pkt else { break; };
                                        if dtls_client_hello_fingerprint(&raw) == ch_fp {
                                            let _ = tx_udp.send_to(&sh_pkt, peer_addr).await;
                                            continue;
                                        }
                                        if let Some((ctype, plain)) =
                                            rx_keys.open_record(&raw, &mut replay)
                                        {
                                            if ctype == DTLS_CONTENT_ALERT {
                                                break;
                                            }
                                            if ctype == DTLS_CONTENT_APPLICATION_DATA
                                                && !plain.is_empty()
                                            {
                                                match app_rx_tx.try_send(plain) {
                                                    Ok(()) => {}
                                                    Err(mpsc::error::TrySendError::Full(_)) => {}
                                                    Err(mpsc::error::TrySendError::Closed(_)) => {
                                                        break
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            sessions_map.remove_if(&peer_addr, |_, v| v.session_id == slot_id);
                        });

                        cb(DtlsPacketChannel {
                            sender: DtlsPacketSender {
                                tx: app_tx,
                                cancel: slot_cancel,
                            },
                            rx: app_rx,
                            client_identity,
                            local_addr,
                            remote_addr: peer_addr,
                        });
                    });
                }
            }
        }
    });

    Ok(Box::new(internet::SimpleCancelListener {
        local_addr,
        cancel,
    }))
}

/// Bidirectional stream adapter over an established DTLS 1.2 PSK datagram session.
pub struct DtlsSessionStream {
    tx: Option<mpsc::Sender<Vec<u8>>>,
    rx: mpsc::Receiver<Vec<u8>>,
    rx_buf: BytesMut,
    max_chunk: usize,
    eof: bool,
}

impl AsyncRead for DtlsSessionStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        loop {
            if !this.rx_buf.is_empty() {
                let take = buf.remaining().min(this.rx_buf.len());
                let chunk = this.rx_buf.split_to(take);
                buf.put_slice(&chunk);
                return Poll::Ready(Ok(()));
            }
            if this.eof {
                return Poll::Ready(Ok(()));
            }
            match this.rx.poll_recv(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    this.eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(pkt)) => {
                    if pkt.is_empty() {
                        this.eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    this.rx_buf.extend_from_slice(&pkt);
                }
            }
        }
    }
}

impl AsyncWrite for DtlsSessionStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let Some(tx) = &self.tx else {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "DTLS session shut down",
            )));
        };
        let n = buf.len().min(self.max_chunk);
        match tx.try_send(buf[..n].to_vec()) {
            Ok(()) => Poll::Ready(Ok(n)),
            Err(mpsc::error::TrySendError::Closed(_)) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "DTLS session closed",
            ))),
            Err(mpsc::error::TrySendError::Full(_)) => {
                let w = cx.waker().clone();
                tokio::spawn(async move {
                    tokio::task::yield_now().await;
                    w.wake();
                });
                Poll::Pending
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.tx = None;
        Poll::Ready(Ok(()))
    }
}

fn extract_dtls_config(stream_config: Option<&StreamConfig>) -> V2Result<DtlsConfig> {
    let cfg = internet::extract_transport_settings::<DtlsConfig>(stream_config, &["dtls"])?
        .unwrap_or_else(|| DtlsConfig {
            mode: DtlsMode::Psk as i32,
            ..Default::default()
        });
    if DtlsMode::try_from(cfg.mode).unwrap_or(DtlsMode::Invalid) != DtlsMode::Psk {
        return Err(V2Error::config("DTLS mode must be DTLSMode::PSK (1)"));
    }
    Ok(cfg)
}

static NEXT_DTLS_SESSION_ID: AtomicU64 = AtomicU64::new(1);

struct ServerTupleSlot {
    session_id: u64,
    handshake_done: AtomicBool,
    client_hello_fp: Mutex<Option<[u8; 32]>>,
    pkt_tx: mpsc::Sender<Vec<u8>>,
    abort_cancel: CancellationToken,
}

#[async_trait]
impl TransportPlugin for DtlsTransport {
    fn protocol_name(&self) -> &'static str {
        "dtls"
    }

    fn handles_own_security(&self) -> bool {
        true
    }

    async fn dial_stream(
        &self,
        ctx: &SessionContext,
        dest: Destination,
        stream_config: Option<&StreamConfig>,
        env: &TransportEnv,
        instance: &InstanceHandle,
    ) -> V2Result<(BoxedTransportStream, ConnectionMeta)> {
        let cfg = extract_dtls_config(stream_config)?;
        let suite =
            DtlsCipherSuite::try_from(cfg.cipher_suite).unwrap_or(DtlsCipherSuite::PskAes128GcmSha256);
        let max_chunk = (if cfg.mtu > 200 { cfg.mtu as usize } else { 1200 }).saturating_sub(64);
        let replay_wnd = if cfg.replay_protection_window > 0 {
            cfg.replay_protection_window
        } else {
            64
        };

        let sock_cfg = stream_config.and_then(|sc| sc.socket_settings.as_ref());
        let udp_dest = Destination::new(Network::Udp, dest.address.clone(), dest.port);
        let addrs = sockopt::resolve_destination_addrs_with_ctx(ctx, &udp_dest, instance).await?;
        let target = *addrs
            .first()
            .ok_or_else(|| V2Error::NotFound(format!("unable to resolve `{udp_dest}`")))?;

        let local_bind = {
            let bind_ip = sock_cfg
                .and_then(|c| match c.bind_address.len() {
                    4 => Some(IpAddr::V4(Ipv4Addr::new(
                        c.bind_address[0],
                        c.bind_address[1],
                        c.bind_address[2],
                        c.bind_address[3],
                    ))),
                    16 => {
                        let arr: [u8; 16] = c.bind_address.as_slice().try_into().unwrap();
                        Some(IpAddr::V6(Ipv6Addr::from(arr)))
                    }
                    _ => None,
                })
                .unwrap_or_else(|| {
                    if target.is_ipv6() {
                        IpAddr::V6(Ipv6Addr::UNSPECIFIED)
                    } else {
                        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
                    }
                });
            let bind_port = sock_cfg.map_or(0u16, |c| u16::try_from(c.bind_port).unwrap_or(0));
            SocketAddr::new(bind_ip, bind_port)
        };
        let udp = Arc::new(sockopt::bind_udp_with_sockopt(
            local_bind,
            false,
            sock_cfg,
            ctx.sockopt.mark,
        )?);
        udp.connect(target).await?;

        let mut client_random = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut client_random);
        let ch_mac = compute_psk_hmac(&cfg.psk, b"dtls-ch", &client_random, None);
        let ch_pkt = build_dtls_handshake_packet(DTLS_HANDSHAKE_CLIENT_HELLO, &client_random, &ch_mac);

        let mut rbuf = vec![0u8; 4096];
        let mut server_random_opt = None;
        for _attempt in 0..5 {
            udp.send(&ch_pkt).await?;
            if let Ok(Ok(n)) = tokio::time::timeout(Duration::from_millis(400), udp.recv(&mut rbuf)).await {
                if let Some((srv_rand, srv_tag)) =
                    parse_dtls_handshake_packet(&rbuf[..n], DTLS_HANDSHAKE_SERVER_HELLO)
                {
                    let expected =
                        compute_psk_hmac(&cfg.psk, b"dtls-sh", &client_random, Some(&srv_rand));
                    if bool::from(subtle::ConstantTimeEq::ct_eq(&srv_tag[..], &expected[..])) {
                        server_random_opt = Some(srv_rand);
                        break;
                    }
                }
            }
        }
        let server_random = server_random_opt
            .ok_or_else(|| V2Error::crypto("DTLS PSK handshake timed out or failed authentication"))?;

        let (tx_keys, rx_keys) =
            DtlsDirectionalKeys::derive(&cfg.psk, &client_random, &server_random, suite);

        let (app_tx, mut app_tx_rx) = mpsc::channel::<Vec<u8>>(256);
        let (app_rx_tx, app_rx) = mpsc::channel::<Vec<u8>>(256);
        let session_cancel = env.instance_cancel().child_token();

        let udp_tx = Arc::clone(&udp);
        let tx_cancel = session_cancel.clone();
        let rx_stop = session_cancel.child_token();
        let rx_stop_from_tx = rx_stop.clone();
        tokio::spawn(async move {
            let mut seq: u64 = 0;
            loop {
                tokio::select! {
                    _ = tx_cancel.cancelled() => break,
                    maybe_plain = app_tx_rx.recv() => {
                        let Some(plain) = maybe_plain else { break; };
                        let pkt = tx_keys.seal_record(DTLS_CONTENT_APPLICATION_DATA, 1, seq, &plain);
                        seq = seq.wrapping_add(1);
                        if udp_tx.send(&pkt).await.is_err() {
                            break;
                        }
                    }
                }
            }
            rx_stop_from_tx.cancel();
        });

        let udp_rx = Arc::clone(&udp);
        tokio::spawn(async move {
            let mut replay = ReplayWindow::new(replay_wnd);
            let mut buf = vec![0u8; 65536];
            loop {
                tokio::select! {
                    _ = rx_stop.cancelled() => break,
                    _ = app_rx_tx.closed() => break,
                    res = udp_rx.recv(&mut buf) => {
                        let Ok(n) = res else { break; };
                        if let Some((ctype, plain)) = rx_keys.open_record(&buf[..n], &mut replay) {
                            if ctype == DTLS_CONTENT_ALERT {
                                let _ = app_rx_tx.send(Vec::new()).await;
                                break;
                            }
                            if ctype == DTLS_CONTENT_APPLICATION_DATA
                                && !plain.is_empty()
                                && app_rx_tx.send(plain).await.is_err()
                            {
                                break;
                            }
                        }
                    }
                }
            }
        });

        let meta = ConnectionMeta {
            local_addr: udp.local_addr().ok(),
            remote_addr: Some(target),
            ..Default::default()
        };
        Ok((
            Box::new(DtlsSessionStream {
                tx: Some(app_tx),
                rx: app_rx,
                rx_buf: BytesMut::new(),
                max_chunk,
                eof: false,
            }),
            meta,
        ))
    }

    async fn listen_stream(
        &self,
        bind_addr: Destination,
        stream_config: Option<&StreamConfig>,
        env: &TransportEnv,
        _instance: &InstanceHandle,
        on_conn: OnInboundConnection,
    ) -> V2Result<BoxedTransportListener> {
        let cfg = extract_dtls_config(stream_config)?;
        let suite =
            DtlsCipherSuite::try_from(cfg.cipher_suite).unwrap_or(DtlsCipherSuite::PskAes128GcmSha256);
        let max_chunk = (if cfg.mtu > 200 { cfg.mtu as usize } else { 1200 }).saturating_sub(64);
        let replay_wnd = if cfg.replay_protection_window > 0 {
            cfg.replay_protection_window
        } else {
            64
        };

        let sock_cfg = stream_config.and_then(|sc| sc.socket_settings.as_ref());
        let sa = tcp::bind_destination_to_socket_addr(&bind_addr);
        let udp = Arc::new(sockopt::bind_udp_with_sockopt(sa, true, sock_cfg, 0)?);
        let local_addr = udp.local_addr().ok();

        let cancel = env.instance_cancel().child_token();
        let loop_cancel = cancel.clone();
        let sessions: Arc<DashMap<SocketAddr, Arc<ServerTupleSlot>>> = Arc::new(DashMap::new());

        tokio::spawn(async move {
            let mut buf = vec![0u8; 65536];
            loop {
                tokio::select! {
                    _ = loop_cancel.cancelled() => break,
                    res = udp.recv_from(&mut buf) => {
                        let Ok((n, peer_addr)) = res else { continue; };
                        let mut packet = buf[..n].to_vec();
                        let ch_fp = dtls_client_hello_fingerprint(&packet);

                        let mut replaced_slot: Option<Arc<ServerTupleSlot>> = None;
                        let mut target_slot: Option<Arc<ServerTupleSlot>> = None;

                        if let Some(existing_ref) = sessions.get(&peer_addr) {
                            let existing = Arc::clone(existing_ref.value());
                            drop(existing_ref);

                            let hs_done = existing.handshake_done.load(Ordering::Acquire);
                            if !hs_done {
                                if let Some(fp) = ch_fp {
                                    *existing.client_hello_fp.lock() = Some(fp);
                                }
                                target_slot = Some(existing);
                            } else if let Some(fp) = ch_fp {
                                let prev_fp = *existing.client_hello_fp.lock();
                                if prev_fp != Some(fp) {
                                    // 4-tuple reuse detected with a fresh ClientHello fingerprint!
                                    // Replace stale established session immediately (`dtls/listener.go:240-264`).
                                    replaced_slot = Some(existing);
                                } else {
                                    target_slot = Some(existing);
                                }
                            } else {
                                target_slot = Some(existing);
                            }
                        }

                        if let Some(stale) = replaced_slot {
                            sessions.remove(&peer_addr);
                            stale.abort_cancel.cancel();
                        }

                        if let Some(slot) = target_slot {
                            match slot.pkt_tx.try_send(packet) {
                                Ok(()) => continue,
                                Err(mpsc::error::TrySendError::Full(_)) => continue,
                                Err(mpsc::error::TrySendError::Closed(returned)) => {
                                    packet = returned;
                                    sessions.remove(&peer_addr);
                                }
                            }
                        }

                        // Spawn new server DTLS session on valid ClientHello
                        if ch_fp.is_none() {
                            continue;
                        }
                        let (pkt_tx, mut pkt_rx) = mpsc::channel::<Vec<u8>>(256);
                        let _ = pkt_tx.try_send(packet);
                        let slot_cancel = loop_cancel.child_token();
                        let slot_id = NEXT_DTLS_SESSION_ID.fetch_add(1, Ordering::Relaxed);
                        let slot = Arc::new(ServerTupleSlot {
                            session_id: slot_id,
                            handshake_done: AtomicBool::new(false),
                            client_hello_fp: Mutex::new(ch_fp),
                            pkt_tx,
                            abort_cancel: slot_cancel.clone(),
                        });
                        sessions.insert(peer_addr, Arc::clone(&slot));

                        let psk = cfg.psk.clone();
                        let tx_udp = Arc::clone(&udp);
                        let cb = Arc::clone(&on_conn);
                        let sessions_map = Arc::clone(&sessions);

                        tokio::spawn(async move {
                            let Some(first_pkt) = pkt_rx.recv().await else { return; };
                            let Some((client_random, ch_tag)) =
                                parse_dtls_handshake_packet(&first_pkt, DTLS_HANDSHAKE_CLIENT_HELLO)
                            else {
                                return;
                            };
                            let expected_ch = compute_psk_hmac(&psk, b"dtls-ch", &client_random, None);
                            if !bool::from(subtle::ConstantTimeEq::ct_eq(&ch_tag[..], &expected_ch[..])) {
                                return;
                            }

                            let mut server_random = [0u8; 32];
                            rand::thread_rng().fill_bytes(&mut server_random);
                            let sh_tag =
                                compute_psk_hmac(&psk, b"dtls-sh", &client_random, Some(&server_random));
                            let sh_pkt = build_dtls_handshake_packet(
                                DTLS_HANDSHAKE_SERVER_HELLO,
                                &server_random,
                                &sh_tag,
                            );
                            if tx_udp.send_to(&sh_pkt, peer_addr).await.is_err() {
                                return;
                            }

                            let (rx_keys, tx_keys) =
                                DtlsDirectionalKeys::derive(&psk, &client_random, &server_random, suite);

                            slot.handshake_done.store(true, Ordering::Release);

                            let (app_tx, mut app_tx_rx) = mpsc::channel::<Vec<u8>>(256);
                            let (app_rx_tx, app_rx) = mpsc::channel::<Vec<u8>>(256);

                            let udp_writer = Arc::clone(&tx_udp);
                            let writer_cancel = slot_cancel.clone();
                            tokio::spawn(async move {
                                let mut seq: u64 = 0;
                                loop {
                                    tokio::select! {
                                        _ = writer_cancel.cancelled() => break,
                                        maybe_plain = app_tx_rx.recv() => {
                                            let Some(plain) = maybe_plain else { break; };
                                            let wire = tx_keys.seal_record(
                                                DTLS_CONTENT_APPLICATION_DATA,
                                                1,
                                                seq,
                                                &plain,
                                            );
                                            seq = seq.wrapping_add(1);
                                            if udp_writer.send_to(&wire, peer_addr).await.is_err() {
                                                break;
                                            }
                                        }
                                    }
                                }
                            });

                            let reader_cancel = slot_cancel.clone();
                            tokio::spawn(async move {
                                let mut replay = ReplayWindow::new(replay_wnd);
                                loop {
                                    tokio::select! {
                                        _ = reader_cancel.cancelled() => break,
                                        maybe_pkt = pkt_rx.recv() => {
                                            let Some(raw) = maybe_pkt else { break; };
                                            // Retransmitted same ClientHello: re-send ServerHello!
                                            if dtls_client_hello_fingerprint(&raw) == ch_fp {
                                                let _ = tx_udp.send_to(&sh_pkt, peer_addr).await;
                                                continue;
                                            }
                                            if let Some((ctype, plain)) = rx_keys.open_record(&raw, &mut replay) {
                                                if ctype == DTLS_CONTENT_APPLICATION_DATA
                                                    && !plain.is_empty()
                                                    && app_rx_tx.send(plain).await.is_err()
                                                {
                                                    break;
                                                }
                                            }
                                        }
                                    }
                                }
                                let _ = app_rx_tx.send(Vec::new()).await;
                                sessions_map.remove_if(&peer_addr, |_, v| v.session_id == slot_id);
                            });

                            let meta = ConnectionMeta {
                                local_addr,
                                remote_addr: Some(peer_addr),
                                ..Default::default()
                            };
                            cb(
                                Box::new(DtlsSessionStream {
                                    tx: Some(app_tx),
                                    rx: app_rx,
                                    rx_buf: BytesMut::new(),
                                    max_chunk,
                                    eof: false,
                                }),
                                meta,
                            );
                        });
                    }
                }
            }
        });

        Ok(Box::new(internet::SimpleCancelListener {
            local_addr,
            cancel,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use v2ray_common::Address;
    use v2ray_proto::pack_any;
    use v2ray_proto::v2ray::core::transport::internet::TransportConfig;

    #[test]
    fn test_dtls_client_hello_fingerprint_and_replay_window() {
        let r1 = [0x11u8; 32];
        let r2 = [0x22u8; 32];
        let t1 = [0xAAu8; 32];
        let ch1 = build_dtls_handshake_packet(DTLS_HANDSHAKE_CLIENT_HELLO, &r1, &t1);
        let ch2 = build_dtls_handshake_packet(DTLS_HANDSHAKE_CLIENT_HELLO, &r2, &t1);
        let sh = build_dtls_handshake_packet(DTLS_HANDSHAKE_SERVER_HELLO, &r1, &t1);

        let fp1 = dtls_client_hello_fingerprint(&ch1).unwrap();
        let fp2 = dtls_client_hello_fingerprint(&ch2).unwrap();
        assert_ne!(fp1, fp2);
        assert!(dtls_client_hello_fingerprint(&sh).is_none());

        let mut rw = ReplayWindow::new(64);
        assert!(rw.check_and_accept(10));
        assert!(!rw.check_and_accept(10)); // Duplicate rejected!
        assert!(rw.check_and_accept(5)); // Out-of-order within window accepted!
        assert!(!rw.check_and_accept(5));
        assert!(rw.check_and_accept(100));
        assert!(!rw.check_and_accept(10)); // Outside 64-slot window rejected!
    }

    #[tokio::test]
    async fn test_dtls_psk_loopback_and_4tuple_reconnect_replacement() {
        let mut reg = v2ray_core::ComponentRegistry::new();
        crate::register(&mut reg);
        let inst = v2ray_core::Instance::new(Default::default(), Arc::new(reg))
            .await
            .unwrap();
        let env = TransportEnv::standalone();

        let dtls_cfg = DtlsConfig {
            mode: DtlsMode::Psk as i32,
            psk: b"super-secret-dtls-psk".to_vec(),
            mtu: 1200,
            replay_protection_window: 128,
            cipher_suite: DtlsCipherSuite::PskAes128GcmSha256 as i32,
        };
        let mut sc = StreamConfig {
            protocol_name: "dtls".into(),
            transport_settings: vec![TransportConfig {
                protocol_name: "dtls".into(),
                settings: Some(pack_any(&dtls_cfg)),
                ..Default::default()
            }],
            ..Default::default()
        };

        let listener = internet::listen_stream(
            Destination::tcp(Address::localhost_v4(), 0),
            Some(&sc),
            &env,
            &inst.handle(),
            Arc::new(|mut stream, _meta| {
                tokio::spawn(async move {
                    let mut buf = [0u8; 10];
                    if stream.read_exact(&mut buf).await.is_ok() {
                        let _ = stream.write_all(&buf).await;
                    }
                });
            }),
        )
        .await
        .unwrap();

        let srv_addr = listener.local_addr().unwrap();

        // Bind client to a fixed local UDP port, then reconnect from the EXACT SAME 4-tuple!
        let probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let fixed_client_port = probe.local_addr().unwrap().port();
        drop(probe);

        sc.socket_settings = Some(v2ray_proto::v2ray::core::transport::internet::SocketConfig {
            bind_address: vec![127, 0, 0, 1],
            bind_port: u32::from(fixed_client_port),
            ..Default::default()
        });

        for (idx, msg) in [b"session-01", b"session-02"].into_iter().enumerate() {
            let (mut client, _) = tokio::time::timeout(
                Duration::from_secs(2),
                internet::dial_stream(
                    &SessionContext::new(),
                    Destination::from_socket_addr(Network::Tcp, srv_addr),
                    Some(&sc),
                    &env,
                    &inst.handle(),
                ),
            )
            .await
            .unwrap_or_else(|_| panic!("iter {idx}: dial_stream timed out"))
            .unwrap_or_else(|e| panic!("iter {idx}: dial_stream failed: {e}"));
            tokio::time::timeout(Duration::from_secs(2), client.write_all(msg))
                .await
                .unwrap_or_else(|_| panic!("iter {idx}: write_all timed out"))
                .unwrap();
            let mut reply = [0u8; 10];
            tokio::time::timeout(Duration::from_secs(2), client.read_exact(&mut reply))
                .await
                .unwrap_or_else(|_| panic!("iter {idx}: read_exact timed out"))
                .unwrap();
            assert_eq!(&reply, msg);
            drop(client);
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        listener.close().await.unwrap();
    }
}
