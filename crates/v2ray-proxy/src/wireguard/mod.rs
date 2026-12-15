//! Pure-Rust Userspace WireGuard Outbound Proxy (`proxy/wireguard/**`).
//!
//! Combines:
//! - **Pure-Rust `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s`** WireGuard cryptographic state machine
//!   (`x25519-dalek` + `blake2::Blake2s256` / `Blake2sMac<U16>` + `hmac::SimpleHmac<Blake2s256>` +
//!   `chacha20poly1305` Type 1 Initiation / Type 2 Response / Type 3 Cookie Reply / Type 4 Transport).
//! - **Userspace L3 TCP/IP & UDP Stack** (`smoltcp` `Medium::Ip` with `iface.set_any_ip(true)`),
//!   multiplexing concurrent outbound TCP streams (with DNS `DomainStrategy` & Happy-Eyeballs racing)
//!   and mono-dest / `PacketAddr` Full-Cone UDP sessions inside a single lock-free async reactor.
//! - **Self-Healing Reconnecting Underlay** (`outbound_no_receive_timeout_sec`, default 60s
//!   sent-without-receive dead-link detection & transparent redial over `dialer.dial_udp(ctx)` /
//!   `PacketAddr` logical links, plus anti-self-recursion context markers).

use crate::common::{
    decode_packet_addr_packet, encode_packet_addr_packet, encode_stream_packet_addr,
    relay_stream_and_link, PacketAddrLinkAdapter, SlidingReplayWindow1024,
};
use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine as _;
use blake2::digest::consts::U16;
use blake2::digest::Mac as _;
use blake2::{Blake2s256, Blake2sMac, Digest as _};
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit as _, XChaCha20Poly1305};
use hmac::SimpleHmac;
use parking_lot::Mutex;
use prost_types::Any;
use rand::RngCore;
use smoltcp::iface::{Config as SmolIfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::{tcp as smol_tcp, udp as smol_udp};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{
    HardwareAddress, IpAddress, IpCidr, IpEndpoint, IpListenEndpoint, Ipv4Address, Ipv6Address,
};
use std::any::Any as StdAny;
use std::collections::VecDeque;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{mpsc, oneshot, watch, Mutex as AsyncMutex, Notify};
use tokio_util::sync::CancellationToken;
use v2ray_common::packetaddr::{PACKET_ADDR_DOMAIN, SEQ_PACKET_ADDR_DOMAIN};
use v2ray_common::{
    ActivityTimer, Address, Destination, IoBuffer, Link, MultiBuffer, Network, SessionContext,
    V2Error, V2Result,
};
use v2ray_core::{
    BoxedPacketConn, ComponentRegistry, Dialer, DnsClient, InstanceHandle, IpOption, OutboundProxy,
    PacketConn, PolicyManager, ProxyEnv, SessionPolicy, TransientLifecycle,
};
use v2ray_proto::unpack_any;
use v2ray_proto::v2ray::core::common::packetswitch::gvisorstack::Config as GvisorStackConfig;
use v2ray_proto::v2ray::core::net::packetaddr::PacketAddrType;
use v2ray_proto::v2ray::core::proxy::wireguard::{
    outbound::{config::DomainStrategy, Config as WireguardConfig},
    wgcommon::{DeviceConfig, PeerConfig},
};
use x25519_dalek::{PublicKey, StaticSecret};

type Blake2sMac16 = Blake2sMac<U16>;
type HmacBlake2s = SimpleHmac<Blake2s256>;

const WG_CONSTRUCTION: &[u8] = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
const WG_IDENTIFIER: &[u8] = b"WireGuard v1 zx2c4 Jason@zx2c4.com";
const WG_LABEL_MAC1: &[u8] = b"mac1----";
const WG_LABEL_COOKIE: &[u8] = b"cookie--";

pub const WG_MSG_INITIATION: u32 = 1;
pub const WG_MSG_RESPONSE: u32 = 2;
pub const WG_MSG_COOKIE_REPLY: u32 = 3;
pub const WG_MSG_TRANSPORT: u32 = 4;

pub const WG_INITIATION_LEN: usize = 148;
pub const WG_RESPONSE_LEN: usize = 92;
pub const WG_COOKIE_REPLY_LEN: usize = 64;
pub const WG_TRANSPORT_MIN_LEN: usize = 32;

const WG_REKEY_TIMEOUT: Duration = Duration::from_secs(5);
const WG_KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(10);
const WG_REKEY_AFTER_TIME: Duration = Duration::from_secs(120);
const WG_REJECT_AFTER_TIME: Duration = Duration::from_secs(180);
const WG_DEFAULT_NO_RECV_TIMEOUT_SEC: u32 = 60;
const WG_DEFAULT_MTU: usize = 1420;
const WG_UNDERLAY_ATTR_KEY: &str = "v2ray.wireguard.underlay.chain";

// ============================================================================
// 1. Pure-Rust WireGuard `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s` Cryptographic Primitives
// ============================================================================

#[inline]
fn wg_hash(a: &[u8], b: &[u8]) -> [u8; 32] {
    let mut h = Blake2s256::new();
    h.update(a);
    h.update(b);
    h.finalize().into()
}

#[inline]
fn wg_mac16(key: &[u8], msg: &[u8]) -> [u8; 16] {
    let mut m = <Blake2sMac16 as blake2::digest::Mac>::new_from_slice(key)
        .expect("WireGuard Blake2sMac16 key <= 32B");
    m.update(msg);
    m.finalize().into_bytes().into()
}

#[inline]
fn wg_hmac(key: &[u8], data1: &[u8], data2: &[u8]) -> [u8; 32] {
    let mut m = <HmacBlake2s as hmac::Mac>::new_from_slice(key).expect("HMAC-BLAKE2s key");
    hmac::Mac::update(&mut m, data1);
    hmac::Mac::update(&mut m, data2);
    hmac::Mac::finalize(m).into_bytes().into()
}

fn wg_kdf1(key: &[u8; 32], input: &[u8]) -> [u8; 32] {
    let prk = wg_hmac(key, input, &[]);
    wg_hmac(&prk, &[0x01], &[])
}

fn wg_kdf2(key: &[u8; 32], input: &[u8]) -> ([u8; 32], [u8; 32]) {
    let prk = wg_hmac(key, input, &[]);
    let t1 = wg_hmac(&prk, &[0x01], &[]);
    let t2 = wg_hmac(&prk, &t1, &[0x02]);
    (t1, t2)
}

fn wg_kdf3(key: &[u8; 32], input: &[u8]) -> ([u8; 32], [u8; 32], [u8; 32]) {
    let prk = wg_hmac(key, input, &[]);
    let t1 = wg_hmac(&prk, &[0x01], &[]);
    let t2 = wg_hmac(&prk, &t1, &[0x02]);
    let t3 = wg_hmac(&prk, &t2, &[0x03]);
    (t1, t2, t3)
}

#[inline]
fn wg_nonce(counter: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[4..12].copy_from_slice(&counter.to_le_bytes());
    n
}

fn wg_aead_seal(key: &[u8; 32], counter: u64, plain: &[u8], aad: &[u8]) -> Vec<u8> {
    let cipher = ChaCha20Poly1305::new(key.into());
    let nonce = wg_nonce(counter);
    cipher
        .encrypt(
            (&nonce).into(),
            Payload {
                msg: plain,
                aad,
            },
        )
        .expect("ChaCha20Poly1305 encrypt")
}

fn wg_aead_open(key: &[u8; 32], counter: u64, ct: &[u8], aad: &[u8]) -> V2Result<Vec<u8>> {
    let cipher = ChaCha20Poly1305::new(key.into());
    let nonce = wg_nonce(counter);
    cipher
        .decrypt(
            (&nonce).into(),
            Payload {
                msg: ct,
                aad,
            },
        )
        .map_err(|_| V2Error::crypto("WireGuard ChaCha20-Poly1305 authentication failed"))
}

fn wg_dh(secret: &StaticSecret, peer_pub: &PublicKey) -> V2Result<[u8; 32]> {
    let shared = secret.diffie_hellman(peer_pub);
    let bytes = *shared.as_bytes();
    // Reject low-order all-zero X25519 points in constant time per WireGuard whitepaper §5.4!
    if bool::from(bytes.ct_eq(&[0u8; 32])) {
        return Err(V2Error::crypto("WireGuard X25519 low-order point rejected"));
    }
    Ok(bytes)
}

/// Monotonic TAI64N 12-byte timestamp generator (`0x4000_0000_0000_000a + unix_sec` BE || `nano` BE).
struct MonotonicTai64n {
    last: [u8; 12],
}

impl MonotonicTai64n {
    const fn new() -> Self {
        Self { last: [0u8; 12] }
    }

    fn next(&mut self) -> [u8; 12] {
        let dur = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or(Duration::ZERO);
        let secs = 0x4000_0000_0000_000au64.wrapping_add(dur.as_secs());
        // Whiten sub-millisecond bits (`& !0xff_ffff` = ~16ms granularity) per WireGuard spec,
        // then enforce strict bytewise monotonicity (`out > self.last`).
        let nanos = dur.subsec_nanos() & 0xff00_0000;
        let mut candidate = [0u8; 12];
        candidate[0..8].copy_from_slice(&secs.to_be_bytes());
        candidate[8..12].copy_from_slice(&nanos.to_be_bytes());

        if candidate <= self.last {
            candidate = self.last;
            for b in candidate.iter_mut().rev() {
                *b = b.wrapping_add(1);
                if *b != 0 {
                    break;
                }
            }
        }
        self.last = candidate;
        candidate
    }
}

/// Parse a 32-byte WireGuard key from raw 32B Protobuf `bytes`, 64-char Hex, or 44-char Base64.
pub fn parse_wg_key_32(raw: &[u8], field_name: &str) -> V2Result<[u8; 32]> {
    if let Ok(arr) = <[u8; 32]>::try_from(raw) {
        return Ok(arr);
    }
    if let Ok(s) = std::str::from_utf8(raw) {
        let trimmed = s.trim();
        if trimmed.len() == 64 {
            if let Ok(decoded) = hex::decode(trimmed) {
                if let Ok(arr) = <[u8; 32]>::try_from(decoded.as_slice()) {
                    return Ok(arr);
                }
            }
        }
        if let Ok(decoded) = BASE64_STD.decode(trimmed) {
            if let Ok(arr) = <[u8; 32]>::try_from(decoded.as_slice()) {
                return Ok(arr);
            }
        }
    }
    Err(V2Error::config(format!(
        "invalid WireGuard `{field_name}`: expected 32 raw bytes (or 64-hex / 44-base64), got {} bytes",
        raw.len()
    )))
}

struct PendingInitiation {
    local_index: u32,
    ephemeral_priv: StaticSecret,
    chaining_key: [u8; 32],
    hash: [u8; 32],
    last_mac1: [u8; 16],
    sent_at: Instant,
}

struct ActiveTransportSession {
    local_index: u32,
    peer_index: u32,
    send_key: [u8; 32],
    recv_key: [u8; 32],
    tx_counter: u64,
    replay_window: SlidingReplayWindow1024,
    established_at: Instant,
}

#[derive(Debug, PartialEq, Eq)]
pub enum DecapsulatedWgPacket {
    /// Responder generated a 92-byte Type 2 Handshake Response to send back to peer.
    HandshakeResponseToSend(Vec<u8>),
    /// Initiator completed handshake upon verifying Type 2 Response; ready to flush queued L3 packets!
    HandshakeCompleted,
    /// Cookie Reply (Type 3) processed and cached for subsequent Type 1 `mac2`.
    CookieUpdated,
    /// Decrypted empty Type 4 keepalive packet.
    Keepalive,
    /// Decrypted, authenticated, non-replayed, unpadded inner IPv4/IPv6 packet.
    IpPacket(Vec<u8>),
}

/// Complete pure-Rust WireGuard peer state machine supporting Initiator & Responder handshakes,
/// Cookie Reply (`Type 3`), Transport encapsulation/decapsulation (`Type 4`), keepalives, and rekeying.
pub struct WgPeerTunnel {
    local_static_priv: StaticSecret,
    local_static_pub: PublicKey,
    peer_static_pub: PublicKey,
    preshared_key: [u8; 32],
    local_mac1_key: [u8; 32],
    peer_mac1_key: [u8; 32],
    peer_cookie_key: [u8; 32],

    next_index: u32,
    tai64n: MonotonicTai64n,
    last_peer_tai64n: Option<[u8; 12]>,
    cached_cookie: Option<([u8; 16], Instant)>,
    pending_init: Option<PendingInitiation>,
    /// Responder-side newly derived keypair awaiting the initiator's first Type 4 transport packet
    /// before promoting to `current_session` (WireGuard spec §5.4).
    next_session: Option<ActiveTransportSession>,
    current_session: Option<ActiveTransportSession>,
    previous_session: Option<ActiveTransportSession>,

    last_sent: Option<Instant>,
    last_received: Option<Instant>,
    unanswered_data_sent_at: Option<Instant>,
}

impl WgPeerTunnel {
    pub fn new(
        local_private_key: [u8; 32],
        peer_public_key: [u8; 32],
        preshared_key: Option<[u8; 32]>,
    ) -> Self {
        let local_static_priv = StaticSecret::from(local_private_key);
        let local_static_pub = PublicKey::from(&local_static_priv);
        let peer_static_pub = PublicKey::from(peer_public_key);
        let local_mac1_key = wg_hash(WG_LABEL_MAC1, local_static_pub.as_bytes());
        let peer_mac1_key = wg_hash(WG_LABEL_MAC1, peer_static_pub.as_bytes());
        let peer_cookie_key = wg_hash(WG_LABEL_COOKIE, peer_static_pub.as_bytes());
        let start_idx = (rand::thread_rng().next_u32() & 0x7fff_ffff).max(1);

        Self {
            local_static_priv,
            local_static_pub,
            peer_static_pub,
            preshared_key: preshared_key.unwrap_or([0u8; 32]),
            local_mac1_key,
            peer_mac1_key,
            peer_cookie_key,
            next_index: start_idx,
            tai64n: MonotonicTai64n::new(),
            last_peer_tai64n: None,
            cached_cookie: None,
            pending_init: None,
            next_session: None,
            current_session: None,
            previous_session: None,
            last_sent: None,
            last_received: None,
            unanswered_data_sent_at: None,
        }
    }

    fn alloc_index(&mut self) -> u32 {
        let idx = self.next_index;
        self.next_index = self.next_index.wrapping_add(1).max(1);
        idx
    }

    pub fn has_valid_session(&self, now: Instant) -> bool {
        self.current_session.as_ref().is_some_and(|s| {
            now.saturating_duration_since(s.established_at) < WG_REJECT_AFTER_TIME
        })
    }

    pub fn needs_rekey(&self, now: Instant) -> bool {
        match &self.current_session {
            None => true,
            Some(s) => {
                now.saturating_duration_since(s.established_at) >= WG_REKEY_AFTER_TIME
                    && self
                        .pending_init
                        .as_ref()
                        .map_or(true, |p| now.saturating_duration_since(p.sent_at) >= WG_REKEY_TIMEOUT)
            }
        }
    }

    /// Build a 148-byte Type 1 Handshake Initiation packet (`Noise_IKpsk2`).
    pub fn format_handshake_initiation(&mut self) -> V2Result<Vec<u8>> {
        let now = Instant::now();
        let init_ck = wg_hash(WG_CONSTRUCTION, &[]);
        let init_h = wg_hash(&init_ck, WG_IDENTIFIER);
        let mut h = wg_hash(&init_h, self.peer_static_pub.as_bytes());

        let mut eph_bytes = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut eph_bytes);
        let eph_priv = StaticSecret::from(eph_bytes);
        let eph_pub = PublicKey::from(&eph_priv);

        let ck = wg_kdf1(&init_ck, eph_pub.as_bytes());
        h = wg_hash(&h, eph_pub.as_bytes());

        let dh_es = wg_dh(&eph_priv, &self.peer_static_pub)?;
        let (ck, k1) = wg_kdf2(&ck, &dh_es);
        let enc_static = wg_aead_seal(&k1, 0, self.local_static_pub.as_bytes(), &h);
        h = wg_hash(&h, &enc_static);

        let dh_ss = wg_dh(&self.local_static_priv, &self.peer_static_pub)?;
        let (ck, k2) = wg_kdf2(&ck, &dh_ss);
        let ts = self.tai64n.next();
        let enc_timestamp = wg_aead_seal(&k2, 0, &ts, &h);
        h = wg_hash(&h, &enc_timestamp);

        let local_index = self.alloc_index();
        let mut msg = Vec::with_capacity(WG_INITIATION_LEN);
        msg.extend_from_slice(&WG_MSG_INITIATION.to_le_bytes());
        msg.extend_from_slice(&local_index.to_le_bytes());
        msg.extend_from_slice(eph_pub.as_bytes());
        msg.extend_from_slice(&enc_static);
        msg.extend_from_slice(&enc_timestamp);
        debug_assert_eq!(msg.len(), 116);

        let mac1 = wg_mac16(&self.peer_mac1_key, &msg[..116]);
        msg.extend_from_slice(&mac1);

        let mac2 = match self.cached_cookie {
            Some((cookie, at)) if now.saturating_duration_since(at) < Duration::from_secs(120) => {
                wg_mac16(&cookie, &msg[..132])
            }
            _ => [0u8; 16],
        };
        msg.extend_from_slice(&mac2);
        debug_assert_eq!(msg.len(), WG_INITIATION_LEN);

        self.pending_init = Some(PendingInitiation {
            local_index,
            ephemeral_priv: eph_priv,
            chaining_key: ck,
            hash: h,
            last_mac1: mac1,
            sent_at: now,
        });
        self.last_sent = Some(now);
        Ok(msg)
    }

    fn consume_initiation_and_build_response(&mut self, msg: &[u8]) -> V2Result<Vec<u8>> {
        if msg.len() != WG_INITIATION_LEN {
            return Err(V2Error::protocol("invalid WireGuard Type 1 packet length"));
        }
        let expected_mac1 = wg_mac16(&self.local_mac1_key, &msg[..116]);
        if !bool::from(expected_mac1.ct_eq(&msg[116..132])) {
            return Err(V2Error::crypto("WireGuard Type 1 mac1 mismatch"));
        }

        let peer_index = u32::from_le_bytes([msg[4], msg[5], msg[6], msg[7]]);
        let eph_r_bytes: [u8; 32] = msg[8..40].try_into().unwrap();
        let peer_eph_pub = PublicKey::from(eph_r_bytes);
        let enc_static = &msg[40..88];
        let enc_timestamp = &msg[88..116];

        let init_ck = wg_hash(WG_CONSTRUCTION, &[]);
        let init_h = wg_hash(&init_ck, WG_IDENTIFIER);
        let mut h = wg_hash(&init_h, self.local_static_pub.as_bytes());

        let ck = wg_kdf1(&init_ck, peer_eph_pub.as_bytes());
        h = wg_hash(&h, peer_eph_pub.as_bytes());

        let dh_es = wg_dh(&self.local_static_priv, &peer_eph_pub)?;
        let (ck, k1) = wg_kdf2(&ck, &dh_es);
        let dec_static = wg_aead_open(&k1, 0, enc_static, &h)?;
        if !bool::from(dec_static.as_slice().ct_eq(self.peer_static_pub.as_bytes())) {
            return Err(V2Error::crypto("WireGuard initiator static public key mismatch"));
        }
        h = wg_hash(&h, enc_static);

        let dh_ss = wg_dh(&self.local_static_priv, &self.peer_static_pub)?;
        let (ck, k2) = wg_kdf2(&ck, &dh_ss);
        let dec_ts = wg_aead_open(&k2, 0, enc_timestamp, &h)?;
        let ts_arr: [u8; 12] = dec_ts
            .as_slice()
            .try_into()
            .map_err(|_| V2Error::protocol("invalid TAI64N length"))?;
        if let Some(prev_ts) = self.last_peer_tai64n {
            if ts_arr <= prev_ts {
                return Err(V2Error::crypto("WireGuard replayed TAI64N timestamp rejected"));
            }
        }
        self.last_peer_tai64n = Some(ts_arr);
        h = wg_hash(&h, enc_timestamp);

        // Build Type 2 Response (92 bytes)
        let mut resp_eph_bytes = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut resp_eph_bytes);
        let resp_eph_priv = StaticSecret::from(resp_eph_bytes);
        let resp_eph_pub = PublicKey::from(&resp_eph_priv);

        let ck = wg_kdf1(&ck, resp_eph_pub.as_bytes());
        h = wg_hash(&h, resp_eph_pub.as_bytes());

        let dh_ee = wg_dh(&resp_eph_priv, &peer_eph_pub)?;
        let ck = wg_kdf1(&ck, &dh_ee);

        let dh_se = wg_dh(&resp_eph_priv, &self.peer_static_pub)?;
        let ck = wg_kdf1(&ck, &dh_se);

        let (ck, tau, k3) = wg_kdf3(&ck, &self.preshared_key);
        h = wg_hash(&h, &tau);

        let enc_nothing = wg_aead_seal(&k3, 0, &[], &h);
        let _final_h = wg_hash(&h, &enc_nothing);

        let (t_i_send, t_i_recv) = wg_kdf2(&ck, &[]);
        let local_index = self.alloc_index();

        let mut resp = Vec::with_capacity(WG_RESPONSE_LEN);
        resp.extend_from_slice(&WG_MSG_RESPONSE.to_le_bytes());
        resp.extend_from_slice(&local_index.to_le_bytes());
        resp.extend_from_slice(&peer_index.to_le_bytes());
        resp.extend_from_slice(resp_eph_pub.as_bytes());
        resp.extend_from_slice(&enc_nothing);
        debug_assert_eq!(resp.len(), 60);

        let mac1 = wg_mac16(&self.peer_mac1_key, &resp[..60]);
        resp.extend_from_slice(&mac1);
        resp.extend_from_slice(&[0u8; 16]);
        debug_assert_eq!(resp.len(), WG_RESPONSE_LEN);

        let now = Instant::now();
        // WireGuard spec §5.4 (`REV-P1-10`): responder stages newly derived keys in `next_session`
        // until the initiator proves receipt by sending a valid Type 4 packet!
        self.next_session = Some(ActiveTransportSession {
            local_index,
            peer_index,
            send_key: t_i_recv,
            recv_key: t_i_send,
            tx_counter: 0,
            replay_window: SlidingReplayWindow1024::new(),
            established_at: now,
        });
        self.last_received = Some(now);
        self.last_sent = Some(now);
        Ok(resp)
    }

    fn consume_response(&mut self, msg: &[u8]) -> V2Result<()> {
        if msg.len() != WG_RESPONSE_LEN {
            return Err(V2Error::protocol("invalid WireGuard Type 2 packet length"));
        }
        let expected_mac1 = wg_mac16(&self.local_mac1_key, &msg[..60]);
        if !bool::from(expected_mac1.ct_eq(&msg[60..76])) {
            return Err(V2Error::crypto("WireGuard Type 2 mac1 mismatch"));
        }

        let peer_index = u32::from_le_bytes([msg[4], msg[5], msg[6], msg[7]]);
        let receiver_index = u32::from_le_bytes([msg[8], msg[9], msg[10], msg[11]]);

        let pending = self
            .pending_init
            .as_ref()
            .filter(|p| p.local_index == receiver_index)
            .ok_or_else(|| V2Error::crypto("WireGuard Type 2 receiver_index does not match pending initiation"))?;

        let peer_eph_bytes: [u8; 32] = msg[12..44].try_into().unwrap();
        let peer_eph_pub = PublicKey::from(peer_eph_bytes);
        let enc_nothing = &msg[44..60];

        let ck = wg_kdf1(&pending.chaining_key, peer_eph_pub.as_bytes());
        let mut h = wg_hash(&pending.hash, peer_eph_pub.as_bytes());

        let dh_ee = wg_dh(&pending.ephemeral_priv, &peer_eph_pub)?;
        let ck = wg_kdf1(&ck, &dh_ee);

        let dh_se = wg_dh(&self.local_static_priv, &peer_eph_pub)?;
        let ck = wg_kdf1(&ck, &dh_se);

        let (ck, tau, k3) = wg_kdf3(&ck, &self.preshared_key);
        h = wg_hash(&h, &tau);

        let nothing = wg_aead_open(&k3, 0, enc_nothing, &h)?;
        if !nothing.is_empty() {
            return Err(V2Error::protocol("WireGuard Type 2 decrypted payload must be empty"));
        }

        let (send_key, recv_key) = wg_kdf2(&ck, &[]);
        let local_index = pending.local_index;
        self.pending_init = None;

        let now = Instant::now();
        self.previous_session = self.current_session.take();
        self.current_session = Some(ActiveTransportSession {
            local_index,
            peer_index,
            send_key,
            recv_key,
            tx_counter: 0,
            replay_window: SlidingReplayWindow1024::new(),
            established_at: now,
        });
        self.last_received = Some(now);
        self.unanswered_data_sent_at = None;
        Ok(())
    }

    fn consume_cookie_reply(&mut self, msg: &[u8]) -> V2Result<()> {
        if msg.len() != WG_COOKIE_REPLY_LEN {
            return Err(V2Error::protocol("invalid WireGuard Type 3 cookie reply length"));
        }
        let receiver_index = u32::from_le_bytes([msg[4], msg[5], msg[6], msg[7]]);
        let last_mac1 = if let Some(p) = self.pending_init.as_ref().filter(|p| p.local_index == receiver_index) {
            p.last_mac1
        } else {
            return Err(V2Error::crypto("cookie reply receiver_index mismatch"));
        };
        let nonce_24: [u8; 24] = msg[8..32].try_into().unwrap();
        let enc_cookie = &msg[32..64];
        let xcipher = XChaCha20Poly1305::new((&self.peer_cookie_key).into());
        let plain = xcipher
            .decrypt(
                (&nonce_24).into(),
                Payload {
                    msg: enc_cookie,
                    aad: &last_mac1,
                },
            )
            .map_err(|_| V2Error::crypto("WireGuard XChaCha20-Poly1305 cookie decrypt failed"))?;
        let cookie: [u8; 16] = plain
            .as_slice()
            .try_into()
            .map_err(|_| V2Error::protocol("invalid decrypted cookie length"))?;
        self.cached_cookie = Some((cookie, Instant::now()));
        Ok(())
    }

    /// Encapsulate an inner IPv4/IPv6 packet (or `&[]` for keepalive) into a Type 4 Transport Data packet.
    pub fn encapsulate_transport(&mut self, ip_packet: &[u8]) -> V2Result<Vec<u8>> {
        let now = Instant::now();
        let sess = self
            .current_session
            .as_mut()
            .ok_or_else(|| V2Error::protocol("WireGuard transport session not established"))?;
        if now.saturating_duration_since(sess.established_at) >= WG_REJECT_AFTER_TIME {
            return Err(V2Error::protocol("WireGuard transport session expired"));
        }

        let padded_len = if ip_packet.is_empty() {
            0
        } else {
            (ip_packet.len() + 15) & !15
        };
        let mut padded = Vec::with_capacity(padded_len);
        padded.extend_from_slice(ip_packet);
        padded.resize(padded_len, 0);

        let counter = sess.tx_counter;
        sess.tx_counter = sess.tx_counter.saturating_add(1);
        let ct = wg_aead_seal(&sess.send_key, counter, &padded, &[]);

        let mut out = Vec::with_capacity(16 + ct.len());
        out.extend_from_slice(&WG_MSG_TRANSPORT.to_le_bytes());
        out.extend_from_slice(&sess.peer_index.to_le_bytes());
        out.extend_from_slice(&counter.to_le_bytes());
        out.extend_from_slice(&ct);

        self.last_sent = Some(now);
        if !ip_packet.is_empty() && self.unanswered_data_sent_at.is_none() {
            self.unanswered_data_sent_at = Some(now);
        }
        Ok(out)
    }

    /// Process any incoming WireGuard UDP packet (`Type 1`, `Type 2`, `Type 3`, or `Type 4`).
    pub fn decapsulate(&mut self, packet: &[u8]) -> V2Result<DecapsulatedWgPacket> {
        if packet.len() < 4 {
            return Err(V2Error::protocol("truncated WireGuard message type"));
        }
        let msg_type = u32::from_le_bytes([packet[0], packet[1], packet[2], packet[3]]);
        match msg_type {
            WG_MSG_INITIATION => {
                let resp = self.consume_initiation_and_build_response(packet)?;
                Ok(DecapsulatedWgPacket::HandshakeResponseToSend(resp))
            }
            WG_MSG_RESPONSE => {
                self.consume_response(packet)?;
                Ok(DecapsulatedWgPacket::HandshakeCompleted)
            }
            WG_MSG_COOKIE_REPLY => {
                self.consume_cookie_reply(packet)?;
                Ok(DecapsulatedWgPacket::CookieUpdated)
            }
            WG_MSG_TRANSPORT => {
                if packet.len() < WG_TRANSPORT_MIN_LEN {
                    return Err(V2Error::protocol("truncated WireGuard Type 4 packet"));
                }
                let receiver_index =
                    u32::from_le_bytes([packet[4], packet[5], packet[6], packet[7]]);
                let counter = u64::from_le_bytes(packet[8..16].try_into().unwrap());
                let ct = &packet[16..];

                let now = Instant::now();
                enum MatchedSlot {
                    Current,
                    Previous,
                    Next,
                }
                let slot = if self
                    .current_session
                    .as_ref()
                    .is_some_and(|s| s.local_index == receiver_index)
                {
                    MatchedSlot::Current
                } else if self
                    .previous_session
                    .as_ref()
                    .is_some_and(|s| s.local_index == receiver_index)
                {
                    MatchedSlot::Previous
                } else if self
                    .next_session
                    .as_ref()
                    .is_some_and(|s| s.local_index == receiver_index)
                {
                    MatchedSlot::Next
                } else {
                    return Err(V2Error::crypto("unknown WireGuard Type 4 receiver_index"));
                };

                let target_sess = match slot {
                    MatchedSlot::Current => self.current_session.as_mut().unwrap(),
                    MatchedSlot::Previous => self.previous_session.as_mut().unwrap(),
                    MatchedSlot::Next => self.next_session.as_mut().unwrap(),
                };

                if now.saturating_duration_since(target_sess.established_at) >= WG_REJECT_AFTER_TIME
                {
                    return Err(V2Error::crypto("expired WireGuard transport key rejected"));
                }

                let mut plain = wg_aead_open(&target_sess.recv_key, counter, ct, &[])?;
                // Verify anti-replay window strictly AFTER ChaCha20-Poly1305 tag verification!
                if !target_sess.replay_window.check(counter) {
                    return Err(V2Error::crypto("WireGuard replayed Type 4 counter rejected"));
                }

                // Promote responder's staged `next_session` -> `current_session` once verified!
                if matches!(slot, MatchedSlot::Next) {
                    if let Some(promoted) = self.next_session.take() {
                        self.previous_session = self.current_session.take();
                        self.current_session = Some(promoted);
                    }
                }

                self.last_received = Some(now);
                self.unanswered_data_sent_at = None;

                if plain.is_empty() {
                    return Ok(DecapsulatedWgPacket::Keepalive);
                }

                // Strip 16-byte WireGuard block padding using IPv4 / IPv6 total length field.
                let ip_ver = plain[0] >> 4;
                let exact_len = match ip_ver {
                    4 => {
                        if plain.len() < 20 {
                            return Err(V2Error::protocol("truncated inner IPv4 header"));
                        }
                        u16::from_be_bytes([plain[2], plain[3]]) as usize
                    }
                    6 => {
                        if plain.len() < 40 {
                            return Err(V2Error::protocol("truncated inner IPv6 header"));
                        }
                        40 + (u16::from_be_bytes([plain[4], plain[5]]) as usize)
                    }
                    _ => return Err(V2Error::protocol("invalid inner IP version nibble")),
                };
                if exact_len > plain.len() || (ip_ver == 4 && exact_len < 20) {
                    return Err(V2Error::protocol("inner IP total_len exceeds decrypted frame"));
                }
                plain.truncate(exact_len);
                Ok(DecapsulatedWgPacket::IpPacket(plain))
            }
            other => Err(V2Error::protocol(format!(
                "unknown WireGuard packet type: {other}"
            ))),
        }
    }

    /// Periodic timer maintenance: emits a keepalive or rekey initiation packet when required.
    pub fn poll_timers(
        &mut self,
        now: Instant,
        persistent_keepalive: Option<Duration>,
        has_queued_packets: bool,
    ) -> V2Result<Option<Vec<u8>>> {
        // 1. Retransmit unanswered Handshake Initiation every WG_REKEY_TIMEOUT (5s)
        if let Some(pending) = &self.pending_init {
            if now.saturating_duration_since(pending.sent_at) >= WG_REKEY_TIMEOUT {
                return self.format_handshake_initiation().map(Some);
            }
        } else if has_queued_packets && !self.has_valid_session(now) {
            return self.format_handshake_initiation().map(Some);
        }

        // 2. Rekey if unanswered data was sent > 15s ago (`KEEPALIVE_TIMEOUT + REKEY_TIMEOUT`)
        if let Some(unanswered_at) = self.unanswered_data_sent_at {
            if now.saturating_duration_since(unanswered_at)
                >= WG_KEEPALIVE_TIMEOUT + WG_REKEY_TIMEOUT
                && self.pending_init.is_none()
            {
                self.unanswered_data_sent_at = None;
                return self.format_handshake_initiation().map(Some);
            }
        }

        // 3. Persistent keepalive or passive keepalive after receiving data without sending for 10s
        if self.has_valid_session(now) {
            if let Some(pka) = persistent_keepalive {
                let due = self
                    .last_sent
                    .map_or(true, |s| now.saturating_duration_since(s) >= pka);
                if due {
                    return self.encapsulate_transport(&[]).map(Some);
                }
            }
            if let Some(rx_at) = self.last_received {
                let sent_after_rx = self.last_sent.is_some_and(|tx_at| tx_at >= rx_at);
                if !sent_after_rx && now.saturating_duration_since(rx_at) >= WG_KEEPALIVE_TIMEOUT {
                    return self.encapsulate_transport(&[]).map(Some);
                }
            }
        }

        Ok(None)
    }
}

// ============================================================================
// 2. AllowedIPs CIDR Longest-Prefix Matcher
// ============================================================================

#[derive(Debug, Clone, Copy)]
struct AllowedCidr {
    addr: IpAddr,
    prefix: u8,
}

impl AllowedCidr {
    fn parse(s: &str) -> V2Result<Self> {
        let (ip_str, pref_str) = s
            .trim()
            .split_once('/')
            .ok_or_else(|| V2Error::config(format!("invalid AllowedIPs CIDR `{s}`")))?;
        let addr: IpAddr = ip_str
            .parse()
            .map_err(|_| V2Error::config(format!("invalid IP in AllowedIPs `{s}`")))?;
        let max_p = if addr.is_ipv4() { 32 } else { 128 };
        let prefix: u8 = pref_str
            .parse()
            .ok()
            .filter(|&p| p <= max_p)
            .ok_or_else(|| V2Error::config(format!("invalid prefix in AllowedIPs `{s}`")))?;
        Ok(Self { addr, prefix })
    }

    fn matches(&self, target: IpAddr) -> bool {
        match (self.addr, target) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                if self.prefix == 0 {
                    return true;
                }
                let mask = u32::MAX << (32 - self.prefix);
                (u32::from(net) & mask) == (u32::from(ip) & mask)
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                if self.prefix == 0 {
                    return true;
                }
                let mask = u128::MAX << (128 - self.prefix);
                (u128::from(net) & mask) == (u128::from(ip) & mask)
            }
            _ => false,
        }
    }
}

fn extract_dst_ip_from_l3(pkt: &[u8]) -> Option<IpAddr> {
    if pkt.is_empty() {
        return None;
    }
    match pkt[0] >> 4 {
        4 if pkt.len() >= 20 => Some(IpAddr::V4(Ipv4Addr::new(
            pkt[16], pkt[17], pkt[18], pkt[19],
        ))),
        6 if pkt.len() >= 40 => {
            let mut oct = [0u8; 16];
            oct.copy_from_slice(&pkt[24..40]);
            Some(IpAddr::V6(Ipv6Addr::from(oct)))
        }
        _ => None,
    }
}

fn extract_src_ip_from_l3(pkt: &[u8]) -> Option<IpAddr> {
    if pkt.is_empty() {
        return None;
    }
    match pkt[0] >> 4 {
        4 if pkt.len() >= 20 => Some(IpAddr::V4(Ipv4Addr::new(
            pkt[12], pkt[13], pkt[14], pkt[15],
        ))),
        6 if pkt.len() >= 40 => {
            let mut oct = [0u8; 16];
            oct.copy_from_slice(&pkt[8..24]);
            Some(IpAddr::V6(Ipv6Addr::from(oct)))
        }
        _ => None,
    }
}

// ============================================================================
// 3. 60s Sent-Without-Receive Self-Healing Underlay (`wgReconnectingConnAdaptor.go`)
// ============================================================================

#[async_trait]
pub trait UnderlayPacketFactory: Send + Sync + 'static {
    async fn create(&self) -> V2Result<BoxedPacketConn>;
}

struct SystemUdpPacketConn(tokio::net::UdpSocket);

#[async_trait]
impl PacketConn for SystemUdpPacketConn {
    async fn send_to(&self, payload: &[u8], dest: &Destination) -> V2Result<usize> {
        if let Some(sa) = dest.to_socket_addr() {
            Ok(self.0.send_to(payload, sa).await?)
        } else {
            let host_port = format!("{}:{}", dest.address, dest.port);
            Ok(self.0.send_to(payload, host_port).await?)
        }
    }

    async fn recv_from(&self, buf: &mut [u8]) -> V2Result<(usize, Destination)> {
        let (n, sa) = self.0.recv_from(buf).await?;
        Ok((n, Destination::from_socket_addr(Network::Udp, sa)))
    }

    fn local_addr(&self) -> Option<SocketAddr> {
        self.0.local_addr().ok()
    }
}

struct SystemUdpFactory {
    prefer_v6: bool,
}

#[async_trait]
impl UnderlayPacketFactory for SystemUdpFactory {
    async fn create(&self) -> V2Result<BoxedPacketConn> {
        let bind_addr = if self.prefer_v6 {
            "[::]:0"
        } else {
            "0.0.0.0:0"
        };
        let sock = tokio::net::UdpSocket::bind(bind_addr).await?;
        Ok(Box::new(SystemUdpPacketConn(sock)))
    }
}

/// Adapts a stream-based `Dialer::dial` connection into a `PacketConn` supporting
/// `PacketAddrType::{None, Packet, Stream}` when `dialer.dial_udp` is unsupported.
struct StreamBackedPacketConn {
    default_dest: Destination,
    encoding: PacketAddrType,
    reader: AsyncMutex<(Box<dyn tokio::io::AsyncRead + Send + Sync + Unpin>, Vec<u8>)>,
    writer: AsyncMutex<Box<dyn tokio::io::AsyncWrite + Send + Sync + Unpin>>,
}

#[async_trait]
impl PacketConn for StreamBackedPacketConn {
    async fn send_to(&self, payload: &[u8], dest: &Destination) -> V2Result<usize> {
        let mut wg = self.writer.lock().await;
        match self.encoding {
            PacketAddrType::None => {
                wg.write_all(payload).await?;
                wg.flush().await?;
            }
            PacketAddrType::Packet => {
                let sa = dest
                    .to_socket_addr()
                    .ok_or_else(|| V2Error::protocol("PacketAddr requires concrete IP endpoint"))?;
                let frame = encode_packet_addr_packet(sa, payload);
                wg.write_all(&frame).await?;
                wg.flush().await?;
            }
            PacketAddrType::Stream => {
                let sa = dest
                    .to_socket_addr()
                    .ok_or_else(|| V2Error::protocol("PacketAddr requires concrete IP endpoint"))?;
                let frame = encode_stream_packet_addr(sa, payload)?;
                wg.write_all(&frame).await?;
                wg.flush().await?;
            }
        }
        Ok(payload.len())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> V2Result<(usize, Destination)> {
        let mut rg = self.reader.lock().await;
        let (ref mut r, ref mut sbuf) = *rg;
        match self.encoding {
            PacketAddrType::None => {
                let n = r.read(buf).await?;
                if n == 0 {
                    return Err(V2Error::Io(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "underlay closed",
                    )));
                }
                Ok((n, self.default_dest.clone()))
            }
            PacketAddrType::Packet => {
                let mut tmp = vec![0u8; 65_535];
                let n = r.read(&mut tmp).await?;
                if n == 0 {
                    return Err(V2Error::Io(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "underlay closed",
                    )));
                }
                let (sa, data) = decode_packet_addr_packet(&tmp[..n])?;
                let copy_len = data.len().min(buf.len());
                buf[..copy_len].copy_from_slice(&data[..copy_len]);
                Ok((copy_len, Destination::from_socket_addr(Network::Udp, sa)))
            }
            PacketAddrType::Stream => loop {
                if sbuf.len() >= 2 {
                    let flen = u16::from_be_bytes([sbuf[0], sbuf[1]]) as usize;
                    if sbuf.len() >= 2 + flen {
                        let seg: Vec<u8> = sbuf.drain(..2 + flen).collect();
                        let (sa, data) = decode_packet_addr_packet(&seg[2..])?;
                        let copy_len = data.len().min(buf.len());
                        buf[..copy_len].copy_from_slice(&data[..copy_len]);
                        return Ok((copy_len, Destination::from_socket_addr(Network::Udp, sa)));
                    }
                }
                let mut chunk = [0u8; 8192];
                let n = r.read(&mut chunk).await?;
                if n == 0 {
                    return Err(V2Error::Io(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "stream PacketAddr underlay EOF",
                    )));
                }
                sbuf.extend_from_slice(&chunk[..n]);
            },
        }
    }
}

/// Self-healing underlay manager replicating Go `wgReconnectingConnAdaptor.go`:
/// - Replaces the underlying `PacketConn` on any visible send/recv error.
/// - Replaces the underlying `PacketConn` prior to `send_to` if `no_receive_timeout` (`Some(60s)` by
///   default, `None` when `outbound_no_receive_timeout_sec == Some(0)`) has elapsed since the last
///   received packet while packets have been transmitted on the current generation.
/// - Uses a level-triggered `watch::Sender<u64>` generation channel so `recv_from` can NEVER miss
///   a socket replacement wakeup (`REV-P0-27`).
pub struct ReconnectingWgUnderlay {
    factory: Arc<dyn UnderlayPacketFactory>,
    no_receive_timeout: Option<Duration>,
    state: AsyncMutex<UnderlayGenerationState>,
    generation_counter: AtomicU64,
    gen_tx: watch::Sender<u64>,
}

struct UnderlayGenerationState {
    conn: Option<Arc<BoxedPacketConn>>,
    generation: u64,
    last_recv: Instant,
    sent_since_recv: bool,
}

impl ReconnectingWgUnderlay {
    pub fn new(
        factory: Arc<dyn UnderlayPacketFactory>,
        no_receive_timeout: Option<Duration>,
    ) -> Self {
        let (gen_tx, _) = watch::channel(0u64);
        Self {
            factory,
            no_receive_timeout,
            state: AsyncMutex::new(UnderlayGenerationState {
                conn: None,
                generation: 0,
                last_recv: Instant::now(),
                sent_since_recv: false,
            }),
            generation_counter: AtomicU64::new(0),
            gen_tx,
        }
    }

    pub fn generation(&self) -> u64 {
        self.generation_counter.load(Ordering::Acquire)
    }

    async fn get_or_replace_for_send(&self) -> V2Result<(Arc<BoxedPacketConn>, u64)> {
        let mut g = self.state.lock().await;
        let now = Instant::now();
        let expired = g.conn.is_some()
            && g.sent_since_recv
            && self
                .no_receive_timeout
                .is_some_and(|to| now.saturating_duration_since(g.last_recv) >= to);

        if g.conn.is_none() || expired {
            if let Some(old) = g.conn.take() {
                let _ = old.close().await;
            }
            let fresh = Arc::new(self.factory.create().await?);
            g.generation += 1;
            g.last_recv = Instant::now();
            g.sent_since_recv = false;
            g.conn = Some(Arc::clone(&fresh));
            self.generation_counter
                .store(g.generation, Ordering::Release);
            let _ = self.gen_tx.send(g.generation);
            return Ok((fresh, g.generation));
        }
        Ok((Arc::clone(g.conn.as_ref().unwrap()), g.generation))
    }

    async fn invalidate_generation(&self, failed_gen: u64) {
        let mut g = self.state.lock().await;
        if g.generation == failed_gen {
            if let Some(old) = g.conn.take() {
                let _ = old.close().await;
            }
            let _ = self.gen_tx.send(g.generation.wrapping_add(1));
        }
    }

    pub async fn send_to(&self, payload: &[u8], dest: &Destination) -> V2Result<()> {
        let (conn, gen_id) = self.get_or_replace_for_send().await?;
        match conn.send_to(payload, dest).await {
            Ok(_) => {
                let mut g = self.state.lock().await;
                if g.generation == gen_id {
                    g.sent_since_recv = true;
                }
                Ok(())
            }
            Err(e) => {
                self.invalidate_generation(gen_id).await;
                Err(e)
            }
        }
    }

    pub async fn recv_from(&self, buf: &mut [u8]) -> V2Result<(usize, Destination)> {
        let mut gen_rx = self.gen_tx.subscribe();
        loop {
            let (conn, gen_id) = {
                let mut g = self.state.lock().await;
                let pair = if let Some(c) = &g.conn {
                    (Arc::clone(c), g.generation)
                } else {
                    let fresh = Arc::new(self.factory.create().await?);
                    g.generation += 1;
                    g.last_recv = Instant::now();
                    g.sent_since_recv = false;
                    g.conn = Some(Arc::clone(&fresh));
                    self.generation_counter
                        .store(g.generation, Ordering::Release);
                    let _ = self.gen_tx.send(g.generation);
                    (fresh, g.generation)
                };
                // Snapshot current generation while holding `state` lock so a concurrent
                // `get_or_replace_for_send` CANNOT race ahead of `gen_rx.changed()`!
                let _ = *gen_rx.borrow_and_update();
                pair
            };

            tokio::select! {
                _ = gen_rx.changed() => {
                    // Level-triggered generation change detected; loop onto new socket!
                    continue;
                }
                res = conn.recv_from(buf) => match res {
                    Ok((n, src)) => {
                        let mut g = self.state.lock().await;
                        if g.generation == gen_id {
                            g.last_recv = Instant::now();
                            g.sent_since_recv = false;
                        }
                        return Ok((n, src));
                    }
                    Err(_) => {
                        self.invalidate_generation(gen_id).await;
                        tokio::time::sleep(Duration::from_millis(25)).await;
                    }
                }
            }
        }
    }

    pub async fn close(&self) {
        let mut g = self.state.lock().await;
        if let Some(c) = g.conn.take() {
            let _ = c.close().await;
        }
    }
}

// ============================================================================
// 4. Userspace `smoltcp` `Medium::Ip` Virtual Device & Async Multiplexed Reactor
// ============================================================================

struct WgVirtualIpDevice {
    mtu: usize,
    rx_queue: VecDeque<Vec<u8>>,
    tx_queue: VecDeque<Vec<u8>>,
}

impl WgVirtualIpDevice {
    fn new(mtu: usize) -> Self {
        Self {
            mtu: mtu.clamp(576, 65_535),
            rx_queue: VecDeque::new(),
            tx_queue: VecDeque::new(),
        }
    }
}

struct VecRxToken(Vec<u8>);

impl RxToken for VecRxToken {
    fn consume<R, F>(mut self, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        f(&mut self.0)
    }
}

struct VecTxToken<'a>(&'a mut VecDeque<Vec<u8>>);

impl<'a> TxToken for VecTxToken<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let res = f(&mut buf);
        self.0.push_back(buf);
        res
    }
}

impl Device for WgVirtualIpDevice {
    type RxToken<'a> = VecRxToken where Self: 'a;
    type TxToken<'a> = VecTxToken<'a> where Self: 'a;

    fn receive(&mut self, _timestamp: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx_queue.pop_front()?;
        Some((VecRxToken(pkt), VecTxToken(&mut self.tx_queue)))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(VecTxToken(&mut self.tx_queue))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

#[inline]
fn to_smol_ip(ip: IpAddr) -> IpAddress {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            IpAddress::Ipv4(Ipv4Address::new(o[0], o[1], o[2], o[3]))
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            IpAddress::Ipv6(Ipv6Address::new(
                s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
            ))
        }
    }
}

#[inline]
fn from_smol_ip(ip: IpAddress) -> IpAddr {
    match ip {
        IpAddress::Ipv4(v4) => IpAddr::V4(Ipv4Addr::from(v4.0)),
        IpAddress::Ipv6(v6) => IpAddr::V6(Ipv6Addr::from(v6.0)),
    }
}

#[inline]
fn to_smol_endpoint(sa: SocketAddr) -> IpEndpoint {
    IpEndpoint::new(to_smol_ip(sa.ip()), sa.port())
}

#[inline]
fn from_smol_endpoint(ep: IpEndpoint) -> SocketAddr {
    SocketAddr::new(from_smol_ip(ep.addr), ep.port)
}

enum TcpWriteOp {
    Data(Vec<u8>),
    Shutdown,
    Abort,
}

struct VirtualTcpStream {
    tx: mpsc::Sender<TcpWriteOp>,
    rx: mpsc::UnboundedReceiver<Vec<u8>>,
    wakeup: Arc<Notify>,
    rx_buf: Vec<u8>,
    rx_offset: usize,
    pending_write: Option<Pin<Box<dyn std::future::Future<Output = Result<(), mpsc::error::SendError<TcpWriteOp>>> + Send + Sync>>>,
    pending_write_len: usize,
}

impl Drop for VirtualTcpStream {
    fn drop(&mut self) {
        let _ = self.tx.try_send(TcpWriteOp::Abort);
        self.wakeup.notify_one();
    }
}

impl AsyncRead for VirtualTcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if self.rx_offset < self.rx_buf.len() {
                let avail = &self.rx_buf[self.rx_offset..];
                let take = avail.len().min(buf.remaining());
                buf.put_slice(&avail[..take]);
                self.rx_offset += take;
                if self.rx_offset >= self.rx_buf.len() {
                    self.rx_buf.clear();
                    self.rx_offset = 0;
                }
                return Poll::Ready(Ok(()));
            }
            match self.rx.poll_recv(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(Ok(())), // Clean EOF
                Poll::Ready(Some(chunk)) => {
                    if chunk.is_empty() {
                        continue;
                    }
                    self.rx_buf = chunk;
                    self.rx_offset = 0;
                }
            }
        }
    }
}

impl AsyncWrite for VirtualTcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.pending_write.is_none() {
            let sender = self.tx.clone();
            let data = buf.to_vec();
            self.pending_write_len = data.len();
            self.pending_write = Some(Box::pin(async move {
                sender.send(TcpWriteOp::Data(data)).await
            }));
        }
        let res = self.pending_write.as_mut().unwrap().as_mut().poll(cx);
        match res {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(())) => {
                let n = self.pending_write_len;
                self.pending_write = None;
                self.pending_write_len = 0;
                self.wakeup.notify_one();
                Poll::Ready(Ok(n))
            }
            Poll::Ready(Err(_)) => {
                self.pending_write = None;
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "virtual WireGuard TCP socket closed",
                )))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.wakeup.notify_one();
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let _ = self.tx.try_send(TcpWriteOp::Shutdown);
        self.wakeup.notify_one();
        Poll::Ready(Ok(()))
    }
}

struct VirtualUdpHandle {
    tx: mpsc::UnboundedSender<(SocketAddr, Vec<u8>)>,
    rx: mpsc::UnboundedReceiver<(SocketAddr, Vec<u8>)>,
    close_tx: mpsc::UnboundedSender<()>,
    wakeup: Arc<Notify>,
}

impl Drop for VirtualUdpHandle {
    fn drop(&mut self) {
        let _ = self.close_tx.send(());
        self.wakeup.notify_one();
    }
}

enum StackCommand {
    ConnectTcp {
        target: SocketAddr,
        reply: oneshot::Sender<V2Result<VirtualTcpStream>>,
    },
    OpenUdp {
        reply: oneshot::Sender<V2Result<VirtualUdpHandle>>,
    },
}

struct ActiveTcpEntry {
    handle: SocketHandle,
    connect_reply: Option<oneshot::Sender<V2Result<VirtualTcpStream>>>,
    pending_stream: Option<VirtualTcpStream>,
    write_rx: mpsc::Receiver<TcpWriteOp>,
    write_stash: Vec<u8>,
    write_offset: usize,
    half_closed_tx: bool,
    aborted: bool,
    read_tx: Option<mpsc::UnboundedSender<Vec<u8>>>,
}

struct ActiveUdpEntry {
    handle: SocketHandle,
    write_rx: mpsc::UnboundedReceiver<(SocketAddr, Vec<u8>)>,
    read_tx: mpsc::UnboundedSender<(SocketAddr, Vec<u8>)>,
    close_rx: mpsc::UnboundedReceiver<()>,
}

struct RuntimePeerEntry {
    tunnel: WgPeerTunnel,
    endpoint: Destination,
    allowed_ips: Vec<AllowedCidr>,
    persistent_keepalive: Option<Duration>,
    queued_l3: VecDeque<Vec<u8>>,
}

fn parse_endpoint_dest(ep: &str) -> V2Result<Destination> {
    let trimmed = ep.trim();
    if trimmed.is_empty() {
        return Err(V2Error::config("WireGuard peer endpoint must not be empty"));
    }
    if let Ok(sa) = trimmed.parse::<SocketAddr>() {
        return Ok(Destination::from_socket_addr(Network::Udp, sa));
    }
    let (host, port_str) = trimmed
        .rsplit_once(':')
        .ok_or_else(|| V2Error::config(format!("invalid WireGuard peer endpoint `{ep}`")))?;
    let port: u16 = port_str
        .parse()
        .map_err(|_| V2Error::config(format!("invalid port in WireGuard endpoint `{ep}`")))?;
    let clean_host = host.trim_start_matches('[').trim_end_matches(']');
    Ok(Destination::udp(Address::parse(clean_host), port))
}

type RedialRequest = oneshot::Sender<V2Result<BoxedPacketConn>>;

struct WireguardSharedSession {
    cmd_tx: mpsc::UnboundedSender<StackCommand>,
    wakeup: Arc<Notify>,
    cancel: CancellationToken,
    underlay: Arc<ReconnectingWgUnderlay>,
    /// Queue of pending underlay redial requests serviced by active `WireguardOutbound::process`
    /// callers using their live outbound `&dyn Dialer` (eliminating `SystemUdpFactory` leaks!).
    redial_rx: Option<Arc<AsyncMutex<mpsc::Receiver<RedialRequest>>>>,
    first_peer_ep: Destination,
}

#[async_trait]
impl TransientLifecycle for WireguardSharedSession {
    fn as_any(&self) -> &(dyn StdAny + Send + Sync) {
        self
    }

    async fn close_transient(&self) -> V2Result<()> {
        self.cancel.cancel();
        self.wakeup.notify_waiters();
        self.underlay.close().await;
        Ok(())
    }
}

fn build_smoltcp_interface(
    device: &mut WgVirtualIpDevice,
    stack_cfg: Option<&GvisorStackConfig>,
    epoch: Instant,
) -> V2Result<Interface> {
    let mut cfg = SmolIfaceConfig::new(HardwareAddress::Ip);
    cfg.random_seed = rand::thread_rng().next_u64();
    let now_ms = Instant::now().saturating_duration_since(epoch).as_millis() as i64;
    let mut iface = Interface::new(cfg, device, SmolInstant::from_millis(now_ms));
    iface.set_any_ip(true);

    let mut cidrs: Vec<IpCidr> = Vec::new();
    let mut has_v4 = false;
    let mut has_v6 = false;
    if let Some(sc) = stack_cfg {
        for c in &sc.ips {
            match c.ip.len() {
                4 => {
                    let prefix = (c.prefix as u8).min(32);
                    cidrs.push(IpCidr::new(
                        IpAddress::Ipv4(Ipv4Address::new(c.ip[0], c.ip[1], c.ip[2], c.ip[3])),
                        prefix,
                    ));
                    has_v4 = true;
                }
                16 => {
                    let prefix = (c.prefix as u8).min(128);
                    let arr: [u8; 16] = c.ip.as_slice().try_into().unwrap();
                    let v6 = Ipv6Addr::from(arr);
                    cidrs.push(IpCidr::new(to_smol_ip(IpAddr::V6(v6)), prefix));
                    has_v6 = true;
                }
                _ => {}
            }
        }
    }
    if !has_v4 {
        cidrs.push(IpCidr::new(
            IpAddress::Ipv4(Ipv4Address::new(10, 0, 0, 2)),
            32,
        ));
    }
    if !has_v6 {
        cidrs.push(IpCidr::new(
            IpAddress::Ipv6(Ipv6Address::new(0xfd00, 0, 0, 0, 0, 0, 0, 2)),
            128,
        ));
    }
    // `IFACE_MAX_ADDR_COUNT` in default smoltcp is 2..8; keep within capacity.
    iface.update_ip_addrs(|addrs| {
        for cidr in cidrs {
            if addrs.push(cidr).is_err() {
                break;
            }
        }
    });

    let _ = iface
        .routes_mut()
        .add_default_ipv4_route(Ipv4Address::new(10, 0, 0, 1));
    let _ = iface
        .routes_mut()
        .add_default_ipv6_route(Ipv6Address::new(0xfd00, 0, 0, 0, 0, 0, 0, 1));
    Ok(iface)
}

/// WireGuard Cryptokey Routing (`REV-P1-10`): longest-prefix `AllowedIPs` lookup returning `None`
/// when no peer allows `dst_ip` (never silently misrouting to peer 0!).
fn pick_peer_for_ip(peers: &[RuntimePeerEntry], dst_ip: IpAddr) -> Option<usize> {
    let mut best_idx: Option<usize> = None;
    let mut best_prefix: Option<u8> = None;
    for (idx, p) in peers.iter().enumerate() {
        for cidr in &p.allowed_ips {
            if cidr.matches(dst_ip) && best_prefix.map_or(true, |bp| cidr.prefix >= bp) {
                best_prefix = Some(cidr.prefix);
                best_idx = Some(idx);
            }
        }
    }
    best_idx
}

fn peer_allows_source_ip(peer: &RuntimePeerEntry, src_ip: IpAddr) -> bool {
    if peer.allowed_ips.is_empty() {
        return true;
    }
    peer.allowed_ips.iter().any(|c| c.matches(src_ip))
}

fn spawn_wireguard_reactor(
    wg_dev_cfg: &DeviceConfig,
    stack_cfg: Option<&GvisorStackConfig>,
    underlay: Arc<ReconnectingWgUnderlay>,
    cancel: CancellationToken,
    redial_rx: Option<Arc<AsyncMutex<mpsc::Receiver<RedialRequest>>>>,
    first_peer_ep: Destination,
) -> V2Result<Arc<WireguardSharedSession>> {
    let priv_key = parse_wg_key_32(&wg_dev_cfg.private_key, "private_key")?;
    if wg_dev_cfg.peers.is_empty() {
        return Err(V2Error::config("WireGuard DeviceConfig must contain at least 1 peer"));
    }

    let mut peers = Vec::with_capacity(wg_dev_cfg.peers.len());
    for p in &wg_dev_cfg.peers {
        peers.push(build_runtime_peer(priv_key, p)?);
    }

    let mtu = stack_cfg
        .map(|s| s.mtu as usize)
        .filter(|&m| m >= 576)
        .or_else(|| (wg_dev_cfg.mtu >= 576).then_some(wg_dev_cfg.mtu as usize))
        .unwrap_or(WG_DEFAULT_MTU);

    let epoch = Instant::now();
    let mut device = WgVirtualIpDevice::new(mtu);
    let mut iface = build_smoltcp_interface(&mut device, stack_cfg, epoch)?;

    let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<StackCommand>();
    let wakeup = Arc::new(Notify::new());
    let wakeup_loop = Arc::clone(&wakeup);
    let underlay_loop = Arc::clone(&underlay);
    let cancel_loop = cancel.clone();

    tokio::spawn(async move {
        let mut sockets = SocketSet::new(Vec::new());
        let mut tcp_entries: Vec<ActiveTcpEntry> = Vec::new();
        let mut udp_entries: Vec<ActiveUdpEntry> = Vec::new();
        let mut next_ephemeral_port: u16 = 49_152;
        let mut rx_buf = vec![0u8; 65_535];
        let mut wg_timer = tokio::time::interval(Duration::from_millis(250));
        wg_timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        let smol_now = |ep: Instant| -> SmolInstant {
            SmolInstant::from_millis(Instant::now().saturating_duration_since(ep).as_millis() as i64)
        };

        loop {
            // 1. Poll smoltcp until quiescent & service active TCP/UDP sockets
            loop {
                let mut made_progress = iface.poll(smol_now(epoch), &mut device, &mut sockets);

                // Service TCP entries
                let mut i = 0;
                while i < tcp_entries.len() {
                    let entry = &mut tcp_entries[i];
                    let sock = sockets.get_mut::<smol_tcp::Socket>(entry.handle);

                    // Notify pending connect waiter once Established (or failed)
                    if entry.connect_reply.is_some() {
                        match sock.state() {
                            smol_tcp::State::SynSent | smol_tcp::State::SynReceived => {}
                            smol_tcp::State::Established | smol_tcp::State::CloseWait => {
                                if let (Some(reply), Some(stream)) =
                                    (entry.connect_reply.take(), entry.pending_stream.take())
                                {
                                    let _ = reply.send(Ok(stream));
                                }
                            }
                            other => {
                                if let Some(reply) = entry.connect_reply.take() {
                                    let _ = reply.send(Err(V2Error::other(format!(
                                        "virtual WireGuard TCP connect failed in state {other}"
                                    ))));
                                }
                                entry.aborted = true;
                            }
                        }
                    }

                    // Pull newly arrived TCP payload to app
                    while sock.can_recv() {
                        let mut chunk = vec![0u8; 16_384];
                        match sock.recv_slice(&mut chunk) {
                            Ok(n) if n > 0 => {
                                chunk.truncate(n);
                                made_progress = true;
                                if let Some(tx) = &entry.read_tx {
                                    if tx.send(chunk).is_err() {
                                        entry.read_tx = None;
                                    }
                                }
                            }
                            _ => break,
                        }
                    }
                    if !sock.may_recv()
                        && !matches!(
                            sock.state(),
                            smol_tcp::State::SynSent | smol_tcp::State::SynReceived
                        )
                    {
                        // Drop read_tx to signal clean EOF to VirtualTcpStream::poll_read
                        entry.read_tx = None;
                    }

                    // Push app writes into TCP send ring buffer
                    loop {
                        if entry.write_offset < entry.write_stash.len() {
                            if !sock.can_send() {
                                break;
                            }
                            match sock.send_slice(&entry.write_stash[entry.write_offset..]) {
                                Ok(sent) if sent > 0 => {
                                    entry.write_offset += sent;
                                    made_progress = true;
                                    if entry.write_offset >= entry.write_stash.len() {
                                        entry.write_stash.clear();
                                        entry.write_offset = 0;
                                    }
                                }
                                _ => break,
                            }
                        } else if !entry.half_closed_tx && !entry.aborted {
                            match entry.write_rx.try_recv() {
                                Ok(TcpWriteOp::Data(d)) => {
                                    entry.write_stash = d;
                                    entry.write_offset = 0;
                                }
                                Ok(TcpWriteOp::Shutdown) => {
                                    sock.close();
                                    entry.half_closed_tx = true;
                                    made_progress = true;
                                    break;
                                }
                                Ok(TcpWriteOp::Abort)
                                | Err(mpsc::error::TryRecvError::Disconnected) => {
                                    if !entry.half_closed_tx {
                                        sock.close();
                                        entry.half_closed_tx = true;
                                        made_progress = true;
                                    }
                                    break;
                                }
                                Err(mpsc::error::TryRecvError::Empty) => break,
                            }
                        } else {
                            break;
                        }
                    }

                    let dead = entry.aborted
                        || matches!(sock.state(), smol_tcp::State::Closed | smol_tcp::State::TimeWait)
                            && entry.read_tx.is_none()
                            && entry.write_offset >= entry.write_stash.len();
                    if dead {
                        let removed = tcp_entries.swap_remove(i);
                        sockets.remove(removed.handle);
                    } else {
                        i += 1;
                    }
                }

                // Service UDP entries
                let mut u = 0;
                while u < udp_entries.len() {
                    let entry = &mut udp_entries[u];
                    if entry.close_rx.try_recv().is_ok() {
                        let removed = udp_entries.swap_remove(u);
                        sockets.remove(removed.handle);
                        continue;
                    }
                    let sock = sockets.get_mut::<smol_udp::Socket>(entry.handle);
                    while sock.can_recv() {
                        let mut pkt = vec![0u8; 65_535];
                        match sock.recv_slice(&mut pkt) {
                            Ok((n, meta)) => {
                                pkt.truncate(n);
                                made_progress = true;
                                let _ = entry.read_tx.send((from_smol_endpoint(meta.endpoint), pkt));
                            }
                            Err(_) => break,
                        }
                    }
                    while sock.can_send() {
                        match entry.write_rx.try_recv() {
                            Ok((dst_sa, data)) => {
                                let _ = sock.send_slice(&data, to_smol_endpoint(dst_sa));
                                made_progress = true;
                            }
                            Err(_) => break,
                        }
                    }
                    u += 1;
                }

                if !made_progress {
                    break;
                }
            }

            // 2. Encapsulate and transmit all outbound L3 IP packets emitted by smoltcp
            let now = Instant::now();
            while let Some(ip_pkt) = device.tx_queue.pop_front() {
                let Some(peer_idx) = extract_dst_ip_from_l3(&ip_pkt)
                    .and_then(|dst_ip| pick_peer_for_ip(&peers, dst_ip))
                else {
                    // Drop packets with no matching `AllowedIPs` route (`REV-P1-10`).
                    continue;
                };
                let peer = &mut peers[peer_idx];

                if peer.tunnel.has_valid_session(now) {
                    if let Ok(wg_frame) = peer.tunnel.encapsulate_transport(&ip_pkt) {
                        let _ = underlay_loop.send_to(&wg_frame, &peer.endpoint).await;
                    }
                    if peer.tunnel.needs_rekey(now) {
                        if let Ok(init_pkt) = peer.tunnel.format_handshake_initiation() {
                            let _ = underlay_loop.send_to(&init_pkt, &peer.endpoint).await;
                        }
                    }
                } else {
                    if peer.queued_l3.len() < 128 {
                        peer.queued_l3.push_back(ip_pkt);
                    }
                    if peer.tunnel.needs_rekey(now) {
                        if let Ok(init_pkt) = peer.tunnel.format_handshake_initiation() {
                            let _ = underlay_loop.send_to(&init_pkt, &peer.endpoint).await;
                        }
                    }
                }
            }

            // 3. Compute next smoltcp retransmission / timer wakeup
            let smol_sleep = iface
                .poll_delay(smol_now(epoch), &sockets)
                .map(|d| Duration::from_micros(d.total_micros()))
                .unwrap_or(Duration::from_millis(200));

            tokio::select! {
                () = cancel_loop.cancelled() => break,
                () = wakeup_loop.notified() => {}
                () = tokio::time::sleep(smol_sleep) => {}
                _ = wg_timer.tick() => {
                    let tick_now = Instant::now();
                    for peer in &mut peers {
                        if let Ok(Some(pkt)) = peer.tunnel.poll_timers(
                            tick_now,
                            peer.persistent_keepalive,
                            !peer.queued_l3.is_empty(),
                        ) {
                            let _ = underlay_loop.send_to(&pkt, &peer.endpoint).await;
                        }
                    }
                }
                maybe_cmd = cmd_rx.recv() => {
                    let Some(cmd) = maybe_cmd else { break; };
                    match cmd {
                        StackCommand::ConnectTcp { target, reply } => {
                            let rx_buf = smol_tcp::SocketBuffer::new(vec![0u8; 65_536]);
                            let tx_buf = smol_tcp::SocketBuffer::new(vec![0u8; 65_536]);
                            let mut sock = smol_tcp::Socket::new(rx_buf, tx_buf);
                            let local_port = next_ephemeral_port;
                            next_ephemeral_port = if next_ephemeral_port >= 65_000 {
                                49_152
                            } else {
                                next_ephemeral_port + 1
                            };
                            let local_ep = IpListenEndpoint { addr: None, port: local_port };
                            if let Err(e) = sock.connect(
                                iface.context(),
                                to_smol_endpoint(target),
                                local_ep,
                            ) {
                                let _ = reply.send(Err(V2Error::other(format!(
                                    "smoltcp TCP connect error: {e}"
                                ))));
                                continue;
                            }
                            let handle = sockets.add(sock);
                            let (w_tx, w_rx) = mpsc::channel(32);
                            let (r_tx, r_rx) = mpsc::unbounded_channel();
                            let stream = VirtualTcpStream {
                                tx: w_tx,
                                rx: r_rx,
                                wakeup: Arc::clone(&wakeup_loop),
                                rx_buf: Vec::new(),
                                rx_offset: 0,
                                pending_write: None,
                                pending_write_len: 0,
                            };
                            tcp_entries.push(ActiveTcpEntry {
                                handle,
                                connect_reply: Some(reply),
                                pending_stream: Some(stream),
                                write_rx: w_rx,
                                write_stash: Vec::new(),
                                write_offset: 0,
                                half_closed_tx: false,
                                aborted: false,
                                read_tx: Some(r_tx),
                            });
                        }
                        StackCommand::OpenUdp { reply } => {
                            let rx_meta = vec![smol_udp::PacketMetadata::EMPTY; 64];
                            let tx_meta = vec![smol_udp::PacketMetadata::EMPTY; 64];
                            let rx_buf = smol_udp::PacketBuffer::new(rx_meta, vec![0u8; 131_072]);
                            let tx_buf = smol_udp::PacketBuffer::new(tx_meta, vec![0u8; 131_072]);
                            let mut sock = smol_udp::Socket::new(rx_buf, tx_buf);
                            let local_port = next_ephemeral_port;
                            next_ephemeral_port = if next_ephemeral_port >= 65_000 {
                                49_152
                            } else {
                                next_ephemeral_port + 1
                            };
                            if let Err(e) = sock.bind(local_port) {
                                let _ = reply.send(Err(V2Error::other(format!(
                                    "smoltcp UDP bind error: {e}"
                                ))));
                                continue;
                            }
                            let handle = sockets.add(sock);
                            let (w_tx, w_rx) = mpsc::unbounded_channel();
                            let (r_tx, r_rx) = mpsc::unbounded_channel();
                            let (c_tx, c_rx) = mpsc::unbounded_channel();
                            udp_entries.push(ActiveUdpEntry {
                                handle,
                                write_rx: w_rx,
                                read_tx: r_tx,
                                close_rx: c_rx,
                            });
                            let _ = reply.send(Ok(VirtualUdpHandle {
                                tx: w_tx,
                                rx: r_rx,
                                close_tx: c_tx,
                                wakeup: Arc::clone(&wakeup_loop),
                            }));
                        }
                    }
                }
                recv_res = underlay_loop.recv_from(&mut rx_buf) => {
                    let Ok((n, _from_dest)) = recv_res else { continue; };
                    let raw = &rx_buf[..n];
                    for peer in &mut peers {
                        match peer.tunnel.decapsulate(raw) {
                            Ok(DecapsulatedWgPacket::IpPacket(ip_pkt)) => {
                                // Enforce WireGuard Cryptokey Routing reverse-path source IP filter (`REV-P1-10`).
                                if extract_src_ip_from_l3(&ip_pkt)
                                    .is_some_and(|src_ip| peer_allows_source_ip(peer, src_ip))
                                {
                                    device.rx_queue.push_back(ip_pkt);
                                }
                                break;
                            }
                            Ok(DecapsulatedWgPacket::HandshakeCompleted) => {
                                while let Some(queued_ip) = peer.queued_l3.pop_front() {
                                    if let Ok(wg_frame) = peer.tunnel.encapsulate_transport(&queued_ip) {
                                        let _ = underlay_loop.send_to(&wg_frame, &peer.endpoint).await;
                                    }
                                }
                                break;
                            }
                            Ok(DecapsulatedWgPacket::HandshakeResponseToSend(resp)) => {
                                let _ = underlay_loop.send_to(&resp, &peer.endpoint).await;
                                break;
                            }
                            Ok(DecapsulatedWgPacket::CookieUpdated | DecapsulatedWgPacket::Keepalive) => {
                                break;
                            }
                            Err(_) => continue,
                        }
                    }
                }
            }
        }
    });

    Ok(Arc::new(WireguardSharedSession {
        cmd_tx,
        wakeup,
        cancel,
        underlay,
        redial_rx,
        first_peer_ep,
    }))
}

fn build_runtime_peer(local_priv: [u8; 32], p: &PeerConfig) -> V2Result<RuntimePeerEntry> {
    let peer_pub = parse_wg_key_32(&p.public_key, "peer.public_key")?;
    let psk = if p.preshared_key.is_empty() {
        None
    } else {
        Some(parse_wg_key_32(&p.preshared_key, "peer.preshared_key")?)
    };
    let endpoint = parse_endpoint_dest(&p.endpoint)?;
    let mut allowed_ips = Vec::with_capacity(p.allowed_ips.len());
    for s in &p.allowed_ips {
        if !s.trim().is_empty() {
            allowed_ips.push(AllowedCidr::parse(s)?);
        }
    }
    let persistent_keepalive =
        (p.persistent_keepalive_interval > 0).then(|| Duration::from_secs(p.persistent_keepalive_interval as u64));

    Ok(RuntimePeerEntry {
        tunnel: WgPeerTunnel::new(local_priv, peer_pub, psk),
        endpoint,
        allowed_ips,
        persistent_keepalive,
        queued_l3: VecDeque::new(),
    })
}

// ============================================================================
// 5. `WireguardOutbound` (`v2ray.core.proxy.wireguard.outbound.Config`)
// ============================================================================

/// Compute the no-receive self-healing timeout per Go `outbound.go:300-305`:
/// - `None` -> `Some(60s)`
/// - `Some(0)` -> `None` (disabled)
/// - `Some(sec)` -> `Some(Duration::from_secs(sec))`
pub fn resolve_no_receive_timeout(cfg: &WireguardConfig) -> Option<Duration> {
    match cfg.outbound_no_receive_timeout_sec {
        None => Some(Duration::from_secs(u64::from(
            WG_DEFAULT_NO_RECV_TIMEOUT_SEC,
        ))),
        Some(0) => None,
        Some(sec) => Some(Duration::from_secs(u64::from(sec))),
    }
}

pub struct WireguardOutbound {
    config: WireguardConfig,
    wg_device: DeviceConfig,
    domain_strategy: DomainStrategy,
    packet_encoding: PacketAddrType,
    no_recv_timeout: Option<Duration>,
    env: ProxyEnv,
    instance: InstanceHandle,
    shared_slot: Mutex<Option<Arc<WireguardSharedSession>>>,
    /// Serializes initial reactor startup so concurrent connections never spawn duplicate reactors (`REV-P0-27`).
    init_lock: AsyncMutex<()>,
}

impl WireguardOutbound {
    pub fn new(cfg: &WireguardConfig, env: ProxyEnv, instance: InstanceHandle) -> V2Result<Self> {
        if cfg.restricted && cfg.listen_on_system_network {
            return Err(V2Error::config(
                "restricted WireGuard outbound cannot listen on the system network",
            ));
        }
        let wg_device = cfg
            .wg_device
            .clone()
            .ok_or_else(|| V2Error::config("WireGuard outbound requires `wg_device`"))?;
        let _ = parse_wg_key_32(&wg_device.private_key, "private_key")?;
        if wg_device.peers.is_empty() {
            return Err(V2Error::config(
                "WireGuard `wg_device` must define at least one peer",
            ));
        }
        for p in &wg_device.peers {
            let _ = parse_wg_key_32(&p.public_key, "peer.public_key")?;
            let _ = parse_endpoint_dest(&p.endpoint)?;
        }

        let domain_strategy =
            DomainStrategy::try_from(cfg.domain_strategy).unwrap_or(DomainStrategy::AsIs);
        let packet_encoding = PacketAddrType::try_from(cfg.outbound_packet_encoding)
            .map_err(|_| V2Error::config("unsupported WireGuard outbound_packet_encoding"))?;

        Ok(Self {
            no_recv_timeout: resolve_no_receive_timeout(cfg),
            config: cfg.clone(),
            wg_device,
            domain_strategy,
            packet_encoding,
            env,
            instance,
            shared_slot: Mutex::new(None),
            init_lock: AsyncMutex::new(()),
        })
    }

    fn policy(&self) -> SessionPolicy {
        let level = self.config.stack.as_ref().map_or(0, |s| s.user_level);
        self.instance
            .get_feature::<dyn PolicyManager>()
            .map_or_else(SessionPolicy::default, |pm| pm.for_level(level))
    }

    fn self_marker_id(&self) -> String {
        let tag = self.env.self_proxy_tag();
        if tag.is_empty() {
            format!("wg@{:p}", self)
        } else {
            tag.to_owned()
        }
    }

    fn is_recursive_underlay(&self, ctx: &SessionContext) -> bool {
        let marker = self.self_marker_id();
        ctx.content
            .attributes
            .get(WG_UNDERLAY_ATTR_KEY)
            .is_some_and(|chain| chain.split(',').any(|item| item == marker))
    }

    fn make_underlay_ctx(&self, parent: &SessionContext) -> SessionContext {
        let mut sub = SessionContext::new();
        let marker = self.self_marker_id();
        let next_chain = match parent.content.attributes.get(WG_UNDERLAY_ATTR_KEY) {
            Some(existing) if !existing.is_empty() => format!("{existing},{marker}"),
            _ => marker,
        };
        sub.content
            .attributes
            .insert(WG_UNDERLAY_ATTR_KEY.to_owned(), next_chain);
        sub
    }

    async fn resolve_target_ips(&self, dest: &Destination) -> V2Result<Vec<IpAddr>> {
        if let Some(ip) = dest.address.as_ip() {
            return Ok(vec![ip]);
        }
        let domain = dest.address.to_string();
        if let Some(dns) = self.instance.get_feature::<dyn DnsClient>() {
            let opt = IpOption {
                ipv4_enable: matches!(
                    self.domain_strategy,
                    DomainStrategy::AsIs | DomainStrategy::UseIp | DomainStrategy::UseIp4
                ),
                ipv6_enable: matches!(
                    self.domain_strategy,
                    DomainStrategy::AsIs | DomainStrategy::UseIp | DomainStrategy::UseIp6
                ),
                fake_enable: false,
            };
            if let Ok(ips) = dns.lookup_ip(&domain, opt).await {
                if !ips.is_empty() {
                    return Ok(ips);
                }
            }
        }
        let resolved: Vec<IpAddr> = tokio::net::lookup_host(format!("{domain}:{}", dest.port))
            .await?
            .map(|sa| sa.ip())
            .collect();
        if resolved.is_empty() {
            return Err(V2Error::other(format!(
                "WireGuard outbound could not resolve target domain `{domain}`"
            )));
        }
        Ok(resolved)
    }

    async fn ensure_shared_session(
        &self,
        ctx: &SessionContext,
        dialer: &dyn Dialer,
    ) -> V2Result<Arc<WireguardSharedSession>> {
        // Fast path: already initialized and alive.
        if let Some(existing) = self.shared_slot.lock().as_ref() {
            if !existing.cancel.is_cancelled() {
                return Ok(Arc::clone(existing));
            }
        }

        // Serialized startup path (`REV-P0-27`): prevents concurrent connections from spawning
        // duplicate leaked reactors!
        let _init_guard = self.init_lock.lock().await;
        if let Some(existing) = self.shared_slot.lock().as_ref() {
            if !existing.cancel.is_cancelled() {
                return Ok(Arc::clone(existing));
            }
        }

        let first_ep = parse_endpoint_dest(&self.wg_device.peers[0].endpoint)?;
        let prefer_v6 = matches!(first_ep.address, Address::Ip(IpAddr::V6(_)));
        let cancel = self.env.instance_cancel().child_token();

        let (factory, redial_rx): (
            Arc<dyn UnderlayPacketFactory>,
            Option<Arc<AsyncMutex<mpsc::Receiver<RedialRequest>>>>,
        ) = if self.config.listen_on_system_network {
            (Arc::new(SystemUdpFactory { prefer_v6 }), None)
        } else {
            // `REV-P0-27`: Pre-dial initial logical underlay connection via `dialer` and route ALL
            // future self-healing reconnects back through an owned `LogicalDialerBrokerFactory`
            // serviced by live outbound `dialer` calls (ZERO fallback to global `SystemUdpFactory`!).
            let underlay_ctx = self.make_underlay_ctx(ctx);
            let initial_conn = self
                .dial_logical_packet_conn(&underlay_ctx, dialer, &first_ep)
                .await?;
            let (rtx, rrx) = mpsc::channel::<RedialRequest>(16);
            (
                Arc::new(LogicalDialerBrokerFactory {
                    seed: Mutex::new(Some(initial_conn)),
                    redial_tx: rtx,
                    cancel: cancel.clone(),
                }),
                Some(Arc::new(AsyncMutex::new(rrx))),
            )
        };

        let underlay = Arc::new(ReconnectingWgUnderlay::new(factory, self.no_recv_timeout));
        let session = spawn_wireguard_reactor(
            &self.wg_device,
            self.config.stack.as_ref(),
            underlay,
            cancel,
            redial_rx,
            first_ep,
        )?;

        let session_for_env = Arc::clone(&session);
        let registered = self
            .env
            .transient_storage()
            .get_or_insert_lifecycle("ConnectionState", move || session_for_env);

        *self.shared_slot.lock() = Some(Arc::clone(&registered));
        Ok(registered)
    }

    /// Concurrently service underlay self-healing redial requests from `LogicalDialerBrokerFactory`
    /// using the live outbound `&dyn Dialer` while an active `process()` session is running (`REV-P0-27`).
    async fn service_underlay_redials(
        &self,
        parent_ctx: &SessionContext,
        sess: &WireguardSharedSession,
        dialer: &dyn Dialer,
    ) {
        let Some(rx_arc) = sess.redial_rx.as_ref() else {
            std::future::pending::<()>().await;
            return;
        };
        loop {
            let req = {
                let mut rx = rx_arc.lock().await;
                tokio::select! {
                    () = sess.cancel.cancelled() => return,
                    () = parent_ctx.cancel.cancelled() => return,
                    r = rx.recv() => match r {
                        Some(req) => req,
                        None => return,
                    }
                }
            };
            let underlay_ctx = self.make_underlay_ctx(parent_ctx);
            let dialed = self
                .dial_logical_packet_conn(&underlay_ctx, dialer, &sess.first_peer_ep)
                .await;
            let _ = req.send(dialed);
        }
    }

    async fn dial_logical_packet_conn(
        &self,
        underlay_ctx: &SessionContext,
        dialer: &dyn Dialer,
        peer_endpoint: &Destination,
    ) -> V2Result<BoxedPacketConn> {
        if let Ok(pc) = dialer.dial_udp(underlay_ctx).await {
            return Ok(pc);
        }
        let dial_dest = match self.packet_encoding {
            PacketAddrType::None => peer_endpoint.clone(),
            PacketAddrType::Packet => {
                Destination::udp(Address::Domain(PACKET_ADDR_DOMAIN.into()), 0)
            }
            PacketAddrType::Stream => {
                Destination::tcp(Address::Domain(SEQ_PACKET_ADDR_DOMAIN.into()), 0)
            }
        };
        let (stream, _meta) = dialer.dial(underlay_ctx, dial_dest).await?;
        let (r, w) = tokio::io::split(stream);
        Ok(Box::new(StreamBackedPacketConn {
            default_dest: peer_endpoint.clone(),
            encoding: self.packet_encoding,
            reader: AsyncMutex::new((Box::new(r), Vec::new())),
            writer: AsyncMutex::new(Box::new(w)),
        }))
    }

    async fn dial_virtual_tcp_happy_eyeballs(
        &self,
        sess: &WireguardSharedSession,
        ips: &[IpAddr],
        port: u16,
        handshake_timeout: Duration,
    ) -> V2Result<VirtualTcpStream> {
        let mut last_err = None;
        for &ip in ips {
            let (tx, rx) = oneshot::channel();
            sess.cmd_tx
                .send(StackCommand::ConnectTcp {
                    target: SocketAddr::new(ip, port),
                    reply: tx,
                })
                .map_err(|_| V2Error::other("WireGuard virtual TCP/IP reactor stopped"))?;
            sess.wakeup.notify_one();

            match tokio::time::timeout(handshake_timeout.max(Duration::from_secs(5)), rx).await {
                Ok(Ok(Ok(stream))) => return Ok(stream),
                Ok(Ok(Err(e))) => last_err = Some(e),
                Ok(Err(_)) => {
                    last_err = Some(V2Error::other("WireGuard TCP connect channel dropped"))
                }
                Err(_) => last_err = Some(V2Error::Timeout),
            }
        }
        Err(last_err.unwrap_or_else(|| V2Error::other("no candidate IPs for WireGuard TCP dial")))
    }
}

/// Owned re-dialing logical UDP factory bound to the outbound `Dialer` (`REV-P0-27`):
/// consumes the initial pre-seeded logical connection first, and delegates every subsequent
/// self-healing reconnect back through `WireguardOutbound`'s live `Dialer` (NEVER falling back
/// to a raw global `SystemUdpFactory` socket that would leak traffic outside `proxySettings`!).
struct LogicalDialerBrokerFactory {
    seed: Mutex<Option<BoxedPacketConn>>,
    redial_tx: mpsc::Sender<RedialRequest>,
    cancel: CancellationToken,
}

#[async_trait]
impl UnderlayPacketFactory for LogicalDialerBrokerFactory {
    async fn create(&self) -> V2Result<BoxedPacketConn> {
        if let Some(conn) = self.seed.lock().take() {
            return Ok(conn);
        }
        let (reply_tx, reply_rx) = oneshot::channel();
        tokio::select! {
            () = self.cancel.cancelled() => return Err(V2Error::Canceled),
            send_res = self.redial_tx.send(reply_tx) => {
                if send_res.is_err() {
                    return Err(V2Error::other("WireGuard logical dialer broker closed"));
                }
            }
        }
        tokio::select! {
            () = self.cancel.cancelled() => Err(V2Error::Canceled),
            res = reply_rx => res.map_err(|_| V2Error::other("WireGuard logical dialer broker canceled"))?,
        }
    }
}

#[async_trait]
impl OutboundProxy for WireguardOutbound {
    async fn process(
        &self,
        ctx: &mut SessionContext,
        link: Link,
        dialer: &dyn Dialer,
    ) -> V2Result<()> {
        if self.is_recursive_underlay(ctx) {
            return Err(V2Error::protocol(
                "wireguard outbound cannot use itself as its underlay",
            ));
        }
        let target = ctx
            .outbound
            .as_ref()
            .map(|o| o.target.clone())
            .ok_or_else(|| V2Error::protocol("WireGuard outbound target not specified"))?;

        let sess = self.ensure_shared_session(ctx, dialer).await?;
        let policy = self.policy();

        let redial_srv = self.service_underlay_redials(ctx, &sess, dialer);

        let main_work = async {
            // 1. PacketAddr Full-Cone UDP (`sp.packet-addr.v2fly.arpa` / `st.packet-addr.v2fly.arpa`)
            if let Some(pa_up) = PacketAddrLinkAdapter::try_from_link(&link, &target) {
                let pa_down = pa_up.clone();
                let (tx, rx) = oneshot::channel();
                sess.cmd_tx
                    .send(StackCommand::OpenUdp { reply: tx })
                    .map_err(|_| V2Error::other("WireGuard reactor closed"))?;
                sess.wakeup.notify_one();
                let mut udp_h = rx
                    .await
                    .map_err(|_| V2Error::other("WireGuard OpenUdp canceled"))??;

                let cancel = CancellationToken::new();
                let timer = ActivityTimer::spawn(policy.timeouts.connection_idle, cancel.clone());
                let half_closed = Arc::new(AtomicBool::new(false));
                let wakeup_tx = Arc::clone(&udp_h.wakeup);
                let utx = udp_h.tx.clone();

                let t_up = timer.clone();
                let hc_up = Arc::clone(&half_closed);
                let uplink = async move {
                    while let Some((dst_sa, payload)) = pa_up.recv_packet().await? {
                        t_up.update();
                        let _ = utx.send((dst_sa, payload));
                        wakeup_tx.notify_one();
                    }
                    hc_up.store(true, Ordering::Release);
                    t_up.set_timeout(policy.timeouts.downlink_only);
                    Ok::<(), V2Error>(())
                };

                let t_down = timer.clone();
                let hc_down = Arc::clone(&half_closed);
                let writer = link.writer.clone();
                let downlink = async move {
                    while let Some((src_sa, payload)) = udp_h.rx.recv().await {
                        t_down.update();
                        pa_down.send_packet(src_sa, &payload).await?;
                    }
                    writer.close();
                    hc_down.store(true, Ordering::Release);
                    t_down.set_timeout(policy.timeouts.uplink_only);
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
                    res = async { tokio::try_join!(uplink, downlink) } => res.map(|_| ()),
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

            // 2. TCP or Mono-Destination UDP inside the virtual smoltcp stack
            match target.network {
                Network::Tcp => {
                    let ips = self.resolve_target_ips(&target).await?;
                    let vstream = self
                        .dial_virtual_tcp_happy_eyeballs(
                            &sess,
                            &ips,
                            target.port,
                            policy.timeouts.handshake,
                        )
                        .await?;
                    relay_stream_and_link(ctx, vstream, link, policy, false).await
                }
                Network::Udp => {
                    let ips = self.resolve_target_ips(&target).await?;
                    let default_sa = SocketAddr::new(ips[0], target.port);
                    let (tx, rx) = oneshot::channel();
                    sess.cmd_tx
                        .send(StackCommand::OpenUdp { reply: tx })
                        .map_err(|_| V2Error::other("WireGuard reactor closed"))?;
                    sess.wakeup.notify_one();
                    let mut udp_h = rx
                        .await
                        .map_err(|_| V2Error::other("WireGuard OpenUdp canceled"))??;

                    let cancel = CancellationToken::new();
                    let timer =
                        ActivityTimer::spawn(policy.timeouts.connection_idle, cancel.clone());
                    let half_closed = Arc::new(AtomicBool::new(false));
                    let wakeup_tx = Arc::clone(&udp_h.wakeup);
                    let utx = udp_h.tx.clone();
                    let reader = link.reader.clone();

                    let t_up = timer.clone();
                    let hc_up = Arc::clone(&half_closed);
                    let uplink = async move {
                        while let Some(mb) = reader.read_multi_buffer().await? {
                            t_up.update();
                            for b in mb {
                                if b.is_empty() {
                                    continue;
                                }
                                let dst_sa = b
                                    .endpoint
                                    .as_ref()
                                    .and_then(Destination::to_socket_addr)
                                    .unwrap_or(default_sa);
                                let _ = utx.send((dst_sa, b.as_slice().to_vec()));
                            }
                            wakeup_tx.notify_one();
                        }
                        hc_up.store(true, Ordering::Release);
                        t_up.set_timeout(policy.timeouts.downlink_only);
                        Ok::<(), V2Error>(())
                    };

                    let t_down = timer.clone();
                    let hc_down = Arc::clone(&half_closed);
                    let writer = link.writer.clone();
                    let downlink = async move {
                        while let Some((src_sa, payload)) = udp_h.rx.recv().await {
                            t_down.update();
                            let mut ib = IoBuffer::from_slice(&payload);
                            ib.endpoint = Some(Destination::from_socket_addr(Network::Udp, src_sa));
                            let mut mb = MultiBuffer::new();
                            mb.push(ib);
                            writer.write_multi_buffer(mb).await?;
                        }
                        writer.close();
                        hc_down.store(true, Ordering::Release);
                        t_down.set_timeout(policy.timeouts.uplink_only);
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
                        res = async { tokio::try_join!(uplink, downlink) } => res.map(|_| ()),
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
                other => Err(V2Error::Unsupported(format!(
                    "WireGuard outbound does not support network `{other:?}`"
                ))),
            }
        };

        tokio::pin!(redial_srv);
        tokio::pin!(main_work);
        tokio::select! {
            res = &mut main_work => res,
            () = &mut redial_srv => main_work.await,
        }
    }
}

pub fn register(reg: &mut ComponentRegistry) {
    reg.register_outbound_proxy(
        <WireguardConfig as prost::Name>::full_name(),
        |any: &Any, env: ProxyEnv, handle: InstanceHandle| {
            let cfg: WireguardConfig = unpack_any(any)?;
            Ok(Arc::new(WireguardOutbound::new(&cfg, env, handle)?))
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use v2ray_common::packetaddr::packet_addr_destination;
    use v2ray_common::{
        link_pair, ConnectionMeta, LinkAsyncStream, OutboundSessionInfo, PipeOptions,
    };
    use v2ray_core::{
        BoxedTransportStream, DeferredStorageController, RootEnv, SandboxedFileSystem,
    };
    use v2ray_proto::v2ray::core::app::router::routercommon::Cidr as ProtoCidr;

    #[test]
    fn noise_ikpsk2_handshake_transport_padding_and_antireplay_roundtrip() {
        let init_priv = [0x11u8; 32];
        let resp_priv = [0x22u8; 32];
        let psk = [0x33u8; 32];
        let init_pub = *PublicKey::from(&StaticSecret::from(init_priv)).as_bytes();
        let resp_pub = *PublicKey::from(&StaticSecret::from(resp_priv)).as_bytes();

        let mut initiator = WgPeerTunnel::new(init_priv, resp_pub, Some(psk));
        let mut responder = WgPeerTunnel::new(resp_priv, init_pub, Some(psk));

        // 1. Type 1 Handshake Initiation (148 bytes)
        let msg1 = initiator.format_handshake_initiation().unwrap();
        assert_eq!(msg1.len(), WG_INITIATION_LEN);
        assert_eq!(&msg1[0..4], &[1, 0, 0, 0]);

        // Tampered mac1 must be rejected
        let mut bad_msg1 = msg1.clone();
        bad_msg1[120] ^= 0xff;
        assert!(responder.decapsulate(&bad_msg1).is_err());

        // 2. Responder verifies Type 1 and produces Type 2 Response (92 bytes)
        let msg2 = match responder.decapsulate(&msg1).unwrap() {
            DecapsulatedWgPacket::HandshakeResponseToSend(r) => r,
            other => panic!("expected HandshakeResponseToSend, got {other:?}"),
        };
        assert_eq!(msg2.len(), WG_RESPONSE_LEN);
        assert_eq!(&msg2[0..4], &[2, 0, 0, 0]);

        // 3. Initiator consumes Type 2 and establishes symmetric transport keys
        assert_eq!(
            initiator.decapsulate(&msg2).unwrap(),
            DecapsulatedWgPacket::HandshakeCompleted
        );

        // 4. Type 4 Transport Data with 25-byte IPv4 packet (padded to 32B + 16B hdr + 16B tag = 64B)
        let mut ipv4_pkt = vec![0u8; 25];
        ipv4_pkt[0] = 0x45; // IPv4, IHL=5
        ipv4_pkt[2..4].copy_from_slice(&25u16.to_be_bytes());
        ipv4_pkt[12..16].copy_from_slice(&[10, 0, 0, 2]);
        ipv4_pkt[16..20].copy_from_slice(&[1, 1, 1, 1]);
        ipv4_pkt[20..25].copy_from_slice(b"hello");

        let type4 = initiator.encapsulate_transport(&ipv4_pkt).unwrap();
        assert_eq!(type4.len(), 16 + 32 + 16);
        assert_eq!(
            responder.decapsulate(&type4).unwrap(),
            DecapsulatedWgPacket::IpPacket(ipv4_pkt.clone())
        );

        // Replaying the exact same Type 4 packet must be rejected by SlidingReplayWindow1024!
        assert!(responder.decapsulate(&type4).is_err());

        // 5. Empty keepalive (32 bytes total)
        let ka = responder.encapsulate_transport(&[]).unwrap();
        assert_eq!(ka.len(), WG_TRANSPORT_MIN_LEN);
        assert_eq!(
            initiator.decapsulate(&ka).unwrap(),
            DecapsulatedWgPacket::Keepalive
        );
    }

    struct MockCountingUnderlayFactory {
        creates: Arc<AtomicUsize>,
        rx_gate: Arc<Notify>,
    }

    struct MockDummyPacketConn {
        rx_gate: Arc<Notify>,
    }

    #[async_trait]
    impl PacketConn for MockDummyPacketConn {
        async fn send_to(&self, payload: &[u8], _dest: &Destination) -> V2Result<usize> {
            Ok(payload.len())
        }

        async fn recv_from(&self, _buf: &mut [u8]) -> V2Result<(usize, Destination)> {
            self.rx_gate.notified().await;
            Ok((
                1,
                Destination::udp(Address::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)), 51820),
            ))
        }
    }

    #[async_trait]
    impl UnderlayPacketFactory for MockCountingUnderlayFactory {
        async fn create(&self) -> V2Result<BoxedPacketConn> {
            self.creates.fetch_add(1, Ordering::SeqCst);
            Ok(Box::new(MockDummyPacketConn {
                rx_gate: Arc::clone(&self.rx_gate),
            }))
        }
    }

    #[tokio::test]
    async fn reconnecting_underlay_heals_after_sent_without_receive_timeout() {
        let creates = Arc::new(AtomicUsize::new(0));
        let rx_gate = Arc::new(Notify::new());
        let factory = Arc::new(MockCountingUnderlayFactory {
            creates: Arc::clone(&creates),
            rx_gate: Arc::clone(&rx_gate),
        });

        let underlay = ReconnectingWgUnderlay::new(factory, Some(Duration::from_millis(60)));
        let ep = Destination::udp(Address::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)), 51820);

        // First send opens generation 1
        underlay.send_to(b"wg-pkt-1", &ep).await.unwrap();
        assert_eq!(creates.load(Ordering::SeqCst), 1);
        assert_eq!(underlay.generation(), 1);

        // Immediate second send reuses generation 1
        underlay.send_to(b"wg-pkt-2", &ep).await.unwrap();
        assert_eq!(creates.load(Ordering::SeqCst), 1);

        // Wait past no-receive timeout without receiving anything -> next send must self-heal to generation 2!
        tokio::time::sleep(Duration::from_millis(80)).await;
        underlay.send_to(b"wg-pkt-3", &ep).await.unwrap();
        assert_eq!(creates.load(Ordering::SeqCst), 2);
        assert_eq!(underlay.generation(), 2);
    }

    struct ChannelPacketConn {
        tx: mpsc::UnboundedSender<Vec<u8>>,
        rx: AsyncMutex<mpsc::UnboundedReceiver<Vec<u8>>>,
        peer_dest: Destination,
    }

    #[async_trait]
    impl PacketConn for ChannelPacketConn {
        async fn send_to(&self, payload: &[u8], _dest: &Destination) -> V2Result<usize> {
            self.tx
                .send(payload.to_vec())
                .map_err(|_| V2Error::other("in-memory WG wire closed"))?;
            Ok(payload.len())
        }

        async fn recv_from(&self, buf: &mut [u8]) -> V2Result<(usize, Destination)> {
            let mut rg = self.rx.lock().await;
            let pkt = rg
                .recv()
                .await
                .ok_or_else(|| V2Error::other("in-memory WG wire EOF"))?;
            let n = pkt.len().min(buf.len());
            buf[..n].copy_from_slice(&pkt[..n]);
            Ok((n, self.peer_dest.clone()))
        }
    }

    struct InMemWgUdpDialer {
        client_conn: Mutex<Option<BoxedPacketConn>>,
    }

    #[async_trait]
    impl Dialer for InMemWgUdpDialer {
        async fn dial(
            &self,
            _ctx: &SessionContext,
            _dest: Destination,
        ) -> V2Result<(BoxedTransportStream, ConnectionMeta)> {
            Err(V2Error::Unsupported("use dial_udp".into()))
        }

        async fn dial_udp(&self, _ctx: &SessionContext) -> V2Result<BoxedPacketConn> {
            self.client_conn
                .lock()
                .take()
                .ok_or_else(|| V2Error::other("dial_udp already consumed"))
        }
    }

    /// Spawn a pure-Rust WireGuard Responder + `smoltcp` virtual server answering:
    /// - TCP echo (`"WG_TCP:" + request`) on `*:8080`
    /// - UDP echo (`"WG_UDP[ip:port]:" + payload`) on `198.51.100.10:5353` and `198.51.100.20:53`
    fn spawn_virtual_wg_responder_server(
        server_priv: [u8; 32],
        client_pub: [u8; 32],
        psk: [u8; 32],
        mut wire_rx: mpsc::UnboundedReceiver<Vec<u8>>,
        wire_tx: mpsc::UnboundedSender<Vec<u8>>,
        cancel: CancellationToken,
    ) {
        tokio::spawn(async move {
            let mut tunnel = WgPeerTunnel::new(server_priv, client_pub, Some(psk));
            let epoch = Instant::now();
            let mut dev = WgVirtualIpDevice::new(1420);
            let mut cfg = SmolIfaceConfig::new(HardwareAddress::Ip);
            cfg.random_seed = 0x9876_5432;
            let mut iface = Interface::new(cfg, &mut dev, SmolInstant::from_millis(0));
            iface.set_any_ip(true);
            iface.update_ip_addrs(|addrs| {
                let _ = addrs.push(IpCidr::new(
                    IpAddress::Ipv4(Ipv4Address::new(198, 51, 100, 10)),
                    24,
                ));
                let _ = addrs.push(IpCidr::new(
                    IpAddress::Ipv4(Ipv4Address::new(198, 51, 100, 20)),
                    24,
                ));
            });
            let _ = iface
                .routes_mut()
                .add_default_ipv4_route(Ipv4Address::new(10, 0, 0, 2));

            let mut sockets = SocketSet::new(Vec::new());

            // Virtual TCP listener on port 8080
            let mut tcp_sock = smol_tcp::Socket::new(
                smol_tcp::SocketBuffer::new(vec![0u8; 65_536]),
                smol_tcp::SocketBuffer::new(vec![0u8; 65_536]),
            );
            tcp_sock.listen(8080).unwrap();
            let tcp_h = sockets.add(tcp_sock);
            let mut tcp_echo_buf: Vec<u8> = Vec::new();
            let mut tcp_prefix_added = false;

            // Two distinct virtual UDP endpoints to verify PacketAddr Full-Cone source preservation!
            let make_udp = |ip: [u8; 4], port: u16, set: &mut SocketSet<'static>| -> SocketHandle {
                let mut u = smol_udp::Socket::new(
                    smol_udp::PacketBuffer::new(
                        vec![smol_udp::PacketMetadata::EMPTY; 32],
                        vec![0u8; 65_536],
                    ),
                    smol_udp::PacketBuffer::new(
                        vec![smol_udp::PacketMetadata::EMPTY; 32],
                        vec![0u8; 65_536],
                    ),
                );
                u.bind(IpEndpoint::new(
                    IpAddress::Ipv4(Ipv4Address::new(ip[0], ip[1], ip[2], ip[3])),
                    port,
                ))
                .unwrap();
                set.add(u)
            };
            let udp_h1 = make_udp([198, 51, 100, 10], 5353, &mut sockets);
            let udp_h2 = make_udp([198, 51, 100, 20], 53, &mut sockets);

            let smol_now = |ep: Instant| -> SmolInstant {
                SmolInstant::from_millis(
                    Instant::now().saturating_duration_since(ep).as_millis() as i64,
                )
            };

            loop {
                loop {
                    let mut prog = iface.poll(smol_now(epoch), &mut dev, &mut sockets);
                    {
                        let ts = sockets.get_mut::<smol_tcp::Socket>(tcp_h);
                        if ts.can_recv() {
                            if !tcp_prefix_added {
                                tcp_echo_buf.extend_from_slice(b"WG_TCP:");
                                tcp_prefix_added = true;
                            }
                            let mut tmp = [0u8; 4096];
                            if let Ok(n) = ts.recv_slice(&mut tmp) {
                                tcp_echo_buf.extend_from_slice(&tmp[..n]);
                                prog = true;
                            }
                        }
                        if !tcp_echo_buf.is_empty() && ts.can_send() {
                            if let Ok(sent) = ts.send_slice(&tcp_echo_buf) {
                                tcp_echo_buf.drain(..sent);
                                prog = true;
                            }
                        }
                        if !ts.may_recv()
                            && tcp_echo_buf.is_empty()
                            && ts.state() == smol_tcp::State::CloseWait
                        {
                            ts.close();
                            prog = true;
                        }
                    }

                    for &(uh, label) in &[
                        (udp_h1, "198.51.100.10:5353"),
                        (udp_h2, "198.51.100.20:53"),
                    ] {
                        let us = sockets.get_mut::<smol_udp::Socket>(uh);
                        while us.can_recv() && us.can_send() {
                            let mut buf = [0u8; 4096];
                            if let Ok((n, meta)) = us.recv_slice(&mut buf) {
                                let mut reply = format!("WG_UDP[{label}]:").into_bytes();
                                reply.extend_from_slice(&buf[..n]);
                                let _ = us.send_slice(&reply, meta.endpoint);
                                prog = true;
                            }
                        }
                    }

                    if !prog {
                        break;
                    }
                }

                while let Some(ip_pkt) = dev.tx_queue.pop_front() {
                    if let Ok(wg_pkt) = tunnel.encapsulate_transport(&ip_pkt) {
                        let _ = wire_tx.send(wg_pkt);
                    }
                }

                let delay = iface
                    .poll_delay(smol_now(epoch), &sockets)
                    .map(|d| Duration::from_micros(d.total_micros()))
                    .unwrap_or(Duration::from_millis(50));

                tokio::select! {
                    () = cancel.cancelled() => break,
                    () = tokio::time::sleep(delay) => {}
                    maybe_pkt = wire_rx.recv() => {
                        let Some(pkt) = maybe_pkt else { break; };
                        match tunnel.decapsulate(&pkt) {
                            Ok(DecapsulatedWgPacket::HandshakeResponseToSend(resp)) => {
                                let _ = wire_tx.send(resp);
                            }
                            Ok(DecapsulatedWgPacket::IpPacket(ip)) => {
                                dev.rx_queue.push_back(ip);
                            }
                            _ => {}
                        }
                    }
                }
            }
        });
    }

    #[tokio::test]
    async fn wireguard_smoltcp_multiplexed_tcp_packetaddr_udp_and_anti_recursion() {
        let inst = v2ray_core::Instance::new(
            v2ray_proto::v2ray::core::Config::default(),
            Arc::new(ComponentRegistry::new()),
        )
        .await
        .unwrap();
        let handle = inst.handle();

        let (_ctrl, persist) = DeferredStorageController::new();
        let root_env = RootEnv::new(
            Arc::new(SandboxedFileSystem::from_env_or_cwd()),
            persist,
            CancellationToken::new(),
        );
        let proxy_env = root_env.proxy_environment("owg_out");

        // Restricted mode + listen_on_system_network must fail config validation!
        assert!(WireguardOutbound::new(
            &WireguardConfig {
                restricted: true,
                listen_on_system_network: true,
                ..WireguardConfig::default()
            },
            proxy_env.clone(),
            handle.clone(),
        )
        .is_err());

        let client_priv = [0x41u8; 32];
        let server_priv = [0x52u8; 32];
        let psk = [0x63u8; 32];
        let client_pub = *PublicKey::from(&StaticSecret::from(client_priv)).as_bytes();
        let server_pub = *PublicKey::from(&StaticSecret::from(server_priv)).as_bytes();

        let (c2s_tx, c2s_rx) = mpsc::unbounded_channel();
        let (s2c_tx, s2c_rx) = mpsc::unbounded_channel();
        let server_cancel = CancellationToken::new();
        spawn_virtual_wg_responder_server(
            server_priv,
            client_pub,
            psk,
            c2s_rx,
            s2c_tx,
            server_cancel.clone(),
        );

        let dialer = InMemWgUdpDialer {
            client_conn: Mutex::new(Some(Box::new(ChannelPacketConn {
                tx: c2s_tx,
                rx: AsyncMutex::new(s2c_rx),
                peer_dest: Destination::udp(Address::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)), 51820),
            }))),
        };

        let wg_cfg = WireguardConfig {
            wg_device: Some(DeviceConfig {
                private_key: client_priv.to_vec(),
                listen_port: 0,
                peers: vec![PeerConfig {
                    public_key: server_pub.to_vec(),
                    preshared_key: psk.to_vec(),
                    allowed_ips: vec!["0.0.0.0/0".into(), "::/0".into()],
                    endpoint: "127.0.0.1:51820".into(),
                    persistent_keepalive_interval: 25,
                }],
                mtu: 1420,
            }),
            stack: Some(GvisorStackConfig {
                mtu: 1420,
                ips: vec![ProtoCidr {
                    ip: vec![10, 0, 0, 2],
                    prefix: 32,
                    ..ProtoCidr::default()
                }],
                ..GvisorStackConfig::default()
            }),
            outbound_packet_encoding: PacketAddrType::None as i32,
            listen_on_system_network: false,
            domain_strategy: DomainStrategy::AsIs as i32,
            outbound_no_receive_timeout_sec: Some(60),
            restricted: true,
        };

        let outbound = Arc::new(WireguardOutbound::new(&wg_cfg, proxy_env, handle).unwrap());

        // 0. Anti-self-recursion check must reject recursive underlay invocation!
        {
            let (app_l, proxy_l) = link_pair(PipeOptions::default());
            drop(app_l);
            let mut rec_ctx = outbound.make_underlay_ctx(&SessionContext::new());
            rec_ctx.outbound = Some(OutboundSessionInfo::new(Destination::udp(
                Address::parse("127.0.0.1"),
                51820,
            )));
            assert!(outbound.process(&mut rec_ctx, proxy_l, &dialer).await.is_err());
        }

        // 1. Full L3+L4 Userspace TCP Stream over Noise_IKpsk2 WireGuard tunnel!
        {
            let (app_l, proxy_l) = link_pair(PipeOptions::default());
            let mut ctx = SessionContext::new();
            ctx.outbound = Some(OutboundSessionInfo::new(Destination::tcp(
                Address::parse("198.51.100.10"),
                8080,
            )));

            let mut app_stream = LinkAsyncStream::new(app_l);
            let io_fut = tokio::spawn(async move {
                app_stream
                    .write_all(b"wireguard-userspace-smoltcp-stream!")
                    .await
                    .unwrap();
                app_stream.shutdown().await.unwrap();
                let mut res = Vec::new();
                app_stream.read_to_end(&mut res).await.unwrap();
                res
            });

            outbound.process(&mut ctx, proxy_l, &dialer).await.unwrap();
            let got = io_fut.await.unwrap();
            assert_eq!(got, b"WG_TCP:wireguard-userspace-smoltcp-stream!");
        }

        // 2. Concurrent PacketAddr Full-Cone UDP across 2 distinct remote IPs reusing the SAME WireGuard session!
        {
            let (app_l, proxy_l) = link_pair(PipeOptions::default());
            let mut ctx = SessionContext::new();
            ctx.outbound = Some(OutboundSessionInfo::new(packet_addr_destination()));

            let sa1: SocketAddr = "198.51.100.10:5353".parse().unwrap();
            let sa2: SocketAddr = "198.51.100.20:53".parse().unwrap();
            let mut mb = MultiBuffer::new();
            mb.push(IoBuffer::from_slice(&encode_packet_addr_packet(
                sa1, b"mdns-q",
            )));
            mb.push(IoBuffer::from_slice(&encode_packet_addr_packet(
                sa2, b"dns-q",
            )));
            app_l.writer.write_multi_buffer(mb).await.unwrap();

            let cancel_c = ctx.cancel.clone();
            let reader_fut = tokio::spawn(async move {
                let mut responses = Vec::new();
                while responses.len() < 2 {
                    let rmb = app_l.reader.read_multi_buffer().await.unwrap().unwrap();
                    for b in rmb {
                        let (src, data) = decode_packet_addr_packet(b.as_slice()).unwrap();
                        responses.push((src, data.to_vec()));
                    }
                }
                cancel_c.cancel();
                app_l.writer.close();
                responses
            });

            let _ = outbound.process(&mut ctx, proxy_l, &dialer).await;
            let got = reader_fut.await.unwrap();
            assert!(got.contains(&(sa1, b"WG_UDP[198.51.100.10:5353]:mdns-q".to_vec())));
            assert!(got.contains(&(sa2, b"WG_UDP[198.51.100.20:53]:dns-q".to_vec())));
        }

        server_cancel.cancel();
        root_env.close_all().await;
    }

    #[test]
    fn wireguard_allowed_ips_rpf_and_responder_next_session_promotion() {
        let priv_a = [0x11u8; 32];
        let priv_b = [0x22u8; 32];
        let pub_a = *PublicKey::from(&StaticSecret::from(priv_a)).as_bytes();
        let pub_b = *PublicKey::from(&StaticSecret::from(priv_b)).as_bytes();

        let peer0 = RuntimePeerEntry {
            tunnel: WgPeerTunnel::new(priv_a, pub_b, None),
            endpoint: Destination::udp(Address::localhost_v4(), 51820),
            allowed_ips: vec![AllowedCidr::parse("10.10.0.0/16").unwrap()],
            persistent_keepalive: None,
            queued_l3: VecDeque::new(),
        };
        let peers = vec![peer0];

        // Unmatched destination IP must return `None` (NEVER fall back to peer 0!).
        assert_eq!(
            pick_peer_for_ip(&peers, IpAddr::V4(Ipv4Addr::new(10, 10, 1, 2))),
            Some(0)
        );
        assert_eq!(
            pick_peer_for_ip(&peers, IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))),
            None
        );
        // RPF source filtering
        assert!(peer_allows_source_ip(
            &peers[0],
            IpAddr::V4(Ipv4Addr::new(10, 10, 5, 5))
        ));
        assert!(!peer_allows_source_ip(
            &peers[0],
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))
        ));

        // Responder `next_session` must NOT replace `current_session` until initiator sends valid Type 4!
        let mut init = WgPeerTunnel::new(priv_a, pub_b, None);
        let mut resp = WgPeerTunnel::new(priv_b, pub_a, None);
        let m1 = init.format_handshake_initiation().unwrap();
        let m2 = match resp.decapsulate(&m1).unwrap() {
            DecapsulatedWgPacket::HandshakeResponseToSend(r) => r,
            other => panic!("unexpected {other:?}"),
        };
        assert!(resp.current_session.is_none());
        assert!(resp.next_session.is_some());
        assert_eq!(init.decapsulate(&m2).unwrap(), DecapsulatedWgPacket::HandshakeCompleted);

        // Once initiator sends its first Type 4 (keepalive), responder promotes `next_session` -> `current_session`!
        let ka = init.encapsulate_transport(&[]).unwrap();
        assert_eq!(resp.decapsulate(&ka).unwrap(), DecapsulatedWgPacket::Keepalive);
        assert!(resp.current_session.is_some());
        assert!(resp.next_session.is_none());
    }
}
