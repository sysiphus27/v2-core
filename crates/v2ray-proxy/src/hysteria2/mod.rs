//! Hysteria2 QUIC / HTTP/3 Proxy & Transport (`proxy/hysteria2/**` & `transport/internet/hysteria2/**`).
//!
//! 100% Pure-Rust implementation (zero `ring` / `aws-lc-rs` / C dependencies):
//! - **Salamander**: `Blake2b256(psk || 8B_salt)` UDP XOR packet obfuscator & `quinn::AsyncUdpSocket`.
//! - **`BrutalController`**: `quinn_proto::congestion::{Controller, ControllerFactory}` implementing
//!   `cwnd = max(mtu * 4, bps * rtt * 1.25 / ack_rate)` over a 5-second sliding packet-loss window.
//! - **Wire Codecs**: RFC 9000 QUIC varints, `0x401` TCP request & response frames, HTTP/3 + QPACK
//!   (including RFC 7541/9204 Huffman decoding) `/authenticate` (`:status = 233`) handshake, and
//!   QUIC Unreliable Datagram (RFC 9221) MTU fragmentation & out-of-order reassembly.
//! - **`Hysteria2Inbound` / `Hysteria2Outbound` / `Hysteria2Transport`**: Full TCP, mono-UDP, and
//!   `PacketAddr` Full-Cone UDP tunneling with connection pooling in `ScopedTransientStorage`.

use crate::common::{
    relay_stream_and_link, try_read_first_payload, InboundUdpRelay, PacketAddrLinkAdapter,
    RoundRobinPicker, FIRST_PAYLOAD_TIMEOUT,
};
use async_trait::async_trait;
use blake2::digest::consts::U32;
use blake2::{Blake2b, Digest as _};
use dashmap::DashMap;
use parking_lot::Mutex;
use prost_types::Any;
use quinn::udp::{RecvMeta, Transmit};
use quinn::{
    AsyncUdpSocket, Connection as QuinnConnection, Endpoint, RecvStream, Runtime, SendStream,
    TokioRuntime, UdpPoller,
};
use quinn_proto::congestion::{Controller, ControllerFactory, ControllerMetrics};
use quinn_proto::{RttEstimator, TransportConfig as QuinnTransportConfig, VarInt};
use rand::{Rng, RngCore};
use std::any::Any as StdAny;
use std::collections::{HashMap, VecDeque};
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{mpsc, Mutex as AsyncMutex, Notify};
use tokio_util::sync::CancellationToken;
use v2ray_common::{
    ActivityTimer, Address, ConnectionMeta, Destination, InboundSessionInfo, IoBuffer, Link,
    MultiBuffer, Network, SessionContext, V2Error, V2Result,
};
use v2ray_core::{
    BoxedTransportListener, BoxedTransportStream, ComponentRegistry, Dialer, Dispatcher,
    DnsClient, InboundProxy, InstanceHandle, IpOption, OnInboundConnection, OutboundProxy,
    PolicyManager, ProxyEnv, SessionPolicy, TransientLifecycle, TransportEnv, TransportListener,
    TransportPlugin,
};
use v2ray_proto::v2ray::core::common::protocol::ServerEndpoint;
use v2ray_proto::v2ray::core::net::packetaddr::PacketAddrType;
use v2ray_proto::v2ray::core::proxy::hysteria2::{ClientConfig, ServerConfig};
use v2ray_proto::v2ray::core::transport::internet::{
    hysteria2::Config as Hy2TransportConfig, tls::Config as TlsConfig, StreamConfig,
};
use v2ray_proto::{strip_type_url, unpack_any};

type Blake2b256 = Blake2b<U32>;

/// Official Hysteria2 TCP stream frame identifier (`0x401`).
pub const FRAME_TYPE_TCP_REQUEST: u64 = 0x401;
/// Official Hysteria2 HTTP/3 `/authenticate` success status code (`233`).
pub const HY2_AUTH_STATUS_OK: u16 = 233;
/// Maximum address length permitted in Hysteria2 TCP/UDP headers (`2048`).
pub const HY2_MAX_ADDRESS_LEN: usize = 2048;
/// Maximum padding length permitted in Hysteria2 TCP request/response headers (`4096`).
pub const HY2_MAX_PADDING_LEN: usize = 4096;
/// Go error message when UDP is attempted without Hysteria2 UDP extension (`conn.go:15`).
pub const CAN_NOT_USE_UDP_EXTENSION: &str = "Only hysteria2 proxy protocol can use udpExtension.";
/// Go error message when TLS is missing (`conn.go:16`).
pub const HY2_MUST_NEED_TLS: &str = "Hysteria2 based on QUIC that requires TLS.";

const PADDING_CHARS: &[u8; 62] =
    b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
const BYTES_PER_MBPS: u64 = 1_000_000 / 8;

const ALPN_MARKER_HY2_TCP: &str = "h3-hy2-tcp";
const ALPN_MARKER_HY2_UDP: &str = "h3-hy2-udp";

// ============================================================================
// 1. Salamander `Blake2b256(psk || 8B_salt)` UDP Packet Obfuscator
// ============================================================================

pub const SALAMANDER_SALT_LEN: usize = 8;

#[derive(Clone, Debug)]
pub struct SalamanderObfuscator {
    psk: Arc<[u8]>,
}

impl SalamanderObfuscator {
    pub fn new(psk: impl AsRef<[u8]>) -> Self {
        Self {
            psk: Arc::from(psk.as_ref()),
        }
    }

    #[inline]
    fn keystream(&self, salt: &[u8; SALAMANDER_SALT_LEN]) -> [u8; 32] {
        let mut h = Blake2b256::new();
        h.update(self.psk.as_ref());
        h.update(salt);
        h.finalize().into()
    }

    /// Deterministically obfuscate `plaintext` with an explicit 8-byte salt.
    pub fn obfuscate_with_salt(
        &self,
        salt: &[u8; SALAMANDER_SALT_LEN],
        plaintext: &[u8],
    ) -> Vec<u8> {
        let ks = self.keystream(salt);
        let mut out = Vec::with_capacity(SALAMANDER_SALT_LEN + plaintext.len());
        out.extend_from_slice(salt);
        for (i, &b) in plaintext.iter().enumerate() {
            out.push(b ^ ks[i & 31]);
        }
        out
    }

    /// Obfuscate a UDP datagram with a random 8-byte salt: `[salt (8B) | payload ^ Blake2b256(psk || salt)]`.
    pub fn obfuscate(&self, plaintext: &[u8]) -> Vec<u8> {
        let mut salt = [0u8; SALAMANDER_SALT_LEN];
        rand::thread_rng().fill_bytes(&mut salt);
        self.obfuscate_with_salt(&salt, plaintext)
    }

    /// Deobfuscate a Salamander UDP datagram, returning the recovered QUIC packet bytes.
    pub fn deobfuscate(&self, wire: &[u8]) -> V2Result<Vec<u8>> {
        if wire.len() <= SALAMANDER_SALT_LEN {
            return Err(V2Error::protocol(
                "Salamander UDP packet shorter than 8-byte salt + payload",
            ));
        }
        let mut salt = [0u8; SALAMANDER_SALT_LEN];
        salt.copy_from_slice(&wire[..SALAMANDER_SALT_LEN]);
        let ks = self.keystream(&salt);
        let body = &wire[SALAMANDER_SALT_LEN..];
        let mut out = Vec::with_capacity(body.len());
        for (i, &b) in body.iter().enumerate() {
            out.push(b ^ ks[i & 31]);
        }
        Ok(out)
    }
}

/// `quinn::AsyncUdpSocket` wrapper transparently applying optional Salamander UDP obfuscation.
pub struct SalamanderUdpSocket {
    inner: Arc<dyn AsyncUdpSocket>,
    obfs: Option<SalamanderObfuscator>,
}

impl SalamanderUdpSocket {
    pub fn wrap_std(
        sock: std::net::UdpSocket,
        obfs: Option<SalamanderObfuscator>,
    ) -> io::Result<Arc<dyn AsyncUdpSocket>> {
        let inner = TokioRuntime.wrap_udp_socket(sock)?;
        if obfs.is_none() {
            return Ok(inner);
        }
        Ok(Arc::new(Self { inner, obfs }))
    }
}

impl std::fmt::Debug for SalamanderUdpSocket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SalamanderUdpSocket")
            .field("inner", &self.inner)
            .field("obfuscated", &self.obfs.is_some())
            .finish()
    }
}

impl AsyncUdpSocket for SalamanderUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Arc::clone(&self.inner).create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        let Some(obfs) = &self.obfs else {
            return self.inner.try_send(transmit);
        };
        if let Some(seg_sz) = transmit.segment_size {
            for seg in transmit.contents.chunks(seg_sz) {
                let obf = obfs.obfuscate(seg);
                let single = Transmit {
                    destination: transmit.destination,
                    ecn: transmit.ecn,
                    contents: &obf,
                    segment_size: None,
                    src_ip: transmit.src_ip,
                };
                self.inner.try_send(&single)?;
            }
            Ok(())
        } else {
            let obf = obfs.obfuscate(transmit.contents);
            let wrapped = Transmit {
                destination: transmit.destination,
                ecn: transmit.ecn,
                contents: &obf,
                segment_size: None,
                src_ip: transmit.src_ip,
            };
            self.inner.try_send(&wrapped)
        }
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let Some(obfs) = &self.obfs else {
            return self.inner.poll_recv(cx, bufs, meta);
        };
        loop {
            let count = match self.inner.poll_recv(cx, bufs, meta) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(n)) => n,
            };
            let mut valid = 0usize;
            for i in 0..count {
                let raw_len = meta[i].len;
                if let Ok(plain) = obfs.deobfuscate(&bufs[i][..raw_len]) {
                    if plain.len() <= bufs[valid].len() {
                        bufs[valid][..plain.len()].copy_from_slice(&plain);
                        let mut m = meta[i];
                        m.len = plain.len();
                        m.stride = plain.len();
                        meta[valid] = m;
                        valid += 1;
                    }
                }
            }
            if valid > 0 {
                return Poll::Ready(Ok(valid));
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        if self.obfs.is_some() {
            1
        } else {
            self.inner.max_transmit_segments()
        }
    }

    fn max_receive_segments(&self) -> usize {
        if self.obfs.is_some() {
            1
        } else {
            self.inner.max_receive_segments()
        }
    }
}

// ============================================================================
// 2. Pure-Rust Hysteria2 `BrutalController` (`quinn_proto::congestion::Controller`)
// ============================================================================

const BRUTAL_BUCKET_COUNT: usize = 5;
const BRUTAL_MIN_SAMPLE_PKTS: u64 = 50;
const BRUTAL_MIN_ACK_RATE: f64 = 0.2; // Max 5x loss compensation
const BRUTAL_CWND_MULTIPLIER: f64 = 1.25;
const BRUTAL_MIN_WINDOW_PACKETS: u64 = 4;
const BRUTAL_INITIAL_RTT: Duration = Duration::from_millis(100);

/// Thread-safe handle allowing HTTP/3 `/authenticate` bandwidth negotiation to update the live
/// target transmit rate (in bytes/sec) of an active QUIC connection's `BrutalController`.
#[derive(Clone, Debug)]
pub struct SharedBrutalRate(Arc<AtomicU64>);

impl SharedBrutalRate {
    pub fn new(initial_bps: u64) -> Self {
        Self(Arc::new(AtomicU64::new(initial_bps.max(65_536))))
    }

    #[inline]
    pub fn get_bps(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn set_bps(&self, bps: u64) {
        self.0.store(bps.max(65_536), Ordering::Relaxed);
    }
}

#[derive(Clone, Debug)]
pub struct BrutalConfig {
    rate: SharedBrutalRate,
}

impl BrutalConfig {
    pub fn new(rate: SharedBrutalRate) -> Self {
        Self { rate }
    }

    pub fn from_bps(bps: u64) -> Self {
        Self {
            rate: SharedBrutalRate::new(bps),
        }
    }
}

impl ControllerFactory for BrutalConfig {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(BrutalController::new(
            self.rate.clone(),
            now,
            u64::from(current_mtu.max(1200)),
        ))
    }
}

/// Pure-Rust Hysteria2 **Brutal** constant-target-rate congestion controller:
///
/// $$\text{cwnd} = \max\left(4 \cdot \text{MTU},\; \frac{\text{bps} \times \text{RTT} \times 1.25}{\text{ack\_rate}}\right)$$
///
/// where $\text{ack\_rate} \in [0.2, 1.0]$ is computed over a 5-second sliding window of
/// acknowledged vs. lost packets (defaulting to $1.0$ when total samples $< 50$).
#[derive(Clone, Debug)]
pub struct BrutalController {
    rate: SharedBrutalRate,
    anchor: Instant,
    mtu: u64,
    cwnd: u64,
    last_rtt: Duration,
    /// `(sec_offset, ack_pkts, lost_pkts)` for 5 one-second buckets.
    slots: [(u64, u64, u64); BRUTAL_BUCKET_COUNT],
}

impl BrutalController {
    pub fn new(rate: SharedBrutalRate, now: Instant, mtu: u64) -> Self {
        let mtu = mtu.max(1200);
        let initial_cwnd = (((rate.get_bps() as f64)
            * BRUTAL_INITIAL_RTT.as_secs_f64()
            * BRUTAL_CWND_MULTIPLIER) as u64)
            .max(mtu * BRUTAL_MIN_WINDOW_PACKETS);
        Self {
            rate,
            anchor: now,
            mtu,
            cwnd: initial_cwnd,
            last_rtt: BRUTAL_INITIAL_RTT,
            slots: [(u64::MAX, 0, 0); BRUTAL_BUCKET_COUNT],
        }
    }

    #[inline]
    fn bytes_to_pkts(&self, bytes: u64) -> u64 {
        if bytes == 0 {
            0
        } else {
            bytes.div_ceil(self.mtu.max(1))
        }
    }

    #[inline]
    fn sec_offset(&self, now: Instant) -> u64 {
        now.saturating_duration_since(self.anchor).as_secs()
    }

    fn record_sample(&mut self, now: Instant, ack_pkts: u64, lost_pkts: u64) {
        let sec = self.sec_offset(now);
        let idx = (sec as usize) % BRUTAL_BUCKET_COUNT;
        if self.slots[idx].0 != sec {
            self.slots[idx] = (sec, 0, 0);
        }
        self.slots[idx].1 = self.slots[idx].1.saturating_add(ack_pkts);
        self.slots[idx].2 = self.slots[idx].2.saturating_add(lost_pkts);
    }

    pub fn current_ack_rate(&self, now: Instant) -> f64 {
        let cur_sec = self.sec_offset(now);
        let (mut total_ack, mut total_lost) = (0u64, 0u64);
        for &(slot_sec, ack, lost) in &self.slots {
            if slot_sec != u64::MAX && cur_sec.saturating_sub(slot_sec) < BRUTAL_BUCKET_COUNT as u64
            {
                total_ack = total_ack.saturating_add(ack);
                total_lost = total_lost.saturating_add(lost);
            }
        }
        let total = total_ack.saturating_add(total_lost);
        if total < BRUTAL_MIN_SAMPLE_PKTS {
            1.0
        } else {
            ((total_ack as f64) / (total as f64)).max(BRUTAL_MIN_ACK_RATE)
        }
    }

    pub fn recompute_window(&mut self, now: Instant, rtt: Duration) {
        let effective_rtt = if rtt.is_zero() {
            BRUTAL_INITIAL_RTT
        } else {
            rtt.max(Duration::from_millis(5))
        };
        self.last_rtt = effective_rtt;
        let ack_rate = self.current_ack_rate(now);
        let bps = self.rate.get_bps() as f64;
        let target_window =
            ((bps * effective_rtt.as_secs_f64() * BRUTAL_CWND_MULTIPLIER) / ack_rate) as u64;
        self.cwnd = target_window.max(self.mtu * BRUTAL_MIN_WINDOW_PACKETS);
    }
}

impl Controller for BrutalController {
    fn on_ack(
        &mut self,
        now: Instant,
        _sent: Instant,
        bytes: u64,
        _app_limited: bool,
        rtt: &RttEstimator,
    ) {
        let pkts = self.bytes_to_pkts(bytes);
        self.record_sample(now, pkts, 0);
        // Official Hysteria2 Brutal uses min_rtt (or smoothed get() if min allows) to resist bufferbloat inflation.
        let rtt_sample = rtt.min().max(Duration::from_millis(5));
        self.recompute_window(now, rtt_sample);
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        _sent: Instant,
        _is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        if lost_bytes > 0 {
            let pkts = self.bytes_to_pkts(lost_bytes);
            self.record_sample(now, 0, pkts);
            self.recompute_window(now, self.last_rtt);
        }
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.mtu = u64::from(new_mtu).max(1200);
        self.cwnd = self.cwnd.max(self.mtu * BRUTAL_MIN_WINDOW_PACKETS);
    }

    fn window(&self) -> u64 {
        self.cwnd
    }

    fn metrics(&self) -> ControllerMetrics {
        let mut m = ControllerMetrics::default();
        m.congestion_window = self.cwnd;
        m.pacing_rate = Some(self.rate.get_bps().saturating_mul(8));
        m
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        self.cwnd
    }

    fn into_any(self: Box<Self>) -> Box<dyn StdAny> {
        self
    }
}

// ============================================================================
// 3. QUIC VarInt Codec (RFC 9000 §16) & Hysteria2 TCP / UDP / HTTP/3 Wire Codecs
// ============================================================================

pub const QUIC_VARINT_MAX: u64 = (1u64 << 62) - 1;

#[inline]
pub fn varint_len(val: u64) -> V2Result<usize> {
    if val <= 0x3f {
        Ok(1)
    } else if val <= 0x3fff {
        Ok(2)
    } else if val <= 0x3fff_ffff {
        Ok(4)
    } else if val <= QUIC_VARINT_MAX {
        Ok(8)
    } else {
        Err(V2Error::protocol("QUIC varint exceeds 2^62 - 1"))
    }
}

pub fn encode_varint(buf: &mut Vec<u8>, val: u64) -> V2Result<usize> {
    if val <= 0x3f {
        buf.push(val as u8);
        Ok(1)
    } else if val <= 0x3fff {
        let w = (val as u16) | 0x4000;
        buf.extend_from_slice(&w.to_be_bytes());
        Ok(2)
    } else if val <= 0x3fff_ffff {
        let w = (val as u32) | 0x8000_0000;
        buf.extend_from_slice(&w.to_be_bytes());
        Ok(4)
    } else if val <= QUIC_VARINT_MAX {
        let w = val | 0xc000_0000_0000_0000;
        buf.extend_from_slice(&w.to_be_bytes());
        Ok(8)
    } else {
        Err(V2Error::protocol("QUIC varint exceeds 2^62 - 1"))
    }
}

pub fn decode_varint(data: &[u8]) -> V2Result<(u64, usize)> {
    if data.is_empty() {
        return Err(V2Error::protocol("empty QUIC varint"));
    }
    let first = data[0];
    let len = 1usize << (first >> 6);
    if data.len() < len {
        return Err(V2Error::protocol("truncated QUIC varint"));
    }
    let val = match len {
        1 => u64::from(first & 0x3f),
        2 => u64::from(u16::from_be_bytes([first & 0x3f, data[1]])),
        4 => u64::from(u32::from_be_bytes([
            first & 0x3f,
            data[1],
            data[2],
            data[3],
        ])),
        8 => u64::from_be_bytes([
            first & 0x3f,
            data[1],
            data[2],
            data[3],
            data[4],
            data[5],
            data[6],
            data[7],
        ]),
        _ => unreachable!(),
    };
    Ok((val, len))
}

pub async fn read_varint<R: AsyncRead + Unpin>(reader: &mut R) -> V2Result<u64> {
    let mut first = [0u8; 1];
    reader.read_exact(&mut first).await?;
    let len = 1usize << (first[0] >> 6);
    let mut buf = [0u8; 8];
    buf[0] = first[0] & 0x3f;
    if len > 1 {
        reader.read_exact(&mut buf[1..len]).await?;
    }
    let val = match len {
        1 => u64::from(buf[0]),
        2 => u64::from(u16::from_be_bytes([buf[0], buf[1]])),
        4 => u64::from(u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]])),
        8 => u64::from_be_bytes(buf),
        _ => unreachable!(),
    };
    Ok(val)
}

pub async fn write_varint<W: AsyncWrite + Unpin>(writer: &mut W, val: u64) -> V2Result<()> {
    let mut tmp = Vec::with_capacity(8);
    encode_varint(&mut tmp, val)?;
    writer.write_all(&tmp).await?;
    Ok(())
}

fn generate_random_padding(len: usize) -> Vec<u8> {
    let mut rng = rand::thread_rng();
    let mut pad = vec![0u8; len];
    for b in &mut pad {
        *b = PADDING_CHARS[rng.gen_range(0..PADDING_CHARS.len())];
    }
    pad
}

fn random_tcp_req_padding() -> Vec<u8> {
    let len = rand::thread_rng().gen_range(64..512);
    generate_random_padding(len)
}

fn random_tcp_resp_padding() -> Vec<u8> {
    let len = rand::thread_rng().gen_range(128..512);
    generate_random_padding(len)
}

/// Format `Destination` as `"host:port"` (`"[v6]:port"` for IPv6).
pub fn format_hy2_net_addr(dest: &Destination) -> String {
    match &dest.address {
        Address::Ip(IpAddr::V4(v4)) => format!("{v4}:{}", dest.port),
        Address::Ip(IpAddr::V6(v6)) => format!("[{v6}]:{}", dest.port),
        Address::Domain(d) => format!("{d}:{}", dest.port),
    }
}

/// Parse `"host:port"` or `"[v6]:port"` into `(Address, u16)`.
pub fn parse_hy2_net_addr(addr_str: &str) -> V2Result<(Address, u16)> {
    if addr_str.is_empty() || addr_str.len() > HY2_MAX_ADDRESS_LEN {
        return Err(V2Error::protocol("invalid Hysteria2 address length"));
    }
    if let Some(rest) = addr_str.strip_prefix('[') {
        let (host, port_part) = rest
            .rsplit_once("]:")
            .ok_or_else(|| V2Error::protocol("malformed bracketed IPv6 host:port"))?;
        let port: u16 = port_part
            .parse()
            .map_err(|_| V2Error::protocol("invalid port in Hysteria2 address"))?;
        let ip: Ipv6Addr = host
            .parse()
            .map_err(|_| V2Error::protocol("invalid IPv6 literal in Hysteria2 address"))?;
        Ok((Address::Ip(IpAddr::V6(ip)), port))
    } else {
        let (host, port_part) = addr_str
            .rsplit_once(':')
            .ok_or_else(|| V2Error::protocol("missing `:port` in Hysteria2 address"))?;
        let port: u16 = port_part
            .parse()
            .map_err(|_| V2Error::protocol("invalid port in Hysteria2 address"))?;
        Ok((Address::parse(host), port))
    }
}

/// Encode `[varint addr_len][addr:port][varint pad_len][padding]` (body after `[varint 0x401]`).
pub fn encode_tcp_request_body(addr: &str, padding: &[u8]) -> V2Result<Vec<u8>> {
    if addr.len() > HY2_MAX_ADDRESS_LEN {
        return Err(V2Error::protocol(format!(
            "Hysteria2 address too long: {}",
            addr.len()
        )));
    }
    if padding.len() > HY2_MAX_PADDING_LEN {
        return Err(V2Error::protocol("Hysteria2 padding too long"));
    }
    let mut out = Vec::with_capacity(16 + addr.len() + padding.len());
    encode_varint(&mut out, addr.len() as u64)?;
    out.extend_from_slice(addr.as_bytes());
    encode_varint(&mut out, padding.len() as u64)?;
    out.extend_from_slice(padding);
    Ok(out)
}

/// Encode full Hysteria2 TCP request: `[varint 0x401][varint addr_len][addr:port][varint pad_len][padding]`.
pub fn encode_tcp_request(addr: &str, padding: &[u8]) -> V2Result<Vec<u8>> {
    let mut out = Vec::with_capacity(2 + 16 + addr.len() + padding.len());
    encode_varint(&mut out, FRAME_TYPE_TCP_REQUEST)?;
    out.extend_from_slice(&encode_tcp_request_body(addr, padding)?);
    Ok(out)
}

/// Decode full `[varint 0x401][varint addr_len][addr:port][varint pad_len][padding]` from a slice,
/// returning `(addr_string, consumed_bytes)`.
pub fn decode_tcp_request(data: &[u8]) -> V2Result<(String, usize)> {
    let (ft, mut pos) = decode_varint(data)?;
    if ft != FRAME_TYPE_TCP_REQUEST {
        return Err(V2Error::protocol(format!(
            "unexpected Hysteria2 TCP frame type: 0x{ft:x}"
        )));
    }
    let (addr_len, n1) = decode_varint(&data[pos..])?;
    pos += n1;
    let addr_len = usize::try_from(addr_len)
        .ok()
        .filter(|&l| l > 0 && l <= HY2_MAX_ADDRESS_LEN)
        .ok_or_else(|| V2Error::protocol("Hysteria2 TCP request invalid addr_len"))?;
    if data.len() < pos + addr_len {
        return Err(V2Error::protocol("truncated Hysteria2 TCP request address"));
    }
    let addr = std::str::from_utf8(&data[pos..pos + addr_len])
        .map_err(|_| V2Error::protocol("invalid UTF-8 in Hysteria2 TCP request address"))?
        .to_owned();
    pos += addr_len;

    let (pad_len, n2) = decode_varint(&data[pos..])?;
    pos += n2;
    let pad_len = usize::try_from(pad_len)
        .ok()
        .filter(|&l| l <= HY2_MAX_PADDING_LEN)
        .ok_or_else(|| V2Error::protocol("Hysteria2 TCP request padding exceeds limit"))?;
    if data.len() < pos + pad_len {
        return Err(V2Error::protocol("truncated Hysteria2 TCP request padding"));
    }
    pos += pad_len;
    Ok((addr, pos))
}

pub async fn read_tcp_request_body<R: AsyncRead + Unpin>(reader: &mut R) -> V2Result<String> {
    let addr_len = read_varint(reader).await?;
    let addr_len = usize::try_from(addr_len)
        .ok()
        .filter(|&l| l > 0 && l <= HY2_MAX_ADDRESS_LEN)
        .ok_or_else(|| V2Error::protocol("Hysteria2 TCP request invalid addr_len"))?;
    let mut addr_buf = vec![0u8; addr_len];
    reader.read_exact(&mut addr_buf).await?;
    let addr = String::from_utf8(addr_buf)
        .map_err(|_| V2Error::protocol("invalid UTF-8 in Hysteria2 TCP address"))?;

    let pad_len = read_varint(reader).await?;
    let pad_len = usize::try_from(pad_len)
        .ok()
        .filter(|&l| l <= HY2_MAX_PADDING_LEN)
        .ok_or_else(|| V2Error::protocol("Hysteria2 TCP request padding exceeds limit"))?;
    if pad_len > 0 {
        let mut pad = vec![0u8; pad_len];
        reader.read_exact(&mut pad).await?;
    }
    Ok(addr)
}

pub async fn read_tcp_request<R: AsyncRead + Unpin>(reader: &mut R) -> V2Result<String> {
    let ft = read_varint(reader).await?;
    if ft != FRAME_TYPE_TCP_REQUEST {
        return Err(V2Error::protocol(format!(
            "unexpected Hysteria2 TCP frame type: 0x{ft:x}"
        )));
    }
    read_tcp_request_body(reader).await
}

/// Encode Hysteria2 TCP response: `[status: 1B (0x00=OK, 0x01=Err)][varint msg_len][msg][varint pad_len][padding]`.
pub fn encode_tcp_response(ok: bool, msg: &str, padding: &[u8]) -> V2Result<Vec<u8>> {
    if msg.len() > HY2_MAX_ADDRESS_LEN || padding.len() > HY2_MAX_PADDING_LEN {
        return Err(V2Error::protocol("Hysteria2 TCP response message/padding too long"));
    }
    let mut out = Vec::with_capacity(1 + 16 + msg.len() + padding.len());
    out.push(if ok { 0x00 } else { 0x01 });
    encode_varint(&mut out, msg.len() as u64)?;
    out.extend_from_slice(msg.as_bytes());
    encode_varint(&mut out, padding.len() as u64)?;
    out.extend_from_slice(padding);
    Ok(out)
}

pub fn decode_tcp_response(data: &[u8]) -> V2Result<(bool, String, usize)> {
    if data.is_empty() {
        return Err(V2Error::protocol("empty Hysteria2 TCP response"));
    }
    let status = data[0];
    let mut pos = 1usize;
    let (msg_len, n1) = decode_varint(&data[pos..])?;
    pos += n1;
    let msg_len = usize::try_from(msg_len)
        .ok()
        .filter(|&l| l <= HY2_MAX_ADDRESS_LEN)
        .ok_or_else(|| V2Error::protocol("Hysteria2 TCP response msg_len too large"))?;
    if data.len() < pos + msg_len {
        return Err(V2Error::protocol("truncated Hysteria2 TCP response msg"));
    }
    let msg = std::str::from_utf8(&data[pos..pos + msg_len])
        .map_err(|_| V2Error::protocol("invalid UTF-8 in Hysteria2 TCP response"))?
        .to_owned();
    pos += msg_len;

    let (pad_len, n2) = decode_varint(&data[pos..])?;
    pos += n2;
    let pad_len = usize::try_from(pad_len)
        .ok()
        .filter(|&l| l <= HY2_MAX_PADDING_LEN)
        .ok_or_else(|| V2Error::protocol("Hysteria2 TCP response pad_len too large"))?;
    if data.len() < pos + pad_len {
        return Err(V2Error::protocol("truncated Hysteria2 TCP response padding"));
    }
    pos += pad_len;
    Ok((status == 0x00, msg, pos))
}

pub async fn read_tcp_response<R: AsyncRead + Unpin>(reader: &mut R) -> V2Result<(bool, String)> {
    let mut status = [0u8; 1];
    reader.read_exact(&mut status).await?;
    let msg_len = read_varint(reader).await?;
    let msg_len = usize::try_from(msg_len)
        .ok()
        .filter(|&l| l <= HY2_MAX_ADDRESS_LEN)
        .ok_or_else(|| V2Error::protocol("Hysteria2 TCP response msg_len too large"))?;
    let mut msg_buf = vec![0u8; msg_len];
    if msg_len > 0 {
        reader.read_exact(&mut msg_buf).await?;
    }
    let msg = String::from_utf8(msg_buf)
        .map_err(|_| V2Error::protocol("invalid UTF-8 in Hysteria2 TCP response"))?;

    let pad_len = read_varint(reader).await?;
    let pad_len = usize::try_from(pad_len)
        .ok()
        .filter(|&l| l <= HY2_MAX_PADDING_LEN)
        .ok_or_else(|| V2Error::protocol("Hysteria2 TCP response pad_len too large"))?;
    if pad_len > 0 {
        let mut pad = vec![0u8; pad_len];
        reader.read_exact(&mut pad).await?;
    }
    Ok((status[0] == 0x00, msg))
}

// ============================================================================
// 4. Hysteria2 QUIC Datagram UDP Message, Fragmentation & Reassembly
// ============================================================================

/// Official Hysteria2 UDP datagram wire format (`transport/internet/hysteria2/conn.go:53-59`):
/// `[session_id: u32 BE][pkt_id: u16 BE][frag_id: u8][frag_count: u8][varint addr_len][addr:port][payload]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hy2UdpMessage {
    pub session_id: u32,
    pub pkt_id: u16,
    pub frag_id: u8,
    pub frag_count: u8,
    pub addr: String,
    pub data: Vec<u8>,
}

impl Hy2UdpMessage {
    pub fn header_len(&self) -> V2Result<usize> {
        Ok(4 + 2 + 1 + 1 + varint_len(self.addr.len() as u64)? + self.addr.len())
    }

    pub fn encode(&self) -> V2Result<Vec<u8>> {
        if self.addr.len() > HY2_MAX_ADDRESS_LEN {
            return Err(V2Error::protocol("Hysteria2 UDP address exceeds 2048 bytes"));
        }
        let hlen = self.header_len()?;
        let mut out = Vec::with_capacity(hlen + self.data.len());
        out.extend_from_slice(&self.session_id.to_be_bytes());
        out.extend_from_slice(&self.pkt_id.to_be_bytes());
        out.push(self.frag_id);
        out.push(self.frag_count);
        encode_varint(&mut out, self.addr.len() as u64)?;
        out.extend_from_slice(self.addr.as_bytes());
        out.extend_from_slice(&self.data);
        Ok(out)
    }

    pub fn decode(raw: &[u8]) -> V2Result<Self> {
        if raw.len() < 9 {
            return Err(V2Error::protocol("truncated Hysteria2 UDP datagram header"));
        }
        let session_id = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]);
        let pkt_id = u16::from_be_bytes([raw[4], raw[5]]);
        let frag_id = raw[6];
        let frag_count = raw[7];
        if frag_count == 0 || frag_id >= frag_count {
            return Err(V2Error::protocol("invalid Hysteria2 UDP fragment indices"));
        }
        let (addr_len, n) = decode_varint(&raw[8..])?;
        let addr_len = usize::try_from(addr_len)
            .ok()
            .filter(|&l| l <= HY2_MAX_ADDRESS_LEN)
            .ok_or_else(|| V2Error::protocol("Hysteria2 UDP address length out of range"))?;
        let addr_start = 8 + n;
        if raw.len() < addr_start + addr_len {
            return Err(V2Error::protocol("truncated Hysteria2 UDP address"));
        }
        let addr = std::str::from_utf8(&raw[addr_start..addr_start + addr_len])
            .map_err(|_| V2Error::protocol("invalid UTF-8 in Hysteria2 UDP address"))?
            .to_owned();
        let data = raw[addr_start + addr_len..].to_vec();
        Ok(Self {
            session_id,
            pkt_id,
            frag_id,
            frag_count,
            addr,
            data,
        })
    }
}

/// Automatically fragment a Hysteria2 UDP message so every encoded QUIC datagram fits within `max_datagram_size`.
pub fn fragment_udp_message(
    session_id: u32,
    pkt_id: u16,
    addr: &str,
    payload: &[u8],
    max_datagram_size: usize,
) -> V2Result<Vec<Hy2UdpMessage>> {
    if addr.len() > HY2_MAX_ADDRESS_LEN {
        return Err(V2Error::protocol("Hysteria2 UDP address exceeds 2048 bytes"));
    }
    let header_overhead = 8 + varint_len(addr.len() as u64)? + addr.len();
    if max_datagram_size <= header_overhead + 16 {
        return Err(V2Error::protocol(
            "QUIC max_datagram_size too small for Hysteria2 UDP header",
        ));
    }
    let max_chunk = max_datagram_size - header_overhead;
    if payload.len() <= max_chunk {
        return Ok(vec![Hy2UdpMessage {
            session_id,
            pkt_id,
            frag_id: 0,
            frag_count: 1,
            addr: addr.to_owned(),
            data: payload.to_vec(),
        }]);
    }

    let chunks_count = payload.len().div_ceil(max_chunk);
    if chunks_count > u8::MAX as usize {
        return Err(V2Error::protocol(
            "Hysteria2 UDP packet requires more than 255 fragments",
        ));
    }
    let frag_count = chunks_count as u8;
    let mut frags = Vec::with_capacity(chunks_count);
    for (idx, slice) in payload.chunks(max_chunk).enumerate() {
        frags.push(Hy2UdpMessage {
            session_id,
            pkt_id,
            frag_id: idx as u8,
            frag_count,
            addr: addr.to_owned(),
            data: slice.to_vec(),
        });
    }
    Ok(frags)
}

struct PartialUdpPacket {
    addr: String,
    frag_count: u8,
    received: usize,
    frags: Vec<Option<Vec<u8>>>,
    created_at: Instant,
}

/// Bounded out-of-order UDP datagram reassembler keyed by `(session_id, pkt_id)`.
pub struct Hy2UdpDefragmenter {
    entries: HashMap<(u32, u16), PartialUdpPacket>,
    order: VecDeque<(u32, u16)>,
    max_entries: usize,
    ttl: Duration,
}

impl Default for Hy2UdpDefragmenter {
    fn default() -> Self {
        Self::new(256, Duration::from_secs(10))
    }
}

impl Hy2UdpDefragmenter {
    pub fn new(max_entries: usize, ttl: Duration) -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
            max_entries: max_entries.max(8),
            ttl,
        }
    }

    /// Feed a decoded `Hy2UdpMessage`. Returns `Some((session_id, addr, full_payload))` once complete.
    pub fn feed(&mut self, msg: Hy2UdpMessage) -> Option<(u32, String, Vec<u8>)> {
        if msg.frag_count == 0 || msg.frag_id >= msg.frag_count {
            return None;
        }
        if msg.frag_count == 1 {
            return Some((msg.session_id, msg.addr, msg.data));
        }
        // Per Hysteria2 spec, fragmented packets (`frag_count > 1`) MUST carry a non-zero `pkt_id`.
        if msg.pkt_id == 0 {
            return None;
        }

        let now = Instant::now();
        let key = (msg.session_id, msg.pkt_id);

        if let Some(existing) = self.entries.get(&key) {
            if existing.frag_count != msg.frag_count
                || now.saturating_duration_since(existing.created_at) > self.ttl
            {
                self.entries.remove(&key);
                self.order.retain(|k| *k != key);
            }
        }

        if !self.entries.contains_key(&key) {
            // Prune any stale or expired entries at the front of `order` first (`REV-P2-08`).
            while let Some(front_k) = self.order.front().copied() {
                match self.entries.get(&front_k) {
                    None => {
                        self.order.pop_front();
                    }
                    Some(p) if now.saturating_duration_since(p.created_at) > self.ttl => {
                        self.order.pop_front();
                        self.entries.remove(&front_k);
                    }
                    Some(_) => break,
                }
            }
            while self.entries.len() >= self.max_entries {
                let Some(old_k) = self.order.pop_front() else {
                    break;
                };
                self.entries.remove(&old_k);
            }
            self.order.push_back(key);
            self.entries.insert(
                key,
                PartialUdpPacket {
                    addr: msg.addr.clone(),
                    frag_count: msg.frag_count,
                    received: 0,
                    frags: vec![None; msg.frag_count as usize],
                    created_at: now,
                },
            );
        }

        let entry = self.entries.get_mut(&key)?;
        if !msg.addr.is_empty() && entry.addr.is_empty() {
            entry.addr = msg.addr;
        }
        let slot = &mut entry.frags[msg.frag_id as usize];
        if slot.is_none() {
            *slot = Some(msg.data);
            entry.received += 1;
        }

        if entry.received < entry.frag_count as usize {
            return None;
        }

        let finished = self.entries.remove(&key)?;
        self.order.retain(|k| *k != key);
        let total_len: usize = finished
            .frags
            .iter()
            .map(|f| f.as_ref().map_or(0, Vec::len))
            .sum();
        let mut full = Vec::with_capacity(total_len);
        for f in finished.frags.into_iter().flatten() {
            full.extend_from_slice(&f);
        }
        Some((msg.session_id, finished.addr, full))
    }
}

// ============================================================================
// 5. Minimal Pure-Rust HTTP/3 + QPACK (RFC 9114 & RFC 9204 + Huffman) for `/auth`
// ============================================================================

const H3_STREAM_TYPE_CONTROL: u64 = 0x00;
const H3_FRAME_HEADERS: u64 = 0x01;
const H3_FRAME_SETTINGS: u64 = 0x04;
const H3_SETTINGS_QPACK_MAX_TABLE_CAPACITY: u64 = 0x01;
const H3_SETTINGS_QPACK_BLOCKED_STREAMS: u64 = 0x07;

const HUFF_CODES: [u32; 256] = [
    0x1ff8, 0x7fffd8, 0xfffffe2, 0xfffffe3, 0xfffffe4, 0xfffffe5, 0xfffffe6, 0xfffffe7, 0xfffffe8,
    0xffffea, 0x3ffffffc, 0xfffffe9, 0xfffffea, 0x3ffffffd, 0xfffffeb, 0xfffffec, 0xfffffed,
    0xfffffee, 0xfffffef, 0xffffff0, 0xffffff1, 0xffffff2, 0x3ffffffe, 0xffffff3, 0xffffff4,
    0xffffff5, 0xffffff6, 0xffffff7, 0xffffff8, 0xffffff9, 0xffffffa, 0xffffffb, 0x14, 0x3f8,
    0x3f9, 0xffa, 0x1ff9, 0x15, 0xf8, 0x7fa, 0x3fa, 0x3fb, 0xf9, 0x7fb, 0xfa, 0x16, 0x17, 0x18,
    0x0, 0x1, 0x2, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x5c, 0xfb, 0x7ffc, 0x20, 0xffb,
    0x3fc, 0x1ffa, 0x21, 0x5d, 0x5e, 0x5f, 0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68,
    0x69, 0x6a, 0x6b, 0x6c, 0x6d, 0x6e, 0x6f, 0x70, 0x71, 0x72, 0xfc, 0x73, 0xfd, 0x1ffb, 0x7fff0,
    0x1ffc, 0x3ffc, 0x22, 0x7ffd, 0x3, 0x23, 0x4, 0x24, 0x5, 0x25, 0x26, 0x27, 0x6, 0x74, 0x75,
    0x28, 0x29, 0x2a, 0x7, 0x2b, 0x76, 0x2c, 0x8, 0x9, 0x2d, 0x77, 0x78, 0x79, 0x7a, 0x7b, 0x7ffe,
    0x7fc, 0x3ffd, 0x1ffd, 0xffffffc, 0xfffe6, 0x3fffd2, 0xfffe7, 0xfffe8, 0x3fffd3, 0x3fffd4,
    0x3fffd5, 0x7fffd9, 0x3fffd6, 0x7fffda, 0x7fffdb, 0x7fffdc, 0x7fffdd, 0x7fffde, 0xffffeb,
    0x7fffdf, 0xffffec, 0xffffed, 0x3fffd7, 0x7fffe0, 0xffffee, 0x7fffe1, 0x7fffe2, 0x7fffe3,
    0x7fffe4, 0x1fffdc, 0x3fffd8, 0x7fffe5, 0x3fffd9, 0x7fffe6, 0x7fffe7, 0xffffef, 0x3fffda,
    0x1fffdd, 0xfffe9, 0x3fffdb, 0x3fffdc, 0x7fffe8, 0x7fffe9, 0x1fffde, 0x7fffea, 0x3fffdd,
    0x3fffde, 0xfffff0, 0x1fffdf, 0x3fffdf, 0x7fffeb, 0x7fffec, 0x1fffe0, 0x1fffe1, 0x3fffe0,
    0x1fffe2, 0x7fffed, 0x3fffe1, 0x7fffee, 0x7fffef, 0xfffea, 0x3fffe2, 0x3fffe3, 0x3fffe4,
    0x7ffff0, 0x3fffe5, 0x3fffe6, 0x7ffff1, 0x3ffffe0, 0x3ffffe1, 0xfffeb, 0x7fff1, 0x3fffe7,
    0x7ffff2, 0x3fffe8, 0x1ffffec, 0x3ffffe2, 0x3ffffe3, 0x3ffffe4, 0x7ffffde, 0x7ffffdf,
    0x3ffffe5, 0xfffff1, 0x1ffffed, 0x7fff2, 0x1fffe3, 0x3ffffe6, 0x7ffffe0, 0x7ffffe1, 0x3ffffe7,
    0x7ffffe2, 0xfffff2, 0x1fffe4, 0x1fffe5, 0x3ffffe8, 0x3ffffe9, 0xffffffd, 0x7ffffe3, 0x7ffffe4,
    0x7ffffe5, 0xfffec, 0xfffff3, 0xfffed, 0x1fffe6, 0x3fffe9, 0x1fffe7, 0x1fffe8, 0x7ffff3,
    0x3fffea, 0x3fffeb, 0x1ffffee, 0x1ffffef, 0xfffff4, 0xfffff5, 0x3ffffea, 0x7ffff4, 0x3ffffeb,
    0x7ffffe6, 0x3ffffec, 0x3ffffed, 0x7ffffe7, 0x7ffffe8, 0x7ffffe9, 0x7ffffea, 0x7ffffeb,
    0xffffffe, 0x7ffffec, 0x7ffffed, 0x7ffffee, 0x7ffffef, 0x7fffff0, 0x3ffffee,
];

const HUFF_LENS: [u8; 256] = [
    13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 30, 28,
    28, 28, 28, 28, 28, 28, 28, 28, 6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6, 5, 5,
    5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12, 10, 13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
    7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6, 15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6,
    6, 5, 6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11, 14, 13, 28, 20, 22, 20, 20, 22, 22, 22, 23, 22,
    23, 23, 23, 23, 23, 24, 23, 24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24, 22,
    21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23, 21, 21, 22, 21, 23, 22, 23, 23, 20,
    22, 22, 22, 23, 22, 22, 23, 26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25, 19,
    21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27, 20, 24, 20, 21, 22, 21, 21, 23, 22,
    22, 25, 25, 24, 24, 26, 23, 26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26,
];

#[derive(Clone, Copy, Default)]
struct HuffNode {
    children: [u16; 2],
    sym: Option<u8>,
}

fn huffman_trie() -> &'static [HuffNode] {
    static TRIE: OnceLock<Vec<HuffNode>> = OnceLock::new();
    TRIE.get_or_init(|| {
        let mut nodes = vec![HuffNode::default()];
        for sym in 0..256usize {
            let code = HUFF_CODES[sym];
            let len = HUFF_LENS[sym];
            let mut cur = 0usize;
            for bit_pos in (0..len).rev() {
                let bit = ((code >> bit_pos) & 1) as usize;
                let next = nodes[cur].children[bit] as usize;
                if next == 0 {
                    let created = nodes.len();
                    nodes.push(HuffNode::default());
                    nodes[cur].children[bit] = created as u16;
                    cur = created;
                } else {
                    cur = next;
                }
            }
            nodes[cur].sym = Some(sym as u8);
        }
        nodes
    })
}

pub fn decode_qpack_huffman(src: &[u8]) -> V2Result<Vec<u8>> {
    let trie = huffman_trie();
    let mut out = Vec::with_capacity(src.len() * 2);
    let mut cur = 0usize;
    let mut trailing_ones = true;
    let mut trailing_bits = 0usize;

    for &byte in src {
        for shift in (0..8).rev() {
            let bit = ((byte >> shift) & 1) as usize;
            let next = trie[cur].children[bit] as usize;
            if next == 0 {
                return Err(V2Error::protocol("invalid QPACK Huffman bit sequence"));
            }
            trailing_ones &= bit == 1;
            trailing_bits += 1;
            cur = next;
            if let Some(sym) = trie[cur].sym {
                out.push(sym);
                cur = 0;
                trailing_ones = true;
                trailing_bits = 0;
            }
        }
    }
    if cur != 0 && (!trailing_ones || trailing_bits > 7) {
        return Err(V2Error::protocol("invalid QPACK Huffman EOS padding"));
    }
    Ok(out)
}

/// RFC 9204 Appendix A static table subset covering HTTP/3 pseudo-headers and common headers.
fn qpack_static_entry(idx: usize) -> Option<(&'static str, &'static str)> {
    match idx {
        0 => Some((":authority", "")),
        1 => Some((":path", "/")),
        15 => Some((":method", "CONNECT")),
        16 => Some((":method", "DELETE")),
        17 => Some((":method", "GET")),
        18 => Some((":method", "HEAD")),
        19 => Some((":method", "OPTIONS")),
        20 => Some((":method", "POST")),
        21 => Some((":method", "PUT")),
        22 => Some((":scheme", "http")),
        23 => Some((":scheme", "https")),
        24 => Some((":status", "103")),
        25 => Some((":status", "200")),
        26 => Some((":status", "304")),
        27 => Some((":status", "404")),
        28 => Some((":status", "503")),
        63 => Some((":status", "100")),
        64 => Some((":status", "204")),
        65 => Some((":status", "206")),
        66 => Some((":status", "302")),
        67 => Some((":status", "400")),
        68 => Some((":status", "403")),
        69 => Some((":status", "421")),
        70 => Some((":status", "425")),
        71 => Some((":status", "500")),
        5 => Some(("content-length", "0")),
        95 => Some(("user-agent", "")),
        _ => Some(("x-qpack-static", "")),
    }
}

fn qpack_encode_prefixed_int(out: &mut Vec<u8>, first_mask: u8, prefix_bits: u8, mut val: usize) {
    let max_prefix = (1usize << prefix_bits) - 1;
    if val < max_prefix {
        out.push(first_mask | (val as u8));
    } else {
        out.push(first_mask | (max_prefix as u8));
        val -= max_prefix;
        while val >= 128 {
            out.push(((val & 0x7f) as u8) | 0x80);
            val >>= 7;
        }
        out.push(val as u8);
    }
}

fn qpack_decode_prefixed_int(data: &[u8], prefix_bits: u8) -> V2Result<(usize, usize)> {
    if data.is_empty() {
        return Err(V2Error::protocol("empty QPACK prefixed integer"));
    }
    let max_prefix = (1usize << prefix_bits) - 1;
    let mut val = (data[0] as usize) & max_prefix;
    if val < max_prefix {
        return Ok((val, 1));
    }
    let mut pos = 1usize;
    let mut shift = 0u32;
    loop {
        if pos >= data.len() || shift > 28 {
            return Err(V2Error::protocol("truncated/overflow QPACK prefixed integer"));
        }
        let b = data[pos];
        pos += 1;
        val += ((b & 0x7f) as usize) << shift;
        if (b & 0x80) == 0 {
            return Ok((val, pos));
        }
        shift += 7;
    }
}

fn qpack_encode_literal_with_static_name(out: &mut Vec<u8>, static_idx: usize, val: &str) {
    // 01 N=0 T=1 (0x50) with 4-bit prefix for static name index
    qpack_encode_prefixed_int(out, 0x50, 4, static_idx);
    // H=0 with 7-bit prefix for value length
    qpack_encode_prefixed_int(out, 0x00, 7, val.len());
    out.extend_from_slice(val.as_bytes());
}

fn qpack_encode_literal_field(out: &mut Vec<u8>, name: &str, val: &str) {
    // 001 N=0 H_name=0 (0x20) with 3-bit prefix for name length
    qpack_encode_prefixed_int(out, 0x20, 3, name.len());
    out.extend_from_slice(name.to_ascii_lowercase().as_bytes());
    qpack_encode_prefixed_int(out, 0x00, 7, val.len());
    out.extend_from_slice(val.as_bytes());
}

fn qpack_decode_string(data: &[u8], prefix_bits: u8) -> V2Result<(String, usize)> {
    if data.is_empty() {
        return Err(V2Error::protocol("empty QPACK string"));
    }
    let is_huffman = (data[0] & (1u8 << prefix_bits)) != 0;
    let (slen, hdr_consumed) = qpack_decode_prefixed_int(data, prefix_bits)?;
    if data.len() < hdr_consumed + slen || slen > 8192 {
        return Err(V2Error::protocol("truncated or oversized QPACK string"));
    }
    let raw = &data[hdr_consumed..hdr_consumed + slen];
    let bytes = if is_huffman {
        decode_qpack_huffman(raw)?
    } else {
        raw.to_vec()
    };
    let s = String::from_utf8(bytes)
        .map_err(|_| V2Error::protocol("invalid UTF-8 in QPACK header field"))?;
    Ok((s, hdr_consumed + slen))
}

/// Decode a QPACK header block (with Required Insert Count = 0) into lowercase `(name, value)` pairs.
pub fn decode_qpack_header_block(block: &[u8]) -> V2Result<Vec<(String, String)>> {
    if block.len() < 2 {
        return Err(V2Error::protocol("truncated QPACK header block prefix"));
    }
    let (req_insert_cnt, c1) = qpack_decode_prefixed_int(block, 8)?;
    if req_insert_cnt != 0 {
        return Err(V2Error::protocol(
            "dynamic QPACK table entries unsupported when capacity=0",
        ));
    }
    let (_delta_base, c2) = qpack_decode_prefixed_int(&block[c1..], 7)?;
    let mut pos = c1 + c2;
    let mut headers = Vec::new();

    while pos < block.len() {
        let b = block[pos];
        if (b & 0x80) != 0 {
            // Indexed Field Line: 1 T index(6+)
            let is_static = (b & 0x40) != 0;
            if !is_static {
                return Err(V2Error::protocol("unexpected dynamic QPACK index"));
            }
            let (idx, n) = qpack_decode_prefixed_int(&block[pos..], 6)?;
            pos += n;
            if let Some((k, v)) = qpack_static_entry(idx) {
                headers.push((k.to_owned(), v.to_owned()));
            }
        } else if (b & 0xc0) == 0x40 {
            // Literal Field Line With Name Reference: 01 N T index(4+)
            let is_static = (b & 0x10) != 0;
            if !is_static {
                return Err(V2Error::protocol("unexpected dynamic QPACK name ref"));
            }
            let (idx, n1) = qpack_decode_prefixed_int(&block[pos..], 4)?;
            pos += n1;
            let (val, n2) = qpack_decode_string(&block[pos..], 7)?;
            pos += n2;
            if let Some((k, _)) = qpack_static_entry(idx) {
                headers.push((k.to_owned(), val));
            }
        } else if (b & 0xe0) == 0x20 {
            // Literal Field Line With Literal Name: 001 N H name_len(3+) name H val_len(7+) val
            let (name, n1) = qpack_decode_string(&block[pos..], 3)?;
            pos += n1;
            let (val, n2) = qpack_decode_string(&block[pos..], 7)?;
            pos += n2;
            headers.push((name.to_ascii_lowercase(), val));
        } else {
            return Err(V2Error::protocol("unsupported QPACK post-base instruction"));
        }
    }
    Ok(headers)
}

/// Encode HTTP/3 control stream bytes: `[stream_type=0x00][SETTINGS frame=0x04]` advertising
/// QPACK capacity `0`.
///
/// NOTE: Intentionally omits RFC 9297 `SETTINGS_H3_DATAGRAM (0x33)`: Hysteria2 carries UDP inside
/// raw QUIC RFC 9221 datagrams (negotiated via QUIC `max_datagram_frame_size`), NOT HTTP/3
/// quarter-stream-ID datagrams. Advertising `0x33=1` causes `apernet/quic-go/http3` to spawn
/// `receiveDatagrams()` and hijack raw Hysteria2 UDP datagrams!
pub fn encode_h3_control_settings(_enable_datagram: bool) -> V2Result<Vec<u8>> {
    let mut settings_payload = Vec::with_capacity(16);
    encode_varint(&mut settings_payload, H3_SETTINGS_QPACK_MAX_TABLE_CAPACITY)?;
    encode_varint(&mut settings_payload, 0)?;
    encode_varint(&mut settings_payload, H3_SETTINGS_QPACK_BLOCKED_STREAMS)?;
    encode_varint(&mut settings_payload, 0)?;

    let mut out = Vec::with_capacity(4 + settings_payload.len());
    encode_varint(&mut out, H3_STREAM_TYPE_CONTROL)?;
    encode_varint(&mut out, H3_FRAME_SETTINGS)?;
    encode_varint(&mut out, settings_payload.len() as u64)?;
    out.extend_from_slice(&settings_payload);
    Ok(out)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct H3AuthRequest {
    pub auth: String,
    pub cc_rx_bps: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct H3AuthResponse {
    pub status: u16,
    pub udp_enabled: bool,
    /// `None` corresponds to `"auto"` (ignore client bandwidth / BBR).
    pub cc_rx_bps: Option<u64>,
}

/// Encode HTTP/3 `POST https://hysteria/auth` `HEADERS` frame (`0x01`).
pub fn encode_h3_auth_request(req: &H3AuthRequest) -> V2Result<Vec<u8>> {
    let mut qpack = Vec::with_capacity(192);
    qpack.extend_from_slice(&[0x00, 0x00]); // Required Insert Count = 0, Delta Base = 0
    qpack.push(0xc0 | 20); // :method = POST (static idx 20)
    qpack.push(0xc0 | 23); // :scheme = https (static idx 23)
    qpack_encode_literal_with_static_name(&mut qpack, 0, "hysteria"); // :authority = hysteria
    qpack_encode_literal_with_static_name(&mut qpack, 1, "/auth"); // :path = /auth
    qpack_encode_literal_field(&mut qpack, "hysteria-auth", &req.auth);
    qpack_encode_literal_field(&mut qpack, "hysteria-cc-rx", &req.cc_rx_bps.to_string());
    let pad = String::from_utf8(generate_random_padding(64)).expect("ASCII padding");
    qpack_encode_literal_field(&mut qpack, "hysteria-padding", &pad);

    let mut frame = Vec::with_capacity(8 + qpack.len());
    encode_varint(&mut frame, H3_FRAME_HEADERS)?;
    encode_varint(&mut frame, qpack.len() as u64)?;
    frame.extend_from_slice(&qpack);
    Ok(frame)
}

/// Encode HTTP/3 `/auth` `HEADERS` response frame (`:status = 233` on success, `404` on failure).
pub fn encode_h3_auth_response(resp: &H3AuthResponse) -> V2Result<Vec<u8>> {
    let mut qpack = Vec::with_capacity(192);
    qpack.extend_from_slice(&[0x00, 0x00]);
    qpack_encode_literal_with_static_name(&mut qpack, 24, &resp.status.to_string()); // :status
    if resp.status == HY2_AUTH_STATUS_OK {
        qpack_encode_literal_field(
            &mut qpack,
            "hysteria-udp",
            if resp.udp_enabled { "true" } else { "false" },
        );
        let cc_str = match resp.cc_rx_bps {
            Some(bps) => bps.to_string(),
            None => "auto".to_owned(),
        };
        qpack_encode_literal_field(&mut qpack, "hysteria-cc-rx", &cc_str);
        let pad = String::from_utf8(generate_random_padding(64)).expect("ASCII padding");
        qpack_encode_literal_field(&mut qpack, "hysteria-padding", &pad);
    }

    let mut frame = Vec::with_capacity(8 + qpack.len());
    encode_varint(&mut frame, H3_FRAME_HEADERS)?;
    encode_varint(&mut frame, qpack.len() as u64)?;
    frame.extend_from_slice(&qpack);
    Ok(frame)
}

pub async fn read_h3_headers_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> V2Result<Vec<(String, String)>> {
    let first_frame_type = read_varint(reader).await?;
    read_h3_headers_frame_after_type(first_frame_type, reader).await
}

async fn read_h3_headers_frame_after_type<R: AsyncRead + Unpin>(
    mut frame_type: u64,
    reader: &mut R,
) -> V2Result<Vec<(String, String)>> {
    loop {
        let frame_len = read_varint(reader).await?;
        let frame_len = usize::try_from(frame_len)
            .ok()
            .filter(|&l| l <= 32_768)
            .ok_or_else(|| V2Error::protocol("HTTP/3 frame exceeds 32 KiB"))?;
        let mut payload = vec![0u8; frame_len];
        if frame_len > 0 {
            reader.read_exact(&mut payload).await?;
        }
        if frame_type == H3_FRAME_HEADERS {
            return decode_qpack_header_block(&payload);
        }
        // RFC 9114 §7.2.8: skip grease / unknown frames before HEADERS
        frame_type = read_varint(reader).await?;
    }
}

pub fn parse_h3_auth_request_headers(headers: &[(String, String)]) -> V2Result<H3AuthRequest> {
    let mut method = "";
    let mut path = "";
    let mut auth = String::new();
    let mut cc_rx_bps = 0u64;
    for (k, v) in headers {
        match k.as_str() {
            ":method" => method = v.as_str(),
            ":path" => path = v.as_str(),
            "hysteria-auth" => auth.clone_from(v),
            "hysteria-cc-rx" => cc_rx_bps = v.parse::<u64>().unwrap_or(0),
            _ => {}
        }
    }
    if method != "POST" || path != "/auth" {
        return Err(V2Error::protocol(format!(
            "unexpected HTTP/3 request `{method} {path}`"
        )));
    }
    Ok(H3AuthRequest { auth, cc_rx_bps })
}

pub fn parse_h3_auth_response_headers(headers: &[(String, String)]) -> V2Result<H3AuthResponse> {
    let mut status = 0u16;
    let mut udp_enabled = false;
    let mut cc_rx_bps: Option<u64> = Some(0);
    for (k, v) in headers {
        match k.as_str() {
            ":status" => {
                status = v
                    .parse::<u16>()
                    .map_err(|_| V2Error::protocol("invalid HTTP/3 :status code"))?;
            }
            "hysteria-udp" => udp_enabled = v.eq_ignore_ascii_case("true"),
            "hysteria-cc-rx" => {
                if v.eq_ignore_ascii_case("auto") {
                    cc_rx_bps = None;
                } else {
                    cc_rx_bps = Some(v.parse::<u64>().unwrap_or(0));
                }
            }
            _ => {}
        }
    }
    Ok(H3AuthResponse {
        status,
        udp_enabled,
        cc_rx_bps,
    })
}

// ============================================================================
// 6. Pure-Rust QUIC Crypto Bridge (Shared via `v2ray_transport::quic`, `DEV-12`)
// ============================================================================
// All `quinn_proto::crypto` + `rustls::quic` + `pure_rust_crypto_provider()` plumbing is
// delegated to `v2ray_transport::quic::{build_pure_rust_quinn_client_config,
// build_pure_rust_quinn_server_config, build_pure_rust_quinn_endpoint_config}`.

// ============================================================================
// 7. `QuicBiStream`, `Hy2UdpSessionStream`, and `Hysteria2Transport` (`TransportPlugin`)
// ============================================================================

struct QuicBiStream {
    send: SendStream,
    recv: RecvStream,
}

impl QuicBiStream {
    fn new(send: SendStream, recv: RecvStream) -> Self {
        Self { send, recv }
    }
}

impl AsyncRead for QuicBiStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for QuicBiStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        <SendStream as AsyncWrite>::poll_write(Pin::new(&mut self.send), cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        <SendStream as AsyncWrite>::poll_flush(Pin::new(&mut self.send), cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        <SendStream as AsyncWrite>::poll_shutdown(Pin::new(&mut self.send), cx)
    }
}

/// Encode `[u32 BE len][varint addr_len][addr:port][payload]` internal frame exchanged between
/// `Hysteria2Outbound` / `Hysteria2Inbound` and `Hy2UdpSessionStream`.
fn encode_internal_udp_frame(addr: &str, payload: &[u8]) -> V2Result<Vec<u8>> {
    let inner_len = varint_len(addr.len() as u64)? + addr.len() + payload.len();
    let mut out = Vec::with_capacity(4 + inner_len);
    out.extend_from_slice(&(inner_len as u32).to_be_bytes());
    encode_varint(&mut out, addr.len() as u64)?;
    out.extend_from_slice(addr.as_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

fn decode_internal_udp_body(body: &[u8]) -> V2Result<(String, Vec<u8>)> {
    let (addr_len, n) = decode_varint(body)?;
    let addr_len = usize::try_from(addr_len)
        .ok()
        .filter(|&l| l <= HY2_MAX_ADDRESS_LEN)
        .ok_or_else(|| V2Error::protocol("invalid internal Hy2 UDP addr_len"))?;
    if body.len() < n + addr_len {
        return Err(V2Error::protocol("truncated internal Hy2 UDP frame"));
    }
    let addr = std::str::from_utf8(&body[n..n + addr_len])
        .map_err(|_| V2Error::protocol("invalid UTF-8 in internal Hy2 UDP frame"))?
        .to_owned();
    Ok((addr, body[n + addr_len..].to_vec()))
}

#[inline]
fn next_nonzero_pkt_id(counter: &AtomicU16) -> u16 {
    loop {
        let v = counter.fetch_add(1, Ordering::Relaxed);
        if v != 0 {
            return v;
        }
    }
}

struct Hy2UdpSessionStream {
    conn: QuinnConnection,
    session_id: u32,
    next_pkt_id: Arc<AtomicU16>,
    rx_ch: mpsc::Receiver<(String, Vec<u8>)>,
    rx_buf: Vec<u8>,
    rx_offset: usize,
    tx_buf: Vec<u8>,
    on_drop_remove: Option<Arc<dyn Fn(u32) + Send + Sync>>,
}

impl Drop for Hy2UdpSessionStream {
    fn drop(&mut self) {
        if let Some(cb) = &self.on_drop_remove {
            cb(self.session_id);
        }
    }
}

impl Hy2UdpSessionStream {
    fn send_datagram_message(&self, addr: &str, payload: &[u8]) -> io::Result<()> {
        let peer_max = self.conn.max_datagram_size();
        let max_dgram = peer_max.unwrap_or(1200).max(256);
        let pkt_id = next_nonzero_pkt_id(&self.next_pkt_id);
        let frags = fragment_udp_message(self.session_id, pkt_id, addr, payload, max_dgram)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        for frag in frags {
            let wire = frag
                .encode()
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
            if let Err(e) = self.conn.send_datagram(wire.into()) {
                tracing::debug!(?peer_max, sid = self.session_id, addr, error = %e, "hy2 send_datagram failed");
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, e.to_string()));
            }
        }
        Ok(())
    }
}

impl AsyncRead for Hy2UdpSessionStream {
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
            match self.rx_ch.poll_recv(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Ready(Some((addr, data))) => {
                    let encoded = encode_internal_udp_frame(&addr, &data)
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
                    self.rx_buf = encoded;
                    self.rx_offset = 0;
                }
            }
        }
    }
}

impl AsyncWrite for Hy2UdpSessionStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.tx_buf.extend_from_slice(buf);
        while self.tx_buf.len() >= 4 {
            let flen = u32::from_be_bytes([
                self.tx_buf[0],
                self.tx_buf[1],
                self.tx_buf[2],
                self.tx_buf[3],
            ]) as usize;
            if self.tx_buf.len() < 4 + flen {
                break;
            }
            let frame: Vec<u8> = self.tx_buf.drain(..4 + flen).collect();
            let (addr, payload) = decode_internal_udp_body(&frame[4..])
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
            self.send_datagram_message(&addr, &payload)?;
        }
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// Optional `"salamander:<psk>|<password>"` helper allowing Salamander UDP obfuscation to be
/// configured alongside Hysteria2 auth password without changing V2Ray's `.proto` schema.
fn split_optional_salamander(raw_password: &str) -> (Option<SalamanderObfuscator>, &str) {
    if let Some(rest) = raw_password.strip_prefix("salamander:") {
        if let Some((psk, pw)) = rest.split_once('|') {
            if !psk.is_empty() {
                return (Some(SalamanderObfuscator::new(psk.as_bytes())), pw);
            }
        }
    }
    (None, raw_password)
}

fn extract_hy2_transport_config(sc: Option<&StreamConfig>) -> V2Result<Hy2TransportConfig> {
    if let Some(sc) = sc {
        for ts in &sc.transport_settings {
            if let Some(any) = &ts.settings {
                if strip_type_url(&any.type_url) == <Hy2TransportConfig as prost::Name>::full_name()
                {
                    return Ok(unpack_any(any)?);
                }
            }
        }
    }
    Ok(Hy2TransportConfig::default())
}

fn extract_tls_config(sc: Option<&StreamConfig>) -> V2Result<TlsConfig> {
    if let Some(sc) = sc {
        for any in &sc.security_settings {
            if strip_type_url(&any.type_url) == <TlsConfig as prost::Name>::full_name() {
                return Ok(unpack_any(any)?);
            }
        }
    }
    Err(V2Error::config(HY2_MUST_NEED_TLS))
}

fn build_hy2_transport_params(
    _cfg: &Hy2TransportConfig,
    brutal_rate: Option<SharedBrutalRate>,
) -> QuinnTransportConfig {
    let mut tc = QuinnTransportConfig::default();
    tc.max_idle_timeout(Some(
        VarInt::from_u32(30_000).into(),
    ));
    tc.keep_alive_interval(Some(Duration::from_secs(10)));
    // Match official Go hysteria2 (`client.go:89`, `server.go:58`): always advertise QUIC datagram
    // transport support; actual UDP session forwarding remains gated on `cfg.use_udp_extension`.
    tc.datagram_receive_buffer_size(Some(2 * 1024 * 1024));
    tc.datagram_send_buffer_size(2 * 1024 * 1024);
    if let Some(rate) = brutal_rate {
        tc.congestion_controller_factory(Arc::new(BrutalConfig::new(rate)));
    }
    tc
}

const MAX_HY2_UDP_SESSIONS: usize = 1024;
const HY2_UDP_SESSION_IDLE_TTL: Duration = Duration::from_secs(60);
const HY2_UDP_SESSION_CHAN_CAP: usize = 256;

struct Hy2UdpSessionSlot {
    tx: mpsc::Sender<(String, Vec<u8>)>,
    last_active: Instant,
}

/// Spawn a background task draining peer HTTP/3 unidirectional control & QPACK streams so they
/// never stall QUIC flow control or trigger `H3_CLOSED_CRITICAL_STREAM` (`REV-P0-23`).
fn spawn_h3_uni_drain_loop(conn: QuinnConnection) {
    tokio::spawn(async move {
        while let Ok(mut uni_recv) = conn.accept_uni().await {
            tokio::spawn(async move {
                let mut sink = [0u8; 1024];
                while let Ok(Some(_)) = uni_recv.read(&mut sink).await {}
            });
        }
    });
}

struct PooledHy2Client {
    endpoint: Endpoint,
    conn: QuinnConnection,
    /// Keep the HTTP/3 critical control `SendStream` alive for the full QUIC connection lifetime
    /// (`REV-P0-23`, RFC 9114 §6.2.1: dropping it sends FIN -> `H3_CLOSED_CRITICAL_STREAM`).
    _h3_ctrl_stream: Option<SendStream>,
    udp_sessions: Arc<DashMap<u32, Hy2UdpSessionSlot>>,
    next_session_id: AtomicU32,
    next_pkt_id: Arc<AtomicU16>,
    server_udp_supported: bool,
}

impl PooledHy2Client {
    fn is_healthy(&self) -> bool {
        self.conn.close_reason().is_none()
    }
}

struct Hy2ClientPool {
    clients: Mutex<HashMap<String, Arc<PooledHy2Client>>>,
    dial_locks: Mutex<HashMap<String, Arc<AsyncMutex<()>>>>,
}

impl Hy2ClientPool {
    fn new() -> Self {
        Self {
            clients: Mutex::new(HashMap::new()),
            dial_locks: Mutex::new(HashMap::new()),
        }
    }
}

#[async_trait]
impl TransientLifecycle for Hy2ClientPool {
    fn as_any(&self) -> &(dyn StdAny + Send + Sync) {
        self
    }

    async fn close_transient(&self) -> V2Result<()> {
        let drained: Vec<_> = self.clients.lock().drain().collect();
        self.dial_locks.lock().clear();
        for (_, c) in drained {
            c.conn.close(VarInt::from_u32(0), b"closing");
            c.endpoint.close(VarInt::from_u32(0), b"closing");
        }
        Ok(())
    }
}

pub struct Hysteria2Transport;

impl Hysteria2Transport {
    async fn resolve_udp_target(
        dest: &Destination,
        instance: &InstanceHandle,
    ) -> V2Result<SocketAddr> {
        if let Some(ip) = dest.address.as_ip() {
            return Ok(SocketAddr::new(ip, dest.port));
        }
        let domain = dest.address.to_string();
        if let Some(dns) = instance.get_feature::<dyn DnsClient>() {
            if let Ok(ips) = dns.lookup_ip(&domain, IpOption::default()).await {
                if let Some(&ip) = ips.first() {
                    return Ok(SocketAddr::new(ip, dest.port));
                }
            }
        }
        let mut resolved = tokio::net::lookup_host(format!("{domain}:{}", dest.port)).await?;
        resolved
            .next()
            .ok_or_else(|| V2Error::other(format!("failed to resolve Hysteria2 host `{domain}`")))
    }

    async fn connect_authenticated_client(
        dest: &Destination,
        hy2_cfg: &Hy2TransportConfig,
        tls_cfg: &TlsConfig,
        instance: &InstanceHandle,
    ) -> V2Result<Arc<PooledHy2Client>> {
        let server_sa = Self::resolve_udp_target(dest, instance).await?;
        let bind_local: SocketAddr = if server_sa.is_ipv6() {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
        } else {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        };
        let std_sock = std::net::UdpSocket::bind(bind_local)?;
        std_sock.set_nonblocking(true)?;

        let (salamander, auth_pw) = split_optional_salamander(&hy2_cfg.password);
        let abstract_sock = SalamanderUdpSocket::wrap_std(std_sock, salamander)?;

        let mut rustls_client =
            v2ray_transport::tls::build_rustls_client_config(tls_cfg, None)?;
        // CRITICAL (`REV-P0-23`): `build_rustls_client_config` defaults ALPN to `["h2", "http/1.1"]`;
        // force `["h3"]` whenever `TlsConfig.next_protocol` is empty!
        if tls_cfg.next_protocol.is_empty() {
            rustls_client.alpn_protocols = vec![b"h3".to_vec()];
        }

        let up_mbps = hy2_cfg.congestion.as_ref().map_or(0, |c| c.up_mbps);
        let down_mbps = hy2_cfg.congestion.as_ref().map_or(0, |c| c.down_mbps);
        let use_brutal = up_mbps > 0
            || hy2_cfg
                .congestion
                .as_ref()
                .is_some_and(|c| c.r#type.eq_ignore_ascii_case("brutal"));
        let shared_rate = use_brutal.then(|| {
            let bps = if up_mbps > 0 {
                up_mbps.saturating_mul(BYTES_PER_MBPS)
            } else {
                100 * BYTES_PER_MBPS
            };
            SharedBrutalRate::new(bps)
        });

        let mut qclient_cfg =
            v2ray_transport::quic::build_pure_rust_quinn_client_config(Arc::new(rustls_client))?;
        qclient_cfg.transport_config(Arc::new(build_hy2_transport_params(
            hy2_cfg,
            shared_rate.clone(),
        )));

        let ep_cfg = v2ray_transport::quic::build_pure_rust_quinn_endpoint_config();
        let mut endpoint = Endpoint::new_with_abstract_socket(
            ep_cfg,
            None,
            abstract_sock,
            Arc::new(TokioRuntime),
        )?;
        endpoint.set_default_client_config(qclient_cfg);

        let fallback_sni = dest.address.as_domain();
        let sni = v2ray_transport::tls::resolve_effective_server_name(tls_cfg, fallback_sni)
            .unwrap_or_else(|| dest.address.to_string());

        let conn = endpoint
            .connect(server_sa, &sni)
            .map_err(|e| V2Error::other(format!("Hysteria2 QUIC connect error: {e}")))?
            .await
            .map_err(|e| V2Error::other(format!("Hysteria2 QUIC handshake failed: {e}")))?;

        // Drain peer HTTP/3 unidirectional control & QPACK streams in the background.
        spawn_h3_uni_drain_loop(conn.clone());

        // 1. Open HTTP/3 control stream (uni), send SETTINGS, and KEEP IT OPEN (`REV-P0-23`).
        let h3_ctrl_stream = match conn.open_uni().await {
            Ok(mut ctrl_uni) => {
                let settings_bytes = encode_h3_control_settings(hy2_cfg.use_udp_extension)?;
                let _ = ctrl_uni.write_all(&settings_bytes).await;
                Some(ctrl_uni)
            }
            Err(_) => None,
        };

        // 2. Authenticate via HTTP/3 `POST https://hysteria/auth` -> expect `:status = 233`
        let (mut auth_send, mut auth_recv) = conn
            .open_bi()
            .await
            .map_err(|e| V2Error::other(format!("Hysteria2 open auth stream failed: {e}")))?;
        let auth_req_bytes = encode_h3_auth_request(&H3AuthRequest {
            auth: auth_pw.to_owned(),
            cc_rx_bps: down_mbps.saturating_mul(BYTES_PER_MBPS),
        })?;
        auth_send
            .write_all(&auth_req_bytes)
            .await
            .map_err(|e| V2Error::other(format!("Hysteria2 write auth request failed: {e}")))?;
        let _ = auth_send.finish();

        let resp_headers = read_h3_headers_frame(&mut auth_recv).await?;
        let auth_resp = parse_h3_auth_response_headers(&resp_headers)?;
        tracing::debug!(?resp_headers, ?auth_resp, max_dgram = ?conn.max_datagram_size(), "hy2 client auth response");
        if auth_resp.status != HY2_AUTH_STATUS_OK {
            conn.close(VarInt::from_u32(0x100), b"auth failed");
            return Err(V2Error::crypto(format!(
                "Hysteria2 `/auth` rejected with HTTP/3 status {}",
                auth_resp.status
            )));
        }

        // Negotiate effective Brutal transmit rate: min(client_up_bps, server_cc_rx_bps)
        if let (Some(rate), Some(peer_rx_bps)) = (&shared_rate, auth_resp.cc_rx_bps) {
            if peer_rx_bps > 0 {
                let local_bps = rate.get_bps();
                rate.set_bps(local_bps.min(peer_rx_bps));
            }
        }

        let udp_sessions: Arc<DashMap<u32, Hy2UdpSessionSlot>> = Arc::new(DashMap::new());
        if hy2_cfg.use_udp_extension {
            let dgram_conn = conn.clone();
            let sessions_map = Arc::clone(&udp_sessions);
            tokio::spawn(async move {
                let mut defrag = Hy2UdpDefragmenter::default();
                while let Ok(raw) = dgram_conn.read_datagram().await {
                    let Ok(msg) = Hy2UdpMessage::decode(&raw) else {
                        continue;
                    };
                    if let Some((sid, addr, full_payload)) = defrag.feed(msg) {
                        if let Some(mut slot) = sessions_map.get_mut(&sid) {
                            slot.last_active = Instant::now();
                            let _ = slot.tx.try_send((addr, full_payload));
                        }
                    }
                }
                sessions_map.clear();
            });
        }

        Ok(Arc::new(PooledHy2Client {
            endpoint,
            conn,
            _h3_ctrl_stream: h3_ctrl_stream,
            udp_sessions,
            next_session_id: AtomicU32::new(1),
            next_pkt_id: Arc::new(AtomicU16::new(1)),
            server_udp_supported: auth_resp.udp_enabled,
        }))
    }
}

struct Hy2ListenerHandle {
    endpoint: Endpoint,
    local_addr: SocketAddr,
    cancel: CancellationToken,
}

#[async_trait]
impl TransportListener for Hy2ListenerHandle {
    fn local_addr(&self) -> Option<SocketAddr> {
        Some(self.local_addr)
    }

    async fn close(&self) -> V2Result<()> {
        self.cancel.cancel();
        self.endpoint.close(VarInt::from_u32(0), b"listener closed");
        Ok(())
    }
}

#[async_trait]
impl TransportPlugin for Hysteria2Transport {
    fn protocol_name(&self) -> &'static str {
        "hysteria2"
    }

    /// CRITICAL (`REV-P0-02`): Hysteria2 runs TLS 1.3 natively inside QUIC — prevent
    /// `v2ray-transport::internet` from wrapping a second TLS layer around the QUIC stream!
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
        let hy2_cfg = extract_hy2_transport_config(stream_config)?;
        let tls_cfg = extract_tls_config(stream_config)?;

        let pool = env
            .transient_storage()
            .get_or_insert_lifecycle("hy2_client_pool", || Arc::new(Hy2ClientPool::new()));

        let pool_key = format!(
            "{}|{}|{}",
            dest,
            hy2_cfg.password,
            hy2_cfg.use_udp_extension
        );

        // Lock-free fast path + per-key singleflight dial (NEVER hold global pool lock across `.await`!).
        let fast_hit = {
            pool.clients
                .lock()
                .get(&pool_key)
                .filter(|c| c.is_healthy())
                .cloned()
        };
        let client = if let Some(existing) = fast_hit {
            existing
        } else {
            let key_lock = {
                let mut locks = pool.dial_locks.lock();
                Arc::clone(
                    locks
                        .entry(pool_key.clone())
                        .or_insert_with(|| Arc::new(AsyncMutex::new(()))),
                )
            };
            let _guard = key_lock.lock().await;
            let recheck_hit = {
                pool.clients
                    .lock()
                    .get(&pool_key)
                    .filter(|c| c.is_healthy())
                    .cloned()
            };
            if let Some(existing) = recheck_hit {
                existing
            } else {
                let fresh =
                    Self::connect_authenticated_client(&dest, &hy2_cfg, &tls_cfg, instance).await?;
                pool.clients
                    .lock()
                    .insert(pool_key.clone(), Arc::clone(&fresh));
                fresh
            }
        };

        let target_is_udp = ctx.outbound.as_ref().is_some_and(|o| {
            o.target.network == Network::Udp
                || v2ray_common::packetaddr::is_packet_addr_destination(&o.target)
        });

        let local_addr = client.endpoint.local_addr().ok();
        let remote_addr = Some(client.conn.remote_address());

        if target_is_udp && hy2_cfg.use_udp_extension {
            if !client.server_udp_supported {
                return Err(V2Error::protocol(
                    "Hysteria2 server does not have UDP extension enabled",
                ));
            }
            let sid = client.next_session_id.fetch_add(1, Ordering::Relaxed);
            let (tx, rx) = mpsc::channel(HY2_UDP_SESSION_CHAN_CAP);
            client.udp_sessions.insert(
                sid,
                Hy2UdpSessionSlot {
                    tx,
                    last_active: Instant::now(),
                },
            );
            let sessions_ref = Arc::clone(&client.udp_sessions);
            let stream = Hy2UdpSessionStream {
                conn: client.conn.clone(),
                session_id: sid,
                next_pkt_id: Arc::clone(&client.next_pkt_id),
                rx_ch: rx,
                rx_buf: Vec::new(),
                rx_offset: 0,
                tx_buf: Vec::new(),
                on_drop_remove: Some(Arc::new(move |id| {
                    sessions_ref.remove(&id);
                })),
            };
            let meta = ConnectionMeta {
                local_addr,
                remote_addr,
                negotiated_alpn: Some(Arc::from(ALPN_MARKER_HY2_UDP)),
                ..ConnectionMeta::default()
            };
            return Ok((Box::new(stream), meta));
        }

        let (mut send, recv) = client
            .conn
            .open_bi()
            .await
            .map_err(|e| V2Error::other(format!("Hysteria2 open_bi failed: {e}")))?;

        // Match Go `transport/internet/hysteria2/dialer.go:195-199`: write `[varint 0x401]` on stream open.
        write_varint(&mut send, FRAME_TYPE_TCP_REQUEST).await?;

        let meta = ConnectionMeta {
            local_addr,
            remote_addr,
            negotiated_alpn: Some(Arc::from(ALPN_MARKER_HY2_TCP)),
            ..ConnectionMeta::default()
        };
        Ok((Box::new(QuicBiStream::new(send, recv)), meta))
    }

    async fn listen_stream(
        &self,
        bind_addr: Destination,
        stream_config: Option<&StreamConfig>,
        _env: &TransportEnv,
        _instance: &InstanceHandle,
        on_conn: OnInboundConnection,
    ) -> V2Result<BoxedTransportListener> {
        let hy2_cfg = extract_hy2_transport_config(stream_config)?;
        let tls_cfg = extract_tls_config(stream_config)?;

        let ip = bind_addr
            .address
            .as_ip()
            .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        let bind_sa = SocketAddr::new(ip, bind_addr.port);

        let mut rustls_srv = v2ray_transport::tls::build_rustls_server_config(
            &tls_cfg,
            Some("hysteria.internal.v2fly.org"),
        )?;
        // CRITICAL (`REV-P0-23`): force `["h3"]` whenever `TlsConfig.next_protocol` is empty!
        if tls_cfg.next_protocol.is_empty() {
            rustls_srv.alpn_protocols = vec![b"h3".to_vec()];
        }
        let rustls_srv = Arc::new(rustls_srv);

        let up_mbps = hy2_cfg.congestion.as_ref().map_or(0, |c| c.up_mbps);
        let down_mbps = hy2_cfg.congestion.as_ref().map_or(0, |c| c.down_mbps);
        let use_brutal = up_mbps > 0
            || hy2_cfg
                .congestion
                .as_ref()
                .is_some_and(|c| c.r#type.eq_ignore_ascii_case("brutal"));
        let server_initial_bps = if up_mbps > 0 {
            up_mbps.saturating_mul(BYTES_PER_MBPS)
        } else {
            100 * BYTES_PER_MBPS
        };

        let mut default_qserver_cfg =
            v2ray_transport::quic::build_pure_rust_quinn_server_config(Arc::clone(&rustls_srv))?;
        default_qserver_cfg.transport_config(Arc::new(build_hy2_transport_params(
            &hy2_cfg,
            use_brutal.then(|| SharedBrutalRate::new(server_initial_bps)),
        )));

        let std_sock = std::net::UdpSocket::bind(bind_sa)?;
        std_sock.set_nonblocking(true)?;
        let actual_local = std_sock.local_addr()?;

        let (salamander, expected_pw) = split_optional_salamander(&hy2_cfg.password);
        let expected_pw = expected_pw.to_owned();
        let abstract_sock = SalamanderUdpSocket::wrap_std(std_sock, salamander)?;

        let ep_cfg = v2ray_transport::quic::build_pure_rust_quinn_endpoint_config();
        let endpoint = Endpoint::new_with_abstract_socket(
            ep_cfg,
            Some(default_qserver_cfg),
            abstract_sock,
            Arc::new(TokioRuntime),
        )?;

        let cancel = CancellationToken::new();
        let loop_cancel = cancel.clone();
        let ep_accept = endpoint.clone();

        tokio::spawn(async move {
            loop {
                let incoming = tokio::select! {
                    () = loop_cancel.cancelled() => break,
                    inc = ep_accept.accept() => match inc {
                        Some(i) => i,
                        None => break,
                    },
                };
                let cb = Arc::clone(&on_conn);
                let pw = expected_pw.clone();
                let cfg_clone = hy2_cfg.clone();
                let srv_tls = Arc::clone(&rustls_srv);
                tokio::spawn(async move {
                    // Per-connection `SharedBrutalRate` (`REV-P1-10`): each accepted QUIC client
                    // negotiates its own independent Brutal transmit rate via `Hysteria-CC-RX`!
                    let conn_brutal_rate =
                        use_brutal.then(|| SharedBrutalRate::new(server_initial_bps));
                    let conn = if let Ok(mut per_conn_cfg) =
                        v2ray_transport::quic::build_pure_rust_quinn_server_config(srv_tls)
                    {
                        per_conn_cfg.transport_config(Arc::new(build_hy2_transport_params(
                            &cfg_clone,
                            conn_brutal_rate.clone(),
                        )));
                        match incoming.accept_with(Arc::new(per_conn_cfg)) {
                            Ok(connecting) => match connecting.await {
                                Ok(c) => c,
                                Err(_) => return,
                            },
                            Err(_) => return,
                        }
                    } else {
                        match incoming.await {
                            Ok(c) => c,
                            Err(_) => return,
                        }
                    };

                    // Drain client HTTP/3 unidirectional control & QPACK streams (`REV-P0-23`).
                    spawn_h3_uni_drain_loop(conn.clone());

                    // Open server HTTP/3 control stream (uni), send SETTINGS, and KEEP IT ALIVE (`REV-P0-23`).
                    let _server_h3_ctrl_stream = match conn.open_uni().await {
                        Ok(mut ctrl) => {
                            if let Ok(settings) =
                                encode_h3_control_settings(cfg_clone.use_udp_extension)
                            {
                                let _ = ctrl.write_all(&settings).await;
                            }
                            Some(ctrl)
                        }
                        Err(_) => None,
                    };

                    let authenticated = Arc::new(AtomicBool::new(false));
                    let auth_notify = Arc::new(Notify::new());
                    let udp_sessions: Arc<DashMap<u32, Hy2UdpSessionSlot>> =
                        Arc::new(DashMap::new());
                    let next_pkt_id = Arc::new(AtomicU16::new(1));

                    if cfg_clone.use_udp_extension {
                        let dconn = conn.clone();
                        let auth_flag = Arc::clone(&authenticated);
                        let sessions_map = Arc::clone(&udp_sessions);
                        let pkt_seq = Arc::clone(&next_pkt_id);
                        let cb_udp = Arc::clone(&cb);
                        tokio::spawn(async move {
                            let mut defrag = Hy2UdpDefragmenter::default();
                            while let Ok(raw) = dconn.read_datagram().await {
                                let is_auth = auth_flag.load(Ordering::Acquire);
                                tracing::debug!(len = raw.len(), is_auth, "hy2 server received QUIC datagram");
                                if !is_auth {
                                    continue;
                                }
                                let msg = match Hy2UdpMessage::decode(&raw) {
                                    Ok(m) => m,
                                    Err(e) => {
                                        tracing::debug!(error = %e, "hy2 server UDP decode failed");
                                        continue;
                                    }
                                };
                                let Some((sid, addr, full_data)) = defrag.feed(msg) else {
                                    continue;
                                };
                                let now = Instant::now();
                                if let Some(mut slot) = sessions_map.get_mut(&sid) {
                                    slot.last_active = now;
                                    let _ = slot.tx.try_send((addr, full_data));
                                    continue;
                                }
                                // Enforce bounded UDP session table with idle eviction (`REV-P1-10`).
                                if sessions_map.len() >= MAX_HY2_UDP_SESSIONS {
                                    sessions_map.retain(|_, s| {
                                        !s.tx.is_closed()
                                            && now.saturating_duration_since(s.last_active)
                                                < HY2_UDP_SESSION_IDLE_TTL
                                    });
                                    if sessions_map.len() >= MAX_HY2_UDP_SESSIONS {
                                        continue;
                                    }
                                }
                                let (tx, rx) = mpsc::channel(HY2_UDP_SESSION_CHAN_CAP);
                                let _ = tx.try_send((addr, full_data));
                                sessions_map.insert(
                                    sid,
                                    Hy2UdpSessionSlot {
                                        tx,
                                        last_active: now,
                                    },
                                );
                                let map_drop = Arc::clone(&sessions_map);
                                let udp_stream = Hy2UdpSessionStream {
                                    conn: dconn.clone(),
                                    session_id: sid,
                                    next_pkt_id: Arc::clone(&pkt_seq),
                                    rx_ch: rx,
                                    rx_buf: Vec::new(),
                                    rx_offset: 0,
                                    tx_buf: Vec::new(),
                                    on_drop_remove: Some(Arc::new(move |id| {
                                        map_drop.remove(&id);
                                    })),
                                };
                                let meta = ConnectionMeta {
                                    local_addr: Some(actual_local),
                                    remote_addr: Some(dconn.remote_address()),
                                    negotiated_alpn: Some(Arc::from(ALPN_MARKER_HY2_UDP)),
                                    ..ConnectionMeta::default()
                                };
                                cb_udp(Box::new(udp_stream), meta);
                            }
                            sessions_map.clear();
                        });
                    }

                    // Race-free `accept_bi()` dispatch (`REV-P1-10`): classify each stream by its
                    // leading QUIC varint (`0x401` TCP request vs HTTP/3 `/authenticate` HEADERS).
                    while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                        let conn_c = conn.clone();
                        let auth_flag = Arc::clone(&authenticated);
                        let auth_wait = Arc::clone(&auth_notify);
                        let pw_c = pw.clone();
                        let cfg_c = cfg_clone.clone();
                        let brutal_c = conn_brutal_rate.clone();
                        let cb_tcp = Arc::clone(&cb);
                        tokio::spawn(async move {
                            let Ok(first_ft) = read_varint(&mut recv).await else {
                                return;
                            };
                            if first_ft == FRAME_TYPE_TCP_REQUEST {
                                if !auth_flag.load(Ordering::Acquire) {
                                    // Wait briefly in case `/authenticate` on stream 0 is finishing concurrently.
                                    let wait_auth = async {
                                        loop {
                                            let notified = auth_wait.notified();
                                            if auth_flag.load(Ordering::Acquire) {
                                                return true;
                                            }
                                            notified.await;
                                        }
                                    };
                                    if tokio::time::timeout(Duration::from_secs(4), wait_auth)
                                        .await
                                        .is_err()
                                    {
                                        return;
                                    }
                                }
                                let meta = ConnectionMeta {
                                    local_addr: Some(actual_local),
                                    remote_addr: Some(conn_c.remote_address()),
                                    negotiated_alpn: Some(Arc::from(ALPN_MARKER_HY2_TCP)),
                                    ..ConnectionMeta::default()
                                };
                                cb_tcp(Box::new(QuicBiStream::new(send, recv)), meta);
                                return;
                            }

                            // Otherwise handle HTTP/3 request stream (`/authenticate` or 404 masquerade).
                            let Ok(headers) =
                                read_h3_headers_frame_after_type(first_ft, &mut recv).await
                            else {
                                return;
                            };
                            let Ok(req) = parse_h3_auth_request_headers(&headers) else {
                                let _ = send
                                    .write_all(
                                        &encode_h3_auth_response(&H3AuthResponse {
                                            status: 404,
                                            udp_enabled: false,
                                            cc_rx_bps: None,
                                        })
                                        .unwrap_or_default(),
                                    )
                                    .await;
                                let _ = send.finish();
                                return;
                            };
                            // Go `hub.go:121`: `if auth == a.Password || a.Password == ""`
                            let ok = pw_c.is_empty() || req.auth == pw_c;
                            if ok {
                                // Dynamically tune THIS connection's Brutal transmit rate from `Hysteria-CC-RX`!
                                if let Some(rate) = &brutal_c {
                                    if !cfg_c.ignore_client_bandwidth && req.cc_rx_bps > 0 {
                                        rate.set_bps(server_initial_bps.min(req.cc_rx_bps));
                                    }
                                }
                                auth_flag.store(true, Ordering::Release);
                                auth_wait.notify_waiters();
                                let cc_rx_bps = if cfg_c.ignore_client_bandwidth {
                                    None
                                } else {
                                    Some(down_mbps.saturating_mul(BYTES_PER_MBPS))
                                };
                                if let Ok(resp_bytes) = encode_h3_auth_response(&H3AuthResponse {
                                    status: HY2_AUTH_STATUS_OK,
                                    udp_enabled: cfg_c.use_udp_extension,
                                    cc_rx_bps,
                                }) {
                                    let _ = send.write_all(&resp_bytes).await;
                                }
                                let _ = send.finish();
                            } else {
                                if let Ok(resp_bytes) = encode_h3_auth_response(&H3AuthResponse {
                                    status: 404,
                                    udp_enabled: false,
                                    cc_rx_bps: None,
                                }) {
                                    let _ = send.write_all(&resp_bytes).await;
                                }
                                let _ = send.finish();
                            }
                        });
                    }
                });
            }
        });

        Ok(Box::new(Hy2ListenerHandle {
            endpoint,
            local_addr: actual_local,
            cancel,
        }))
    }
}

// ============================================================================
// 8. `Hysteria2Inbound` (`ServerConfig`) & `Hysteria2Outbound` (`ClientConfig`)
// ============================================================================

pub struct Hysteria2Inbound {
    packet_encoding: PacketAddrType,
    instance: InstanceHandle,
}

impl Hysteria2Inbound {
    pub fn new(cfg: &ServerConfig, instance: InstanceHandle) -> V2Result<Self> {
        let packet_encoding =
            PacketAddrType::try_from(cfg.packet_encoding).unwrap_or(PacketAddrType::None);
        Ok(Self {
            packet_encoding,
            instance,
        })
    }

    fn policy(&self) -> SessionPolicy {
        self.instance
            .get_feature::<dyn PolicyManager>()
            .map_or_else(SessionPolicy::default, |pm| pm.for_level(0))
    }

    async fn handle_udp_extension(
        &self,
        ctx: SessionContext,
        conn: BoxedTransportStream,
        dispatcher: Arc<dyn Dispatcher>,
        policy: SessionPolicy,
    ) -> V2Result<()> {
        let cancel = CancellationToken::new();
        let timer = ActivityTimer::spawn(policy.timeouts.connection_idle, cancel.clone());
        let half_closed = Arc::new(AtomicBool::new(false));
        let (mut reader, mut writer) = tokio::io::split(conn);

        let (relay, mut resp_rx) =
            InboundUdpRelay::new_bounded(ctx.clone(), dispatcher, self.packet_encoding);

        let tx_timer = timer.clone();
        let hc_down = Arc::clone(&half_closed);
        let downlink = async {
            while let Some((src_dest, payload)) = resp_rx.recv().await {
                let addr_str = format_hy2_net_addr(&src_dest);
                if let Ok(frame) = encode_internal_udp_frame(&addr_str, &payload) {
                    tx_timer.update();
                    writer.write_all(&frame).await?;
                    writer.flush().await?;
                }
            }
            hc_down.store(true, Ordering::Release);
            tx_timer.set_timeout(policy.timeouts.uplink_only);
            Ok::<(), V2Error>(())
        };

        let t_up = timer.clone();
        let hc_up = Arc::clone(&half_closed);
        let uplink = async {
            let mut len_b = [0u8; 4];
            loop {
                match reader.read_exact(&mut len_b).await {
                    Ok(_) => {}
                    Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break,
                    Err(e) => return Err(V2Error::Io(e)),
                }
                t_up.update();
                let flen = u32::from_be_bytes(len_b) as usize;
                if flen > 65_535 + HY2_MAX_ADDRESS_LEN {
                    return Err(V2Error::protocol("oversized Hysteria2 UDP internal frame"));
                }
                let mut body = vec![0u8; flen];
                reader.read_exact(&mut body).await?;
                let (addr_str, payload) = decode_internal_udp_body(&body)?;
                let (addr, port) = parse_hy2_net_addr(&addr_str)?;
                relay
                    .dispatch_packet(Destination::udp(addr, port), &payload)
                    .await?;
            }
            relay.close_uplinks().await;
            hc_up.store(true, Ordering::Release);
            t_up.set_timeout(policy.timeouts.downlink_only);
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
        drop(relay);
        outcome
    }
}

#[async_trait]
impl InboundProxy for Hysteria2Inbound {
    fn supported_networks(&self) -> &'static [Network] {
        // Match Go `server.go:51-53`: `[]net.Network{net.Network_TCP, net.Network_UNIX}`
        &[Network::Tcp, Network::Unix]
    }

    async fn process(
        &self,
        mut ctx: SessionContext,
        network: Network,
        mut conn: BoxedTransportStream,
        meta: ConnectionMeta,
        dispatcher: Arc<dyn Dispatcher>,
    ) -> V2Result<()> {
        if ctx.inbound.is_none() {
            let mut info = InboundSessionInfo::new("hysteria2-in");
            info.source = meta
                .remote_addr
                .map(|sa| Destination::from_socket_addr(network, sa));
            ctx.inbound = Some(info);
        }

        let is_hy2_udp = meta.negotiated_alpn.as_deref() == Some(ALPN_MARKER_HY2_UDP);
        let is_hy2_tcp = meta.negotiated_alpn.as_deref() == Some(ALPN_MARKER_HY2_TCP);

        if !is_hy2_udp && network == Network::Udp {
            return Err(V2Error::protocol(CAN_NOT_USE_UDP_EXTENSION));
        }

        let policy = self.policy();
        if is_hy2_udp {
            return self
                .handle_udp_extension(ctx, conn, dispatcher, policy)
                .await;
        }

        let req_addr = tokio::time::timeout(policy.timeouts.handshake, async {
            if is_hy2_tcp {
                read_tcp_request_body(&mut conn).await
            } else {
                read_tcp_request(&mut conn).await
            }
        })
        .await
        .map_err(|_| V2Error::Timeout)??;

        let (addr, port) = parse_hy2_net_addr(&req_addr)?;
        let target = Destination::tcp(addr, port);

        let resp_bytes = encode_tcp_response(true, "", &random_tcp_resp_padding())?;
        conn.write_all(&resp_bytes).await?;
        conn.flush().await?;

        let link = dispatcher.dispatch(ctx.clone(), target).await?;
        relay_stream_and_link(&ctx, conn, link, policy, true).await
    }
}

struct Hy2ServerSpec {
    dest: Destination,
    user_level: u32,
}

pub struct Hysteria2Outbound {
    servers: RoundRobinPicker<Hy2ServerSpec>,
    instance: InstanceHandle,
}

impl Hysteria2Outbound {
    pub fn new(cfg: &ClientConfig, instance: InstanceHandle) -> V2Result<Self> {
        let mut specs = Vec::with_capacity(cfg.server.len());
        for ep in &cfg.server {
            specs.push(Self::parse_server(ep)?);
        }
        Ok(Self {
            servers: RoundRobinPicker::new(specs)?,
            instance,
        })
    }

    fn parse_server(ep: &ServerEndpoint) -> V2Result<Hy2ServerSpec> {
        let pb_addr = ep
            .address
            .as_ref()
            .ok_or_else(|| V2Error::config("Hysteria2 server endpoint missing address"))?;
        let addr = Address::from_proto(pb_addr)?;
        let port = u16::try_from(ep.port)
            .map_err(|_| V2Error::config("Hysteria2 server port out of u16 range"))?;
        if port == 0 {
            return Err(V2Error::config("Hysteria2 server port must be non-zero"));
        }
        let user_level = ep.user.first().map_or(0, |u| u.level);
        Ok(Hy2ServerSpec {
            dest: Destination::tcp(addr, port),
            user_level,
        })
    }

    fn policy(&self, level: u32) -> SessionPolicy {
        self.instance
            .get_feature::<dyn PolicyManager>()
            .map_or_else(SessionPolicy::default, |pm| pm.for_level(level))
    }

    async fn dial_with_retry<'a>(
        &'a self,
        ctx: &SessionContext,
        dialer: &dyn Dialer,
    ) -> V2Result<(&'a Hy2ServerSpec, BoxedTransportStream, ConnectionMeta)> {
        let mut delay_ms = 100u64;
        let mut last_err = None;
        for attempt in 0..5 {
            let srv = self.servers.pick();
            match dialer.dial(ctx, srv.dest.clone()).await {
                Ok((conn, meta)) => return Ok((srv, conn, meta)),
                Err(e) => {
                    last_err = Some(e);
                    if attempt < 4 {
                        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                        delay_ms *= 2;
                    }
                }
            }
        }
        Err(last_err.unwrap_or_else(|| V2Error::other("Hysteria2 dial failed")))
    }
}

#[async_trait]
impl OutboundProxy for Hysteria2Outbound {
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
            .ok_or_else(|| V2Error::protocol("Hysteria2 outbound target not specified"))?;

        let (srv, mut conn, meta) = self.dial_with_retry(ctx, dialer).await?;
        let policy = self.policy(srv.user_level);

        let is_hy2_udp = meta.negotiated_alpn.as_deref() == Some(ALPN_MARKER_HY2_UDP);
        let is_hy2_tcp = meta.negotiated_alpn.as_deref() == Some(ALPN_MARKER_HY2_TCP);
        let packet_addr = PacketAddrLinkAdapter::try_from_link(&link, &target);

        if (target.network == Network::Udp || packet_addr.is_some()) && !is_hy2_udp {
            return Err(V2Error::protocol(CAN_NOT_USE_UDP_EXTENSION));
        }

        if is_hy2_udp {
            let cancel = CancellationToken::new();
            let timer = ActivityTimer::spawn(policy.timeouts.connection_idle, cancel.clone());
            let half_closed = Arc::new(AtomicBool::new(false));
            let (mut s_read, mut s_write) = tokio::io::split(conn);
            let is_pa = packet_addr.is_some();
            let pa_down = packet_addr.clone();
            let pa_up = packet_addr;

            let t_up = timer.clone();
            let hc_up = Arc::clone(&half_closed);
            let reader = link.reader.clone();
            let target_up = target.clone();
            let uplink = async move {
                if let Some(ref pa) = pa_up {
                    while let Some((dst_sa, payload)) = pa.recv_packet().await? {
                        t_up.update();
                        let frame = encode_internal_udp_frame(&dst_sa.to_string(), &payload)?;
                        s_write.write_all(&frame).await?;
                        s_write.flush().await?;
                    }
                } else {
                    let default_addr = format_hy2_net_addr(&target_up);
                    while let Some(mb) = reader.read_multi_buffer().await? {
                        t_up.update();
                        for b in mb {
                            if b.is_empty() {
                                continue;
                            }
                            let addr = b
                                .endpoint
                                .as_ref()
                                .map_or_else(|| default_addr.clone(), format_hy2_net_addr);
                            let frame = encode_internal_udp_frame(&addr, b.as_slice())?;
                            s_write.write_all(&frame).await?;
                        }
                        s_write.flush().await?;
                    }
                }
                s_write.flush().await?;
                hc_up.store(true, Ordering::Release);
                t_up.set_timeout(policy.timeouts.downlink_only);
                Ok::<(), V2Error>(())
            };

            let t_down = timer.clone();
            let hc_down = Arc::clone(&half_closed);
            let writer = link.writer.clone();
            let downlink = async move {
                let mut len_b = [0u8; 4];
                loop {
                    match s_read.read_exact(&mut len_b).await {
                        Ok(_) => {}
                        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break,
                        Err(e) => return Err(V2Error::Io(e)),
                    }
                    t_down.update();
                    let flen = u32::from_be_bytes(len_b) as usize;
                    let mut body = vec![0u8; flen];
                    s_read.read_exact(&mut body).await?;
                    let (src_addr_str, payload) = decode_internal_udp_body(&body)?;
                    let (addr, port) = parse_hy2_net_addr(&src_addr_str)?;
                    let src_dest = Destination::udp(addr, port);
                    if is_pa {
                        if let (Some(ref pa), Some(sa)) = (&pa_down, src_dest.to_socket_addr()) {
                            pa.send_packet(sa, &payload).await?;
                        }
                    } else {
                        let mut ib = IoBuffer::from_slice(&payload);
                        ib.endpoint = Some(src_dest);
                        let mut mb = MultiBuffer::new();
                        mb.push(ib);
                        writer.write_multi_buffer(mb).await?;
                    }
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

        // TCP path: coalesce initial 0-RTT payload with TCP request header within FIRST_PAYLOAD_TIMEOUT (100ms).
        let addr_str = format_hy2_net_addr(&target);
        let pad = random_tcp_req_padding();
        let mut req_wire = if is_hy2_tcp {
            encode_tcp_request_body(&addr_str, &pad)?
        } else {
            encode_tcp_request(&addr_str, &pad)?
        };

        if let Some(first) = try_read_first_payload(&link.reader, FIRST_PAYLOAD_TIMEOUT).await? {
            if !first.is_empty() {
                req_wire.extend_from_slice(&first);
            }
        }
        conn.write_all(&req_wire).await?;
        conn.flush().await?;

        let (ok, err_msg) = read_tcp_response(&mut conn).await?;
        if !ok {
            return Err(V2Error::protocol(format!(
                "Hysteria2 remote TCP dial error: {err_msg}"
            )));
        }

        relay_stream_and_link(ctx, conn, link, policy, false).await
    }
}

pub fn register(reg: &mut ComponentRegistry) {
    reg.register_inbound_proxy(
        <ServerConfig as prost::Name>::full_name(),
        |any: &Any, _env: ProxyEnv, handle: InstanceHandle| {
            let cfg: ServerConfig = unpack_any(any)?;
            Ok(Arc::new(Hysteria2Inbound::new(&cfg, handle)?))
        },
    );

    reg.register_outbound_proxy(
        <ClientConfig as prost::Name>::full_name(),
        |any: &Any, _env: ProxyEnv, handle: InstanceHandle| {
            let cfg: ClientConfig = unpack_any(any)?;
            Ok(Arc::new(Hysteria2Outbound::new(&cfg, handle)?))
        },
    );

    reg.register_transport(
        Arc::new(Hysteria2Transport),
        &[
            "hy2",
            "v2ray.core.transport.internet.hysteria2.Config",
        ],
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::{decode_packet_addr_packet, encode_packet_addr_packet};
    use v2ray_common::packetaddr::packet_addr_destination;
    use v2ray_common::{link_pair, LinkAsyncStream, OutboundSessionInfo, PipeOptions};
    use v2ray_core::Feature;
    use v2ray_proto::pack_any;
    use v2ray_proto::v2ray::core::common::net::{ip_or_domain, IpOrDomain};
    use v2ray_proto::v2ray::core::transport::internet::{
        hysteria2::Congestion as Hy2Congestion,
        tls::{certificate::Usage as CertUsage, Certificate as ProtoCert},
        TransportConfig,
    };

    #[test]
    fn salamander_blake2b256_vector_and_roundtrip() {
        let obfs = SalamanderObfuscator::new(b"hysteria2-salamander-psk");
        let salt = [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef];
        let plain = vec![0x42u8; 75]; // Spans 3 x 32B Blake2b256 keystream blocks

        let wire = obfs.obfuscate_with_salt(&salt, &plain);
        assert_eq!(wire.len(), 8 + 75);
        assert_eq!(&wire[..8], &salt);

        // Verify exact keystream = Blake2b256(psk || salt)
        let mut h = Blake2b256::new();
        h.update(b"hysteria2-salamander-psk");
        h.update(salt);
        let ks: [u8; 32] = h.finalize().into();
        for i in 0..plain.len() {
            assert_eq!(wire[8 + i], plain[i] ^ ks[i % 32]);
        }

        let recovered = obfs.deobfuscate(&wire).unwrap();
        assert_eq!(recovered, plain);
        assert!(obfs.deobfuscate(&wire[..8]).is_err());
    }

    #[test]
    fn brutal_controller_cwnd_formula_and_5x_loss_compensation_cap() {
        let now = Instant::now();
        let bps = 12_500_000; // 100 Mbps
        let rate = SharedBrutalRate::new(bps);
        let mut ctrl = BrutalController::new(rate, now, 1250);

        // 1. Before 50 packet samples, ack_rate = 1.0 -> cwnd = 12_500_000 * 0.040 * 1.25 / 1.0 = 625_000
        ctrl.recompute_window(now, Duration::from_millis(40));
        assert_eq!(ctrl.window(), 625_000);

        // 2. Simulate 20% packet loss (80 acked pkts, 20 lost pkts -> ack_rate = 0.80)
        // cwnd = 625_000 / 0.80 = 781_250
        ctrl.record_sample(now, 80, 20);
        ctrl.recompute_window(now, Duration::from_millis(40));
        assert_eq!(ctrl.window(), 781_250);

        // 3. Extreme 95% packet loss must clamp ack_rate at 0.20 (max 5x window = 3_125_000)
        ctrl.record_sample(now + Duration::from_secs(1), 0, 2000);
        ctrl.recompute_window(now + Duration::from_secs(1), Duration::from_millis(40));
        assert_eq!(ctrl.window(), 3_125_000);
    }

    #[test]
    fn quic_varint_tcp_0x401_udp_defrag_and_qpack_huffman_codecs() {
        // 1. QUIC VarInt boundary roundtrips
        for &v in &[
            0u64,
            63,
            64,
            FRAME_TYPE_TCP_REQUEST,
            16_383,
            16_384,
            1_073_741_823,
            1_073_741_824,
            QUIC_VARINT_MAX,
        ] {
            let mut b = Vec::new();
            let written = encode_varint(&mut b, v).unwrap();
            assert_eq!(written, varint_len(v).unwrap());
            let (decoded, consumed) = decode_varint(&b).unwrap();
            assert_eq!((decoded, consumed), (v, written));
        }
        assert!(encode_varint(&mut Vec::new(), QUIC_VARINT_MAX + 1).is_err());

        // 2. 0x401 TCP Request & Response wire framing
        let req = encode_tcp_request("www.v2fly.org:443", b"padding12345").unwrap();
        assert_eq!(&req[..2], &[0x44, 0x01]); // 0x401 in 2-byte QUIC varint
        let (addr, used) = decode_tcp_request(&req).unwrap();
        assert_eq!(addr, "www.v2fly.org:443");
        assert_eq!(used, req.len());

        let resp = encode_tcp_response(true, "", b"pad").unwrap();
        let (ok, msg, r_used) = decode_tcp_response(&resp).unwrap();
        assert!(ok);
        assert!(msg.is_empty());
        assert_eq!(r_used, resp.len());

        // 3. UDP Datagram MTU fragmentation & out-of-order reassembly
        let big_udp = vec![0x7au8; 3000];
        let frags = fragment_udp_message(99, 7, "[2001:db8::1]:5353", &big_udp, 1100).unwrap();
        assert_eq!(frags.len(), 3);
        let mut defrag = Hy2UdpDefragmenter::default();
        for &idx in &[2usize, 0] {
            let wire = frags[idx].encode().unwrap();
            let parsed = Hy2UdpMessage::decode(&wire).unwrap();
            assert!(defrag.feed(parsed).is_none());
        }
        let mid = Hy2UdpMessage::decode(&frags[1].encode().unwrap()).unwrap();
        let (sid, got_addr, got_data) = defrag.feed(mid).unwrap();
        assert_eq!(sid, 99);
        assert_eq!(got_addr, "[2001:db8::1]:5353");
        assert_eq!(got_data, big_udp);

        // 4. RFC 7541 Appendix B / RFC 9204 QPACK Huffman test vector (`www.example.com`)
        let huff_bytes = [
            0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff,
        ];
        assert_eq!(
            decode_qpack_huffman(&huff_bytes).unwrap(),
            b"www.example.com"
        );

        // 5. Official Go hysteria2 HTTP/3 `/auth` path & control SETTINGS frame (must omit 0x33!)
        let auth_frame = encode_h3_auth_request(&H3AuthRequest {
            auth: "secret".into(),
            cc_rx_bps: 12_500_000,
        })
        .unwrap();
        let (ft, n1) = decode_varint(&auth_frame).unwrap();
        assert_eq!(ft, H3_FRAME_HEADERS);
        let (flen, n2) = decode_varint(&auth_frame[n1..]).unwrap();
        let hdrs = decode_qpack_header_block(&auth_frame[n1 + n2..n1 + n2 + flen as usize]).unwrap();
        assert!(hdrs.iter().any(|(k, v)| k == ":path" && v == "/auth"));
        assert!(hdrs.iter().any(|(k, v)| k == ":authority" && v == "hysteria"));
        let parsed = parse_h3_auth_request_headers(&hdrs).unwrap();
        assert_eq!(parsed.auth, "secret");
        assert_eq!(parsed.cc_rx_bps, 12_500_000);

        let ctrl_settings = encode_h3_control_settings(true).unwrap();
        // `[0x00 stream_type][0x04 SETTINGS][0x04 len][0x01, 0x00, 0x07, 0x00]` — no 0x33!
        assert_eq!(ctrl_settings, vec![0x00, 0x04, 0x04, 0x01, 0x00, 0x07, 0x00]);
    }

    struct Hy2TestDispatcher;
    impl Feature for Hy2TestDispatcher {
        fn name(&self) -> &'static str {
            "hy2-test-disp"
        }
    }

    #[async_trait]
    impl Dispatcher for Hy2TestDispatcher {
        async fn dispatch(&self, _ctx: SessionContext, dest: Destination) -> V2Result<Link> {
            let (c_link, s_link) = link_pair(PipeOptions::default());
            if v2ray_common::packetaddr::is_packet_addr_destination(&dest) {
                tokio::spawn(async move {
                    while let Ok(Some(mb)) = s_link.reader.read_multi_buffer().await {
                        let mut out = MultiBuffer::new();
                        for b in mb {
                            let (sa, data) = decode_packet_addr_packet(b.as_slice()).unwrap();
                            let mut echoed = format!("HY2_PA[{sa}]:").into_bytes();
                            echoed.extend_from_slice(data);
                            out.push(IoBuffer::from_slice(&encode_packet_addr_packet(
                                sa, &echoed,
                            )));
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
                    let mut buf = vec![0u8; 8192];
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

    struct RealQuicHy2Dialer {
        stream_cfg: StreamConfig,
        env: TransportEnv,
        instance: InstanceHandle,
    }

    #[async_trait]
    impl Dialer for RealQuicHy2Dialer {
        async fn dial(
            &self,
            ctx: &SessionContext,
            dest: Destination,
        ) -> V2Result<(BoxedTransportStream, ConnectionMeta)> {
            Hysteria2Transport
                .dial_stream(ctx, dest, Some(&self.stream_cfg), &self.env, &self.instance)
                .await
        }
    }

    #[tokio::test]
    async fn hysteria2_full_quic_salamander_brutal_http3_233_tcp_and_fragmented_udp_roundtrip() {
        let inst = v2ray_core::Instance::new(
            v2ray_proto::v2ray::core::Config::default(),
            Arc::new(ComponentRegistry::new()),
        )
        .await
        .unwrap();
        let handle = inst.handle();

        let (cert_der, key_der) = v2ray_transport::tls::generate_self_signed_p256_cert(
            &["www.v2fly.org".to_owned()],
            false,
        )
        .unwrap();

        let hy2_net_cfg = Hy2TransportConfig {
            password: "salamander:obfs-key-99|hy2-auth-secret".into(),
            congestion: Some(Hy2Congestion {
                r#type: "brutal".into(),
                up_mbps: 100,
                down_mbps: 100,
            }),
            ignore_client_bandwidth: false,
            use_udp_extension: true,
        };

        let srv_stream_cfg = StreamConfig {
            protocol_name: "hysteria2".into(),
            transport_settings: vec![TransportConfig {
                protocol_name: "hysteria2".into(),
                settings: Some(pack_any(&hy2_net_cfg)),
                ..TransportConfig::default()
            }],
            security_type: "tls".into(),
            security_settings: vec![pack_any(&TlsConfig {
                certificate: vec![ProtoCert {
                    certificate: cert_der.clone(),
                    key: key_der,
                    usage: CertUsage::Encipherment as i32,
                    ..ProtoCert::default()
                }],
                ..TlsConfig::default()
            })],
            ..StreamConfig::default()
        };

        let inbound = Arc::new(
            Hysteria2Inbound::new(
                &ServerConfig {
                    packet_encoding: PacketAddrType::Packet as i32,
                },
                handle.clone(),
            )
            .unwrap(),
        );

        let srv_env = TransportEnv::standalone();
        let inb_cb = Arc::clone(&inbound);
        let listener = Hysteria2Transport
            .listen_stream(
                Destination::tcp(Address::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)), 0),
                Some(&srv_stream_cfg),
                &srv_env,
                &handle,
                Arc::new(move |conn, meta| {
                    let inb = Arc::clone(&inb_cb);
                    tokio::spawn(async move {
                        let _ = inb
                            .process(
                                SessionContext::with_inbound_tag("hy2-in"),
                                Network::Tcp,
                                conn,
                                meta,
                                Arc::new(Hy2TestDispatcher),
                            )
                            .await;
                    });
                }),
            )
            .await
            .unwrap();

        let listen_port = listener.local_addr().unwrap().port();

        let cli_stream_cfg = StreamConfig {
            protocol_name: "hysteria2".into(),
            transport_settings: vec![TransportConfig {
                protocol_name: "hysteria2".into(),
                settings: Some(pack_any(&hy2_net_cfg)),
                ..TransportConfig::default()
            }],
            security_type: "tls".into(),
            security_settings: vec![pack_any(&TlsConfig {
                server_name: "www.v2fly.org".into(),
                allow_insecure: false,
                disable_system_root: true,
                certificate: vec![ProtoCert {
                    certificate: cert_der,
                    usage: CertUsage::AuthorityVerify as i32,
                    ..ProtoCert::default()
                }],
                ..TlsConfig::default()
            })],
            ..StreamConfig::default()
        };

        let cli_env = TransportEnv::standalone();
        let dialer = RealQuicHy2Dialer {
            stream_cfg: cli_stream_cfg,
            env: cli_env.clone(),
            instance: handle.clone(),
        };

        let client_cfg = ClientConfig {
            server: vec![ServerEndpoint {
                address: Some(IpOrDomain {
                    address: Some(ip_or_domain::Address::Ip(vec![127, 0, 0, 1])),
                }),
                port: u32::from(listen_port),
                user: Vec::new(),
            }],
        };

        // 1. End-to-end TCP (`0x401`) over Salamander + QUIC + HTTP/3 233 + Brutal
        {
            let outbound = Hysteria2Outbound::new(&client_cfg, handle.clone()).unwrap();
            let (app_l, proxy_l) = link_pair(PipeOptions::default());
            let mut ctx = SessionContext::new();
            ctx.outbound = Some(OutboundSessionInfo::new(Destination::tcp(
                Address::parse("target.v2fly.org"),
                8443,
            )));
            let d_ref = &dialer;
            let mut s = LinkAsyncStream::new(app_l);
            let payload = b"hysteria2-pure-rust-quic-tcp-payload!".repeat(25);
            let expected = payload.clone();

            let io_task = tokio::spawn(async move {
                s.write_all(&payload).await.unwrap();
                s.shutdown().await.unwrap();
                let mut got = Vec::new();
                s.read_to_end(&mut got).await.unwrap();
                got
            });

            outbound.process(&mut ctx, proxy_l, d_ref).await.unwrap();
            let echoed = io_task.await.unwrap();
            assert_eq!(echoed, expected);
        }

        // 2. End-to-end Fragmented (>2000B) PacketAddr Full-Cone UDP over QUIC Datagrams!
        {
            let outbound = Hysteria2Outbound::new(&client_cfg, handle).unwrap();
            let (app_l, proxy_l) = link_pair(PipeOptions::default());
            let mut ctx = SessionContext::new();
            ctx.outbound = Some(OutboundSessionInfo::new(packet_addr_destination()));

            let sa1: SocketAddr = "1.1.1.1:53".parse().unwrap();
            let sa2: SocketAddr = "8.8.4.4:5353".parse().unwrap();
            let large_udp_payload = vec![0x55u8; 2400]; // Forces MTU fragmentation across multiple QUIC datagrams!

            let mut mb = MultiBuffer::new();
            mb.push(IoBuffer::from_slice(&encode_packet_addr_packet(
                sa1,
                &large_udp_payload,
            )));
            mb.push(IoBuffer::from_slice(&encode_packet_addr_packet(
                sa2,
                b"short-udp",
            )));
            app_l.writer.write_multi_buffer(mb).await.unwrap();

            let cancel_tok = ctx.cancel.clone();
            let reader_task = tokio::spawn(async move {
                let mut got = Vec::new();
                while got.len() < 2 {
                    let rmb = app_l.reader.read_multi_buffer().await.unwrap().unwrap();
                    for b in rmb {
                        let (src, data) = decode_packet_addr_packet(b.as_slice()).unwrap();
                        got.push((src, data.to_vec()));
                    }
                }
                cancel_tok.cancel();
                app_l.writer.close();
                got
            });

            let _ = outbound.process(&mut ctx, proxy_l, &dialer).await;
            let got = reader_task.await.unwrap();

            let mut exp1 = b"HY2_PA[1.1.1.1:53]:".to_vec();
            exp1.extend_from_slice(&large_udp_payload);
            assert!(got.contains(&(sa1, exp1)));
            assert!(got.contains(&(sa2, b"HY2_PA[8.8.4.4:5353]:short-udp".to_vec())));
        }

        cli_env.transient_storage().clear_and_close().await;
        listener.close().await.unwrap();
    }

    #[test]
    fn hysteria2_handles_own_security_defrag_order_and_nonzero_pkt_id() {
        assert!(Hysteria2Transport.handles_own_security());

        let counter = AtomicU16::new(u16::MAX);
        assert_eq!(next_nonzero_pkt_id(&counter), u16::MAX);
        assert_eq!(next_nonzero_pkt_id(&counter), 1); // skips 0 cleanly!

        let mut defrag = Hy2UdpDefragmenter::new(8, Duration::from_secs(10));
        // Fragmented packet (`frag_count > 1`) with `pkt_id == 0` must be rejected!
        assert!(defrag
            .feed(Hy2UdpMessage {
                session_id: 1,
                pkt_id: 0,
                frag_id: 0,
                frag_count: 2,
                addr: "1.1.1.1:53".into(),
                data: b"bad".to_vec(),
            })
            .is_none());
        // Completing a fragmented packet must also remove its key from `order` (`REV-P2-08`)!
        assert!(defrag
            .feed(Hy2UdpMessage {
                session_id: 1,
                pkt_id: 7,
                frag_id: 0,
                frag_count: 2,
                addr: "1.1.1.1:53".into(),
                data: b"ab".to_vec(),
            })
            .is_none());
        let completed = defrag
            .feed(Hy2UdpMessage {
                session_id: 1,
                pkt_id: 7,
                frag_id: 1,
                frag_count: 2,
                addr: "1.1.1.1:53".into(),
                data: b"cd".to_vec(),
            })
            .unwrap();
        assert_eq!(completed.2, b"abcd");
        assert!(defrag.order.is_empty());
        assert!(defrag.entries.is_empty());
    }
}
