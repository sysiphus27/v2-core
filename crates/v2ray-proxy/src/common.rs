//! Shared wire codecs, anti-replay filters, peekable stream wrappers, and relay helpers
//! internal to `v2ray-proxy`.

use ahash::AHasher;
use parking_lot::Mutex;
use rand::RngCore;
use smallvec::SmallVec;
use std::collections::{HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::Mutex as AsyncMutex;
use tokio_util::sync::CancellationToken;
use v2ray_common::packetaddr::{
    is_packet_addr_destination, PACKET_ADDR_DOMAIN, SEQ_PACKET_ADDR_DOMAIN,
};
use v2ray_common::{
    multi_buffer_from_slice, multi_buffer_to_vec, ActivityTimer, Address, Destination, IoBuffer,
    Link, MultiBuffer, Network, PipeReader, PipeWriter, SessionContext, V2Error, V2Result,
    BUF_SIZE,
};
use v2ray_core::{Dispatcher, SessionPolicy};
use v2ray_proto::v2ray::core::net::packetaddr::PacketAddrType;

/// Default 0-RTT first payload wait window (`proxy/proxy.go:FirstPayloadTimeout = 100ms`).
pub const FIRST_PAYLOAD_TIMEOUT: Duration = Duration::from_millis(100);

// ============================================================================
// 1. Address Wire Codecs
// ============================================================================

fn is_valid_domain(d: &str) -> bool {
    !d.is_empty()
        && d.len() <= 255
        && d.bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'.' || c == b'_')
}

fn parse_domain_or_ip_literal(raw: &[u8]) -> V2Result<Address> {
    let s = std::str::from_utf8(raw)
        .map_err(|_| V2Error::protocol("invalid UTF-8 in domain address"))?;
    if s.is_empty() {
        return Err(V2Error::protocol("empty domain address"));
    }
    let first = s.as_bytes()[0];
    if first == b'[' || first.is_ascii_digit() {
        let parsed = Address::parse(s);
        if parsed.as_ip().is_some() {
            return Ok(parsed);
        }
    }
    if !is_valid_domain(s) {
        return Err(V2Error::protocol(format!("invalid domain name: {s}")));
    }
    Ok(Address::Domain(Arc::from(s)))
}

/// Write VMess / VLESS / Mux address format: **Port (2B BE) BEFORE Address**
/// (`0x01` = IPv4, `0x02` = Domain `[len][bytes]`, `0x03` = IPv6).
pub fn write_port_then_address(buf: &mut Vec<u8>, addr: &Address, port: u16) -> V2Result<()> {
    buf.extend_from_slice(&port.to_be_bytes());
    match addr {
        Address::Ip(IpAddr::V4(v4)) => {
            buf.push(0x01);
            buf.extend_from_slice(&v4.octets());
        }
        Address::Domain(d) => {
            if d.len() > 255 {
                return Err(V2Error::protocol(format!(
                    "domain too long ({} > 255): {d}",
                    d.len()
                )));
            }
            buf.push(0x02);
            buf.push(d.len() as u8);
            buf.extend_from_slice(d.as_bytes());
        }
        Address::Ip(IpAddr::V6(v6)) => {
            buf.push(0x03);
            buf.extend_from_slice(&v6.octets());
        }
    }
    Ok(())
}

/// Parse VMess / VLESS / Mux address format from an in-memory slice, returning `((Address, port), consumed)`.
pub fn parse_port_then_address(data: &[u8]) -> V2Result<((Address, u16), usize)> {
    if data.len() < 3 {
        return Err(V2Error::protocol("truncated port-then-address header"));
    }
    let port = u16::from_be_bytes([data[0], data[1]]);
    let atyp = data[2];
    match atyp {
        0x01 => {
            if data.len() < 3 + 4 {
                return Err(V2Error::protocol("truncated IPv4 address"));
            }
            let ip = Ipv4Addr::new(data[3], data[4], data[5], data[6]);
            Ok(((Address::Ip(IpAddr::V4(ip)), port), 7))
        }
        0x02 => {
            if data.len() < 4 {
                return Err(V2Error::protocol("truncated domain length"));
            }
            let dlen = data[3] as usize;
            if data.len() < 4 + dlen {
                return Err(V2Error::protocol("truncated domain bytes"));
            }
            let addr = parse_domain_or_ip_literal(&data[4..4 + dlen])?;
            Ok(((addr, port), 4 + dlen))
        }
        0x03 => {
            if data.len() < 3 + 16 {
                return Err(V2Error::protocol("truncated IPv6 address"));
            }
            let mut oct = [0u8; 16];
            oct.copy_from_slice(&data[3..19]);
            Ok(((Address::Ip(IpAddr::V6(Ipv6Addr::from(oct))), port), 19))
        }
        other => Err(V2Error::protocol(format!(
            "unknown VMess/VLESS address type: 0x{other:02x}"
        ))),
    }
}

/// Async read VMess / VLESS / Mux **Port (2B BE) BEFORE Address** from `reader`.
pub async fn read_port_then_address<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> V2Result<(Address, u16)> {
    let mut head = [0u8; 3];
    reader.read_exact(&mut head).await?;
    let port = u16::from_be_bytes([head[0], head[1]]);
    match head[2] {
        0x01 => {
            let mut ip = [0u8; 4];
            reader.read_exact(&mut ip).await?;
            Ok((Address::Ip(IpAddr::V4(Ipv4Addr::from(ip))), port))
        }
        0x02 => {
            let mut len_b = [0u8; 1];
            reader.read_exact(&mut len_b).await?;
            let mut d = vec![0u8; len_b[0] as usize];
            reader.read_exact(&mut d).await?;
            Ok((parse_domain_or_ip_literal(&d)?, port))
        }
        0x03 => {
            let mut ip = [0u8; 16];
            reader.read_exact(&mut ip).await?;
            Ok((Address::Ip(IpAddr::V6(Ipv6Addr::from(ip))), port))
        }
        other => Err(V2Error::protocol(format!(
            "unknown VMess/VLESS address type: 0x{other:02x}"
        ))),
    }
}

/// Write SOCKS5 / Trojan / Shadowsocks / SS2022 address format: **Address BEFORE Port (2B BE)**
/// (`0x01` = IPv4, `0x03` = Domain `[len][bytes]`, `0x04` = IPv6).
pub fn write_socks_address_port(buf: &mut Vec<u8>, addr: &Address, port: u16) -> V2Result<()> {
    match addr {
        Address::Ip(IpAddr::V4(v4)) => {
            buf.push(0x01);
            buf.extend_from_slice(&v4.octets());
        }
        Address::Domain(d) => {
            if d.len() > 255 {
                return Err(V2Error::protocol(format!(
                    "domain too long ({} > 255): {d}",
                    d.len()
                )));
            }
            buf.push(0x03);
            buf.push(d.len() as u8);
            buf.extend_from_slice(d.as_bytes());
        }
        Address::Ip(IpAddr::V6(v6)) => {
            buf.push(0x04);
            buf.extend_from_slice(&v6.octets());
        }
    }
    buf.extend_from_slice(&port.to_be_bytes());
    Ok(())
}

/// Parse SOCKS5 / Trojan / Shadowsocks / SS2022 **Address BEFORE Port (2B BE)** from a slice.
/// When `mask_low_nibble` is `true` (Shadowsocks), applies `atyp & 0x0F`.
pub fn parse_socks_address_port(
    data: &[u8],
    mask_low_nibble: bool,
) -> V2Result<((Address, u16), usize)> {
    if data.is_empty() {
        return Err(V2Error::protocol("empty SOCKS address"));
    }
    let atyp = if mask_low_nibble {
        data[0] & 0x0F
    } else {
        data[0]
    };
    match atyp {
        0x01 => {
            if data.len() < 1 + 4 + 2 {
                return Err(V2Error::protocol("truncated SOCKS IPv4 address+port"));
            }
            let ip = Ipv4Addr::new(data[1], data[2], data[3], data[4]);
            let port = u16::from_be_bytes([data[5], data[6]]);
            Ok(((Address::Ip(IpAddr::V4(ip)), port), 7))
        }
        0x03 => {
            if data.len() < 2 {
                return Err(V2Error::protocol("truncated SOCKS domain length"));
            }
            let dlen = data[1] as usize;
            if data.len() < 2 + dlen + 2 {
                return Err(V2Error::protocol("truncated SOCKS domain+port"));
            }
            let addr = parse_domain_or_ip_literal(&data[2..2 + dlen])?;
            let port = u16::from_be_bytes([data[2 + dlen], data[2 + dlen + 1]]);
            Ok(((addr, port), 2 + dlen + 2))
        }
        0x04 => {
            if data.len() < 1 + 16 + 2 {
                return Err(V2Error::protocol("truncated SOCKS IPv6 address+port"));
            }
            let mut oct = [0u8; 16];
            oct.copy_from_slice(&data[1..17]);
            let port = u16::from_be_bytes([data[17], data[18]]);
            Ok(((Address::Ip(IpAddr::V6(Ipv6Addr::from(oct))), port), 19))
        }
        other => Err(V2Error::protocol(format!(
            "unknown SOCKS address type: 0x{other:02x}"
        ))),
    }
}

/// Async read SOCKS5 / Trojan / Shadowsocks / SS2022 **Address BEFORE Port (2B BE)**.
pub async fn read_socks_address_port<R: AsyncRead + Unpin>(
    reader: &mut R,
    mask_low_nibble: bool,
) -> V2Result<(Address, u16)> {
    let mut atyp_b = [0u8; 1];
    reader.read_exact(&mut atyp_b).await?;
    let atyp = if mask_low_nibble {
        atyp_b[0] & 0x0F
    } else {
        atyp_b[0]
    };
    let addr = match atyp {
        0x01 => {
            let mut ip = [0u8; 4];
            reader.read_exact(&mut ip).await?;
            Address::Ip(IpAddr::V4(Ipv4Addr::from(ip)))
        }
        0x03 => {
            let mut len_b = [0u8; 1];
            reader.read_exact(&mut len_b).await?;
            let mut d = vec![0u8; len_b[0] as usize];
            reader.read_exact(&mut d).await?;
            parse_domain_or_ip_literal(&d)?
        }
        0x04 => {
            let mut ip = [0u8; 16];
            reader.read_exact(&mut ip).await?;
            Address::Ip(IpAddr::V6(Ipv6Addr::from(ip)))
        }
        other => {
            return Err(V2Error::protocol(format!(
                "unknown SOCKS address type: 0x{other:02x}"
            )))
        }
    };
    let mut port_b = [0u8; 2];
    reader.read_exact(&mut port_b).await?;
    Ok((addr, u16::from_be_bytes(port_b)))
}

// ============================================================================
// 2. PacketAddr (`sp.packet-addr.v2fly.arpa` / `st.packet-addr.v2fly.arpa`)
// ============================================================================
// Note: Go `common/net/packetaddr/packetaddr.go:15-18` uses:
//   0x01 = IPv4 (4B) + Port (2B BE)
//   0x02 = IPv6 (16B) + Port (2B BE)

pub fn encode_packet_addr_packet(addr: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(19 + payload.len());
    match addr {
        SocketAddr::V4(v4) => {
            out.push(0x01);
            out.extend_from_slice(&v4.ip().octets());
            out.extend_from_slice(&v4.port().to_be_bytes());
        }
        SocketAddr::V6(v6) => {
            out.push(0x02);
            out.extend_from_slice(&v6.ip().octets());
            out.extend_from_slice(&v6.port().to_be_bytes());
        }
    }
    out.extend_from_slice(payload);
    out
}

pub fn decode_packet_addr_packet(frame: &[u8]) -> V2Result<(SocketAddr, &[u8])> {
    if frame.is_empty() {
        return Err(V2Error::protocol("empty PacketAddr frame"));
    }
    match frame[0] {
        0x01 => {
            if frame.len() < 1 + 4 + 2 {
                return Err(V2Error::protocol("truncated PacketAddr IPv4 header"));
            }
            let ip = Ipv4Addr::new(frame[1], frame[2], frame[3], frame[4]);
            let port = u16::from_be_bytes([frame[5], frame[6]]);
            Ok((SocketAddr::new(IpAddr::V4(ip), port), &frame[7..]))
        }
        0x02 => {
            if frame.len() < 1 + 16 + 2 {
                return Err(V2Error::protocol("truncated PacketAddr IPv6 header"));
            }
            let mut oct = [0u8; 16];
            oct.copy_from_slice(&frame[1..17]);
            let port = u16::from_be_bytes([frame[17], frame[18]]);
            Ok((
                SocketAddr::new(IpAddr::V6(Ipv6Addr::from(oct)), port),
                &frame[19..],
            ))
        }
        other => Err(V2Error::protocol(format!(
            "invalid PacketAddr address family byte: 0x{other:02x}"
        ))),
    }
}

pub fn encode_stream_packet_addr(addr: SocketAddr, payload: &[u8]) -> V2Result<Vec<u8>> {
    let inner = encode_packet_addr_packet(addr, payload);
    if inner.len() > u16::MAX as usize {
        return Err(V2Error::protocol("PacketAddr stream segment exceeds 65535"));
    }
    let mut out = Vec::with_capacity(2 + inner.len());
    out.extend_from_slice(&(inner.len() as u16).to_be_bytes());
    out.extend_from_slice(&inner);
    Ok(out)
}

/// Adapter reading/writing `PacketAddr` datagrams over a `Link` (`sp.packet-addr.v2fly.arpa` or `st.packet-addr.v2fly.arpa`).
pub struct PacketAddrLinkAdapter {
    reader: PipeReader,
    writer: PipeWriter,
    is_stream: bool,
    rx_queue: Vec<(SocketAddr, Vec<u8>)>,
    stream_buf: Vec<u8>,
}

impl PacketAddrLinkAdapter {
    pub fn try_from_link(link: &Link, target: &Destination) -> Option<Self> {
        if !is_packet_addr_destination(target) {
            return None;
        }
        let is_stream = target.address.as_domain() == Some(SEQ_PACKET_ADDR_DOMAIN)
            && target.network == Network::Tcp;
        Some(Self {
            reader: link.reader.clone(),
            writer: link.writer.clone(),
            is_stream,
            rx_queue: Vec::new(),
            stream_buf: Vec::new(),
        })
    }

    pub async fn recv_packet(&mut self) -> V2Result<Option<(SocketAddr, Vec<u8>)>> {
        loop {
            if !self.rx_queue.is_empty() {
                return Ok(Some(self.rx_queue.remove(0)));
            }
            if self.is_stream {
                if self.stream_buf.len() >= 2 {
                    let seg_len = u16::from_be_bytes([self.stream_buf[0], self.stream_buf[1]]) as usize;
                    if seg_len == 0 {
                        return Err(V2Error::protocol("empty stream PacketAddr segment"));
                    }
                    if self.stream_buf.len() >= 2 + seg_len {
                        let frame: Vec<u8> = self.stream_buf.drain(..2 + seg_len).collect();
                        let (sa, payload) = decode_packet_addr_packet(&frame[2..])?;
                        return Ok(Some((sa, payload.to_vec())));
                    }
                }
                let Some(mb) = self.reader.read_multi_buffer().await? else {
                    return Ok(None);
                };
                for b in mb {
                    self.stream_buf.extend_from_slice(b.as_slice());
                }
            } else {
                let Some(mb) = self.reader.read_multi_buffer().await? else {
                    return Ok(None);
                };
                for b in mb {
                    if b.is_empty() {
                        continue;
                    }
                    let (sa, payload) = decode_packet_addr_packet(b.as_slice())?;
                    self.rx_queue.push((sa, payload.to_vec()));
                }
            }
        }
    }

    pub async fn send_packet(&self, src: SocketAddr, payload: &[u8]) -> V2Result<()> {
        let encoded = if self.is_stream {
            encode_stream_packet_addr(src, payload)?
        } else {
            encode_packet_addr_packet(src, payload)
        };
        let mut mb = MultiBuffer::new();
        mb.push(IoBuffer::from_slice(&encoded));
        self.writer.write_multi_buffer(mb).await
    }
}

/// Inbound UDP dispatcher supporting `PacketAddrType::{None, Packet, Stream}` across Trojan, Shadowsocks, SOCKS5, Hysteria2, and VLite.
pub struct InboundUdpRelay {
    ctx: SessionContext,
    dispatcher: Arc<dyn Dispatcher>,
    encoding: PacketAddrType,
    on_response: Arc<dyn Fn(Destination, Vec<u8>) + Send + Sync>,
    split_links: AsyncMutex<HashMap<Destination, PipeWriter>>,
    packet_addr_writer: AsyncMutex<Option<PipeWriter>>,
}

impl InboundUdpRelay {
    pub fn new(
        ctx: SessionContext,
        dispatcher: Arc<dyn Dispatcher>,
        encoding: PacketAddrType,
        on_response: impl Fn(Destination, Vec<u8>) + Send + Sync + 'static,
    ) -> Self {
        Self {
            ctx,
            dispatcher,
            encoding,
            on_response: Arc::new(on_response),
            split_links: AsyncMutex::new(HashMap::new()),
            packet_addr_writer: AsyncMutex::new(None),
        }
    }

    pub async fn dispatch_packet(&self, target: Destination, payload: &[u8]) -> V2Result<()> {
        // PacketAddr requires concrete IP addresses; fall back to split dispatch for domain targets.
        if self.encoding != PacketAddrType::None {
            if let Some(sa) = target.to_socket_addr() {
                return self.dispatch_packet_addr(sa, payload).await;
            }
        }
        self.dispatch_split(target, payload).await
    }

    async fn dispatch_packet_addr(&self, sa: SocketAddr, payload: &[u8]) -> V2Result<()> {
        let is_stream = self.encoding == PacketAddrType::Stream;
        let writer = {
            let mut guard = self.packet_addr_writer.lock().await;
            if let Some(w) = guard.as_ref() {
                w.clone()
            } else {
                let magic_dest = if is_stream {
                    Destination::tcp(Address::Domain(SEQ_PACKET_ADDR_DOMAIN.into()), 0)
                } else {
                    Destination::udp(Address::Domain(PACKET_ADDR_DOMAIN.into()), 0)
                };
                let link = self
                    .dispatcher
                    .dispatch(self.ctx.clone(), magic_dest)
                    .await?;
                let reader = link.reader;
                let writer = link.writer;
                let cb = Arc::clone(&self.on_response);
                tokio::spawn(async move {
                    if is_stream {
                        let mut buf = Vec::new();
                        while let Ok(Some(mb)) = reader.read_multi_buffer().await {
                            for b in mb {
                                buf.extend_from_slice(b.as_slice());
                            }
                            while buf.len() >= 2 {
                                let slen = u16::from_be_bytes([buf[0], buf[1]]) as usize;
                                if slen == 0 || buf.len() < 2 + slen {
                                    break;
                                }
                                let seg: Vec<u8> = buf.drain(..2 + slen).collect();
                                if let Ok((src_sa, data)) = decode_packet_addr_packet(&seg[2..]) {
                                    cb(
                                        Destination::from_socket_addr(Network::Udp, src_sa),
                                        data.to_vec(),
                                    );
                                }
                            }
                        }
                    } else {
                        while let Ok(Some(mb)) = reader.read_multi_buffer().await {
                            for b in mb {
                                if let Ok((src_sa, data)) = decode_packet_addr_packet(b.as_slice())
                                {
                                    cb(
                                        Destination::from_socket_addr(Network::Udp, src_sa),
                                        data.to_vec(),
                                    );
                                }
                            }
                        }
                    }
                });
                *guard = Some(writer.clone());
                writer
            }
        };

        let encoded = if is_stream {
            encode_stream_packet_addr(sa, payload)?
        } else {
            encode_packet_addr_packet(sa, payload)
        };
        let mut mb = MultiBuffer::new();
        mb.push(IoBuffer::from_slice(&encoded));
        writer.write_multi_buffer(mb).await
    }

    async fn dispatch_split(&self, target: Destination, payload: &[u8]) -> V2Result<()> {
        let udp_dest = Destination::udp(target.address.clone(), target.port);
        let writer = {
            let mut guard = self.split_links.lock().await;
            if let Some(w) = guard.get(&udp_dest) {
                w.clone()
            } else {
                let link = self
                    .dispatcher
                    .dispatch(self.ctx.clone(), udp_dest.clone())
                    .await?;
                let reader = link.reader;
                let writer = link.writer;
                let cb = Arc::clone(&self.on_response);
                let default_src = udp_dest.clone();
                tokio::spawn(async move {
                    while let Ok(Some(mb)) = reader.read_multi_buffer().await {
                        for b in mb {
                            if b.is_empty() {
                                continue;
                            }
                            let src = b
                                .endpoint
                                .clone()
                                .unwrap_or_else(|| default_src.clone());
                            cb(src, b.as_slice().to_vec());
                        }
                    }
                });
                guard.insert(udp_dest.clone(), writer.clone());
                writer
            }
        };

        let mut buf = IoBuffer::from_slice(payload);
        buf.endpoint = Some(udp_dest);
        let mut mb = MultiBuffer::new();
        mb.push(buf);
        writer.write_multi_buffer(mb).await
    }
}

// ============================================================================
// 3. PeekableStream (Zero-Loss Initial Byte Replay for 2D Fallbacks)
// ============================================================================

pub struct PeekableStream<S> {
    prefix: Vec<u8>,
    offset: usize,
    inner: S,
}

impl<S> PeekableStream<S> {
    pub fn new(prefix: Vec<u8>, inner: S) -> Self {
        Self {
            prefix,
            offset: 0,
            inner,
        }
    }

    pub fn into_parts(mut self) -> (Vec<u8>, S) {
        if self.offset > 0 {
            self.prefix.drain(..self.offset);
        }
        (self.prefix, self.inner)
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PeekableStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.offset < self.prefix.len() {
            let avail = &self.prefix[self.offset..];
            let take = avail.len().min(buf.remaining());
            buf.put_slice(&avail[..take]);
            self.offset += take;
            if self.offset >= self.prefix.len() {
                self.prefix = Vec::new();
                self.offset = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PeekableStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

// ============================================================================
// 4. Anti-Replay Filters (Timed Dual-Bucket, 10-Slot BloomRing, 1024-Bit Window)
// ============================================================================

/// Rotating two-bucket anti-replay filter (equivalent to Go `common/antireplay/replayfilter.go`).
pub struct TimedReplayFilter {
    interval: Duration,
    inner: Mutex<TimedReplayInner>,
}

struct TimedReplayInner {
    last_swap: Instant,
    current: HashSet<SmallVec<[u8; 32]>>,
    previous: HashSet<SmallVec<[u8; 32]>>,
}

impl TimedReplayFilter {
    pub fn new(interval_secs: u64) -> Self {
        Self {
            interval: Duration::from_secs(interval_secs.max(1)),
            inner: Mutex::new(TimedReplayInner {
                last_swap: Instant::now(),
                current: HashSet::new(),
                previous: HashSet::new(),
            }),
        }
    }

    /// Returns `true` if `token` has NOT been seen within the active window (and records it),
    /// or `false` if `token` is a replay.
    pub fn check(&self, token: &[u8]) -> bool {
        let mut g = self.inner.lock();
        let now = Instant::now();
        let elapsed = now.saturating_duration_since(g.last_swap);
        if elapsed >= self.interval * 2 {
            g.current.clear();
            g.previous.clear();
            g.last_swap = now;
        } else if elapsed >= self.interval {
            let mut old_prev = std::mem::take(&mut g.previous);
            old_prev.clear();
            g.previous = std::mem::replace(&mut g.current, old_prev);
            g.last_swap = now;
        }
        let key: SmallVec<[u8; 32]> = SmallVec::from_slice(token);
        if g.current.contains(&key) || g.previous.contains(&key) {
            return false;
        }
        g.current.insert(key);
        true
    }
}

/// 10-slot rotating Bloom Ring for Shadowsocks salt/IV replay detection (`common/antireplay/bloomring.go`).
pub struct BloomRing {
    inner: Mutex<BloomRingInner>,
}

const BLOOM_SLOTS: usize = 10;
const BLOOM_BITS_PER_SLOT: usize = 131_072; // 16 KiB per slot = 160 KiB total
const BLOOM_WORDS_PER_SLOT: usize = BLOOM_BITS_PER_SLOT / 64;
const BLOOM_K: usize = 4;
const BLOOM_SLOT_CAP: usize = 25_000;

struct BloomRingInner {
    slots: Vec<[u64; BLOOM_WORDS_PER_SLOT]>,
    active_slot: usize,
    active_count: usize,
    seeds: [u64; 2],
}

impl Default for BloomRing {
    fn default() -> Self {
        Self::new()
    }
}

impl BloomRing {
    pub fn new() -> Self {
        let mut rng = rand::thread_rng();
        let seeds = [rng.next_u64(), rng.next_u64()];
        Self {
            inner: Mutex::new(BloomRingInner {
                slots: vec![[0u64; BLOOM_WORDS_PER_SLOT]; BLOOM_SLOTS],
                active_slot: 0,
                active_count: 0,
                seeds,
            }),
        }
    }

    fn positions(seeds: &[u64; 2], data: &[u8]) -> [(usize, u64); BLOOM_K] {
        let mut h1 = AHasher::default();
        seeds[0].hash(&mut h1);
        data.hash(&mut h1);
        let a = h1.finish();

        let mut h2 = AHasher::default();
        seeds[1].hash(&mut h2);
        data.hash(&mut h2);
        let b = h2.finish().wrapping_mul(2).wrapping_add(1);

        let mut out = [(0usize, 0u64); BLOOM_K];
        for (i, slot) in out.iter_mut().enumerate() {
            let bit = (a.wrapping_add((i as u64).wrapping_mul(b)) as usize)
                & (BLOOM_BITS_PER_SLOT - 1);
            *slot = (bit >> 6, 1u64 << (bit & 63));
        }
        out
    }

    /// Returns `true` if `salt` is fresh (inserting it), or `false` if already present in any of the 10 slots.
    pub fn check(&self, salt: &[u8]) -> bool {
        if salt.is_empty() {
            return true;
        }
        let mut g = self.inner.lock();
        let pos = Self::positions(&g.seeds, salt);
        for slot in &g.slots {
            if pos.iter().all(|&(w, m)| (slot[w] & m) != 0) {
                return false;
            }
        }
        if g.active_count >= BLOOM_SLOT_CAP {
            g.active_slot = (g.active_slot + 1) % BLOOM_SLOTS;
            let idx = g.active_slot;
            g.slots[idx].fill(0);
            g.active_count = 0;
        }
        let idx = g.active_slot;
        for &(w, m) in &pos {
            g.slots[idx][w] |= m;
        }
        g.active_count += 1;
        true
    }
}

/// Zero-allocation 1024-packet sliding window anti-replay detector (`[u64; 16]`, 144 bytes on stack).
/// Must be called strictly AFTER AEAD tag verification succeeds.
#[derive(Debug, Clone, Default)]
pub struct SlidingReplayWindow1024 {
    max_seq: u64,
    seen_any: bool,
    bitmap: [u64; 16],
}

impl SlidingReplayWindow1024 {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn accept(&mut self, seq: u64) -> bool {
        if !self.seen_any {
            self.seen_any = true;
            self.max_seq = seq;
            self.bitmap[0] = 1;
            return true;
        }
        if seq > self.max_seq {
            let delta = seq - self.max_seq;
            self.shift(delta);
            self.max_seq = seq;
            self.bitmap[0] |= 1;
            true
        } else {
            let lag = self.max_seq - seq;
            if lag >= 1024 {
                return false;
            }
            let word = (lag >> 6) as usize;
            let mask = 1u64 << (lag & 63);
            if (self.bitmap[word] & mask) != 0 {
                return false;
            }
            self.bitmap[word] |= mask;
            true
        }
    }

    fn shift(&mut self, delta: u64) {
        if delta >= 1024 {
            self.bitmap = [0; 16];
            return;
        }
        let w_shift = (delta >> 6) as usize;
        let b_shift = (delta & 63) as u32;
        for i in (0..16).rev() {
            let mut v = if i >= w_shift {
                self.bitmap[i - w_shift] << b_shift
            } else {
                0
            };
            if b_shift > 0 && i > w_shift {
                v |= self.bitmap[i - w_shift - 1] >> (64 - b_shift);
            }
            self.bitmap[i] = v;
        }
    }
}

// ============================================================================
// 5. Round-Robin Server Picker & Bidirectional Stream Relay Helpers
// ============================================================================

pub struct RoundRobinPicker<T> {
    items: Vec<T>,
    cursor: AtomicUsize,
}

impl<T> RoundRobinPicker<T> {
    pub fn new(items: Vec<T>) -> V2Result<Self> {
        if items.is_empty() {
            return Err(V2Error::config("server list must not be empty"));
        }
        Ok(Self {
            items,
            cursor: AtomicUsize::new(0),
        })
    }

    #[inline]
    pub fn pick(&self) -> &T {
        let idx = self.cursor.fetch_add(1, Ordering::Relaxed) % self.items.len();
        &self.items[idx]
    }
}

/// Little-endian 12-byte incrementing AEAD nonce generator starting from `[0u8; 12]`.
#[derive(Debug, Clone)]
pub struct LittleEndianNonce12 {
    cur: [u8; 12],
}

impl Default for LittleEndianNonce12 {
    fn default() -> Self {
        Self::new()
    }
}

impl LittleEndianNonce12 {
    pub const fn new() -> Self {
        Self { cur: [0u8; 12] }
    }

    #[inline]
    pub fn next_nonce(&mut self) -> [u8; 12] {
        let out = self.cur;
        for b in &mut self.cur {
            *b = b.wrapping_add(1);
            if *b != 0 {
                break;
            }
        }
        out
    }
}

/// Attempt to coalesce the initial application payload within `timeout` (`100ms` by default).
pub async fn try_read_first_payload(
    reader: &PipeReader,
    timeout: Duration,
) -> V2Result<Option<Vec<u8>>> {
    match tokio::time::timeout(timeout, reader.read_multi_buffer()).await {
        Ok(Ok(Some(mb))) => Ok(Some(multi_buffer_to_vec(&mb))),
        Ok(Ok(None)) => Ok(Some(Vec::new())),
        Ok(Err(e)) => Err(e),
        Err(_) => Ok(None),
    }
}

/// Copy raw bytes from an `AsyncRead` into a `PipeWriter` while updating `timer`.
pub async fn copy_async_read_to_pipe<R: AsyncRead + Unpin>(
    reader: &mut R,
    writer: &PipeWriter,
    timer: &ActivityTimer,
) -> V2Result<()> {
    let mut buf = vec![0u8; 8192];
    loop {
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            return Ok(());
        }
        timer.update();
        writer
            .write_multi_buffer(multi_buffer_from_slice(&buf[..n]))
            .await?;
    }
}

/// Copy `MultiBuffer` chunks from a `PipeReader` into an `AsyncWrite` while updating `timer`.
pub async fn copy_pipe_to_async_write<W: AsyncWrite + Unpin>(
    reader: &PipeReader,
    writer: &mut W,
    timer: &ActivityTimer,
) -> V2Result<()> {
    while let Some(mb) = reader.read_multi_buffer().await? {
        timer.update();
        for chunk in mb {
            if !chunk.is_empty() {
                writer.write_all(chunk.as_slice()).await?;
            }
        }
        writer.flush().await?;
    }
    Ok(())
}

/// Bidirectional stream relay between an inbound/outbound `AsyncRead + AsyncWrite` stream and a V2Ray `Link`.
/// Enforces `SessionPolicy` idle, `uplink_only`, and `downlink_only` half-close timeouts.
pub async fn relay_stream_and_link<S>(
    ctx: &SessionContext,
    stream: S,
    link: Link,
    policy: SessionPolicy,
    is_inbound: bool,
) -> V2Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let cancel = CancellationToken::new();
    let timer = ActivityTimer::spawn(policy.timeouts.connection_idle, cancel.clone());
    let (mut s_read, mut s_write) = tokio::io::split(stream);
    let link_reader = link.reader.clone();
    let link_writer = link.writer.clone();

    let t1 = timer.clone();
    let stream_to_pipe = async {
        let res = copy_async_read_to_pipe(&mut s_read, &link_writer, &t1).await;
        if res.is_ok() {
            link_writer.close();
            t1.set_timeout(if is_inbound {
                policy.timeouts.downlink_only
            } else {
                policy.timeouts.uplink_only
            });
        }
        res
    };

    let t2 = timer.clone();
    let pipe_to_stream = async {
        let res = copy_pipe_to_async_write(&link_reader, &mut s_write, &t2).await;
        if res.is_ok() {
            let _ = s_write.shutdown().await;
            t2.set_timeout(if is_inbound {
                policy.timeouts.uplink_only
            } else {
                policy.timeouts.downlink_only
            });
        }
        res
    };

    let outcome = tokio::select! {
        () = ctx.cancel.cancelled() => Err(V2Error::Canceled),
        () = cancel.cancelled() => Err(V2Error::Timeout),
        res = async { tokio::try_join!(stream_to_pipe, pipe_to_stream) } => res.map(|_| ()),
    };

    timer.cancel();
    if outcome.is_err() {
        link.reader.interrupt();
        link.writer.interrupt();
    } else {
        link.writer.close();
    }
    outcome
}

/// Write length-prefixed `[2B BE len][payload]` UDP chunks onto a stream (`VLESS` UDP body addons).
pub async fn copy_pipe_to_len16_stream<W: AsyncWrite + Unpin>(
    reader: &PipeReader,
    writer: &mut W,
    timer: &ActivityTimer,
) -> V2Result<()> {
    while let Some(mb) = reader.read_multi_buffer().await? {
        timer.update();
        for chunk in mb {
            let slice = chunk.as_slice();
            if slice.is_empty() || slice.len() > BUF_SIZE - 2 {
                // Match Go `MultiLengthPacketWriter` (up to u16 if > BUF_SIZE in practice, cap at u16::MAX).
                if slice.is_empty() || slice.len() > u16::MAX as usize {
                    continue;
                }
            }
            let len = slice.len() as u16;
            writer.write_all(&len.to_be_bytes()).await?;
            writer.write_all(slice).await?;
        }
        writer.flush().await?;
    }
    Ok(())
}

/// Read length-prefixed `[2B BE len][payload]` UDP chunks from a stream into a `PipeWriter`.
pub async fn copy_len16_stream_to_pipe<R: AsyncRead + Unpin>(
    reader: &mut R,
    writer: &PipeWriter,
    timer: &ActivityTimer,
) -> V2Result<()> {
    let mut len_buf = [0u8; 2];
    loop {
        match reader.read_exact(&mut len_buf).await {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(e) => return Err(V2Error::Io(e)),
        }
        timer.update();
        let len = u16::from_be_bytes(len_buf) as usize;
        if len == 0 {
            continue;
        }
        let mut payload = vec![0u8; len];
        reader.read_exact(&mut payload).await?;
        let mut mb = MultiBuffer::new();
        mb.push(IoBuffer::from_slice(&payload));
        writer.write_multi_buffer(mb).await?;
    }
}
