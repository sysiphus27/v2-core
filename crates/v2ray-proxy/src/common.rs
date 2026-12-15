//! Shared wire codecs (delegated to `v2ray-common`), anti-replay re-exports,
//! peekable stream wrappers, hardened `InboundUdpRelay`, and relay helpers
//! internal to `v2ray-proxy`.

use parking_lot::Mutex;
use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{mpsc, Mutex as AsyncMutex};
use tokio_util::sync::CancellationToken;
pub use v2ray_common::antireplay::{BloomRing, ReplayFilter, SlidingReplayWindow1024};
use v2ray_common::net::{
    decode_port_then_addr, decode_socks5_addr_port, encode_port_then_addr, encode_socks5_addr_port,
    read_port_then_addr, read_socks5_addr_port, AddrFamilyBytes,
};
pub use v2ray_common::packetaddr::{
    decode_packet_addr_datagram as decode_packet_addr_packet,
    encode_packet_addr_datagram as encode_packet_addr_packet,
    encode_stream_packet_addr_frame as encode_stream_packet_addr, is_packet_addr_destination,
    PacketAddrLinkAdaptor, PACKET_ADDR_DOMAIN, SEQ_PACKET_ADDR_DOMAIN,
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

/// Default bounded downlink writer queue capacity for `InboundUdpRelay`.
pub const DEFAULT_UDP_RELAY_CHANNEL_CAPACITY: usize = 512;

// ============================================================================
// 1. Address Wire Codecs (Delegated to `v2ray_common::net`)
// ============================================================================

/// Write VMess / VLESS / Mux address format: **Port (2B BE) BEFORE Address**
/// (`0x01` = IPv4, `0x02` = Domain `[len][bytes]`, `0x03` = IPv6).
#[inline]
pub fn write_port_then_address(buf: &mut Vec<u8>, addr: &Address, port: u16) -> V2Result<()> {
    encode_port_then_addr(buf, addr, port, AddrFamilyBytes::VMESS_VLESS_MUX)
}

/// Parse VMess / VLESS / Mux address format from an in-memory slice, returning `((Address, port), consumed)`.
#[inline]
pub fn parse_port_then_address(data: &[u8]) -> V2Result<((Address, u16), usize)> {
    let (addr, port, used) = decode_port_then_addr(data, AddrFamilyBytes::VMESS_VLESS_MUX)?;
    Ok(((addr, port), used))
}

/// Async read VMess / VLESS / Mux **Port (2B BE) BEFORE Address** from `reader`.
#[inline]
pub async fn read_port_then_address<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> V2Result<(Address, u16)> {
    read_port_then_addr(reader, AddrFamilyBytes::VMESS_VLESS_MUX).await
}

/// Write SOCKS5 / Trojan / Shadowsocks / SS2022 address format: **Address BEFORE Port (2B BE)**
/// (`0x01` = IPv4, `0x03` = Domain `[len][bytes]`, `0x04` = IPv6).
#[inline]
pub fn write_socks_address_port(buf: &mut Vec<u8>, addr: &Address, port: u16) -> V2Result<()> {
    encode_socks5_addr_port(buf, addr, port)
}

/// Parse SOCKS5 / Trojan / Shadowsocks / SS2022 **Address BEFORE Port (2B BE)** from a slice.
/// When `mask_low_nibble` is `true` (Shadowsocks), applies `atyp & 0x0F`.
#[inline]
pub fn parse_socks_address_port(
    data: &[u8],
    mask_low_nibble: bool,
) -> V2Result<((Address, u16), usize)> {
    let (addr, port, used) = decode_socks5_addr_port(data, mask_low_nibble)?;
    Ok(((addr, port), used))
}

/// Async read SOCKS5 / Trojan / Shadowsocks / SS2022 **Address BEFORE Port (2B BE)**.
#[inline]
pub async fn read_socks_address_port<R: AsyncRead + Unpin>(
    reader: &mut R,
    mask_low_nibble: bool,
) -> V2Result<(Address, u16)> {
    read_socks5_addr_port(reader, mask_low_nibble).await
}

// ============================================================================
// 2. PacketAddr Link Adapter & Hardened `InboundUdpRelay`
// ============================================================================

/// Cloneable handle wrapping a single `v2ray_common::packetaddr::PacketAddrLinkAdaptor` so uplink
/// and downlink tasks share one `LinkAsyncStream` without premature `Drop` interruption.
#[derive(Clone)]
pub struct PacketAddrLinkAdapter {
    inner: Arc<PacketAddrLinkAdaptor>,
}

impl PacketAddrLinkAdapter {
    pub fn try_from_link(link: &Link, target: &Destination) -> Option<Self> {
        if !is_packet_addr_destination(target) {
            return None;
        }
        let adaptor = PacketAddrLinkAdaptor::from_link(link.clone(), target).ok()?;
        Some(Self {
            inner: Arc::new(adaptor),
        })
    }

    pub async fn recv_packet(&self) -> V2Result<Option<(SocketAddr, Vec<u8>)>> {
        self.inner
            .recv_from()
            .await
            .map(|opt| opt.map(|(payload, sa)| (sa, payload)))
    }

    pub async fn send_packet(&self, src: SocketAddr, payload: &[u8]) -> V2Result<()> {
        self.inner.send_to(payload, src).await.map(|_| ())
    }

    pub fn close(&self) {
        self.inner.close();
    }
}

/// Hardened inbound UDP dispatcher supporting `PacketAddrType::{None, Packet, Stream}` across
/// Trojan, Shadowsocks, Shadowsocks-2022, SOCKS5, Hysteria2, and VLite.
///
/// Guarantees:
/// - Owns a child `CancellationToken` cancelled in `Drop` so all spawned reader tasks exit promptly.
/// - Evicts dead/closed session links immediately (`is_closed_or_errored()` or write error) so
///   subsequent datagrams re-dispatch cleanly.
/// - Serializes all downlink frames through a single bounded `mpsc` channel (FIFO ordering,
///   backpressure, zero per-packet `tokio::spawn` races).
pub struct InboundUdpRelay {
    ctx: SessionContext,
    dispatcher: Arc<dyn Dispatcher>,
    encoding: PacketAddrType,
    cancel: CancellationToken,
    resp_tx: Mutex<Option<mpsc::Sender<(Destination, Vec<u8>)>>>,
    split_links: Arc<AsyncMutex<HashMap<Destination, PipeWriter>>>,
    packet_addr_writer: Arc<AsyncMutex<Option<PipeWriter>>>,
    active_pipes: Arc<Mutex<Vec<(PipeReader, PipeWriter)>>>,
}

impl Drop for InboundUdpRelay {
    fn drop(&mut self) {
        self.cancel.cancel();
        let _ = self.resp_tx.lock().take();
        let mut pipes = self.active_pipes.lock();
        for (reader, writer) in pipes.drain(..) {
            reader.interrupt();
            writer.close();
        }
    }
}

impl InboundUdpRelay {
    /// Construct a relay paired with a bounded receiver for serialized sequential downlink writes.
    pub fn with_channel(
        ctx: SessionContext,
        dispatcher: Arc<dyn Dispatcher>,
        encoding: PacketAddrType,
        capacity: usize,
    ) -> (Self, mpsc::Receiver<(Destination, Vec<u8>)>) {
        let cancel = ctx.cancel.child_token();
        let (tx, rx) = mpsc::channel(capacity.max(1));
        let relay = Self {
            ctx,
            dispatcher,
            encoding,
            cancel,
            resp_tx: Mutex::new(Some(tx)),
            split_links: Arc::new(AsyncMutex::new(HashMap::new())),
            packet_addr_writer: Arc::new(AsyncMutex::new(None)),
            active_pipes: Arc::new(Mutex::new(Vec::new())),
        };
        (relay, rx)
    }

    /// Construct a relay using the default bounded downlink channel capacity (`512`).
    pub fn new_bounded(
        ctx: SessionContext,
        dispatcher: Arc<dyn Dispatcher>,
        encoding: PacketAddrType,
    ) -> (Self, mpsc::Receiver<(Destination, Vec<u8>)>) {
        Self::with_channel(ctx, dispatcher, encoding, DEFAULT_UDP_RELAY_CHANNEL_CAPACITY)
    }

    /// Close all active uplink `PipeWriter`s and release the relay's own downlink `mpsc::Sender`
    /// clone so the downlink receiver completes as soon as in-flight dispatched links drain.
    pub async fn close_uplinks(&self) {
        let _ = self.resp_tx.lock().take();
        if let Some(w) = self.packet_addr_writer.lock().await.as_ref() {
            w.close();
        }
        let guard = self.split_links.lock().await;
        for w in guard.values() {
            w.close();
        }
    }

    fn track_pipe(&self, reader: PipeReader, writer: PipeWriter) {
        let mut pipes = self.active_pipes.lock();
        pipes.retain(|(_, w)| !w.is_closed_or_errored());
        pipes.push((reader, writer));
    }

    fn clone_resp_tx(&self) -> V2Result<mpsc::Sender<(Destination, Vec<u8>)>> {
        self.resp_tx
            .lock()
            .clone()
            .ok_or(V2Error::PipeClosed)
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

    async fn get_or_create_packet_addr_writer(&self, is_stream: bool) -> V2Result<PipeWriter> {
        let mut guard = self.packet_addr_writer.lock().await;
        if let Some(w) = guard.as_ref() {
            if !w.is_closed_or_errored() {
                return Ok(w.clone());
            }
            *guard = None;
        }

        let tx = self.clone_resp_tx()?;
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
        self.track_pipe(reader.clone(), writer.clone());

        let task_cancel = self.cancel.child_token();
        let pa_slot = Arc::clone(&self.packet_addr_writer);
        let writer_for_evict = writer.clone();

        tokio::spawn(async move {
            if is_stream {
                let mut buf = Vec::new();
                loop {
                    let mb = tokio::select! {
                        () = task_cancel.cancelled() => break,
                        res = reader.read_multi_buffer() => match res {
                            Ok(Some(mb)) => mb,
                            _ => break,
                        }
                    };
                    for b in mb {
                        buf.extend_from_slice(b.as_slice());
                    }
                    let mut failed = false;
                    while buf.len() >= 2 {
                        let slen = u16::from_be_bytes([buf[0], buf[1]]) as usize;
                        if slen == 0 {
                            failed = true;
                            break;
                        }
                        if buf.len() < 2 + slen {
                            break;
                        }
                        let seg: Vec<u8> = buf.drain(..2 + slen).collect();
                        if let Ok((src_sa, data)) = decode_packet_addr_packet(&seg[2..]) {
                            let dest = Destination::from_socket_addr(Network::Udp, src_sa);
                            let sent = tokio::select! {
                                () = task_cancel.cancelled() => false,
                                r = tx.send((dest, data.to_vec())) => r.is_ok(),
                            };
                            if !sent {
                                failed = true;
                                break;
                            }
                        }
                    }
                    if failed {
                        break;
                    }
                }
            } else {
                loop {
                    let mb = tokio::select! {
                        () = task_cancel.cancelled() => break,
                        res = reader.read_multi_buffer() => match res {
                            Ok(Some(mb)) => mb,
                            _ => break,
                        }
                    };
                    let mut stopped = false;
                    for b in mb {
                        if let Ok((src_sa, data)) = decode_packet_addr_packet(b.as_slice()) {
                            let dest = Destination::from_socket_addr(Network::Udp, src_sa);
                            let sent = tokio::select! {
                                () = task_cancel.cancelled() => false,
                                r = tx.send((dest, data.to_vec())) => r.is_ok(),
                            };
                            if !sent {
                                stopped = true;
                                break;
                            }
                        }
                    }
                    if stopped {
                        break;
                    }
                }
            }
            writer_for_evict.close();
            let mut g = pa_slot.lock().await;
            if g.as_ref().is_some_and(PipeWriter::is_closed_or_errored) {
                *g = None;
            }
        });

        *guard = Some(writer.clone());
        Ok(writer)
    }

    async fn dispatch_packet_addr(&self, sa: SocketAddr, payload: &[u8]) -> V2Result<()> {
        let is_stream = self.encoding == PacketAddrType::Stream;
        let encoded = if is_stream {
            encode_stream_packet_addr(sa, payload)?
        } else {
            encode_packet_addr_packet(sa, payload)
        };

        for attempt in 0..2 {
            let writer = self.get_or_create_packet_addr_writer(is_stream).await?;
            let mut mb = MultiBuffer::new();
            mb.push(IoBuffer::from_slice(&encoded));
            match writer.write_multi_buffer(mb).await {
                Ok(()) => return Ok(()),
                Err(e) => {
                    writer.interrupt();
                    let mut g = self.packet_addr_writer.lock().await;
                    if g.as_ref().is_some_and(PipeWriter::is_closed_or_errored) {
                        *g = None;
                    }
                    if attempt == 1 {
                        return Err(e);
                    }
                }
            }
        }
        Ok(())
    }

    async fn get_or_create_split_writer(&self, udp_dest: &Destination) -> V2Result<PipeWriter> {
        let mut guard = self.split_links.lock().await;
        if let Some(w) = guard.get(udp_dest) {
            if !w.is_closed_or_errored() {
                return Ok(w.clone());
            }
            guard.remove(udp_dest);
        }

        let tx = self.clone_resp_tx()?;
        let link = self
            .dispatcher
            .dispatch(self.ctx.clone(), udp_dest.clone())
            .await?;
        let reader = link.reader;
        let writer = link.writer;
        self.track_pipe(reader.clone(), writer.clone());

        let task_cancel = self.cancel.child_token();
        let default_src = udp_dest.clone();
        let split_map = Arc::clone(&self.split_links);
        let key_for_evict = udp_dest.clone();
        let writer_for_evict = writer.clone();

        tokio::spawn(async move {
            loop {
                let mb = tokio::select! {
                    () = task_cancel.cancelled() => break,
                    res = reader.read_multi_buffer() => match res {
                        Ok(Some(mb)) => mb,
                        _ => break,
                    }
                };
                let mut stopped = false;
                for b in mb {
                    if b.is_empty() {
                        continue;
                    }
                    let src = b
                        .endpoint
                        .clone()
                        .unwrap_or_else(|| default_src.clone());
                    let sent = tokio::select! {
                        () = task_cancel.cancelled() => false,
                        r = tx.send((src, b.as_slice().to_vec())) => r.is_ok(),
                    };
                    if !sent {
                        stopped = true;
                        break;
                    }
                }
                if stopped {
                    break;
                }
            }
            writer_for_evict.close();
            let mut g = split_map.lock().await;
            if g.get(&key_for_evict)
                .is_some_and(PipeWriter::is_closed_or_errored)
            {
                g.remove(&key_for_evict);
            }
        });

        guard.insert(udp_dest.clone(), writer.clone());
        Ok(writer)
    }

    async fn dispatch_split(&self, target: Destination, payload: &[u8]) -> V2Result<()> {
        let udp_dest = Destination::udp(target.address.clone(), target.port);
        for attempt in 0..2 {
            let writer = self.get_or_create_split_writer(&udp_dest).await?;
            let mut buf = IoBuffer::from_slice(payload);
            buf.endpoint = Some(udp_dest.clone());
            let mut mb = MultiBuffer::new();
            mb.push(buf);
            match writer.write_multi_buffer(mb).await {
                Ok(()) => return Ok(()),
                Err(e) => {
                    writer.interrupt();
                    let mut g = self.split_links.lock().await;
                    if g.get(&udp_dest)
                        .is_some_and(PipeWriter::is_closed_or_errored)
                    {
                        g.remove(&udp_dest);
                    }
                    if attempt == 1 {
                        return Err(e);
                    }
                }
            }
        }
        Ok(())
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
// 4. Round-Robin Server Picker & Bidirectional Stream Relay Helpers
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
/// Enforces `SessionPolicy` idle, `uplink_only`, and `downlink_only` half-close timeouts without
/// calling premature `shutdown()` on uplink/downlink EOF (preserving full-duplex WS/mKCP/gRPC/H2/TLS streams).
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
    let half_closed = Arc::new(AtomicBool::new(false));
    let (mut s_read, mut s_write) = tokio::io::split(stream);
    let link_reader = link.reader.clone();
    let link_writer = link.writer.clone();

    let t1 = timer.clone();
    let hc1 = Arc::clone(&half_closed);
    let stream_to_pipe = async {
        let res = copy_async_read_to_pipe(&mut s_read, &link_writer, &t1).await;
        if res.is_ok() {
            link_writer.close();
            hc1.store(true, Ordering::Release);
            t1.set_timeout(if is_inbound {
                policy.timeouts.downlink_only
            } else {
                policy.timeouts.uplink_only
            });
        }
        res
    };

    let t2 = timer.clone();
    let hc2 = Arc::clone(&half_closed);
    let pipe_to_stream = async {
        let res = copy_pipe_to_async_write(&link_reader, &mut s_write, &t2).await;
        if res.is_ok() {
            let _ = s_write.flush().await;
            hc2.store(true, Ordering::Release);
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
        () = cancel.cancelled() => {
            if half_closed.load(Ordering::Acquire) {
                Ok(())
            } else {
                Err(V2Error::Timeout)
            }
        }
        res = async { tokio::try_join!(stream_to_pipe, pipe_to_stream) } => res.map(|_| ()),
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

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use std::sync::atomic::AtomicUsize;
    use v2ray_common::{link_pair, PipeOptions};
    use v2ray_core::Feature;

    struct ReconnectingUdpDispatcher {
        dispatches: AtomicUsize,
    }
    impl Feature for ReconnectingUdpDispatcher {
        fn name(&self) -> &'static str {
            "test-udp-disp"
        }
    }
    #[async_trait]
    impl Dispatcher for ReconnectingUdpDispatcher {
        async fn dispatch(&self, _ctx: SessionContext, _dest: Destination) -> V2Result<Link> {
            let n = self.dispatches.fetch_add(1, Ordering::SeqCst);
            let (c_link, s_link) = link_pair(PipeOptions::default());
            tokio::spawn(async move {
                if let Ok(Some(mb)) = s_link.reader.read_multi_buffer().await {
                    let _ = s_link.writer.write_multi_buffer(mb).await;
                }
                // First session immediately terminates after 1 packet to test dead-link eviction!
                if n == 0 {
                    s_link.reader.interrupt();
                    s_link.writer.close();
                } else {
                    while let Ok(Some(mb)) = s_link.reader.read_multi_buffer().await {
                        if s_link.writer.write_multi_buffer(mb).await.is_err() {
                            break;
                        }
                    }
                    s_link.writer.close();
                }
            });
            Ok(c_link)
        }
    }

    #[tokio::test]
    async fn inbound_udp_relay_evicts_dead_links_and_cancels_on_drop() {
        let disp = Arc::new(ReconnectingUdpDispatcher {
            dispatches: AtomicUsize::new(0),
        });
        let (relay, mut rx) = InboundUdpRelay::new_bounded(
            SessionContext::new(),
            Arc::clone(&disp) as _,
            PacketAddrType::None,
        );
        let dest = Destination::udp(Address::parse("8.8.8.8"), 53);

        relay.dispatch_packet(dest.clone(), b"pkt1").await.unwrap();
        let (src1, data1) = rx.recv().await.unwrap();
        assert_eq!(src1, dest);
        assert_eq!(data1, b"pkt1");

        // Give the first session task a tick to close/interrupt its pipe.
        tokio::time::sleep(Duration::from_millis(20)).await;

        // Second packet must detect the dead link and transparently re-dispatch!
        relay.dispatch_packet(dest.clone(), b"pkt2").await.unwrap();
        let (src2, data2) = rx.recv().await.unwrap();
        assert_eq!(src2, dest);
        assert_eq!(data2, b"pkt2");
        assert_eq!(disp.dispatches.load(Ordering::SeqCst), 2);

        // Dropping relay cancels all spawned reader tasks and closes `rx`.
        drop(relay);
        let closed = tokio::time::timeout(Duration::from_millis(200), rx.recv())
            .await
            .expect("rx must close promptly on drop");
        assert!(closed.is_none());
    }
}
