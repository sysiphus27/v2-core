//! Thin `v2ray_core` stream & packet adapters for `StatsManager` counters and
//! `v2ray_common::packetaddr` Full-Cone UDP encapsulation.
//!
//! All PacketAddr wire encoding/decoding (`sp.packet-addr.v2fly.arpa` / `st.packet-addr.v2fly.arpa`)
//! is delegated 100% to `v2ray_common::packetaddr`.

pub use v2ray_common::packetaddr::*;

use async_trait::async_trait;
use futures::FutureExt;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use v2ray_common::{Destination, Network, V2Error, V2Result};
use v2ray_core::{AtomicStatsCounter, BoxedPacketConn, BoxedTransportStream, PacketConn};

/// Bidirectional `AsyncRead + AsyncWrite` wrapper that atomically increments V2Ray traffic counters.
///
/// - For **Inbound** connections: `read_counter` = uplink, `write_counter` = downlink.
/// - For **Outbound** connections: `read_counter` = downlink, `write_counter` = uplink.
pub struct StatCounterStream {
    inner: BoxedTransportStream,
    read_counter: Option<Arc<AtomicStatsCounter>>,
    write_counter: Option<Arc<AtomicStatsCounter>>,
}

impl StatCounterStream {
    pub fn wrap(
        inner: BoxedTransportStream,
        read_counter: Option<Arc<AtomicStatsCounter>>,
        write_counter: Option<Arc<AtomicStatsCounter>>,
    ) -> BoxedTransportStream {
        if read_counter.is_none() && write_counter.is_none() {
            return inner;
        }
        Box::new(Self {
            inner,
            read_counter,
            write_counter,
        })
    }
}

impl AsyncRead for StatCounterStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let res = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &res {
            let delta = buf.filled().len().saturating_sub(before);
            if delta > 0 {
                if let Some(c) = &self.read_counter {
                    c.add(delta as i64);
                }
            }
        }
        res
    }
}

impl AsyncWrite for StatCounterStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let res = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &res {
            if *n > 0 {
                if let Some(c) = &self.write_counter {
                    c.add(*n as i64);
                }
            }
        }
        res
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// `PacketConn` wrapper that atomically increments V2Ray traffic counters on outbound UDP sockets
/// (`REV-P1-07`: `read_counter` = downlink on `recv_from`, `write_counter` = uplink on `send_to`).
pub struct StatCounterPacketConn {
    inner: BoxedPacketConn,
    read_counter: Option<Arc<AtomicStatsCounter>>,
    write_counter: Option<Arc<AtomicStatsCounter>>,
}

impl StatCounterPacketConn {
    pub fn wrap(
        inner: BoxedPacketConn,
        read_counter: Option<Arc<AtomicStatsCounter>>,
        write_counter: Option<Arc<AtomicStatsCounter>>,
    ) -> BoxedPacketConn {
        if read_counter.is_none() && write_counter.is_none() {
            return inner;
        }
        Box::new(Self {
            inner,
            read_counter,
            write_counter,
        })
    }
}

#[async_trait]
impl PacketConn for StatCounterPacketConn {
    async fn send_to(&self, payload: &[u8], dest: &Destination) -> V2Result<usize> {
        let n = self.inner.send_to(payload, dest).await?;
        if n > 0 {
            if let Some(c) = &self.write_counter {
                c.add(n as i64);
            }
        }
        Ok(n)
    }

    async fn recv_from(&self, buf: &mut [u8]) -> V2Result<(usize, Destination)> {
        let (n, src) = self.inner.recv_from(buf).await?;
        if n > 0 {
            if let Some(c) = &self.read_counter {
                c.add(n as i64);
            }
        }
        Ok((n, src))
    }

    fn local_addr(&self) -> Option<SocketAddr> {
        self.inner.local_addr()
    }
}

/// Native Tokio `UdpSocket` fallback adapter implementing `v2ray_core::PacketConn`.
pub struct TokioUdpPacketConn {
    sock: tokio::net::UdpSocket,
}

impl TokioUdpPacketConn {
    pub fn new(sock: tokio::net::UdpSocket) -> Self {
        Self { sock }
    }
}

#[async_trait]
impl PacketConn for TokioUdpPacketConn {
    async fn send_to(&self, payload: &[u8], dest: &Destination) -> V2Result<usize> {
        let sa = dest
            .to_socket_addr()
            .ok_or_else(|| V2Error::protocol("UDP PacketConn requires resolved IP destination"))?;
        Ok(self.sock.send_to(payload, sa).await?)
    }

    async fn recv_from(&self, buf: &mut [u8]) -> V2Result<(usize, Destination)> {
        let (n, sa) = self.sock.recv_from(buf).await?;
        Ok((n, Destination::from_socket_addr(Network::Udp, sa)))
    }

    fn local_addr(&self) -> Option<SocketAddr> {
        self.sock.local_addr().ok()
    }
}

/// Thin helper delegating PacketAddr frame encoding to `v2ray_common::packetaddr`.
pub fn encode_packet_addr_frame(
    addr: SocketAddr,
    payload: &[u8],
    is_stream: bool,
) -> V2Result<Vec<u8>> {
    if is_stream {
        encode_stream_packet_addr_frame(addr, payload)
    } else {
        Ok(encode_packet_addr_datagram(addr, payload))
    }
}

type BoxRecvFuture = Pin<Box<dyn Future<Output = V2Result<(Vec<u8>, Destination)>> + Send>>;
type BoxSendFuture = Pin<Box<dyn Future<Output = V2Result<()>> + Send>>;

/// Adapts a `PacketConn` into a `TransportStream` speaking V2Ray's `PacketAddr` wire encapsulation
/// (`sp.packet-addr.v2fly.arpa` when `is_stream == false`, `st.packet-addr.v2fly.arpa` when `is_stream == true`).
pub struct PacketAddrStreamWrapper {
    conn: Arc<dyn PacketConn>,
    is_stream: bool,
    read_pending: Vec<u8>,
    read_offset: usize,
    recv_fut: parking_lot::Mutex<Option<BoxRecvFuture>>,
    write_buf: Vec<u8>,
    send_fut: parking_lot::Mutex<Option<(usize, BoxSendFuture)>>,
}

impl PacketAddrStreamWrapper {
    pub fn new(conn: BoxedPacketConn, is_stream: bool) -> Self {
        Self {
            conn: Arc::from(conn),
            is_stream,
            read_pending: Vec::new(),
            read_offset: 0,
            recv_fut: parking_lot::Mutex::new(None),
            write_buf: Vec::new(),
            send_fut: parking_lot::Mutex::new(None),
        }
    }
}

impl AsyncRead for PacketAddrStreamWrapper {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        loop {
            if self.read_offset < self.read_pending.len() {
                let avail = &self.read_pending[self.read_offset..];
                let take = buf.remaining().min(avail.len());
                buf.put_slice(&avail[..take]);
                self.read_offset += take;
                if self.read_offset >= self.read_pending.len() {
                    self.read_pending.clear();
                    self.read_offset = 0;
                }
                return Poll::Ready(Ok(()));
            }

            let poll_res = {
                let mut g = self.recv_fut.lock();
                if g.is_none() {
                    let conn = Arc::clone(&self.conn);
                    *g = Some(Box::pin(async move {
                        let mut tmp = vec![0u8; 65535];
                        let (n, src) = conn.recv_from(&mut tmp).await?;
                        tmp.truncate(n);
                        Ok((tmp, src))
                    }));
                }
                let res = g.as_mut().expect("recv_fut initialized").poll_unpin(cx);
                if res.is_ready() {
                    *g = None;
                }
                res
            };

            match poll_res {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => {
                    return Poll::Ready(Err(io::Error::other(e.to_string())));
                }
                Poll::Ready(Ok((payload, src))) => {
                    let Some(sa) = src.to_socket_addr() else {
                        continue;
                    };
                    match encode_packet_addr_frame(sa, &payload, self.is_stream) {
                        Ok(framed) => {
                            self.read_pending = framed;
                            self.read_offset = 0;
                        }
                        Err(e) => {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                e.to_string(),
                            )));
                        }
                    }
                }
            }
        }
    }
}

impl AsyncWrite for PacketAddrStreamWrapper {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        {
            let mut g = self.send_fut.lock();
            if let Some((orig_len, fut)) = g.as_mut() {
                let reported_len = *orig_len;
                return match fut.poll_unpin(cx) {
                    Poll::Pending => Poll::Pending,
                    Poll::Ready(Ok(())) => {
                        *g = None;
                        Poll::Ready(Ok(reported_len))
                    }
                    Poll::Ready(Err(e)) => {
                        *g = None;
                        Poll::Ready(Err(io::Error::other(e.to_string())))
                    }
                };
            }
        }

        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        let mut to_send: Vec<(Destination, Vec<u8>)> = Vec::new();
        if self.is_stream {
            self.write_buf.extend_from_slice(buf);
            let mut offset = 0usize;
            while self.write_buf.len().saturating_sub(offset) >= 2 {
                let seg_len =
                    u16::from_be_bytes([self.write_buf[offset], self.write_buf[offset + 1]])
                        as usize;
                if seg_len == 0 {
                    self.write_buf.clear();
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid empty packetaddr segment",
                    )));
                }
                if self.write_buf.len().saturating_sub(offset + 2) < seg_len {
                    break;
                }
                let segment = &self.write_buf[offset + 2..offset + 2 + seg_len];
                match decode_packet_addr_destination(segment) {
                    Ok((dst, payload)) => to_send.push((dst, payload.to_vec())),
                    Err(e) => {
                        self.write_buf.clear();
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            e.to_string(),
                        )));
                    }
                }
                offset += 2 + seg_len;
            }
            if offset > 0 {
                self.write_buf.drain(..offset);
            }
        } else {
            match decode_packet_addr_destination(buf) {
                Ok((dst, payload)) => to_send.push((dst, payload.to_vec())),
                Err(e) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        e.to_string(),
                    )));
                }
            }
        }

        if to_send.is_empty() {
            return Poll::Ready(Ok(buf.len()));
        }

        let conn = Arc::clone(&self.conn);
        let written_len = buf.len();
        let mut fut: BoxSendFuture = Box::pin(async move {
            for (dst, pkt) in to_send {
                conn.send_to(&pkt, &dst).await?;
            }
            Ok(())
        });

        match fut.poll_unpin(cx) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(written_len)),
            Poll::Ready(Err(e)) => Poll::Ready(Err(io::Error::other(e.to_string()))),
            Poll::Pending => {
                *self.send_fut.lock() = Some((written_len, fut));
                Poll::Pending
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut g = self.send_fut.lock();
        if let Some((_, fut)) = g.as_mut() {
            match fut.poll_unpin(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(())) => {
                    *g = None;
                }
                Poll::Ready(Err(e)) => {
                    *g = None;
                    return Poll::Ready(Err(io::Error::other(e.to_string())));
                }
            }
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_flush(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn packet_addr_stream_and_stat_counter_packet_conn_roundtrip() {
        let echo_srv = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_srv.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, peer)) = echo_srv.recv_from(&mut buf).await {
                let _ = echo_srv.send_to(&buf[..n], peer).await;
            }
        });

        // 1. Test `StatCounterPacketConn` metering on direct `PacketConn` (`REV-P1-07`)
        let raw_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_down = Arc::new(AtomicStatsCounter::new(0));
        let udp_up = Arc::new(AtomicStatsCounter::new(0));
        let counted_pc = StatCounterPacketConn::wrap(
            Box::new(TokioUdpPacketConn::new(raw_udp)),
            Some(Arc::clone(&udp_down)),
            Some(Arc::clone(&udp_up)),
        );
        let dst = Destination::from_socket_addr(Network::Udp, echo_addr);
        counted_pc.send_to(b"udp-meter", &dst).await.unwrap();
        let mut recv_buf = [0u8; 64];
        let (n, src) = counted_pc.recv_from(&mut recv_buf).await.unwrap();
        assert_eq!(&recv_buf[..n], b"udp-meter");
        assert_eq!(src.to_socket_addr(), Some(echo_addr));
        assert_eq!(udp_up.value(), 9);
        assert_eq!(udp_down.value(), 9);

        // 2. Test `PacketAddrStreamWrapper` (`is_stream = true`) + `StatCounterStream`
        let cli_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let pkt_conn: BoxedPacketConn = Box::new(TokioUdpPacketConn::new(cli_udp));
        let wrapper: BoxedTransportStream = Box::new(PacketAddrStreamWrapper::new(pkt_conn, true));

        let read_c = Arc::new(AtomicStatsCounter::new(0));
        let write_c = Arc::new(AtomicStatsCounter::new(0));
        let mut counted =
            StatCounterStream::wrap(wrapper, Some(Arc::clone(&read_c)), Some(Arc::clone(&write_c)));

        let encoded = encode_packet_addr_frame(echo_addr, b"full-cone-ping", true).unwrap();
        counted.write_all(&encoded).await.unwrap();
        counted.flush().await.unwrap();

        let mut resp_len_buf = [0u8; 2];
        counted.read_exact(&mut resp_len_buf).await.unwrap();
        let seg_len = u16::from_be_bytes(resp_len_buf) as usize;
        let mut resp_seg = vec![0u8; seg_len];
        counted.read_exact(&mut resp_seg).await.unwrap();

        let (src_dest, payload) = decode_packet_addr_destination(&resp_seg).unwrap();
        assert_eq!(src_dest.to_socket_addr(), Some(echo_addr));
        assert_eq!(payload, b"full-cone-ping");
        assert_eq!(write_c.value(), encoded.len() as i64);
        assert_eq!(read_c.value(), (2 + seg_len) as i64);
    }
}
