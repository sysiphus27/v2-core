use futures::FutureExt;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use v2ray_common::{Address, Destination, Network, V2Error, V2Result};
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

// ============================================================================
// PacketAddr Wire Codec (`0x01` = IPv4, `0x02` = IPv6, Address BEFORE Port BE)
// ============================================================================

const PACKET_ADDR_IPV4: u8 = 0x01;
const PACKET_ADDR_IPV6: u8 = 0x02;

/// Encode `[family(1B) | ip(4/16B) | port(2B BE) | payload]`, optionally prefixed by `[len(2B BE)]` if `is_stream`.
pub fn encode_packet_addr_frame(
    addr: SocketAddr,
    payload: &[u8],
    is_stream: bool,
) -> V2Result<Vec<u8>> {
    let hdr_len = match addr {
        SocketAddr::V4(_) => 1 + 4 + 2,
        SocketAddr::V6(_) => 1 + 16 + 2,
    };
    let segment_len = hdr_len + payload.len();
    if is_stream && segment_len > usize::from(u16::MAX) {
        return Err(V2Error::protocol("packetaddr segment exceeds 65535 bytes"));
    }
    let prefix = if is_stream { 2 } else { 0 };
    let mut out = Vec::with_capacity(prefix + segment_len);
    if is_stream {
        out.extend_from_slice(&(segment_len as u16).to_be_bytes());
    }
    match addr {
        SocketAddr::V4(v4) => {
            out.push(PACKET_ADDR_IPV4);
            out.extend_from_slice(&v4.ip().octets());
            out.extend_from_slice(&v4.port().to_be_bytes());
        }
        SocketAddr::V6(v6) => {
            out.push(PACKET_ADDR_IPV6);
            out.extend_from_slice(&v6.ip().octets());
            out.extend_from_slice(&v6.port().to_be_bytes());
        }
    }
    out.extend_from_slice(payload);
    Ok(out)
}

/// Decode `[family(1B) | ip(4/16B) | port(2B BE) | payload]` into `(Destination, payload_slice)`.
pub fn decode_packet_addr_datagram(raw: &[u8]) -> V2Result<(Destination, &[u8])> {
    let Some(&family) = raw.first() else {
        return Err(V2Error::protocol("empty packetaddr datagram"));
    };
    match family {
        PACKET_ADDR_IPV4 => {
            if raw.len() < 7 {
                return Err(V2Error::protocol("truncated IPv4 packetaddr header"));
            }
            let ip = Ipv4Addr::new(raw[1], raw[2], raw[3], raw[4]);
            let port = u16::from_be_bytes([raw[5], raw[6]]);
            Ok((
                Destination::udp(Address::Ip(IpAddr::V4(ip)), port),
                &raw[7..],
            ))
        }
        PACKET_ADDR_IPV6 => {
            if raw.len() < 19 {
                return Err(V2Error::protocol("truncated IPv6 packetaddr header"));
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&raw[1..17]);
            let ip = Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([raw[17], raw[18]]);
            Ok((
                Destination::udp(Address::Ip(IpAddr::V6(ip)), port),
                &raw[19..],
            ))
        }
        other => Err(V2Error::protocol(format!(
            "invalid packetaddr address family byte: 0x{other:02x}"
        ))),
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

#[async_trait::async_trait]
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
                match decode_packet_addr_datagram(segment) {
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
            match decode_packet_addr_datagram(buf) {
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
    async fn packet_addr_stream_and_datagram_roundtrip_plus_stat_counter() {
        // Bind a real local UDP echo server.
        let echo_srv = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_srv.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, peer)) = echo_srv.recv_from(&mut buf).await {
                let _ = echo_srv.send_to(&buf[..n], peer).await;
            }
        });

        // Wrap a client UDP socket in `PacketAddrStreamWrapper` (`is_stream = true`, i.e., `st.packet-addr.v2fly.arpa`)
        // AND `StatCounterStream`!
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

        let (src_dest, payload) = decode_packet_addr_datagram(&resp_seg).unwrap();
        assert_eq!(src_dest.to_socket_addr(), Some(echo_addr));
        assert_eq!(payload, b"full-cone-ping");
        assert_eq!(write_c.value(), encoded.len() as i64);
        assert_eq!(read_c.value(), (2 + seg_len) as i64);
    }
}
