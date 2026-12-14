//! PacketAddr (`sp.packet-addr.v2fly.arpa:0` / `st.packet-addr.v2fly.arpa:0`) Full-Cone UDP encapsulation.
//! Note: PacketAddr datagram headers use **Address BEFORE Port (2B BE)** encoding.

use crate::net::{Address, Destination, Network};

pub const PACKET_ADDR_DOMAIN: &str = "sp.packet-addr.v2fly.arpa";
pub const SEQ_PACKET_ADDR_DOMAIN: &str = "st.packet-addr.v2fly.arpa";
pub const STREAM_PACKET_ADDR_DOMAIN: &str = SEQ_PACKET_ADDR_DOMAIN;

pub const STREAM_PACKET_LENGTH_SIZE: usize = 2;
pub const MAX_PACKET_ADDR_HEADER_LEN: usize = 1 + 16 + 2;
pub const MAX_STREAM_PACKET_ADDR_SEGMENT_LEN: usize = 0xFFFF;

use crate::buf::{IoBuffer, MultiBuffer};
use crate::error::{V2Error, V2Result};
use crate::net::{decode_addr_then_port, encode_addr_then_port, AddrFamilyBytes};
use crate::pipe::{Link, LinkAsyncStream};
use std::io;
use std::net::SocketAddr;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::sync::Mutex as TokioIoMutex;

#[inline]
pub fn packet_addr_destination() -> Destination {
    Destination::new(Network::Udp, Address::Domain(PACKET_ADDR_DOMAIN.into()), 0)
}

#[inline]
pub fn stream_packet_addr_destination() -> Destination {
    Destination::new(Network::Tcp, Address::Domain(SEQ_PACKET_ADDR_DOMAIN.into()), 0)
}

#[inline]
pub fn is_packet_addr_destination(dest: &Destination) -> bool {
    matches!(
        dest.address.as_domain(),
        Some(PACKET_ADDR_DOMAIN | SEQ_PACKET_ADDR_DOMAIN)
    )
}

/// Mirrors Go `packetaddr.GetDestinationSubsetOf`: returns `Ok(false)` for `sp.`,
/// `Ok(true)` for `st.`, and `Err` for non-PacketAddr destinations.
pub fn is_stream_packet_addr_destination(dest: &Destination) -> V2Result<bool> {
    match dest.address.as_domain() {
        Some(PACKET_ADDR_DOMAIN) => Ok(false),
        Some(SEQ_PACKET_ADDR_DOMAIN) => Ok(true),
        _ => Err(V2Error::protocol("not a packetaddr destination")),
    }
}

/// Encodes a PacketAddr datagram (`[1B family: 0x01=IPv4, 0x02=IPv6][4/16B IP][2B port BE][payload]`),
/// matching Go `common/net/packetaddr/packetaddr.go:AttachAddressToPacket`.
pub fn encode_packet_addr_datagram(addr: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let header_len = match addr {
        SocketAddr::V4(_) => 1 + 4 + 2,
        SocketAddr::V6(_) => 1 + 16 + 2,
    };
    let mut out = Vec::with_capacity(header_len + payload.len());
    encode_addr_then_port(
        &mut out,
        &Address::Ip(addr.ip()),
        addr.port(),
        AddrFamilyBytes::PACKET_ADDR,
    )
    .expect("IP address encoding with PACKET_ADDR is infallible");
    out.extend_from_slice(payload);
    out
}

/// Encodes a PacketAddr datagram from a `Destination` (rejecting domain destinations, matching Go).
pub fn encode_packet_addr_destination(dest: &Destination, payload: &[u8]) -> V2Result<Vec<u8>> {
    let sa = dest
        .to_socket_addr()
        .ok_or_else(|| V2Error::protocol("packetaddr requires an IP destination, not domain"))?;
    Ok(encode_packet_addr_datagram(sa, payload))
}

/// Decodes a PacketAddr datagram (`[1B family: 0x01=IPv4, 0x02=IPv6][4/16B IP][2B port BE][payload]`),
/// returning `(SocketAddr, payload_slice)` zero-copy.
pub fn decode_packet_addr_datagram(packet: &[u8]) -> V2Result<(SocketAddr, &[u8])> {
    let (addr, port, used) = decode_addr_then_port(packet, AddrFamilyBytes::PACKET_ADDR, false)?;
    let ip = addr
        .as_ip()
        .ok_or_else(|| V2Error::protocol("invalid domain address in packetaddr datagram"))?;
    Ok((SocketAddr::new(ip, port), &packet[used..]))
}

/// Decodes a PacketAddr datagram into `(Destination, payload_slice)`.
pub fn decode_packet_addr_destination(packet: &[u8]) -> V2Result<(Destination, &[u8])> {
    let (sa, payload) = decode_packet_addr_datagram(packet)?;
    Ok((Destination::from_socket_addr(Network::Udp, sa), payload))
}

/// Encodes a length-prefixed `st.packet-addr.v2fly.arpa:0` stream segment:
/// `[2B seg_len BE (1..=65535)][1B family][4/16B IP][2B port BE][payload]`.
pub fn encode_stream_packet_addr_frame(addr: SocketAddr, payload: &[u8]) -> V2Result<Vec<u8>> {
    let header_len = match addr {
        SocketAddr::V4(_) => 1 + 4 + 2,
        SocketAddr::V6(_) => 1 + 16 + 2,
    };
    let seg_len = header_len + payload.len();
    if seg_len > MAX_STREAM_PACKET_ADDR_SEGMENT_LEN {
        return Err(V2Error::protocol(format!(
            "packetaddr stream segment too large: {seg_len} > {MAX_STREAM_PACKET_ADDR_SEGMENT_LEN}"
        )));
    }
    let mut out = Vec::with_capacity(STREAM_PACKET_LENGTH_SIZE + seg_len);
    out.extend_from_slice(&(seg_len as u16).to_be_bytes());
    encode_addr_then_port(
        &mut out,
        &Address::Ip(addr.ip()),
        addr.port(),
        AddrFamilyBytes::PACKET_ADDR,
    )?;
    out.extend_from_slice(payload);
    Ok(out)
}

/// Reads a single length-prefixed `st.packet-addr.v2fly.arpa:0` frame from an `AsyncRead` stream.
/// Returns `Ok(None)` on clean EOF before the 2-byte length prefix.
pub async fn read_stream_packet_addr_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> V2Result<Option<(SocketAddr, Vec<u8>)>> {
    let mut len_buf = [0u8; 2];
    match reader.read(&mut len_buf[..1]).await? {
        0 => return Ok(None),
        1 => {
            reader.read_exact(&mut len_buf[1..2]).await?;
        }
        _ => unreachable!(),
    }
    let seg_len = u16::from_be_bytes(len_buf) as usize;
    if seg_len == 0 {
        return Err(V2Error::protocol("invalid empty packetaddr segment"));
    }
    let mut seg = vec![0u8; seg_len];
    reader.read_exact(&mut seg).await?;
    let (addr, payload) = decode_packet_addr_datagram(&seg)?;
    Ok(Some((addr, payload.to_vec())))
}

enum AdaptorMode {
    Packet {
        link: Link,
        pending: TokioIoMutex<MultiBuffer>,
    },
    Stream {
        io_read: TokioIoMutex<tokio::io::ReadHalf<LinkAsyncStream>>,
        io_write: TokioIoMutex<tokio::io::WriteHalf<LinkAsyncStream>>,
        raw_reader: crate::pipe::PipeReader,
        raw_writer: crate::pipe::PipeWriter,
    },
}

/// Adapts a V2Ray `Link` (`sp.packet-addr.v2fly.arpa:0` or `st.packet-addr.v2fly.arpa:0`)
/// into a Full-Cone datagram socket (`send_to` / `recv_from`), mirroring Go `packetConnectionAdaptor`.
pub struct PacketAddrLinkAdaptor {
    mode: AdaptorMode,
}

impl PacketAddrLinkAdaptor {
    pub fn from_link(link: Link, dest: &Destination) -> V2Result<Self> {
        let is_stream = is_stream_packet_addr_destination(dest)?;
        Ok(Self::new(link, is_stream))
    }

    pub fn new(link: Link, is_stream: bool) -> Self {
        if is_stream {
            let raw_reader = link.reader.clone();
            let raw_writer = link.writer.clone();
            let stream = LinkAsyncStream::new(link);
            let (rd, wr) = tokio::io::split(stream);
            Self {
                mode: AdaptorMode::Stream {
                    io_read: TokioIoMutex::new(rd),
                    io_write: TokioIoMutex::new(wr),
                    raw_reader,
                    raw_writer,
                },
            }
        } else {
            Self {
                mode: AdaptorMode::Packet {
                    link,
                    pending: TokioIoMutex::new(MultiBuffer::new()),
                },
            }
        }
    }

    pub async fn send_to(&self, payload: &[u8], addr: SocketAddr) -> V2Result<usize> {
        match &self.mode {
            AdaptorMode::Packet { link, .. } => {
                let raw = encode_packet_addr_datagram(addr, payload);
                let mut mb = MultiBuffer::new();
                mb.push(IoBuffer::from_slice(&raw));
                link.writer.write_multi_buffer(mb).await?;
                Ok(payload.len())
            }
            AdaptorMode::Stream { io_write, .. } => {
                let frame = encode_stream_packet_addr_frame(addr, payload)?;
                let mut w = io_write.lock().await;
                w.write_all(&frame).await?;
                Ok(payload.len())
            }
        }
    }

    pub async fn recv_from(&self) -> V2Result<Option<(Vec<u8>, SocketAddr)>> {
        match &self.mode {
            AdaptorMode::Packet { link, pending } => {
                let mut guard = pending.lock().await;
                while guard.is_empty() {
                    match link.reader.read_multi_buffer().await? {
                        Some(mb) => *guard = mb,
                        None => return Ok(None),
                    }
                    guard.retain(|b| !b.is_empty());
                }
                let pkt = guard.remove(0);
                let (addr, body) = decode_packet_addr_datagram(pkt.as_slice())?;
                Ok(Some((body.to_vec(), addr)))
            }
            AdaptorMode::Stream { io_read, .. } => {
                let mut r = io_read.lock().await;
                match read_stream_packet_addr_frame(&mut *r).await {
                    Ok(Some((addr, body))) => Ok(Some((body, addr))),
                    Ok(None) => Ok(None),
                    Err(V2Error::Io(ref e)) if e.kind() == io::ErrorKind::UnexpectedEof => {
                        Err(V2Error::protocol("truncated stream packetaddr frame"))
                    }
                    Err(e) => Err(e),
                }
            }
        }
    }

    pub fn close(&self) {
        match &self.mode {
            AdaptorMode::Packet { link, .. } => {
                link.reader.interrupt();
                link.writer.interrupt();
            }
            AdaptorMode::Stream {
                raw_reader,
                raw_writer,
                ..
            } => {
                raw_reader.interrupt();
                raw_writer.interrupt();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::buf::multi_buffer_from_slice;
    use crate::pipe::{link_pair, PipeOptions};

    #[test]
    fn packet_addr_datagram_ipv4_and_ipv6_wire_format() {
        let addr_v4: SocketAddr = "1.2.3.4:1234".parse().unwrap();
        let payload = b"hello full-cone";
        let encoded_v4 = encode_packet_addr_datagram(addr_v4, payload);
        // Exact Go wire header: [0x01, 1, 2, 3, 4, 0x04, 0xD2, ...payload]
        assert_eq!(&encoded_v4[..7], &[0x01, 1, 2, 3, 4, 0x04, 0xD2]);
        let (dec_v4, dec_body) = decode_packet_addr_datagram(&encoded_v4).unwrap();
        assert_eq!(dec_v4, addr_v4);
        assert_eq!(dec_body, payload);

        let addr_v6: SocketAddr = "[ff02::2]:1234".parse().unwrap();
        let encoded_v6 = encode_packet_addr_datagram(addr_v6, payload);
        assert_eq!(encoded_v6[0], 0x02);
        assert_eq!(&encoded_v6[17..19], &1234u16.to_be_bytes());
        let (dec_v6, dec_body6) = decode_packet_addr_datagram(&encoded_v6).unwrap();
        assert_eq!(dec_v6, addr_v6);
        assert_eq!(dec_body6, payload);

        // Domain destinations must be rejected
        let dom_dest = Destination::udp(Address::Domain("example.com".into()), 53);
        assert!(encode_packet_addr_destination(&dom_dest, payload).is_err());
    }

    #[tokio::test]
    async fn stream_packet_addr_handles_fragmentation_and_rejects_empty_segment() {
        let addr: SocketAddr = "8.8.4.4:5353".parse().unwrap();
        let data = b"hello over st.packet-addr.v2fly.arpa";
        let frame = encode_stream_packet_addr_frame(addr, data).unwrap();

        let (client_link, server_link) = link_pair(PipeOptions::default());
        let adaptor = PacketAddrLinkAdaptor::from_link(
            server_link,
            &stream_packet_addr_destination(),
        )
        .unwrap();

        // Feed fragmented byte-by-byte / tiny chunks across the pipe
        tokio::spawn(async move {
            client_link
                .writer
                .write_multi_buffer(multi_buffer_from_slice(&frame[..1]))
                .await
                .unwrap();
            client_link
                .writer
                .write_multi_buffer(multi_buffer_from_slice(&frame[1..4]))
                .await
                .unwrap();
            client_link
                .writer
                .write_multi_buffer(multi_buffer_from_slice(&frame[4..]))
                .await
                .unwrap();
            client_link.writer.close();
        });

        let (received, from) = adaptor.recv_from().await.unwrap().unwrap();
        assert_eq!(from, addr);
        assert_eq!(received, data);
        assert!(adaptor.recv_from().await.unwrap().is_none());

        // Empty [0x00, 0x00] frame must be rejected
        let mut bad = &[0x00u8, 0x00u8][..];
        assert!(read_stream_packet_addr_frame(&mut bad).await.is_err());
    }
}

