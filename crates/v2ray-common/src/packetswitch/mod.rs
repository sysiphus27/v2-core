#![forbid(unsafe_code)]
//! Userspace IP packet switch (`NetworkLayerCable` via `etherparse`).

use crate::buf::IoBuffer;
use crate::error::{V2Error, V2Result};
use etherparse::{NetSlice, PacketBuilder, SlicedPacket, TransportSlice};
use parking_lot::RwLock;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use tokio::sync::mpsc;

/// Zero-allocation parsed L3/L4 summary extracted from a raw IPv4 or IPv6 packet via `etherparse`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpPacketSummary {
    pub version: u8,
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub ip_number: u8,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    pub is_tcp_syn_only: bool,
    pub total_len: usize,
}

/// Parses and validates an L3 IPv4 or IPv6 packet header (and optional TCP/UDP L4 ports) via `etherparse`.
pub fn inspect_ip_packet(packet: &[u8]) -> V2Result<IpPacketSummary> {
    let sliced = SlicedPacket::from_ip(packet)
        .map_err(|e| V2Error::protocol(format!("invalid L3 IP packet: {e}")))?;

    let net = sliced
        .net
        .as_ref()
        .ok_or_else(|| V2Error::protocol("missing L3 IP header"))?;

    let ip_number = net
        .ip_payload_ref()
        .map(|p| p.ip_number.0)
        .unwrap_or(0);

    let (version, src_ip, dst_ip, total_len) = match net {
        NetSlice::Ipv4(v4) => (
            4u8,
            IpAddr::V4(v4.header().source_addr()),
            IpAddr::V4(v4.header().destination_addr()),
            v4.header().total_len() as usize,
        ),
        NetSlice::Ipv6(v6) => (
            6u8,
            IpAddr::V6(v6.header().source_addr()),
            IpAddr::V6(v6.header().destination_addr()),
            40 + v6.header().payload_length() as usize,
        ),
    };

    let (src_port, dst_port, is_tcp_syn_only) = match &sliced.transport {
        Some(TransportSlice::Udp(udp)) => {
            (Some(udp.source_port()), Some(udp.destination_port()), false)
        }
        Some(TransportSlice::Tcp(tcp)) => (
            Some(tcp.source_port()),
            Some(tcp.destination_port()),
            tcp.syn() && !tcp.ack(),
        ),
        _ => (None, None, false),
    };

    Ok(IpPacketSummary {
        version,
        src_ip,
        dst_ip,
        ip_number,
        src_port,
        dst_port,
        is_tcp_syn_only,
        total_len,
    })
}

/// Constructs a checksummed L3 IPv4/IPv6 + UDP packet inside a pooled `IoBuffer` via `etherparse::PacketBuilder`.
pub fn build_udp_ip_packet(
    src: SocketAddr,
    dst: SocketAddr,
    ttl: u8,
    payload: &[u8],
) -> V2Result<IoBuffer> {
    match (src, dst) {
        (SocketAddr::V4(s4), SocketAddr::V4(d4)) => {
            let builder = PacketBuilder::ipv4(s4.ip().octets(), d4.ip().octets(), ttl)
                .udp(s4.port(), d4.port());
            let total = builder.size(payload.len());
            let mut out = Vec::with_capacity(total);
            builder
                .write(&mut out, payload)
                .map_err(|e| V2Error::protocol(format!("failed to build IPv4 UDP packet: {e}")))?;
            Ok(IoBuffer::from_slice(&out))
        }
        (SocketAddr::V6(s6), SocketAddr::V6(d6)) => {
            let builder = PacketBuilder::ipv6(s6.ip().octets(), d6.ip().octets(), ttl)
                .udp(s6.port(), d6.port());
            let total = builder.size(payload.len());
            let mut out = Vec::with_capacity(total);
            builder
                .write(&mut out, payload)
                .map_err(|e| V2Error::protocol(format!("failed to build IPv6 UDP packet: {e}")))?;
            Ok(IoBuffer::from_slice(&out))
        }
        _ => Err(V2Error::protocol(
            "mismatched IPv4/IPv6 address families in build_udp_ip_packet",
        )),
    }
}

/// Synchronous L3 packet sink trait (`common/packetswitch/packetswitch.go:NetworkLayerPacketWriter`).
pub trait NetworkLayerPacketWriter: Send + Sync + 'static {
    fn write_packet(&self, packet: &[u8]) -> V2Result<usize>;
}

impl<F> NetworkLayerPacketWriter for F
where
    F: Fn(&[u8]) -> V2Result<usize> + Send + Sync + 'static,
{
    fn write_packet(&self, packet: &[u8]) -> V2Result<usize> {
        (self)(packet)
    }
}

struct CableState {
    left_writer: Option<Arc<dyn NetworkLayerPacketWriter>>,
    right_writer: Option<Arc<dyn NetworkLayerPacketWriter>>,
    validate_ip: bool,
}

/// Bidirectional userspace L3 IP virtual cable (`common/packetswitch/interconnect/networkLayer_cable.go`),
/// supporting both synchronous callback attachment (`NetworkLayerCableDevice`) and async MPSC `IoBuffer`
/// channel bridging (`NetworkLayerCableEnd`) with `etherparse` L3 packet validation.
#[derive(Clone)]
pub struct NetworkLayerCable {
    state: Arc<RwLock<CableState>>,
}

impl Default for NetworkLayerCable {
    fn default() -> Self {
        Self::new()
    }
}

impl NetworkLayerCable {
    pub fn new() -> Self {
        Self::with_validation(true)
    }

    pub fn with_validation(validate_ip: bool) -> Self {
        Self {
            state: Arc::new(RwLock::new(CableState {
                left_writer: None,
                right_writer: None,
                validate_ip,
            })),
        }
    }

    pub fn left_device(&self) -> NetworkLayerCableDevice {
        NetworkLayerCableDevice {
            cable: self.clone(),
            is_left: true,
        }
    }

    pub fn right_device(&self) -> NetworkLayerCableDevice {
        NetworkLayerCableDevice {
            cable: self.clone(),
            is_left: false,
        }
    }

    /// Creates a bounded async `IoBuffer` channel-backed virtual L3 cable pair `(left, right)`.
    pub fn channel_pair(
        queue_capacity: usize,
    ) -> (NetworkLayerCableEnd, NetworkLayerCableEnd) {
        Self::channel_pair_with_validation(queue_capacity, true)
    }

    pub fn channel_pair_with_validation(
        queue_capacity: usize,
        validate_ip: bool,
    ) -> (NetworkLayerCableEnd, NetworkLayerCableEnd) {
        let cap = queue_capacity.max(1);
        let (l_to_r_tx, r_rx) = mpsc::channel(cap);
        let (r_to_l_tx, l_rx) = mpsc::channel(cap);
        (
            NetworkLayerCableEnd {
                tx: l_to_r_tx,
                rx: l_rx,
                validate_ip,
            },
            NetworkLayerCableEnd {
                tx: r_to_l_tx,
                rx: r_rx,
                validate_ip,
            },
        )
    }
}

/// Synchronous callback-attached endpoint of `NetworkLayerCable` (`NetworkLayerCableDevice` in Go).
#[derive(Clone)]
pub struct NetworkLayerCableDevice {
    cable: NetworkLayerCable,
    is_left: bool,
}

impl NetworkLayerCableDevice {
    pub fn on_attach(&self, writer: Arc<dyn NetworkLayerPacketWriter>) -> V2Result<()> {
        let mut g = self.cable.state.write();
        if self.is_left {
            if g.left_writer.is_some() {
                return Err(V2Error::other("left cable writer already attached"));
            }
            g.left_writer = Some(writer);
        } else {
            if g.right_writer.is_some() {
                return Err(V2Error::other("right cable writer already attached"));
            }
            g.right_writer = Some(writer);
        }
        Ok(())
    }

    pub fn write_packet(&self, packet: &[u8]) -> V2Result<usize> {
        let (peer, validate) = {
            let g = self.cable.state.read();
            let p = if self.is_left {
                g.right_writer.clone()
            } else {
                g.left_writer.clone()
            };
            (p, g.validate_ip)
        };

        if validate {
            inspect_ip_packet(packet)?;
        }

        let peer = peer.ok_or_else(|| V2Error::other("no peer attached to NetworkLayerCable"))?;
        peer.write_packet(packet)
    }

    pub fn close(&self) {
        let mut g = self.cable.state.write();
        if self.is_left {
            g.left_writer = None;
        } else {
            g.right_writer = None;
        }
    }
}

/// Async channel-backed L3 IP cable endpoint transferring pooled `IoBuffer` packets between userspace stacks.
pub struct NetworkLayerCableEnd {
    tx: mpsc::Sender<IoBuffer>,
    rx: mpsc::Receiver<IoBuffer>,
    validate_ip: bool,
}

impl NetworkLayerCableEnd {
    pub async fn send_packet(&self, packet: &[u8]) -> V2Result<IpPacketSummary> {
        let summary = if self.validate_ip {
            inspect_ip_packet(packet)?
        } else {
            IpPacketSummary {
                version: packet.first().map(|b| b >> 4).unwrap_or(0),
                src_ip: IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
                dst_ip: IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
                ip_number: 0,
                src_port: None,
                dst_port: None,
                is_tcp_syn_only: false,
                total_len: packet.len(),
            }
        };
        let buf = IoBuffer::from_slice(packet);
        self.tx
            .send(buf)
            .await
            .map_err(|_| V2Error::PipeClosed)?;
        Ok(summary)
    }

    pub async fn send_iobuf(&self, packet: IoBuffer) -> V2Result<IpPacketSummary> {
        let summary = if self.validate_ip {
            inspect_ip_packet(packet.as_slice())?
        } else {
            IpPacketSummary {
                version: packet.as_slice().first().map(|b| b >> 4).unwrap_or(0),
                src_ip: IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
                dst_ip: IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
                ip_number: 0,
                src_port: None,
                dst_port: None,
                is_tcp_syn_only: false,
                total_len: packet.len(),
            }
        };
        self.tx
            .send(packet)
            .await
            .map_err(|_| V2Error::PipeClosed)?;
        Ok(summary)
    }

    pub async fn recv_iobuf(&mut self) -> Option<IoBuffer> {
        self.rx.recv().await
    }

    pub fn try_recv_iobuf(&mut self) -> Option<IoBuffer> {
        self.rx.try_recv().ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use parking_lot::Mutex;

    #[test]
    fn synchronous_cable_attaches_validates_etherparse_and_delivers_bidirectional() {
        let cable = NetworkLayerCable::new();
        let left = cable.left_device();
        let right = cable.right_device();

        // Writing before peer attachment errors cleanly
        let pkt_v4 = build_udp_ip_packet(
            "10.0.0.1:12345".parse().unwrap(),
            "10.0.0.2:53".parse().unwrap(),
            64,
            b"dns-query",
        )
        .unwrap();
        assert!(left.write_packet(pkt_v4.as_slice()).is_err());

        let right_inbox: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
        let r_in = Arc::clone(&right_inbox);
        right
            .on_attach(Arc::new(move |pkt: &[u8]| {
                r_in.lock().push(pkt.to_vec());
                Ok(pkt.len())
            }))
            .unwrap();
        // Duplicate attachment rejected
        assert!(right.on_attach(Arc::new(|pkt: &[u8]| Ok(pkt.len()))).is_err());

        // Malformed non-IP bytes rejected by etherparse guard
        assert!(left.write_packet(b"not-an-ip-packet").is_err());

        // Valid IPv4 UDP packet traverses left -> right
        let n = left.write_packet(pkt_v4.as_slice()).unwrap();
        assert_eq!(n, pkt_v4.len());
        let received = right_inbox.lock();
        assert_eq!(received.len(), 1);
        let summary = inspect_ip_packet(&received[0]).unwrap();
        assert_eq!(summary.version, 4);
        assert_eq!(summary.ip_number, 17); // UDP
        assert_eq!(summary.src_port, Some(12345));
        assert_eq!(summary.dst_port, Some(53));
        drop(received);

        right.close();
        assert!(left.write_packet(pkt_v4.as_slice()).is_err());
    }

    #[tokio::test]
    async fn async_channel_cable_bridges_ipv6_and_tcp_syn_packets() {
        let (mut left, mut right) = NetworkLayerCable::channel_pair(16);

        // Build an IPv6 TCP SYN packet via etherparse::PacketBuilder
        let builder = PacketBuilder::ipv6(
            "fd00::1".parse::<std::net::Ipv6Addr>().unwrap().octets(),
            "fd00::2".parse::<std::net::Ipv6Addr>().unwrap().octets(),
            64,
        )
        .tcp(54321, 443, 1000, 65535)
        .syn();
        let mut raw_syn = Vec::with_capacity(builder.size(0));
        builder.write(&mut raw_syn, &[]).unwrap();

        let summary = left.send_packet(&raw_syn).await.unwrap();
        assert_eq!(summary.version, 6);
        assert_eq!(summary.ip_number, 6); // TCP
        assert_eq!(summary.src_port, Some(54321));
        assert_eq!(summary.dst_port, Some(443));
        assert!(summary.is_tcp_syn_only);

        let rx_pkt = right.recv_iobuf().await.unwrap();
        assert_eq!(rx_pkt.as_slice(), raw_syn.as_slice());

        // Reply IPv6 UDP back from right -> left
        let reply = build_udp_ip_packet(
            "[fd00::2]:443".parse().unwrap(),
            "[fd00::1]:54321".parse().unwrap(),
            64,
            b"quic-retry",
        )
        .unwrap();
        right.send_iobuf(reply).await.unwrap();
        let rx_reply = left.recv_iobuf().await.unwrap();
        let reply_summary = inspect_ip_packet(rx_reply.as_slice()).unwrap();
        assert_eq!(reply_summary.version, 6);
        assert_eq!(reply_summary.ip_number, 17);
    }
}
