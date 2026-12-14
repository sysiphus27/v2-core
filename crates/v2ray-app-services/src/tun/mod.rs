use async_trait::async_trait;
use dashmap::DashMap;
use etherparse::{NetSlice, PacketBuilder, SlicedPacket, TransportSlice};
use parking_lot::Mutex;
use prost_types::Any;
use smoltcp::{
    iface::{Config as SmolIfaceConfig, Interface, SocketHandle, SocketSet},
    phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken},
    socket::tcp::{Socket as SmolTcpSocket, SocketBuffer as SmolTcpBuffer, State as SmolTcpState},
    time::Instant as SmolInstant,
    wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint, Ipv4Address, Ipv6Address},
};
use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::unix::AsyncFd;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use v2ray_common::{
    multi_buffer_from_slice, multi_buffer_to_vec, packetaddr::packet_addr_destination, Address,
    Destination, InboundSessionInfo, Link, Network, OutboundSessionInfo, PipeReader, PipeWriter,
    SessionContext, V2Error, V2Result,
};
use v2ray_core::{
    AppEnv, ComponentRegistry, Dispatcher, Feature, FeatureSlotTag, InstanceHandle,
};
use v2ray_proto::unpack_any;
use v2ray_proto::v2ray::core::{
    app::tun::Config as TunProtoConfig, net::packetaddr::PacketAddrType,
};

pub trait TunServiceSlot: Feature {}
impl FeatureSlotTag for dyn TunServiceSlot {
    const SLOT_NAME: &'static str = "v2ray.core.app.tun.Service";
}

/// Zero-heap-allocation L3 packet classification result produced by `etherparse::SlicedPacket::from_ip`.
#[derive(Debug)]
pub enum ClassifiedL3Packet<'a> {
    /// Fast-path IPv4/IPv6 UDP datagram bypassing `smoltcp` completely.
    FastPathUdp {
        src: SocketAddr,
        dst: SocketAddr,
        payload: &'a [u8],
    },
    /// Userspace TCP segment routed to `smoltcp` (with `is_initial_syn` triggering pre-poll listener creation).
    Tcp {
        src: SocketAddr,
        dst: SocketAddr,
        is_initial_syn: bool,
    },
    /// ICMP or other L3 packets handed to `smoltcp`.
    OtherIp,
}

/// Zero-allocation L3 IPv4/IPv6 header classifier using `etherparse::SlicedPacket::from_ip`.
pub fn classify_l3_packet(raw_ip_pkt: &[u8]) -> V2Result<ClassifiedL3Packet<'_>> {
    let sliced = SlicedPacket::from_ip(raw_ip_pkt)
        .map_err(|e| V2Error::protocol(format!("malformed L3 IP packet: {e}")))?;

    let (src_ip, dst_ip) = match sliced.net {
        Some(NetSlice::Ipv4(v4)) => (
            IpAddr::V4(v4.header().source_addr()),
            IpAddr::V4(v4.header().destination_addr()),
        ),
        Some(NetSlice::Ipv6(v6)) => (
            IpAddr::V6(v6.header().source_addr()),
            IpAddr::V6(v6.header().destination_addr()),
        ),
        _ => {
            return Err(V2Error::protocol(
                "L3 packet lacks IPv4 or IPv6 network header",
            ))
        }
    };

    match sliced.transport {
        Some(TransportSlice::Udp(udp)) => Ok(ClassifiedL3Packet::FastPathUdp {
            src: SocketAddr::new(src_ip, udp.source_port()),
            dst: SocketAddr::new(dst_ip, udp.destination_port()),
            payload: udp.payload(),
        }),
        Some(TransportSlice::Tcp(tcp)) => Ok(ClassifiedL3Packet::Tcp {
            src: SocketAddr::new(src_ip, tcp.source_port()),
            dst: SocketAddr::new(dst_ip, tcp.destination_port()),
            is_initial_syn: tcp.syn() && !tcp.ack() && !tcp.rst(),
        }),
        _ => Ok(ClassifiedL3Packet::OtherIp),
    }
}

/// Craft a valid raw L3 IPv4 or IPv6 UDP packet (`src -> dst`) with full UDP & IPv4 checksums.
pub fn build_l3_udp_packet(src: SocketAddr, dst: SocketAddr, payload: &[u8]) -> V2Result<Vec<u8>> {
    match (src.ip(), dst.ip()) {
        (IpAddr::V4(s4), IpAddr::V4(d4)) => {
            let builder =
                PacketBuilder::ipv4(s4.octets(), d4.octets(), 64).udp(src.port(), dst.port());
            let mut out = Vec::with_capacity(builder.size(payload.len()));
            builder
                .write(&mut out, payload)
                .map_err(|e| V2Error::protocol(format!("failed to build IPv4 UDP packet: {e}")))?;
            Ok(out)
        }
        (IpAddr::V6(s6), IpAddr::V6(d6)) => {
            let builder =
                PacketBuilder::ipv6(s6.octets(), d6.octets(), 64).udp(src.port(), dst.port());
            let mut out = Vec::with_capacity(builder.size(payload.len()));
            builder
                .write(&mut out, payload)
                .map_err(|e| V2Error::protocol(format!("failed to build IPv6 UDP packet: {e}")))?;
            Ok(out)
        }
        _ => Err(V2Error::protocol(
            "mismatched IPv4/IPv6 address families in UDP packet builder",
        )),
    }
}

/// Encode a `PacketAddr` (`sp.packet-addr.v2fly.arpa:0`) datagram header (**Address BEFORE Port**!).
fn encode_packetaddr_datagram(dest: &Destination, payload: &[u8]) -> V2Result<Vec<u8>> {
    let mut out = Vec::with_capacity(22 + payload.len());
    match &dest.address {
        Address::Ip(IpAddr::V4(v4)) => {
            out.push(0x01);
            out.extend_from_slice(&v4.octets());
        }
        Address::Domain(d) => {
            let b = d.as_bytes();
            if b.len() > 255 {
                return Err(V2Error::protocol("PacketAddr domain exceeds 255 bytes"));
            }
            out.push(0x02);
            out.push(b.len() as u8);
            out.extend_from_slice(b);
        }
        Address::Ip(IpAddr::V6(v6)) => {
            out.push(0x03);
            out.extend_from_slice(&v6.octets());
        }
    }
    // PacketAddr wire format: Address BEFORE Port (2B BE)!
    out.extend_from_slice(&dest.port.to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// Decode a `PacketAddr` datagram header (**Address BEFORE Port**!).
fn decode_packetaddr_datagram(raw: &[u8]) -> V2Result<(SocketAddr, &[u8])> {
    if raw.len() < 4 {
        return Err(V2Error::protocol("truncated PacketAddr datagram"));
    }
    match raw[0] {
        0x01 => {
            if raw.len() < 7 {
                return Err(V2Error::protocol("truncated PacketAddr IPv4 header"));
            }
            let ip = Ipv4Addr::new(raw[1], raw[2], raw[3], raw[4]);
            let port = u16::from_be_bytes([raw[5], raw[6]]);
            Ok((SocketAddr::new(IpAddr::V4(ip), port), &raw[7..]))
        }
        0x03 => {
            if raw.len() < 19 {
                return Err(V2Error::protocol("truncated PacketAddr IPv6 header"));
            }
            let octets: [u8; 16] = raw[1..17].try_into().unwrap();
            let port = u16::from_be_bytes([raw[17], raw[18]]);
            Ok((
                SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port),
                &raw[19..],
            ))
        }
        other => Err(V2Error::protocol(format!(
            "unsupported PacketAddr address type {other:#x} for TUN L3 return packet"
        ))),
    }
}

// ============================================================================
// Virtual `smoltcp` IP Medium Device + Pre-Poll Dynamic TCP `SYN` Engine
// ============================================================================

struct VirtualIpDevice {
    mtu: usize,
    rx_queue: VecDeque<Vec<u8>>,
    tx_queue: VecDeque<Vec<u8>>,
}

impl VirtualIpDevice {
    fn new(mtu: usize) -> Self {
        Self {
            mtu: mtu.max(576),
            rx_queue: VecDeque::with_capacity(64),
            tx_queue: VecDeque::with_capacity(64),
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

struct QueueTxToken<'a>(&'a mut VecDeque<Vec<u8>>);

impl<'a> TxToken for QueueTxToken<'a> {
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

impl Device for VirtualIpDevice {
    type RxToken<'a>
        = VecRxToken
    where
        Self: 'a;
    type TxToken<'a>
        = QueueTxToken<'a>
    where
        Self: 'a;

    fn receive(&mut self, _timestamp: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx_queue.pop_front()?;
        Some((VecRxToken(pkt), QueueTxToken(&mut self.tx_queue)))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(QueueTxToken(&mut self.tx_queue))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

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

fn from_smol_endpoint(ep: IpEndpoint) -> SocketAddr {
    let ip = match ep.addr {
        IpAddress::Ipv4(v4) => IpAddr::V4(Ipv4Addr::from(v4.0)),
        IpAddress::Ipv6(v6) => IpAddr::V6(Ipv6Addr::from(v6.0)),
    };
    SocketAddr::new(ip, ep.port)
}

struct ActiveTcpRelay {
    handle: SocketHandle,
    uplink_writer: PipeWriter,
    downlink_reader: PipeReader,
    pending_downlink: VecDeque<u8>,
    downlink_eof: bool,
    uplink_closed: bool,
}

struct SmolTcpCore {
    device: VirtualIpDevice,
    iface: Interface,
    sockets: SocketSet<'static>,
    /// Pre-poll `LISTEN` socket handles keyed by destination `(dst_ip, dst_port)`.
    listening: HashMap<SocketAddr, SocketHandle>,
    relays: Vec<ActiveTcpRelay>,
}

/// Pure-Rust Userspace Hybrid Packet Engine:
/// - Fast-path UDP bypasses `smoltcp` via `etherparse` + `Dispatcher` (with `PacketAddr` Full-Cone NAT support).
/// - TCP passes through `smoltcp` (`set_any_ip(true)`) with **pre-poll TCP `SYN` dynamic socket creation**.
pub struct HybridPacketEngine {
    tag: Arc<str>,
    user_level: u32,
    packet_encoding: PacketAddrType,
    bypass_ports: Vec<u16>,
    dispatcher: Arc<dyn Dispatcher>,
    egress_tx: mpsc::UnboundedSender<Vec<u8>>,
    udp_flows: Arc<DashMap<(SocketAddr, SocketAddr), (PipeWriter, Instant)>>,
    fullcone_flows: Arc<DashMap<SocketAddr, (PipeWriter, Instant)>>,
    tcp_core: Mutex<SmolTcpCore>,
}

impl HybridPacketEngine {
    pub fn new(
        cfg: &TunProtoConfig,
        dispatcher: Arc<dyn Dispatcher>,
        egress_tx: mpsc::UnboundedSender<Vec<u8>>,
    ) -> Arc<Self> {
        let mtu = if cfg.mtu == 0 {
            1500
        } else {
            cfg.mtu as usize
        };
        let mut device = VirtualIpDevice::new(mtu);
        let iface_cfg = SmolIfaceConfig::new(HardwareAddress::Ip);
        let mut iface = Interface::new(iface_cfg, &mut device, SmolInstant::now());
        // Transparent wildcard IP capture: accept packets destined for ANY IPv4/IPv6 address!
        iface.set_any_ip(true);
        iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(IpAddress::v4(10, 0, 0, 1), 0));
            let _ = addrs.push(IpCidr::new(IpAddress::v6(0xfd00, 0, 0, 0, 0, 0, 0, 1), 0));
        });
        let _ = iface
            .routes_mut()
            .add_default_ipv4_route(Ipv4Address::new(10, 0, 0, 1));
        let _ = iface
            .routes_mut()
            .add_default_ipv6_route(Ipv6Address::new(0xfd00, 0, 0, 0, 0, 0, 0, 1));

        let packet_encoding =
            PacketAddrType::try_from(cfg.packet_encoding).unwrap_or(PacketAddrType::None);
        let bypass_ports = cfg
            .packet_encoding_bypass_ports
            .iter()
            .filter_map(|&p| u16::try_from(p).ok())
            .collect();

        Arc::new(Self {
            tag: Arc::from(if cfg.tag.is_empty() {
                "tun"
            } else {
                cfg.tag.as_str()
            }),
            user_level: cfg.user_level,
            packet_encoding,
            bypass_ports,
            dispatcher,
            egress_tx,
            udp_flows: Arc::new(DashMap::new()),
            fullcone_flows: Arc::new(DashMap::new()),
            tcp_core: Mutex::new(SmolTcpCore {
                device,
                iface,
                sockets: SocketSet::new(Vec::new()),
                listening: HashMap::new(),
                relays: Vec::new(),
            }),
        })
    }

    /// Process a single raw L3 IPv4/IPv6 packet arriving from TUN / UDP bridge.
    pub async fn ingest_l3_packet(self: &Arc<Self>, raw_pkt: &[u8]) -> V2Result<()> {
        match classify_l3_packet(raw_pkt)? {
            ClassifiedL3Packet::FastPathUdp { src, dst, payload } => {
                self.handle_fast_path_udp(src, dst, payload).await?;
            }
            ClassifiedL3Packet::Tcp {
                dst,
                is_initial_syn,
                ..
            } => {
                let newly_accepted = {
                    let mut core = self.tcp_core.lock();
                    if is_initial_syn {
                        // CRITICAL PRE-POLL SYN HOOK: ensure a LISTEN socket exists on `dst`
                        // BEFORE `iface.poll` inspects the incoming SYN segment!
                        Self::ensure_tcp_listener(&mut core, dst);
                    }
                    core.device.rx_queue.push_back(raw_pkt.to_vec());
                    Self::poll_and_collect_accepted(&mut core, &self.egress_tx)
                };

                for (sock_handle, client_src, target_dst) in newly_accepted {
                    self.attach_tcp_dispatcher_session(sock_handle, client_src, target_dst)
                        .await;
                }
                self.pump_tcp_relays();
            }
            ClassifiedL3Packet::OtherIp => {
                let mut core = self.tcp_core.lock();
                core.device.rx_queue.push_back(raw_pkt.to_vec());
                let _ = Self::poll_and_collect_accepted(&mut core, &self.egress_tx);
            }
        }
        Ok(())
    }

    fn ensure_tcp_listener(core: &mut SmolTcpCore, dst: SocketAddr) {
        if let Some(&existing) = core.listening.get(&dst) {
            let sock = core.sockets.get::<SmolTcpSocket>(existing);
            if sock.state() == SmolTcpState::Listen {
                return;
            }
            core.listening.remove(&dst);
        }
        let rx_buf = SmolTcpBuffer::new(vec![0u8; 65536]);
        let tx_buf = SmolTcpBuffer::new(vec![0u8; 65536]);
        let mut sock = SmolTcpSocket::new(rx_buf, tx_buf);
        if sock.listen((to_smol_ip(dst.ip()), dst.port())).is_ok() {
            let h = core.sockets.add(sock);
            core.listening.insert(dst, h);
        }
    }

    fn poll_and_collect_accepted(
        core: &mut SmolTcpCore,
        egress_tx: &mpsc::UnboundedSender<Vec<u8>>,
    ) -> Vec<(SocketHandle, SocketAddr, SocketAddr)> {
        let SmolTcpCore {
            device,
            iface,
            sockets,
            listening,
            ..
        } = core;
        let _ = iface.poll(SmolInstant::now(), device, sockets);

        let mut promoted = Vec::new();
        let snapshot: Vec<(SocketAddr, SocketHandle)> =
            listening.iter().map(|(&a, &h)| (a, h)).collect();

        for (listen_dst, handle) in snapshot {
            let state = sockets.get::<SmolTcpSocket>(handle).state();
            if state != SmolTcpState::Listen && state != SmolTcpState::Closed {
                listening.remove(&listen_dst);
                let sock = sockets.get::<SmolTcpSocket>(handle);
                let remote = sock
                    .remote_endpoint()
                    .map(from_smol_endpoint)
                    .unwrap_or_else(|| SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0));
                promoted.push((handle, remote, listen_dst));
            }
        }

        // Replenish LISTEN sockets for any promoted endpoints so subsequent SYNs succeed immediately.
        for &(_, _, dst) in &promoted {
            Self::ensure_tcp_listener(core, dst);
        }

        while let Some(tx_pkt) = core.device.tx_queue.pop_front() {
            let _ = egress_tx.send(tx_pkt);
        }

        promoted
    }

    async fn attach_tcp_dispatcher_session(
        self: &Arc<Self>,
        sock_handle: SocketHandle,
        client_src: SocketAddr,
        target_dst: SocketAddr,
    ) {
        let mut ctx = SessionContext::new();
        let mut inb = InboundSessionInfo::new(Arc::clone(&self.tag));
        inb.user_level = self.user_level;
        inb.source = Some(Destination::from_socket_addr(Network::Tcp, client_src));
        ctx.inbound = Some(inb);
        let dest = Destination::from_socket_addr(Network::Tcp, target_dst);
        ctx.outbound = Some(OutboundSessionInfo::new(dest.clone()));

        match self.dispatcher.dispatch(ctx, dest).await {
            Ok(Link { reader, writer }) => {
                let mut core = self.tcp_core.lock();
                core.relays.push(ActiveTcpRelay {
                    handle: sock_handle,
                    uplink_writer: writer,
                    downlink_reader: reader,
                    pending_downlink: VecDeque::new(),
                    downlink_eof: false,
                    uplink_closed: false,
                });
            }
            Err(_) => {
                let mut core = self.tcp_core.lock();
                core.sockets.get_mut::<SmolTcpSocket>(sock_handle).abort();
            }
        }
    }

    /// Non-blocking bidirectional pump between `smoltcp` TCP sockets and V2Ray `Link` pipes.
    pub fn pump_tcp_relays(&self) {
        let mut waker_noop = std::task::Context::from_waker(futures::task::noop_waker_ref());
        let mut pending_uplink_writes: Vec<(PipeWriter, Vec<u8>)> = Vec::new();

        {
            let mut core = self.tcp_core.lock();
            let SmolTcpCore {
                device,
                iface,
                sockets,
                relays,
                ..
            } = &mut *core;

            let _ = iface.poll(SmolInstant::now(), device, sockets);

            relays.retain_mut(|relay| {
                let sock = sockets.get_mut::<SmolTcpSocket>(relay.handle);

                // 1. Drain TCP rx buffer -> V2Ray uplink
                if sock.can_recv() {
                    let mut extracted = Vec::new();
                    let _ = sock.recv(|slice| {
                        extracted.extend_from_slice(slice);
                        (slice.len(), ())
                    });
                    if !extracted.is_empty() {
                        pending_uplink_writes.push((relay.uplink_writer.clone(), extracted));
                    }
                } else if !relay.uplink_closed && !sock.may_recv() && sock.state() != SmolTcpState::SynReceived {
                    relay.uplink_writer.close();
                    relay.uplink_closed = true;
                }

                // 2. Pull V2Ray downlink pipe -> TCP tx buffer
                while !relay.downlink_eof && relay.pending_downlink.len() < 32768 {
                    match relay.downlink_reader.poll_read_multi_buffer(&mut waker_noop) {
                        std::task::Poll::Ready(Ok(Some(mb))) => {
                            relay.pending_downlink.extend(multi_buffer_to_vec(&mb));
                        }
                        std::task::Poll::Ready(Ok(None)) | std::task::Poll::Ready(Err(_)) => {
                            relay.downlink_eof = true;
                            break;
                        }
                        std::task::Poll::Pending => break,
                    }
                }

                while sock.can_send() && !relay.pending_downlink.is_empty() {
                    let (front, _) = relay.pending_downlink.as_slices();
                    if front.is_empty() {
                        break;
                    }
                    if let Ok(sent) = sock.send_slice(front) {
                        if sent == 0 {
                            break;
                        }
                        relay.pending_downlink.drain(..sent);
                    } else {
                        break;
                    }
                }

                if relay.downlink_eof && relay.pending_downlink.is_empty() && sock.may_send() {
                    sock.close();
                }

                let finished = sock.state() == SmolTcpState::Closed
                    || (sock.state() == SmolTcpState::TimeWait
                        && relay.downlink_eof
                        && relay.pending_downlink.is_empty());
                if finished {
                    sockets.remove(relay.handle);
                    false
                } else {
                    true
                }
            });

            let _ = iface.poll(SmolInstant::now(), device, sockets);
            while let Some(tx_pkt) = device.tx_queue.pop_front() {
                let _ = self.egress_tx.send(tx_pkt);
            }
        }

        for (writer, payload) in pending_uplink_writes {
            tokio::spawn(async move {
                let _ = writer
                    .write_multi_buffer(multi_buffer_from_slice(&payload))
                    .await;
            });
        }
    }

    async fn handle_fast_path_udp(
        self: &Arc<Self>,
        src: SocketAddr,
        dst: SocketAddr,
        payload: &[u8],
    ) -> V2Result<()> {
        let use_packet_addr = self.packet_encoding == PacketAddrType::Packet
            && !self.bypass_ports.contains(&dst.port());

        if use_packet_addr {
            let target_dest = Destination::from_socket_addr(Network::Udp, dst);
            let framed = encode_packetaddr_datagram(&target_dest, payload)?;

            if let Some(mut hit) = self.fullcone_flows.get_mut(&src) {
                hit.1 = Instant::now();
                let w = hit.0.clone();
                drop(hit);
                if w.write_multi_buffer(multi_buffer_from_slice(&framed))
                    .await
                    .is_ok()
                {
                    return Ok(());
                }
                self.fullcone_flows.remove(&src);
            }

            let mut ctx = SessionContext::new();
            let mut inb = InboundSessionInfo::new(Arc::clone(&self.tag));
            inb.user_level = self.user_level;
            inb.source = Some(Destination::from_socket_addr(Network::Udp, src));
            ctx.inbound = Some(inb);
            let pa_dest = packet_addr_destination();
            ctx.outbound = Some(OutboundSessionInfo::new(pa_dest.clone()));

            let Link { reader, writer } = self.dispatcher.dispatch(ctx, pa_dest).await?;
            self.fullcone_flows
                .insert(src, (writer.clone(), Instant::now()));
            writer
                .write_multi_buffer(multi_buffer_from_slice(&framed))
                .await?;

            let egress = self.egress_tx.clone();
            let flows = Arc::clone(&self.fullcone_flows);
            tokio::spawn(async move {
                while let Ok(Some(mb)) = reader.read_multi_buffer().await {
                    for chunk in mb {
                        if let Ok((remote_src, body)) = decode_packetaddr_datagram(chunk.as_slice())
                        {
                            if let Ok(ip_pkt) = build_l3_udp_packet(remote_src, src, body) {
                                let _ = egress.send(ip_pkt);
                            }
                        }
                    }
                }
                flows.remove(&src);
            });
            return Ok(());
        }

        // Standard per-5-tuple `(src, dst)` fast-path UDP session
        let key = (src, dst);
        if let Some(mut hit) = self.udp_flows.get_mut(&key) {
            hit.1 = Instant::now();
            let w = hit.0.clone();
            drop(hit);
            if w.write_multi_buffer(multi_buffer_from_slice(payload))
                .await
                .is_ok()
            {
                return Ok(());
            }
            self.udp_flows.remove(&key);
        }

        let mut ctx = SessionContext::new();
        let mut inb = InboundSessionInfo::new(Arc::clone(&self.tag));
        inb.user_level = self.user_level;
        inb.source = Some(Destination::from_socket_addr(Network::Udp, src));
        ctx.inbound = Some(inb);
        let target_dest = Destination::from_socket_addr(Network::Udp, dst);
        ctx.outbound = Some(OutboundSessionInfo::new(target_dest.clone()));

        let Link { reader, writer } = self.dispatcher.dispatch(ctx, target_dest).await?;
        self.udp_flows.insert(key, (writer.clone(), Instant::now()));
        writer
            .write_multi_buffer(multi_buffer_from_slice(payload))
            .await?;

        let egress = self.egress_tx.clone();
        let flows = Arc::clone(&self.udp_flows);
        tokio::spawn(async move {
            while let Ok(Some(mb)) = reader.read_multi_buffer().await {
                for chunk in mb {
                    if let Ok(ip_pkt) = build_l3_udp_packet(dst, src, chunk.as_slice()) {
                        let _ = egress.send(ip_pkt);
                    }
                }
            }
            flows.remove(&key);
        });
        Ok(())
    }
}

// ============================================================================
// Linux `/dev/net/tun` & Userspace `UDPBridgeConfig` Service (`v2ray.core.app.tun.Config`)
// ============================================================================

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn open_linux_tun_fd(if_name: &str) -> io::Result<OwnedFd> {
    use std::ffi::CString;
    let c_path = CString::new("/dev/net/tun").unwrap();
    // SAFETY: Standard POSIX `open` on static path `/dev/net/tun` with `O_RDWR | O_NONBLOCK | O_CLOEXEC`.
    let raw_fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDWR | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if raw_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw_fd >= 0` is freshly returned by `libc::open` and owned exclusively here.
    let owned = unsafe { OwnedFd::from_raw_fd(raw_fd) };

    let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
    let name_bytes = if_name.as_bytes();
    let copy_len = name_bytes.len().min(libc::IFNAMSIZ - 1);
    for (i, &b) in name_bytes[..copy_len].iter().enumerate() {
        ifr.ifr_name[i] = b as libc::c_char;
    }
    ifr.ifr_ifru.ifru_flags = (libc::IFF_TUN | libc::IFF_NO_PI) as libc::c_short;

    // Linux `TUNSETIFF` = `_IOW('T', 202, int)` = `0x400454ca`
    const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
    // SAFETY: Valid `ifreq` struct passed to kernel TUN driver `TUNSETIFF` ioctl on `/dev/net/tun` fd.
    let rc = unsafe { libc::ioctl(owned.as_raw_fd(), TUNSETIFF, &ifr) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(owned)
}

#[cfg(not(target_os = "linux"))]
fn open_linux_tun_fd(_if_name: &str) -> io::Result<OwnedFd> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "native /dev/net/tun is only supported on Linux",
    ))
}

/// Userspace TUN service (`v2ray.core.app.tun.Config`).
pub struct TunService {
    cfg: TunProtoConfig,
    handle: InstanceHandle,
    cancel: CancellationToken,
}

impl TunService {
    pub fn new(cfg: TunProtoConfig, handle: InstanceHandle) -> Self {
        Self {
            cfg,
            handle,
            cancel: CancellationToken::new(),
        }
    }
}

impl TunServiceSlot for TunService {}

#[async_trait]
impl Feature for TunService {
    fn name(&self) -> &'static str {
        "app-tun"
    }

    async fn start(&self) -> V2Result<()> {
        let disp = self
            .handle
            .get_feature::<dyn Dispatcher>()
            .ok_or_else(|| V2Error::MissingFeature("Dispatcher".into()))?;

        let (egress_tx, mut egress_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let engine = HybridPacketEngine::new(&self.cfg, disp, egress_tx);
        let mtu = if self.cfg.mtu == 0 {
            1500
        } else {
            self.cfg.mtu as usize
        };

        // Mode 1: Unprivileged `udp_bridge` (`UDPBridgeConfig`) L3-over-UDP packet tunnel
        if let Some(bridge) = &self.cfg.udp_bridge {
            let bind_ip = if bridge.listen_address.is_empty() {
                "127.0.0.1"
            } else {
                bridge.listen_address.as_str()
            };
            let peer_ip = if bridge.peer_address.is_empty() {
                "127.0.0.1"
            } else {
                bridge.peer_address.as_str()
            };
            let sock = Arc::new(
                UdpSocket::bind(format!("{bind_ip}:{}", bridge.listen_port)).await?,
            );
            let peer_addr: SocketAddr = format!("{peer_ip}:{}", bridge.peer_port)
                .parse()
                .map_err(|e| V2Error::config(format!("invalid TUN udp_bridge peer: {e}")))?;

            let sock_tx = Arc::clone(&sock);
            let cancel_tx = self.cancel.clone();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = cancel_tx.cancelled() => break,
                        Some(pkt) = egress_rx.recv() => {
                            let _ = sock_tx.send_to(&pkt, peer_addr).await;
                        }
                    }
                }
            });

            let cancel_rx = self.cancel.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; mtu + 128];
                let mut pump_tick = tokio::time::interval(Duration::from_millis(5));
                loop {
                    tokio::select! {
                        _ = cancel_rx.cancelled() => break,
                        Ok((n, _)) = sock.recv_from(&mut buf) => {
                            let _ = engine.ingest_l3_packet(&buf[..n]).await;
                        }
                        _ = pump_tick.tick() => {
                            engine.pump_tcp_relays();
                        }
                    }
                }
            });
            return Ok(());
        }

        // Mode 2: `preopened_fd` or Linux `/dev/net/tun` (`IFF_TUN | IFF_NO_PI`)
        let tun_fd_res: io::Result<OwnedFd> = if let Some(fd) = self.cfg.preopened_fd {
            #[cfg(unix)]
            {
                rustix::fd::BorrowedFd::try_from_raw(fd)
                    .and_then(|bfd| rustix::io::dup(bfd).ok())
                    .ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidInput, "invalid preopened_fd")
                    })
            }
            #[cfg(not(unix))]
            {
                let _ = fd;
                Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "preopened_fd unsupported on non-Unix",
                ))
            }
        } else {
            let name = if self.cfg.name.is_empty() {
                "tun0"
            } else {
                self.cfg.name.as_str()
            };
            open_linux_tun_fd(name)
        };

        let owned_fd = match tun_fd_res {
            Ok(fd) => fd,
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::PermissionDenied | io::ErrorKind::NotFound
                ) && std::env::var("V2RAY_TUN_STRICT").as_deref() != Ok("1") =>
            {
                tracing::warn!(
                    "TunService: `/dev/net/tun` or `CAP_NET_ADMIN` unavailable ({err}); starting in unprivileged dormant mode (configure `udp_bridge` or `preopened_fd`, or set `V2RAY_TUN_STRICT=1` to fail-hard)"
                );
                return Ok(());
            }
            Err(err) => return Err(V2Error::Io(err)),
        };

        #[allow(deprecated)]
        let async_fd = Arc::new(AsyncFd::new(owned_fd)?);
        let fd_tx = Arc::clone(&async_fd);
        let cancel_tx = self.cancel.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = cancel_tx.cancelled() => break,
                    Some(pkt) = egress_rx.recv() => {
                        loop {
                            let Ok(mut guard) = fd_tx.writable().await else { break };
                            match guard.try_io(|inner| {
                                rustix::io::write(inner.get_ref(), &pkt)
                                    .map_err(io::Error::from)
                            }) {
                                Ok(_) => break,
                                Err(_would_block) => continue,
                            }
                        }
                    }
                }
            }
        });

        let cancel_rx = self.cancel.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; mtu + 128];
            let mut pump_tick = tokio::time::interval(Duration::from_millis(5));
            loop {
                tokio::select! {
                    _ = cancel_rx.cancelled() => break,
                    Ok(mut guard) = async_fd.readable() => {
                        if let Ok(Ok(n)) = guard.try_io(|inner| {
                            rustix::io::read(inner.get_ref(), &mut buf)
                                .map_err(io::Error::from)
                        }) {
                            if n > 0 {
                                let _ = engine.ingest_l3_packet(&buf[..n]).await;
                            }
                        }
                    }
                    _ = pump_tick.tick() => {
                        engine.pump_tcp_relays();
                    }
                }
            }
        });

        Ok(())
    }

    async fn close(&self) -> V2Result<()> {
        self.cancel.cancel();
        Ok(())
    }
}

trait TryFromRawBorrowed {
    fn try_from_raw(fd: i32) -> Option<Self>
    where
        Self: Sized;
}

#[cfg(unix)]
impl TryFromRawBorrowed for rustix::fd::BorrowedFd<'static> {
    #[allow(unsafe_code)]
    fn try_from_raw(fd: i32) -> Option<Self> {
        if fd < 0 {
            return None;
        }
        // SAFETY: Caller supplies a configured `preopened_fd` open for the process lifetime; we immediately `dup()` it.
        Some(unsafe { rustix::fd::BorrowedFd::borrow_raw(fd) })
    }
}

pub fn register(reg: &mut ComponentRegistry) {
    reg.register_app(
        "v2ray.core.app.tun.Config",
        |any: &Any, _env: AppEnv, handle: InstanceHandle| -> V2Result<()> {
            let cfg: TunProtoConfig = unpack_any(any)?;
            let svc = Arc::new(TunService::new(cfg, handle.clone()));
            handle.add_feature::<dyn TunServiceSlot>(Arc::clone(&svc) as _, svc)
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use etherparse::TcpHeader;
    use v2ray_common::{link_pair, PipeOptions};

    struct EchoDispatcher;

    #[async_trait]
    impl Feature for EchoDispatcher {
        fn name(&self) -> &'static str {
            "echo-disp"
        }
    }

    #[async_trait]
    impl Dispatcher for EchoDispatcher {
        async fn dispatch(&self, _ctx: SessionContext, _dest: Destination) -> V2Result<Link> {
            let (caller, remote) = link_pair(PipeOptions::default());
            tokio::spawn(async move {
                while let Ok(Some(mb)) = remote.reader.read_multi_buffer().await {
                    if remote.writer.write_multi_buffer(mb).await.is_err() {
                        break;
                    }
                }
                remote.writer.close();
            });
            Ok(caller)
        }
    }

    fn craft_ipv4_tcp_packet(
        src: (Ipv4Addr, u16),
        dst: (Ipv4Addr, u16),
        seq: u32,
        ack: u32,
        syn: bool,
        ack_flag: bool,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut tcp = TcpHeader::new(src.1, dst.1, seq, 65535);
        tcp.acknowledgment_number = ack;
        tcp.syn = syn;
        tcp.ack = ack_flag;
        tcp.psh = !payload.is_empty();
        let builder = PacketBuilder::ipv4(src.0.octets(), dst.0.octets(), 64).tcp_header(tcp);
        let mut out = Vec::with_capacity(builder.size(payload.len()));
        builder.write(&mut out, payload).unwrap();
        out
    }

    #[tokio::test]
    async fn test_tun_fast_path_udp_and_smoltcp_pre_poll_syn_3way_handshake() {
        let disp: Arc<dyn Dispatcher> = Arc::new(EchoDispatcher);
        let (egress_tx, mut egress_rx) = mpsc::unbounded_channel();
        let engine = HybridPacketEngine::new(&TunProtoConfig::default(), disp, egress_tx);

        // 1. Fast-Path UDP datagram (`10.0.0.2:53000 -> 8.8.8.8:53`) bypasses smoltcp and echoes back!
        let udp_in = build_l3_udp_packet(
            "10.0.0.2:53000".parse().unwrap(),
            "8.8.8.8:53".parse().unwrap(),
            b"dns-query-bytes",
        )
        .unwrap();
        engine.ingest_l3_packet(&udp_in).await.unwrap();

        let udp_out = tokio::time::timeout(Duration::from_secs(2), egress_rx.recv())
            .await
            .unwrap()
            .unwrap();
        match classify_l3_packet(&udp_out).unwrap() {
            ClassifiedL3Packet::FastPathUdp { src, dst, payload } => {
                assert_eq!(src, "8.8.8.8:53".parse().unwrap());
                assert_eq!(dst, "10.0.0.2:53000".parse().unwrap());
                assert_eq!(payload, b"dns-query-bytes");
            }
            other => panic!("expected FastPathUdp return packet, got {other:?}"),
        }

        // 2. Pre-Poll TCP SYN Dynamic Socket Creation Hook (`10.0.0.2:40000 -> 93.184.216.34:443`)!
        let client = (Ipv4Addr::new(10, 0, 0, 2), 40000);
        let remote = (Ipv4Addr::new(93, 184, 216, 34), 443);

        // Step A: Send initial `SYN` (`seq = 1000`) to arbitrary public IP `93.184.216.34:443`
        let syn_pkt = craft_ipv4_tcp_packet(client, remote, 1000, 0, true, false, &[]);
        engine.ingest_l3_packet(&syn_pkt).await.unwrap();

        // Expect `SYN+ACK` from `93.184.216.34:443`!
        let syn_ack_raw = tokio::time::timeout(Duration::from_secs(2), egress_rx.recv())
            .await
            .unwrap()
            .unwrap();
        let server_seq = {
            let sliced = SlicedPacket::from_ip(&syn_ack_raw).unwrap();
            let Some(TransportSlice::Tcp(tcp)) = sliced.transport else {
                panic!("expected TCP SYN-ACK");
            };
            assert!(tcp.syn() && tcp.ack());
            assert_eq!(tcp.acknowledgment_number(), 1001);
            tcp.sequence_number()
        };

        // Step B: Complete 3-way handshake with `ACK` (`seq = 1001, ack = server_seq + 1`)
        let ack_pkt = craft_ipv4_tcp_packet(client, remote, 1001, server_seq + 1, false, true, &[]);
        engine.ingest_l3_packet(&ack_pkt).await.unwrap();

        // Step C: Send TCP payload `"hello-smoltcp"` and receive echoed TCP segment!
        let data_pkt = craft_ipv4_tcp_packet(
            client,
            remote,
            1001,
            server_seq + 1,
            false,
            true,
            b"hello-smoltcp",
        );
        engine.ingest_l3_packet(&data_pkt).await.unwrap();

        let mut echoed_tcp_payload = Vec::new();
        for _ in 0..20 {
            tokio::time::sleep(Duration::from_millis(10)).await;
            engine.pump_tcp_relays();
            while let Ok(pkt) = egress_rx.try_recv() {
                let sl = SlicedPacket::from_ip(&pkt).unwrap();
                if let Some(TransportSlice::Tcp(t)) = sl.transport {
                    if !t.payload().is_empty() {
                        echoed_tcp_payload.extend_from_slice(t.payload());
                    }
                }
            }
            if echoed_tcp_payload == b"hello-smoltcp" {
                break;
            }
        }
        assert_eq!(echoed_tcp_payload, b"hello-smoltcp");
    }
}
