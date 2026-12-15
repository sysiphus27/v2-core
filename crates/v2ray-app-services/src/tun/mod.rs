#[cfg(target_os = "macos")]
pub mod darwin;
#[cfg(target_os = "linux")]
pub mod linux;
pub mod plan;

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
use std::os::fd::OwnedFd;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::unix::AsyncFd;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use v2ray_common::{
    multi_buffer_from_slice, multi_buffer_to_vec,
    packetaddr::{
        packet_addr_destination, stream_packet_addr_destination, PacketAddrLinkAdaptor,
    },
    Destination, InboundSessionInfo, Link, Network, OutboundSessionInfo, PipeReader,
    SessionContext, V2Error, V2Result,
};
use v2ray_core::{
    AppEnv, ComponentRegistry, Dispatcher, Feature, FeatureSlotTag, InstanceHandle,
};
use v2ray_proto::unpack_any;
use v2ray_proto::v2ray::core::{
    app::{proxyman::SniffingConfig, tun::Config as TunProtoConfig},
    net::packetaddr::PacketAddrType,
};

const MAX_LISTENING_SOCKETS: usize = 128;
const LISTEN_SOCKET_IDLE_TIMEOUT: Duration = Duration::from_secs(10);
const UDP_FLOW_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const TCP_UPLINK_CHANNEL_CAP: usize = 64;
const UDP_FLOW_CHANNEL_CAP: usize = 64;

const ATTR_SNIFF_ENABLED: &str = "__v2ray.sniff.enabled";
const ATTR_SNIFF_METADATA_ONLY: &str = "__v2ray.sniff.metadata_only";
const ATTR_SNIFF_OVERRIDE: &str = "__v2ray.sniff.override";

fn inject_tun_sniffing(sniffing: Option<&SniffingConfig>, ctx: &mut SessionContext) {
    let Some(sc) = sniffing else { return };
    if !sc.enabled {
        return;
    }
    ctx.content
        .attributes
        .insert(ATTR_SNIFF_ENABLED.to_owned(), "true".to_owned());
    ctx.content.attributes.insert(
        ATTR_SNIFF_METADATA_ONLY.to_owned(),
        if sc.metadata_only { "true" } else { "false" }.to_owned(),
    );
    ctx.content.attributes.insert(
        ATTR_SNIFF_OVERRIDE.to_owned(),
        sc.destination_override.join(","),
    );
}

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
    /// Ordered, backpressured per-connection uplink channel feeding a single writer task (`REV-P0-35`).
    /// Dropping this `Sender` signals graceful EOF ONLY after all queued chunks have been written!
    uplink_tx: Option<mpsc::Sender<Vec<u8>>>,
    downlink_reader: PipeReader,
    pending_downlink: VecDeque<u8>,
    downlink_eof: bool,
}

struct SmolTcpCore {
    device: VirtualIpDevice,
    iface: Interface,
    sockets: SocketSet<'static>,
    /// Bounded on-demand `LISTEN` socket pool keyed by destination `(dst_ip, dst_port)` with timestamp.
    listening: HashMap<SocketAddr, (SocketHandle, Instant)>,
    /// Aborted/rejected handles waiting to finish transitioning to `Closed` for clean removal.
    aborted: Vec<SocketHandle>,
    relays: Vec<ActiveTcpRelay>,
}

struct FullConeFlowEntry {
    tx: mpsc::Sender<(SocketAddr, Vec<u8>)>,
    last_active: Arc<Mutex<Instant>>,
    cancel: CancellationToken,
}

struct PerTupleUdpFlowEntry {
    tx: mpsc::Sender<Vec<u8>>,
    last_active: Arc<Mutex<Instant>>,
    cancel: CancellationToken,
}

/// Pure-Rust Userspace Hybrid Packet Engine:
/// - Fast-path UDP bypasses `smoltcp` via `etherparse` + `Dispatcher` (using `v2ray_common::packetaddr`
///   for `Packet` and `Stream` Full-Cone modes, plus standard per-5-tuple `None` mode), dispatching
///   asynchronously without blocking the TUN read loop and expiring idle flows.
/// - TCP passes through `smoltcp` (`set_any_ip(true)`) with **pre-poll TCP `SYN` dynamic socket creation**,
///   bounded listening socket pool, and ordered backpressured per-connection relay tasks.
pub struct HybridPacketEngine {
    tag: Arc<str>,
    user_level: u32,
    packet_encoding: PacketAddrType,
    bypass_ports: Vec<u16>,
    sniffing_settings: Option<SniffingConfig>,
    dispatcher: Arc<dyn Dispatcher>,
    egress_tx: mpsc::UnboundedSender<Vec<u8>>,
    udp_flows: Arc<DashMap<(SocketAddr, SocketAddr), PerTupleUdpFlowEntry>>,
    fullcone_flows: Arc<DashMap<SocketAddr, FullConeFlowEntry>>,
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
            sniffing_settings: cfg.sniffing_settings.clone(),
            dispatcher,
            egress_tx,
            udp_flows: Arc::new(DashMap::new()),
            fullcone_flows: Arc::new(DashMap::new()),
            tcp_core: Mutex::new(SmolTcpCore {
                device,
                iface,
                sockets: SocketSet::new(Vec::new()),
                listening: HashMap::new(),
                aborted: Vec::new(),
                relays: Vec::new(),
            }),
        })
    }

    /// Process a single raw L3 IPv4/IPv6 packet arriving from TUN / UDP bridge.
    /// Never blocks waiting on upstream `Dispatcher::dispatch` calls (`REV-P1-16`).
    pub async fn ingest_l3_packet(self: &Arc<Self>, raw_pkt: &[u8]) -> V2Result<()> {
        match classify_l3_packet(raw_pkt)? {
            ClassifiedL3Packet::FastPathUdp { src, dst, payload } => {
                self.handle_fast_path_udp(src, dst, payload);
            }
            ClassifiedL3Packet::Tcp {
                dst,
                is_initial_syn,
                ..
            } => {
                let newly_accepted = {
                    let mut core = self.tcp_core.lock();
                    if is_initial_syn {
                        // CRITICAL PRE-POLL SYN HOOK: ensure an on-demand LISTEN socket exists on `dst`
                        // BEFORE `iface.poll` inspects the incoming SYN segment!
                        Self::ensure_tcp_listener(&mut core, dst);
                    }
                    core.device.rx_queue.push_back(raw_pkt.to_vec());
                    Self::poll_and_collect_accepted(&mut core, &self.egress_tx)
                };

                // Dispatch accepted TCP connections asynchronously so slow DNS/routing/outbound
                // dialing never stalls the TUN packet read loop (`REV-P1-16`).
                for (sock_handle, client_src, target_dst) in newly_accepted {
                    let engine = Arc::clone(self);
                    tokio::spawn(async move {
                        engine
                            .attach_tcp_dispatcher_session(sock_handle, client_src, target_dst)
                            .await;
                    });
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

    fn prune_listening_pool(core: &mut SmolTcpCore, now: Instant) {
        let mut stale = Vec::new();
        for (&dst, &(handle, created_at)) in &core.listening {
            let state = core.sockets.get::<SmolTcpSocket>(handle).state();
            if state == SmolTcpState::Closed
                || (state == SmolTcpState::Listen
                    && now.saturating_duration_since(created_at) >= LISTEN_SOCKET_IDLE_TIMEOUT)
            {
                stale.push((dst, handle));
            }
        }
        for (dst, handle) in stale {
            core.listening.remove(&dst);
            core.sockets.remove(handle);
        }

        // Enforce strict upper bound on idle listening sockets (`REV-P1-16`).
        while core.listening.len() >= MAX_LISTENING_SOCKETS {
            let oldest = core
                .listening
                .iter()
                .min_by_key(|(_, (_, ts))| *ts)
                .map(|(&dst, &(h, _))| (dst, h));
            let Some((dst, handle)) = oldest else { break };
            core.listening.remove(&dst);
            core.sockets.remove(handle);
        }
    }

    fn ensure_tcp_listener(core: &mut SmolTcpCore, dst: SocketAddr) {
        let now = Instant::now();
        if let Some(&(existing, _)) = core.listening.get(&dst) {
            let state = core.sockets.get::<SmolTcpSocket>(existing).state();
            if state == SmolTcpState::Listen {
                core.listening.insert(dst, (existing, now));
                return;
            }
            core.listening.remove(&dst);
            if state == SmolTcpState::Closed {
                core.sockets.remove(existing);
            }
        }
        Self::prune_listening_pool(core, now);

        let rx_buf = SmolTcpBuffer::new(vec![0u8; 65536]);
        let tx_buf = SmolTcpBuffer::new(vec![0u8; 65536]);
        let mut sock = SmolTcpSocket::new(rx_buf, tx_buf);
        if sock.listen((to_smol_ip(dst.ip()), dst.port())).is_ok() {
            let h = core.sockets.add(sock);
            core.listening.insert(dst, (h, now));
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
            listening.iter().map(|(&a, &(h, _))| (a, h)).collect();

        for (listen_dst, handle) in snapshot {
            let state = sockets.get::<SmolTcpSocket>(handle).state();
            if state == SmolTcpState::Closed {
                listening.remove(&listen_dst);
                sockets.remove(handle);
            } else if state != SmolTcpState::Listen {
                // Promoted to active TCP handshake — do NOT pre-allocate an extra LISTEN socket
                // here (next incoming SYN creates one on-demand via `ensure_tcp_listener`, avoiding
                // permanent per-destination LISTEN socket leaks: `REV-P1-16`).
                listening.remove(&listen_dst);
                let sock = sockets.get::<SmolTcpSocket>(handle);
                let remote = sock
                    .remote_endpoint()
                    .map(from_smol_endpoint)
                    .unwrap_or_else(|| SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0));
                promoted.push((handle, remote, listen_dst));
            }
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
        inject_tun_sniffing(self.sniffing_settings.as_ref(), &mut ctx);
        let dest = Destination::from_socket_addr(Network::Tcp, target_dst);
        ctx.outbound = Some(OutboundSessionInfo::new(dest.clone()));

        match self.dispatcher.dispatch(ctx, dest).await {
            Ok(Link { reader, writer }) => {
                // Single ordered, backpressured uplink writer task per TCP connection (`REV-P0-35`).
                let (uplink_tx, mut uplink_rx) = mpsc::channel::<Vec<u8>>(TCP_UPLINK_CHANNEL_CAP);
                tokio::spawn(async move {
                    while let Some(chunk) = uplink_rx.recv().await {
                        if writer
                            .write_multi_buffer(multi_buffer_from_slice(&chunk))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                    writer.close();
                });

                let mut core = self.tcp_core.lock();
                core.relays.push(ActiveTcpRelay {
                    handle: sock_handle,
                    uplink_tx: Some(uplink_tx),
                    downlink_reader: reader,
                    pending_downlink: VecDeque::new(),
                    downlink_eof: false,
                });
            }
            Err(_) => {
                let mut core = self.tcp_core.lock();
                core.sockets.get_mut::<SmolTcpSocket>(sock_handle).abort();
                core.aborted.push(sock_handle);
            }
        }
    }

    /// Non-blocking, strictly ordered, backpressured bidirectional pump between `smoltcp` TCP sockets
    /// and V2Ray `Link` pipes (`REV-P0-35`, `REV-P1-16`).
    pub fn pump_tcp_relays(&self) {
        let mut waker_noop = std::task::Context::from_waker(futures::task::noop_waker_ref());
        let now = Instant::now();

        let mut core = self.tcp_core.lock();
        Self::prune_listening_pool(&mut core, now);

        let SmolTcpCore {
            device,
            iface,
            sockets,
            aborted,
            relays,
            ..
        } = &mut *core;

        let _ = iface.poll(SmolInstant::now(), device, sockets);

        aborted.retain(|&h| {
            let state = sockets.get::<SmolTcpSocket>(h).state();
            if state == SmolTcpState::Closed {
                sockets.remove(h);
                false
            } else {
                true
            }
        });

        relays.retain_mut(|relay| {
            let sock = sockets.get_mut::<SmolTcpSocket>(relay.handle);

            // 1. Drain TCP rx buffer -> ordered, backpressured uplink channel
            if sock.can_recv() {
                let mut drop_uplink = false;
                if let Some(tx) = &relay.uplink_tx {
                    match tx.try_reserve() {
                        Ok(permit) => {
                            let mut extracted = Vec::new();
                            let _ = sock.recv(|slice| {
                                extracted.extend_from_slice(slice);
                                (slice.len(), ())
                            });
                            if !extracted.is_empty() {
                                permit.send(extracted);
                            }
                        }
                        Err(mpsc::error::TrySendError::Full(())) => {
                            // Backpressure: keep bytes in smoltcp rx buffer so TCP window throttles peer.
                        }
                        Err(mpsc::error::TrySendError::Closed(())) => {
                            drop_uplink = true;
                            sock.abort();
                        }
                    }
                }
                if drop_uplink {
                    relay.uplink_tx = None;
                }
            } else if relay.uplink_tx.is_some()
                && !sock.may_recv()
                && sock.state() != SmolTcpState::SynReceived
            {
                // Drop sender only when rx buffer is empty and peer sent FIN; the dedicated
                // uplink task drains all queued chunks in FIFO order before closing the pipe!
                relay.uplink_tx = None;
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
                relay.uplink_tx = None;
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

    /// Expire idle UDP flows (`REV-P1-16`), cancelling their background relay tasks cleanly.
    pub fn expire_idle_udp_flows(&self, max_idle: Duration) {
        let now = Instant::now();

        let expired_tuple: Vec<(SocketAddr, SocketAddr)> = self
            .udp_flows
            .iter()
            .filter(|e| now.saturating_duration_since(*e.value().last_active.lock()) >= max_idle)
            .map(|e| *e.key())
            .collect();
        for k in expired_tuple {
            if let Some((_, entry)) = self.udp_flows.remove(&k) {
                entry.cancel.cancel();
            }
        }

        let expired_fc: Vec<SocketAddr> = self
            .fullcone_flows
            .iter()
            .filter(|e| now.saturating_duration_since(*e.value().last_active.lock()) >= max_idle)
            .map(|e| *e.key())
            .collect();
        for k in expired_fc {
            if let Some((_, entry)) = self.fullcone_flows.remove(&k) {
                entry.cancel.cancel();
            }
        }
    }

    pub fn close_all_flows(&self) {
        for entry in self.udp_flows.iter() {
            entry.value().cancel.cancel();
        }
        self.udp_flows.clear();
        for entry in self.fullcone_flows.iter() {
            entry.value().cancel.cancel();
        }
        self.fullcone_flows.clear();
    }

    fn handle_fast_path_udp(self: &Arc<Self>, src: SocketAddr, dst: SocketAddr, payload: &[u8]) {
        let bypass = self.bypass_ports.contains(&dst.port());
        let use_fullcone = !bypass
            && matches!(
                self.packet_encoding,
                PacketAddrType::Packet | PacketAddrType::Stream
            );

        if use_fullcone {
            let is_stream = self.packet_encoding == PacketAddrType::Stream;
            if let Some(hit) = self.fullcone_flows.get(&src) {
                *hit.last_active.lock() = Instant::now();
                let tx = hit.tx.clone();
                drop(hit);
                if tx.try_send((dst, payload.to_vec())).is_ok() {
                    return;
                }
                if tx.is_closed() {
                    self.fullcone_flows.remove(&src);
                } else {
                    // Bounded queue full: drop packet cleanly instead of blocking TUN loop.
                    return;
                }
            }

            let (tx, mut rx) = mpsc::channel::<(SocketAddr, Vec<u8>)>(UDP_FLOW_CHANNEL_CAP);
            let _ = tx.try_send((dst, payload.to_vec()));
            let last_active = Arc::new(Mutex::new(Instant::now()));
            let cancel = CancellationToken::new();

            self.fullcone_flows.insert(
                src,
                FullConeFlowEntry {
                    tx,
                    last_active: Arc::clone(&last_active),
                    cancel: cancel.clone(),
                },
            );

            let dispatcher = Arc::clone(&self.dispatcher);
            let tag = Arc::clone(&self.tag);
            let user_level = self.user_level;
            let egress = self.egress_tx.clone();
            let flows = Arc::clone(&self.fullcone_flows);

            tokio::spawn(async move {
                let mut ctx = SessionContext::new();
                let mut inb = InboundSessionInfo::new(tag);
                inb.user_level = user_level;
                inb.source = Some(Destination::from_socket_addr(Network::Udp, src));
                ctx.inbound = Some(inb);
                let pa_dest = if is_stream {
                    stream_packet_addr_destination()
                } else {
                    packet_addr_destination()
                };
                ctx.outbound = Some(OutboundSessionInfo::new(pa_dest.clone()));

                let link = match dispatcher.dispatch(ctx, pa_dest).await {
                    Ok(l) => l,
                    Err(_) => {
                        flows.remove(&src);
                        return;
                    }
                };

                let adaptor = Arc::new(PacketAddrLinkAdaptor::new(link, is_stream));
                let adaptor_up = Arc::clone(&adaptor);
                let last_up = Arc::clone(&last_active);
                let cancel_up = cancel.clone();
                let uplink = async move {
                    loop {
                        tokio::select! {
                            _ = cancel_up.cancelled() => break,
                            maybe_pkt = rx.recv() => {
                                let Some((target_dst, body)) = maybe_pkt else { break };
                                *last_up.lock() = Instant::now();
                                if adaptor_up.send_to(&body, target_dst).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                };

                let adaptor_dn = Arc::clone(&adaptor);
                let last_dn = Arc::clone(&last_active);
                let cancel_dn = cancel.clone();
                let downlink = async move {
                    loop {
                        tokio::select! {
                            _ = cancel_dn.cancelled() => break,
                            res = adaptor_dn.recv_from() => {
                                match res {
                                    Ok(Some((body, remote_src))) => {
                                        *last_dn.lock() = Instant::now();
                                        if let Ok(ip_pkt) = build_l3_udp_packet(remote_src, src, &body) {
                                            let _ = egress.send(ip_pkt);
                                        }
                                    }
                                    _ => break,
                                }
                            }
                        }
                    }
                };

                tokio::select! {
                    _ = uplink => {}
                    _ = downlink => {}
                }
                adaptor.close();
                flows.remove(&src);
            });
            return;
        }

        // Standard per-5-tuple `(src, dst)` fast-path UDP session (`PacketAddrType::None` or bypassed port)
        let key = (src, dst);
        if let Some(hit) = self.udp_flows.get(&key) {
            *hit.last_active.lock() = Instant::now();
            let tx = hit.tx.clone();
            drop(hit);
            if tx.try_send(payload.to_vec()).is_ok() {
                return;
            }
            if tx.is_closed() {
                self.udp_flows.remove(&key);
            } else {
                return;
            }
        }

        let (tx, mut rx) = mpsc::channel::<Vec<u8>>(UDP_FLOW_CHANNEL_CAP);
        let _ = tx.try_send(payload.to_vec());
        let last_active = Arc::new(Mutex::new(Instant::now()));
        let cancel = CancellationToken::new();

        self.udp_flows.insert(
            key,
            PerTupleUdpFlowEntry {
                tx,
                last_active: Arc::clone(&last_active),
                cancel: cancel.clone(),
            },
        );

        let dispatcher = Arc::clone(&self.dispatcher);
        let tag = Arc::clone(&self.tag);
        let user_level = self.user_level;
        let sniffing = self.sniffing_settings.clone();
        let egress = self.egress_tx.clone();
        let flows = Arc::clone(&self.udp_flows);

        tokio::spawn(async move {
            let mut ctx = SessionContext::new();
            let mut inb = InboundSessionInfo::new(tag);
            inb.user_level = user_level;
            inb.source = Some(Destination::from_socket_addr(Network::Udp, src));
            ctx.inbound = Some(inb);
            inject_tun_sniffing(sniffing.as_ref(), &mut ctx);
            let target_dest = Destination::from_socket_addr(Network::Udp, dst);
            ctx.outbound = Some(OutboundSessionInfo::new(target_dest.clone()));

            let Link { reader, writer } = match dispatcher.dispatch(ctx, target_dest).await {
                Ok(l) => l,
                Err(_) => {
                    flows.remove(&key);
                    return;
                }
            };

            let last_up = Arc::clone(&last_active);
            let cancel_up = cancel.clone();
            let writer_up = writer.clone();
            let uplink = async move {
                loop {
                    tokio::select! {
                        _ = cancel_up.cancelled() => break,
                        maybe_pkt = rx.recv() => {
                            let Some(body) = maybe_pkt else { break };
                            *last_up.lock() = Instant::now();
                            if writer_up
                                .write_multi_buffer(multi_buffer_from_slice(&body))
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                    }
                }
                writer_up.close();
            };

            let last_dn = Arc::clone(&last_active);
            let cancel_dn = cancel.clone();
            let downlink = async move {
                loop {
                    tokio::select! {
                        _ = cancel_dn.cancelled() => break,
                        res = reader.read_multi_buffer() => {
                            let Ok(Some(mb)) = res else { break };
                            *last_dn.lock() = Instant::now();
                            for chunk in mb {
                                if let Ok(ip_pkt) = build_l3_udp_packet(dst, src, chunk.as_slice()) {
                                    let _ = egress.send(ip_pkt);
                                }
                            }
                        }
                    }
                }
            };

            tokio::select! {
                _ = uplink => {}
                _ = downlink => {}
            }
            writer.interrupt();
            flows.remove(&key);
        });
    }
}

// ============================================================================
// Linux `/dev/net/tun`, macOS `utun`, & Userspace `UDPBridgeConfig` Service
// ============================================================================

#[cfg(unix)]
fn set_fd_nonblocking(fd: &OwnedFd) -> io::Result<()> {
    let flags = rustix::fs::fcntl_getfl(fd).map_err(io::Error::from)?;
    if !flags.contains(rustix::fs::OFlags::NONBLOCK) {
        rustix::fs::fcntl_setfl(fd, flags | rustix::fs::OFlags::NONBLOCK)
            .map_err(io::Error::from)?;
    }
    Ok(())
}

enum PlatformTunGuard {
    #[cfg(target_os = "linux")]
    Linux(linux::LinuxTunGuard),
    #[cfg(target_os = "macos")]
    Darwin(darwin::DarwinTunGuard),
    None,
}

impl PlatformTunGuard {
    fn teardown(&mut self) {
        match self {
            #[cfg(target_os = "linux")]
            Self::Linux(g) => g.teardown(),
            #[cfg(target_os = "macos")]
            Self::Darwin(g) => g.teardown(),
            Self::None => {}
        }
    }
}

fn open_platform_tun(cfg: &TunProtoConfig) -> io::Result<(OwnedFd, PlatformTunGuard)> {
    #[cfg(target_os = "linux")]
    {
        let (fd, g) = linux::open_and_configure_linux_tun(cfg)?;
        Ok((fd, PlatformTunGuard::Linux(g)))
    }
    #[cfg(target_os = "macos")]
    {
        let (fd, g) = darwin::open_and_configure_darwin_utun(cfg)?;
        Ok((fd, PlatformTunGuard::Darwin(g)))
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = cfg;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "native TUN/utun is only supported on Linux and macOS",
        ))
    }
}

/// Userspace TUN / Darwin `utun` service (`v2ray.core.app.tun.Config`).
pub struct TunService {
    cfg: TunProtoConfig,
    handle: InstanceHandle,
    cancel: CancellationToken,
    guard: Mutex<Option<PlatformTunGuard>>,
}

impl TunService {
    pub fn new(cfg: TunProtoConfig, handle: InstanceHandle) -> Self {
        Self {
            cfg,
            handle,
            cancel: CancellationToken::new(),
            guard: Mutex::new(None),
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
                let mut expire_tick = tokio::time::interval(Duration::from_secs(5));
                loop {
                    tokio::select! {
                        _ = cancel_rx.cancelled() => {
                            engine.close_all_flows();
                            break;
                        }
                        Ok((n, _)) = sock.recv_from(&mut buf) => {
                            let _ = engine.ingest_l3_packet(&buf[..n]).await;
                        }
                        _ = pump_tick.tick() => {
                            engine.pump_tcp_relays();
                        }
                        _ = expire_tick.tick() => {
                            engine.expire_idle_udp_flows(UDP_FLOW_IDLE_TIMEOUT);
                        }
                    }
                }
            });
            tracing::info!(
                name = %self.cfg.name,
                mtu,
                "tun up (udp_bridge)"
            );
            return Ok(());
        }

        // Mode 2: `preopened_fd`, Linux `/dev/net/tun`, or macOS `utun<N>`
        let has_darwin_family_hdr = cfg!(target_os = "macos") && self.cfg.preopened_fd.is_none();
        let tun_res: io::Result<(OwnedFd, PlatformTunGuard)> = if let Some(fd) = self.cfg.preopened_fd
        {
            #[cfg(unix)]
            {
                rustix::fd::BorrowedFd::try_from_raw(fd)
                    .and_then(|bfd| rustix::io::dup(bfd).ok())
                    .map(|owned| (owned, PlatformTunGuard::None))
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
            open_platform_tun(&self.cfg)
        };

        let (owned_fd, platform_guard) = match tun_res {
            Ok(pair) => pair,
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::PermissionDenied | io::ErrorKind::NotFound
                ) && std::env::var("V2RAY_TUN_STRICT").as_deref() != Ok("1") =>
            {
                tracing::warn!(
                    "TunService: TUN/utun device or privileges unavailable ({err}); starting in unprivileged dormant mode (configure `udp_bridge` or `preopened_fd`, or set `V2RAY_TUN_STRICT=1` to fail-hard)"
                );
                return Ok(());
            }
            Err(err) => return Err(V2Error::Io(err)),
        };

        *self.guard.lock() = Some(platform_guard);

        // Ensure `O_NONBLOCK` is always applied on both `preopened_fd` and freshly opened TUN fds (`REV-P1-16`).
        #[cfg(unix)]
        set_fd_nonblocking(&owned_fd)?;

        #[allow(deprecated)]
        let async_fd = Arc::new(AsyncFd::new(owned_fd)?);
        let fd_tx = Arc::clone(&async_fd);
        let cancel_tx = self.cancel.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = cancel_tx.cancelled() => break,
                    Some(pkt) = egress_rx.recv() => {
                        let wire_buf;
                        let to_write: &[u8] = if has_darwin_family_hdr {
                            wire_buf = plan::prepend_darwin_family(&pkt);
                            &wire_buf
                        } else {
                            &pkt
                        };
                        loop {
                            let Ok(mut guard) = fd_tx.writable().await else { break };
                            match guard.try_io(|inner| {
                                rustix::io::write(inner.get_ref(), to_write)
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
            let mut expire_tick = tokio::time::interval(Duration::from_secs(5));
            loop {
                tokio::select! {
                    _ = cancel_rx.cancelled() => {
                        engine.close_all_flows();
                        break;
                    }
                    Ok(mut guard) = async_fd.readable() => {
                        if let Ok(Ok(n)) = guard.try_io(|inner| {
                            rustix::io::read(inner.get_ref(), &mut buf)
                                .map_err(io::Error::from)
                        }) {
                            if n > 0 {
                                let raw = &buf[..n];
                                let l3 = if has_darwin_family_hdr {
                                    match plan::strip_darwin_family(raw) {
                                        Some(p) => p,
                                        None => continue,
                                    }
                                } else {
                                    raw
                                };
                                let _ = engine.ingest_l3_packet(l3).await;
                            }
                        }
                    }
                    _ = pump_tick.tick() => {
                        engine.pump_tcp_relays();
                    }
                    _ = expire_tick.tick() => {
                        engine.expire_idle_udp_flows(UDP_FLOW_IDLE_TIMEOUT);
                    }
                }
            }
        });

        let if_name = if self.cfg.name.is_empty() {
            if cfg!(target_os = "macos") {
                "utun123"
            } else {
                "tun0"
            }
        } else {
            self.cfg.name.as_str()
        };
        tracing::info!(
            name = %if_name,
            mtu,
            ips = self.cfg.ips.len(),
            routes = self.cfg.routes.len(),
            "tun up"
        );

        Ok(())
    }

    async fn close(&self) -> V2Result<()> {
        self.cancel.cancel();
        if let Some(mut g) = self.guard.lock().take() {
            g.teardown();
        }
        tracing::info!(name = %self.cfg.name, "tun down");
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
    use v2ray_common::{
        link_pair,
        packetaddr::{decode_packet_addr_datagram, is_packet_addr_destination},
        PipeOptions,
    };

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

        // Verify idle UDP flow expiration cleans up stale flows (`REV-P1-16`).
        assert_eq!(engine.udp_flows.len(), 1);
        engine.expire_idle_udp_flows(Duration::ZERO);
        assert_eq!(engine.udp_flows.len(), 0);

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

        // Promoted socket must NOT leak an extra LISTEN socket (`REV-P1-16`).
        assert_eq!(engine.tcp_core.lock().listening.len(), 0);

        // Step B: Complete 3-way handshake with `ACK` (`seq = 1001, ack = server_seq + 1`)
        let ack_pkt = craft_ipv4_tcp_packet(client, remote, 1001, server_seq + 1, false, true, &[]);
        engine.ingest_l3_packet(&ack_pkt).await.unwrap();

        // Step C: Send multiple ordered TCP chunks and verify strict FIFO ordering (`REV-P0-35`).
        let data1 = craft_ipv4_tcp_packet(
            client,
            remote,
            1001,
            server_seq + 1,
            false,
            true,
            b"hello-",
        );
        let data2 = craft_ipv4_tcp_packet(
            client,
            remote,
            1007,
            server_seq + 1,
            false,
            true,
            b"smoltcp",
        );
        engine.ingest_l3_packet(&data1).await.unwrap();
        engine.ingest_l3_packet(&data2).await.unwrap();

        let mut echoed_tcp_payload = Vec::new();
        for _ in 0..40 {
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

    #[tokio::test]
    async fn test_tun_packetaddr_ipv6_uses_canonical_0x02_and_stream_mode() {
        // Verify IPv6 `PacketAddrType::Packet` encodes family byte `0x02` (NOT `0x03`) via `v2ray_common::packetaddr`.
        struct InspectPacketAddrDisp(Arc<Mutex<Vec<Vec<u8>>>>);
        #[async_trait]
        impl Feature for InspectPacketAddrDisp {
            fn name(&self) -> &'static str {
                "inspect-pa"
            }
        }
        #[async_trait]
        impl Dispatcher for InspectPacketAddrDisp {
            async fn dispatch(&self, _ctx: SessionContext, dest: Destination) -> V2Result<Link> {
                assert!(is_packet_addr_destination(&dest));
                let (caller, remote) = link_pair(PipeOptions::default());
                let seen = Arc::clone(&self.0);
                tokio::spawn(async move {
                    while let Ok(Some(mb)) = remote.reader.read_multi_buffer().await {
                        for buf in &mb {
                            seen.lock().push(buf.as_slice().to_vec());
                        }
                        if remote.writer.write_multi_buffer(mb).await.is_err() {
                            break;
                        }
                    }
                    remote.writer.close();
                });
                Ok(caller)
            }
        }

        let captured = Arc::new(Mutex::new(Vec::new()));
        let disp: Arc<dyn Dispatcher> = Arc::new(InspectPacketAddrDisp(Arc::clone(&captured)));
        let (egress_tx, mut egress_rx) = mpsc::unbounded_channel();
        let cfg = TunProtoConfig {
            packet_encoding: PacketAddrType::Packet as i32,
            ..Default::default()
        };
        let engine = HybridPacketEngine::new(&cfg, disp, egress_tx);

        let src6: SocketAddr = "[fd00::2]:54321".parse().unwrap();
        let dst6: SocketAddr = "[2001:4860:4860::8888]:53".parse().unwrap();
        let pkt6 = build_l3_udp_packet(src6, dst6, b"ipv6-packetaddr").unwrap();
        engine.ingest_l3_packet(&pkt6).await.unwrap();

        let returned = tokio::time::timeout(Duration::from_secs(2), egress_rx.recv())
            .await
            .unwrap()
            .unwrap();
        match classify_l3_packet(&returned).unwrap() {
            ClassifiedL3Packet::FastPathUdp { src, dst, payload } => {
                assert_eq!(src, dst6);
                assert_eq!(dst, src6);
                assert_eq!(payload, b"ipv6-packetaddr");
            }
            other => panic!("unexpected packet {other:?}"),
        }

        let raw_frames = captured.lock();
        assert_eq!(raw_frames[0][0], 0x02, "PacketAddr IPv6 family byte must be 0x02");
        let (decoded_addr, decoded_body) = decode_packet_addr_datagram(&raw_frames[0]).unwrap();
        assert_eq!(decoded_addr, dst6);
        assert_eq!(decoded_body, b"ipv6-packetaddr");
        engine.close_all_flows();

        // Also test `PacketAddrType::Stream` roundtrip!
        let (egress_tx2, mut egress_rx2) = mpsc::unbounded_channel();
        let cfg_stream = TunProtoConfig {
            packet_encoding: PacketAddrType::Stream as i32,
            ..Default::default()
        };
        let engine_stream =
            HybridPacketEngine::new(&cfg_stream, Arc::new(EchoDispatcher), egress_tx2);
        let pkt4 = build_l3_udp_packet(
            "10.0.0.2:41000".parse().unwrap(),
            "1.1.1.1:53".parse().unwrap(),
            b"stream-pa",
        )
        .unwrap();
        engine_stream.ingest_l3_packet(&pkt4).await.unwrap();
        let ret_stream = tokio::time::timeout(Duration::from_secs(2), egress_rx2.recv())
            .await
            .unwrap()
            .unwrap();
        match classify_l3_packet(&ret_stream).unwrap() {
            ClassifiedL3Packet::FastPathUdp { src, dst, payload } => {
                assert_eq!(src, "1.1.1.1:53".parse().unwrap());
                assert_eq!(dst, "10.0.0.2:41000".parse().unwrap());
                assert_eq!(payload, b"stream-pa");
            }
            other => panic!("unexpected packet {other:?}"),
        }
        engine_stream.close_all_flows();
    }
}
