//! Freedom direct Internet exit Outbound Proxy (`proxy/freedom/**`).
//!
//! Supports:
//! - `DomainStrategy` (`AsIs`, `UseIp`, `UseIp4`, `UseIp6`) via `DnsClient`
//! - `DestinationOverride` (including domain `override_addr` resolution via `DnsClient`)
//!   & `ProtocolReplacement` (`Identity`, `ForceTcp`, `ForceUdp`)
//! - TCP stream relay, single-target UDP datagram relay (coordinated bidirectional relay with
//!   `downlink_only` grace window), and dual-stack IPv4/IPv6 `PacketAddr` Full-Cone UDP NAT

use crate::common::{relay_stream_and_link, PacketAddrLinkAdapter};
use async_trait::async_trait;
use prost_types::Any;
use rand::Rng;
use socket2::{Domain, Protocol, Socket, Type};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Mutex as AsyncMutex;
use tokio_util::sync::CancellationToken;
use v2ray_common::{
    ActivityTimer, Address, Destination, IoBuffer, Link, MultiBuffer, Network, SessionContext,
    V2Error, V2Result,
};
use v2ray_core::{
    BoxedPacketConn, ComponentRegistry, Dialer, DnsClient, InstanceHandle, IpOption, OutboundProxy,
    PacketConn, PolicyManager, ProxyEnv, SessionPolicy,
};
use v2ray_proto::v2ray::core::proxy::freedom::{
    config::DomainStrategy, Config, ProtocolReplacement, SimplifiedConfig,
};
use v2ray_proto::{pack_any, unpack_any};

pub struct FreedomOutbound {
    domain_strategy: DomainStrategy,
    override_addr: Option<Address>,
    override_port: Option<u16>,
    protocol_replacement: ProtocolReplacement,
    user_level: u32,
    timeout_override: Option<Duration>,
    instance: InstanceHandle,
}

impl FreedomOutbound {
    #[allow(deprecated)]
    pub fn new(cfg: &Config, instance: InstanceHandle) -> V2Result<Self> {
        let domain_strategy =
            DomainStrategy::try_from(cfg.domain_strategy).unwrap_or(DomainStrategy::AsIs);
        let protocol_replacement = ProtocolReplacement::try_from(cfg.protocol_replacement)
            .unwrap_or(ProtocolReplacement::Identity);

        let mut override_addr = None;
        let mut override_port = None;
        if let Some(do_cfg) = &cfg.destination_override {
            if let Some(srv) = &do_cfg.server {
                if let Some(pb_addr) = &srv.address {
                    let parsed = Address::from_proto(pb_addr)?;
                    if !matches!(
                        parsed,
                        Address::Ip(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
                            | Address::Ip(IpAddr::V6(Ipv6Addr::UNSPECIFIED))
                    ) {
                        override_addr = Some(parsed);
                    }
                }
                if srv.port != 0 {
                    override_port = Some(
                        u16::try_from(srv.port)
                            .map_err(|_| V2Error::config("Freedom override port out of range"))?,
                    );
                }
            }
        }

        let timeout_override = if cfg.timeout > 0 && cfg.user_level == 0 {
            Some(Duration::from_secs(u64::from(cfg.timeout)))
        } else {
            None
        };

        Ok(Self {
            domain_strategy,
            override_addr,
            override_port,
            protocol_replacement,
            user_level: cfg.user_level,
            timeout_override,
            instance,
        })
    }

    fn policy(&self) -> SessionPolicy {
        let mut p = self
            .instance
            .get_feature::<dyn PolicyManager>()
            .map_or_else(SessionPolicy::default, |pm| pm.for_level(self.user_level));
        if let Some(to) = self.timeout_override {
            p.timeouts.connection_idle = to;
        }
        p
    }

    async fn maybe_resolve_domain(
        &self,
        dest: &mut Destination,
        dialer: &dyn Dialer,
        force_resolve_override: bool,
    ) {
        if self.domain_strategy == DomainStrategy::AsIs && !force_resolve_override {
            return;
        }
        let Some(domain) = dest.address.as_domain().map(str::to_owned) else {
            return;
        };
        let Some(dns) = self.instance.get_feature::<dyn DnsClient>() else {
            return;
        };
        let local_ip = dialer.dest_ip_address();
        let (ipv4_enable, ipv6_enable) = if self.domain_strategy == DomainStrategy::AsIs {
            match local_ip {
                Some(IpAddr::V4(_)) => (true, false),
                Some(IpAddr::V6(_)) => (false, true),
                None => (true, true),
            }
        } else {
            (
                matches!(
                    self.domain_strategy,
                    DomainStrategy::UseIp | DomainStrategy::UseIp4
                ) || local_ip.is_some_and(|ip| ip.is_ipv4()),
                matches!(
                    self.domain_strategy,
                    DomainStrategy::UseIp | DomainStrategy::UseIp6
                ) || local_ip.is_some_and(|ip| ip.is_ipv6()),
            )
        };
        let opt = IpOption {
            ipv4_enable,
            ipv6_enable,
            fake_enable: false,
        };
        if let Ok(ips) = dns.lookup_ip(&domain, opt).await {
            if !ips.is_empty() {
                let idx = rand::thread_rng().gen_range(0..ips.len());
                dest.address = Address::Ip(ips[idx]);
            }
        }
    }
}

#[inline]
fn unmap_socket_addr(sa: SocketAddr) -> SocketAddr {
    match sa {
        SocketAddr::V6(v6) => {
            if let Some(v4) = v6.ip().to_ipv4_mapped() {
                SocketAddr::V4(SocketAddrV4::new(v4, v6.port()))
            } else {
                SocketAddr::V6(v6)
            }
        }
        other => other,
    }
}

fn bind_udp_socket(ipv6: bool, only_v6: bool, mark: u32) -> std::io::Result<tokio::net::UdpSocket> {
    let domain = if ipv6 { Domain::IPV6 } else { Domain::IPV4 };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    if ipv6 {
        let _ = sock.set_only_v6(only_v6);
    }
    #[cfg(target_os = "linux")]
    if mark != 0 {
        let _ = sock.set_mark(mark);
    }
    #[cfg(not(target_os = "linux"))]
    let _ = mark;
    sock.set_nonblocking(true)?;
    let bind_addr = if ipv6 {
        SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0))
    } else {
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))
    };
    sock.bind(&bind_addr.into())?;
    let std_udp: std::net::UdpSocket = sock.into();
    tokio::net::UdpSocket::from_std(std_udp)
}

struct OsUdpPacketConn {
    socket: tokio::net::UdpSocket,
    dual_stack_v6: bool,
}

impl OsUdpPacketConn {
    fn bind_dual_stack(mark: u32) -> std::io::Result<Self> {
        if let Ok(sock) = bind_udp_socket(true, false, mark) {
            return Ok(Self {
                socket: sock,
                dual_stack_v6: true,
            });
        }
        let sock = bind_udp_socket(false, false, mark)?;
        Ok(Self {
            socket: sock,
            dual_stack_v6: false,
        })
    }
}

#[async_trait]
impl PacketConn for OsUdpPacketConn {
    async fn send_to(&self, payload: &[u8], dest: &Destination) -> V2Result<usize> {
        if let Some(sa) = dest.to_socket_addr() {
            let target = match (self.dual_stack_v6, sa) {
                (true, SocketAddr::V4(v4)) => SocketAddr::V6(SocketAddrV6::new(
                    v4.ip().to_ipv6_mapped(),
                    v4.port(),
                    0,
                    0,
                )),
                _ => sa,
            };
            Ok(self.socket.send_to(payload, target).await?)
        } else {
            let mut addrs = tokio::net::lookup_host(dest.host_port_string()).await?;
            let sa = addrs
                .next()
                .ok_or_else(|| V2Error::NotFound(format!("unable to resolve `{dest}`")))?;
            let target = match (self.dual_stack_v6, sa) {
                (true, SocketAddr::V4(v4)) => SocketAddr::V6(SocketAddrV6::new(
                    v4.ip().to_ipv6_mapped(),
                    v4.port(),
                    0,
                    0,
                )),
                _ => sa,
            };
            Ok(self.socket.send_to(payload, target).await?)
        }
    }

    async fn recv_from(&self, buf: &mut [u8]) -> V2Result<(usize, Destination)> {
        let (n, sa) = self.socket.recv_from(buf).await?;
        let unmapped = unmap_socket_addr(sa);
        Ok((n, Destination::from_socket_addr(Network::Udp, unmapped)))
    }

    fn local_addr(&self) -> Option<SocketAddr> {
        self.socket.local_addr().ok()
    }
}

async fn open_udp_packet_conn(
    ctx: &SessionContext,
    dialer: &dyn Dialer,
) -> V2Result<(BoxedPacketConn, bool)> {
    match dialer.dial_udp(ctx).await {
        Ok(pc) => Ok((pc, false)),
        Err(V2Error::Unsupported(_)) => {
            let os_pc = OsUdpPacketConn::bind_dual_stack(ctx.sockopt.mark)?;
            let is_dual = os_pc.dual_stack_v6;
            Ok((Box::new(os_pc), is_dual))
        }
        Err(e) => Err(e),
    }
}

#[async_trait]
impl OutboundProxy for FreedomOutbound {
    async fn process(
        &self,
        ctx: &mut SessionContext,
        link: Link,
        dialer: &dyn Dialer,
    ) -> V2Result<()> {
        let mut dest = ctx
            .outbound
            .as_ref()
            .map(|o| o.target.clone())
            .ok_or_else(|| V2Error::protocol("Freedom outbound target not specified"))?;

        let policy = self.policy();

        // 1. Native Full-Cone `PacketAddr` (`sp.packet-addr.v2fly.arpa` / `st.packet-addr.v2fly.arpa`)
        if let Some(pa) = PacketAddrLinkAdapter::try_from_link(&link, &dest) {
            let (pc_raw, primary_dual_stack) = open_udp_packet_conn(ctx, dialer).await?;
            let pc: Arc<dyn PacketConn> = Arc::from(pc_raw);
            let primary_is_v4 = !primary_dual_stack
                && pc.local_addr().is_some_and(|sa| sa.is_ipv4());
            let primary_is_v6 = !primary_dual_stack
                && pc.local_addr().is_some_and(|sa| sa.is_ipv6());

            let cancel = CancellationToken::new();
            let timer = ActivityTimer::spawn(policy.timeouts.connection_idle, cancel.clone());
            let half_closed = Arc::new(AtomicBool::new(false));
            let pa_down = pa.clone();

            // Optional secondary family socket for dual-stack PacketAddr when `dialer.dial_udp`
            // bound a single-family socket (e.g. `0.0.0.0:0`) and an opposite-family packet arrives.
            let secondary_sock: Arc<AsyncMutex<Option<Arc<tokio::net::UdpSocket>>>> =
                Arc::new(AsyncMutex::new(None));
            let secondary_rx_tasks: Arc<AsyncMutex<Vec<tokio::task::JoinHandle<()>>>> =
                Arc::new(AsyncMutex::new(Vec::new()));
            let sock_mark = ctx.sockopt.mark;

            let pc_up = Arc::clone(&pc);
            let t1 = timer.clone();
            let hc1 = Arc::clone(&half_closed);
            let sec_sock_up = Arc::clone(&secondary_sock);
            let sec_tasks_up = Arc::clone(&secondary_rx_tasks);
            let pa_for_sec = pa.clone();
            let t_sec = timer.clone();
            let cancel_sec = cancel.clone();

            let uplink = async {
                while let Some((sa, payload)) = pa.recv_packet().await? {
                    t1.update();
                    let mut target_d = Destination::from_socket_addr(Network::Udp, unmap_socket_addr(sa));
                    let mut overridden_domain = false;
                    if let Some(ov_a) = &self.override_addr {
                        target_d.address = ov_a.clone();
                        overridden_domain = ov_a.as_domain().is_some();
                    }
                    if let Some(ov_p) = self.override_port {
                        target_d.port = ov_p;
                    }
                    if overridden_domain || target_d.address.as_domain().is_some() {
                        self.maybe_resolve_domain(&mut target_d, dialer, overridden_domain)
                            .await;
                    }

                    let need_secondary_v6 =
                        primary_is_v4 && target_d.to_socket_addr().is_some_and(|s| s.is_ipv6());
                    let need_secondary_v4 =
                        primary_is_v6 && target_d.to_socket_addr().is_some_and(|s| s.is_ipv4());

                    if need_secondary_v6 || need_secondary_v4 {
                        let target_sa = target_d.to_socket_addr().unwrap();
                        let sock = {
                            let mut g = sec_sock_up.lock().await;
                            if let Some(s) = g.as_ref() {
                                Arc::clone(s)
                            } else {
                                let bound = Arc::new(bind_udp_socket(
                                    need_secondary_v6,
                                    need_secondary_v6,
                                    sock_mark,
                                )?);
                                let rx_sock = Arc::clone(&bound);
                                let rx_pa = pa_for_sec.clone();
                                let rx_t = t_sec.clone();
                                let rx_cancel = cancel_sec.child_token();
                                let handle = tokio::spawn(async move {
                                    let mut buf = vec![0u8; 65536];
                                    loop {
                                        let recv_res = tokio::select! {
                                            () = rx_cancel.cancelled() => break,
                                            r = rx_sock.recv_from(&mut buf) => r,
                                        };
                                        match recv_res {
                                            Ok((n, src_sa)) => {
                                                rx_t.update();
                                                if rx_pa
                                                    .send_packet(unmap_socket_addr(src_sa), &buf[..n])
                                                    .await
                                                    .is_err()
                                                {
                                                    break;
                                                }
                                            }
                                            Err(_) => break,
                                        }
                                    }
                                });
                                sec_tasks_up.lock().await.push(handle);
                                *g = Some(Arc::clone(&bound));
                                bound
                            }
                        };
                        sock.send_to(&payload, target_sa).await?;
                    } else {
                        pc_up.send_to(&payload, &target_d).await?;
                    }
                }
                hc1.store(true, Ordering::Release);
                t1.set_timeout(policy.timeouts.downlink_only);
                Ok::<(), V2Error>(())
            };

            let pc_down = Arc::clone(&pc);
            let t2 = timer.clone();
            let hc2 = Arc::clone(&half_closed);
            let downlink = async {
                let mut buf = vec![0u8; 65536];
                loop {
                    let (n, src_dest) = pc_down.recv_from(&mut buf).await?;
                    t2.update();
                    if let Some(sa) = src_dest.to_socket_addr() {
                        pa_down
                            .send_packet(unmap_socket_addr(sa), &buf[..n])
                            .await?;
                    }
                }
                #[allow(unreachable_code)]
                {
                    hc2.store(true, Ordering::Release);
                    t2.set_timeout(policy.timeouts.uplink_only);
                    Ok::<(), V2Error>(())
                }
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
                r = async { tokio::try_join!(uplink, downlink) } => r.map(|_| ()),
            };
            timer.cancel();
            cancel.cancel();
            for h in secondary_rx_tasks.lock().await.drain(..) {
                h.abort();
            }
            let _ = pc.close().await;
            if outcome.is_err() {
                link.reader.interrupt();
                link.writer.interrupt();
            } else {
                link.writer.close();
                link.reader.interrupt();
            }
            return outcome;
        }

        let mut overridden_domain = false;
        if let Some(ov_a) = &self.override_addr {
            dest.address = ov_a.clone();
            overridden_domain = ov_a.as_domain().is_some();
        }
        if let Some(ov_p) = self.override_port {
            dest.port = ov_p;
        }
        match self.protocol_replacement {
            ProtocolReplacement::Identity => {}
            ProtocolReplacement::ForceTcp => dest.network = Network::Tcp,
            ProtocolReplacement::ForceUdp => dest.network = Network::Udp,
        }

        self.maybe_resolve_domain(&mut dest, dialer, overridden_domain)
            .await;

        // 2. TCP stream exit
        if dest.network == Network::Tcp {
            let (conn, _meta) = dialer.dial(ctx, dest).await?;
            return relay_stream_and_link(ctx, conn, link, policy, false).await;
        }

        // 3. UDP datagram exit (preserve packet boundaries!)
        match dialer.dial(ctx, dest.clone()).await {
            Ok((conn, _meta)) => {
                let cancel = CancellationToken::new();
                let timer =
                    ActivityTimer::spawn(policy.timeouts.connection_idle, cancel.clone());
                let half_closed = Arc::new(AtomicBool::new(false));
                let (mut c_read, mut c_write) = tokio::io::split(conn);
                let l_reader = link.reader.clone();
                let l_writer = link.writer.clone();

                let t1 = timer.clone();
                let hc1 = Arc::clone(&half_closed);
                let uplink = async {
                    while let Some(mb) = l_reader.read_multi_buffer().await? {
                        t1.update();
                        for b in mb {
                            if !b.is_empty() {
                                c_write.write_all(b.as_slice()).await?;
                                c_write.flush().await?;
                            }
                        }
                    }
                    hc1.store(true, Ordering::Release);
                    t1.set_timeout(policy.timeouts.downlink_only);
                    Ok::<(), V2Error>(())
                };

                let t2 = timer.clone();
                let hc2 = Arc::clone(&half_closed);
                let src_ep = dest.clone();
                let downlink = async {
                    let mut buf = vec![0u8; 65536];
                    loop {
                        let n = c_read.read(&mut buf).await?;
                        if n == 0 {
                            break;
                        }
                        t2.update();
                        let mut ob = IoBuffer::from_slice(&buf[..n]);
                        ob.endpoint = Some(src_ep.clone());
                        let mut mb = MultiBuffer::new();
                        mb.push(ob);
                        l_writer.write_multi_buffer(mb).await?;
                    }
                    l_writer.close();
                    hc2.store(true, Ordering::Release);
                    t2.set_timeout(policy.timeouts.uplink_only);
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
                    r = async { tokio::try_join!(uplink, downlink) } => r.map(|_| ()),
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
            Err(V2Error::Unsupported(_)) => {
                let (pc_raw, _) = open_udp_packet_conn(ctx, dialer).await?;
                let pc: Arc<dyn PacketConn> = Arc::from(pc_raw);
                let cancel = CancellationToken::new();
                let timer =
                    ActivityTimer::spawn(policy.timeouts.connection_idle, cancel.clone());
                let half_closed = Arc::new(AtomicBool::new(false));
                let l_reader = link.reader.clone();
                let l_writer = link.writer.clone();

                let pc_up = Arc::clone(&pc);
                let t1 = timer.clone();
                let hc1 = Arc::clone(&half_closed);
                let default_d = dest.clone();
                let uplink = async {
                    while let Some(mb) = l_reader.read_multi_buffer().await? {
                        t1.update();
                        for b in mb {
                            if !b.is_empty() {
                                let d = b.endpoint.as_ref().unwrap_or(&default_d);
                                pc_up.send_to(b.as_slice(), d).await?;
                            }
                        }
                    }
                    hc1.store(true, Ordering::Release);
                    t1.set_timeout(policy.timeouts.downlink_only);
                    Ok::<(), V2Error>(())
                };

                let pc_down = Arc::clone(&pc);
                let t2 = timer.clone();
                let downlink = async {
                    let mut buf = vec![0u8; 65536];
                    loop {
                        let (n, src_d) = pc_down.recv_from(&mut buf).await?;
                        t2.update();
                        let mut ob = IoBuffer::from_slice(&buf[..n]);
                        ob.endpoint = Some(src_d);
                        let mut mb = MultiBuffer::new();
                        mb.push(ob);
                        l_writer.write_multi_buffer(mb).await?;
                    }
                    #[allow(unreachable_code)]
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
                    r = async { tokio::try_join!(uplink, downlink) } => r.map(|_| ()),
                };
                timer.cancel();
                let _ = pc.close().await;
                if outcome.is_err() {
                    link.reader.interrupt();
                    link.writer.interrupt();
                } else {
                    link.writer.close();
                    link.reader.interrupt();
                }
                outcome
            }
            Err(e) => Err(e),
        }
    }
}

pub fn register(reg: &mut ComponentRegistry) {
    reg.register_outbound_proxy(
        <Config as prost::Name>::full_name(),
        |any: &Any, _env: ProxyEnv, handle: InstanceHandle| {
            let cfg: Config = unpack_any(any)?;
            Ok(Arc::new(FreedomOutbound::new(&cfg, handle)?))
        },
    );

    reg.register_simplified_converter(
        <SimplifiedConfig as prost::Name>::full_name(),
        |any: &Any| {
            let sim: SimplifiedConfig = unpack_any(any)?;
            #[allow(deprecated)]
            let full = Config {
                domain_strategy: DomainStrategy::AsIs as i32,
                timeout: 0,
                destination_override: sim.destination_override,
                user_level: 0,
                protocol_replacement: sim.protocol_replacement,
            };
            Ok(pack_any(&full))
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use v2ray_common::{
        link_pair, ConnectionMeta, LinkAsyncStream, OutboundSessionInfo, PipeOptions,
    };
    use v2ray_core::{BoxedTransportStream, Feature};

    struct StaticDns;
    impl Feature for StaticDns {
        fn name(&self) -> &'static str {
            "static-dns"
        }
    }
    #[async_trait]
    impl DnsClient for StaticDns {
        async fn lookup_ip(&self, domain: &str, opt: IpOption) -> V2Result<Vec<IpAddr>> {
            match domain {
                "resolve.v2fly.org" => {
                    let mut out = Vec::new();
                    if opt.ipv4_enable {
                        out.push(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42)));
                    }
                    if opt.ipv6_enable {
                        out.push(IpAddr::V6("2001:db8::42".parse().unwrap()));
                    }
                    Ok(out)
                }
                "override.v2fly.org" => Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]),
                other => Err(V2Error::NotFound(other.into())),
            }
        }
    }

    struct CaptureDialer {
        dialed: Mutex<Option<Destination>>,
    }
    #[async_trait]
    impl Dialer for CaptureDialer {
        async fn dial(
            &self,
            _ctx: &SessionContext,
            dest: Destination,
        ) -> V2Result<(BoxedTransportStream, ConnectionMeta)> {
            *self.dialed.lock().unwrap() = Some(dest);
            let (c, mut s) = tokio::io::duplex(16384);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 1024];
                if let Ok(n) = s.read(&mut buf).await {
                    if n > 0 {
                        let _ = s.write_all(&buf[..n]).await;
                    }
                }
                let _ = s.shutdown().await;
            });
            Ok((Box::new(c), ConnectionMeta::default()))
        }
    }

    struct UnsupportedDialer;
    #[async_trait]
    impl Dialer for UnsupportedDialer {
        async fn dial(
            &self,
            _ctx: &SessionContext,
            _dest: Destination,
        ) -> V2Result<(BoxedTransportStream, ConnectionMeta)> {
            Err(V2Error::Unsupported("use packet conn".into()))
        }
    }

    #[tokio::test]
    async fn freedom_domain_strategy_use_ipv4_and_tcp_relay() {
        let inst = v2ray_core::Instance::new(
            v2ray_proto::v2ray::core::Config::default(),
            Arc::new(ComponentRegistry::new()),
        )
        .await
        .unwrap();
        let handle = inst.handle();
        let dns = Arc::new(StaticDns);
        handle
            .add_feature::<dyn DnsClient>(Arc::clone(&dns) as _, dns)
            .unwrap();

        #[allow(deprecated)]
        let freedom = FreedomOutbound::new(
            &Config {
                domain_strategy: DomainStrategy::UseIp4 as i32,
                timeout: 0,
                destination_override: None,
                user_level: 0,
                protocol_replacement: ProtocolReplacement::Identity as i32,
            },
            handle,
        )
        .unwrap();

        let dialer = CaptureDialer {
            dialed: Mutex::new(None),
        };
        let (app_l, proxy_l) = link_pair(PipeOptions::default());
        let mut ctx = SessionContext::new();
        ctx.outbound = Some(OutboundSessionInfo::new(Destination::tcp(
            Address::parse("resolve.v2fly.org"),
            443,
        )));

        let (_, res) = tokio::join!(
            async {
                let mut s = LinkAsyncStream::new(app_l);
                s.write_all(b"freedom-ping").await.unwrap();
                s.shutdown().await.unwrap();
                let mut out = Vec::new();
                s.read_to_end(&mut out).await.unwrap();
                assert_eq!(out, b"freedom-ping");
            },
            freedom.process(&mut ctx, proxy_l, &dialer)
        );
        res.unwrap();
        assert_eq!(
            dialer.dialed.lock().unwrap().clone(),
            Some(Destination::tcp(
                Address::Ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42))),
                443
            ))
        );
    }

    #[tokio::test]
    async fn freedom_udp_keeps_downlink_alive_after_uplink_eof_and_resolves_override_domain() {
        let inst = v2ray_core::Instance::new(
            v2ray_proto::v2ray::core::Config::default(),
            Arc::new(ComponentRegistry::new()),
        )
        .await
        .unwrap();
        let handle = inst.handle();
        let dns = Arc::new(StaticDns);
        handle
            .add_feature::<dyn DnsClient>(Arc::clone(&dns) as _, dns)
            .unwrap();

        let echo_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_udp.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 2048];
            if let Ok((n, peer)) = echo_udp.recv_from(&mut buf).await {
                // Delay reply slightly so uplink EOF has ALREADY happened before reply arrives!
                tokio::time::sleep(Duration::from_millis(50)).await;
                let _ = echo_udp.send_to(&buf[..n], peer).await;
            }
        });

        #[allow(deprecated)]
        let freedom = FreedomOutbound::new(
            &Config {
                domain_strategy: DomainStrategy::AsIs as i32,
                timeout: 0,
                destination_override: Some(
                    v2ray_proto::v2ray::core::proxy::freedom::DestinationOverride {
                        server: Some(v2ray_proto::v2ray::core::common::protocol::ServerEndpoint {
                            address: Some(v2ray_proto::v2ray::core::common::net::IpOrDomain {
                                address: Some(
                                    v2ray_proto::v2ray::core::common::net::ip_or_domain::Address::Domain(
                                        "override.v2fly.org".into(),
                                    ),
                                ),
                            }),
                            port: u32::from(echo_addr.port()),
                            user: Vec::new(),
                        }),
                    },
                ),
                user_level: 0,
                protocol_replacement: ProtocolReplacement::Identity as i32,
            },
            handle,
        )
        .unwrap();

        let (app_l, proxy_l) = link_pair(PipeOptions::default());
        let mut ctx = SessionContext::new();
        ctx.outbound = Some(OutboundSessionInfo::new(Destination::udp(
            Address::Domain(crate::common::PACKET_ADDR_DOMAIN.into()),
            0,
        )));

        // Write one PacketAddr datagram and immediately close uplink BEFORE echo replies!
        let mut mb = MultiBuffer::new();
        let encoded = crate::common::encode_packet_addr_packet(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)), 9999),
            b"delayed-udp-reply",
        );
        mb.push(IoBuffer::from_slice(&encoded));
        app_l.writer.write_multi_buffer(mb).await.unwrap();
        app_l.writer.close();

        let proc_fut = tokio::spawn(async move {
            freedom.process(&mut ctx, proxy_l, &UnsupportedDialer).await
        });

        let rmb = tokio::time::timeout(Duration::from_secs(2), app_l.reader.read_multi_buffer())
            .await
            .expect("must receive delayed reply after uplink EOF")
            .unwrap()
            .unwrap();
        let (src_sa, payload) = crate::common::decode_packet_addr_packet(rmb[0].as_slice()).unwrap();
        assert_eq!(src_sa, echo_addr);
        assert_eq!(payload, b"delayed-udp-reply");
        proc_fut.await.unwrap().unwrap();
    }
}
