//! Freedom direct Internet exit Outbound Proxy (`proxy/freedom/**`).
//!
//! Supports:
//! - `DomainStrategy` (`AsIs`, `UseIp`, `UseIp4`, `UseIp6`) via `DnsClient`
//! - `DestinationOverride` & `ProtocolReplacement` (`Identity`, `ForceTcp`, `ForceUdp`)
//! - TCP stream relay, single-target UDP datagram relay, and `PacketAddr` Full-Cone UDP NAT

use crate::common::{relay_stream_and_link, PacketAddrLinkAdapter};
use async_trait::async_trait;
use prost_types::Any;
use rand::Rng;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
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

    async fn maybe_resolve_domain(&self, dest: &mut Destination, dialer: &dyn Dialer) {
        if self.domain_strategy == DomainStrategy::AsIs {
            return;
        }
        let Some(domain) = dest.address.as_domain().map(str::to_owned) else {
            return;
        };
        let Some(dns) = self.instance.get_feature::<dyn DnsClient>() else {
            return;
        };
        let local_ip = dialer.dest_ip_address();
        let opt = IpOption {
            ipv4_enable: matches!(
                self.domain_strategy,
                DomainStrategy::UseIp | DomainStrategy::UseIp4
            ) || local_ip.is_some_and(|ip| ip.is_ipv4()),
            ipv6_enable: matches!(
                self.domain_strategy,
                DomainStrategy::UseIp | DomainStrategy::UseIp6
            ) || local_ip.is_some_and(|ip| ip.is_ipv6()),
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

struct OsUdpPacketConn(tokio::net::UdpSocket);

#[async_trait]
impl PacketConn for OsUdpPacketConn {
    async fn send_to(&self, payload: &[u8], dest: &Destination) -> V2Result<usize> {
        if let Some(sa) = dest.to_socket_addr() {
            Ok(self.0.send_to(payload, sa).await?)
        } else {
            Ok(self.0.send_to(payload, dest.host_port_string()).await?)
        }
    }

    async fn recv_from(&self, buf: &mut [u8]) -> V2Result<(usize, Destination)> {
        let (n, sa) = self.0.recv_from(buf).await?;
        Ok((n, Destination::from_socket_addr(Network::Udp, sa)))
    }

    fn local_addr(&self) -> Option<SocketAddr> {
        self.0.local_addr().ok()
    }
}

async fn open_udp_packet_conn(
    ctx: &SessionContext,
    dialer: &dyn Dialer,
) -> V2Result<BoxedPacketConn> {
    match dialer.dial_udp(ctx).await {
        Ok(pc) => Ok(pc),
        Err(V2Error::Unsupported(_)) => {
            let sock = tokio::net::UdpSocket::bind("0.0.0.0:0").await?;
            Ok(Box::new(OsUdpPacketConn(sock)))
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
        if let Some(mut pa) = PacketAddrLinkAdapter::try_from_link(&link, &dest) {
            let pc: Arc<dyn PacketConn> = Arc::from(open_udp_packet_conn(ctx, dialer).await?);
            let cancel = CancellationToken::new();
            let timer = ActivityTimer::spawn(policy.timeouts.connection_idle, cancel.clone());
            let pa_down = PacketAddrLinkAdapter::try_from_link(&link, &dest).unwrap();

            let pc_up = Arc::clone(&pc);
            let t1 = timer.clone();
            let uplink = async {
                while let Some((sa, payload)) = pa.recv_packet().await? {
                    t1.update();
                    let mut target_d = Destination::from_socket_addr(Network::Udp, sa);
                    if let Some(ov_a) = &self.override_addr {
                        target_d.address = ov_a.clone();
                    }
                    if let Some(ov_p) = self.override_port {
                        target_d.port = ov_p;
                    }
                    pc_up.send_to(&payload, &target_d).await?;
                }
                t1.set_timeout(policy.timeouts.downlink_only);
                Ok::<(), V2Error>(())
            };

            let pc_down = Arc::clone(&pc);
            let t2 = timer.clone();
            let downlink = async {
                let mut buf = vec![0u8; 65536];
                loop {
                    let (n, src_dest) = pc_down.recv_from(&mut buf).await?;
                    t2.update();
                    if let Some(sa) = src_dest.to_socket_addr() {
                        pa_down.send_packet(sa, &buf[..n]).await?;
                    }
                }
            };

            let outcome = tokio::select! {
                () = ctx.cancel.cancelled() => Err(V2Error::Canceled),
                () = cancel.cancelled() => Err(V2Error::Timeout),
                r = uplink => r,
                r = downlink => r,
            };
            timer.cancel();
            let _ = pc.close().await;
            link.writer.close();
            return outcome;
        }

        if let Some(ov_a) = &self.override_addr {
            dest.address = ov_a.clone();
        }
        if let Some(ov_p) = self.override_port {
            dest.port = ov_p;
        }
        match self.protocol_replacement {
            ProtocolReplacement::Identity => {}
            ProtocolReplacement::ForceTcp => dest.network = Network::Tcp,
            ProtocolReplacement::ForceUdp => dest.network = Network::Udp,
        }

        self.maybe_resolve_domain(&mut dest, dialer).await;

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
                let (mut c_read, mut c_write) = tokio::io::split(conn);
                let l_reader = link.reader.clone();
                let l_writer = link.writer.clone();

                let t1 = timer.clone();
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
                    t1.set_timeout(policy.timeouts.downlink_only);
                    Ok::<(), V2Error>(())
                };

                let t2 = timer.clone();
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
                    t2.set_timeout(policy.timeouts.uplink_only);
                    Ok::<(), V2Error>(())
                };

                let outcome = tokio::select! {
                    () = ctx.cancel.cancelled() => Err(V2Error::Canceled),
                    () = cancel.cancelled() => Err(V2Error::Timeout),
                    r = async { tokio::try_join!(uplink, downlink) } => r.map(|_| ()),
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
            Err(V2Error::Unsupported(_)) => {
                let pc: Arc<dyn PacketConn> = Arc::from(open_udp_packet_conn(ctx, dialer).await?);
                let cancel = CancellationToken::new();
                let timer =
                    ActivityTimer::spawn(policy.timeouts.connection_idle, cancel.clone());
                let l_reader = link.reader.clone();
                let l_writer = link.writer.clone();

                let pc_up = Arc::clone(&pc);
                let t1 = timer.clone();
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
                };

                let outcome = tokio::select! {
                    () = ctx.cancel.cancelled() => Err(V2Error::Canceled),
                    () = cancel.cancelled() => Err(V2Error::Timeout),
                    r = uplink => r,
                    r = downlink => r,
                };
                timer.cancel();
                let _ = pc.close().await;
                link.writer.close();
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
            assert_eq!(domain, "resolve.v2fly.org");
            let mut out = Vec::new();
            if opt.ipv4_enable {
                out.push(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42)));
            }
            if opt.ipv6_enable {
                out.push(IpAddr::V6("2001:db8::42".parse().unwrap()));
            }
            Ok(out)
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
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
                let _ = s.shutdown().await;
            });
            Ok((Box::new(c), ConnectionMeta::default()))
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
}
