//! Dokodemo-Door port-forwarding & Linux transparent proxy Inbound (`proxy/dokodemo/**`).
//!
//! Features:
//! - Fixed `address:port` port forwarding over TCP & UDP
//! - `FollowRedirect` transparent proxy target extraction:
//!   1. `meta.original_dst` (Linux `SO_ORIGINAL_DST` / `IP6T_SO_ORIGINAL_DST` / `IP_RECVORIGDSTADDR`)
//!   2. `ctx.outbound.target`
//!   3. `meta.sni` (TLS SNI hostname fallback)
//! - Linux `IP_TRANSPARENT` + `SO_REUSEADDR` + `SO_REUSEPORT` UDP source-address forging (`TPROXY`)
//!   with automatic unprivileged fallback when `CAP_NET_ADMIN` is unavailable
//! - V5 `dokodemo::SimplifiedConfig` converter

use crate::common::relay_stream_and_link;
use async_trait::async_trait;
use prost_types::Any;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;
use v2ray_common::{
    ActivityTimer, Address, ConnectionMeta, Destination, InboundSessionInfo, IoBuffer,
    MultiBuffer, Network, SessionContext, V2Error, V2Result,
};
use v2ray_core::{
    BoxedTransportStream, ComponentRegistry, Dispatcher, InboundProxy, InstanceHandle,
    PolicyManager, ProxyEnv, SessionPolicy,
};
use v2ray_proto::v2ray::core::proxy::dokodemo::{Config, SimplifiedConfig};
use v2ray_proto::{pack_any, unpack_any};

const NET_TCP_ONLY: &[Network] = &[Network::Tcp];
const NET_UDP_ONLY: &[Network] = &[Network::Udp];
const NET_TCP_UDP: &[Network] = &[Network::Tcp, Network::Udp];

#[inline]
fn unmap_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}

#[inline]
fn unmap_socket_addr(sa: SocketAddr) -> SocketAddr {
    SocketAddr::new(unmap_ip(sa.ip()), sa.port())
}

#[inline]
fn unmap_destination(mut dest: Destination) -> Destination {
    if let Address::Ip(ip) = dest.address {
        dest.address = Address::Ip(unmap_ip(ip));
    }
    dest
}

/// Query Linux netfilter `SO_ORIGINAL_DST` (IPv4) or `IP6T_SO_ORIGINAL_DST` (IPv6) on a raw socket FD.
#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
pub fn query_linux_so_original_dst(fd: std::os::fd::RawFd) -> Option<SocketAddr> {
    const SO_ORIGINAL_DST: libc::c_int = 80;
    const IP6T_SO_ORIGINAL_DST: libc::c_int = 80;

    // Try IPv4 `SOL_IP` / `SO_ORIGINAL_DST`
    let mut addr4: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    let mut len4 = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
    // SAFETY: `addr4` and `len4` point to valid stack storage sized for `sockaddr_in`.
    let rc4 = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_IP,
            SO_ORIGINAL_DST,
            (&mut addr4 as *mut libc::sockaddr_in).cast(),
            &mut len4,
        )
    };
    if rc4 == 0 && i32::from(addr4.sin_family) == libc::AF_INET {
        let ip = Ipv4Addr::from(u32::from_be(addr4.sin_addr.s_addr));
        let port = u16::from_be(addr4.sin_port);
        return Some(SocketAddr::new(IpAddr::V4(ip), port));
    }

    // Try IPv6 `SOL_IPV6` / `IP6T_SO_ORIGINAL_DST`
    let mut addr6: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
    let mut len6 = std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t;
    // SAFETY: `addr6` and `len6` point to valid stack storage sized for `sockaddr_in6`.
    let rc6 = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_IPV6,
            IP6T_SO_ORIGINAL_DST,
            (&mut addr6 as *mut libc::sockaddr_in6).cast(),
            &mut len6,
        )
    };
    if rc6 == 0 && i32::from(addr6.sin6_family) == libc::AF_INET6 {
        let ip = unmap_ip(IpAddr::V6(Ipv6Addr::from(addr6.sin6_addr.s6_addr)));
        let port = u16::from_be(addr6.sin6_port);
        return Some(SocketAddr::new(ip, port));
    }
    None
}

/// Attempt to open a Linux `IP_TRANSPARENT` UDP socket bound to `forged_src` and connected to `lan_client`
/// for transparent UDP `TPROXY` return packets (`proxy/dokodemo/dokodemo.go:173-188`).
#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn try_open_linux_tproxy_udp_socket(
    forged_src: SocketAddr,
    lan_client: SocketAddr,
    mark: u32,
) -> Option<tokio::net::UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};
    use std::os::fd::AsRawFd;

    const IPV6_TRANSPARENT_OPT: libc::c_int = 75;

    let forged_src = unmap_socket_addr(forged_src);
    let lan_client = unmap_socket_addr(lan_client);

    if forged_src.is_ipv4() != lan_client.is_ipv4() {
        return None;
    }
    let domain = if forged_src.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP)).ok()?;
    let one: libc::c_int = 1;
    let (level, optname) = if forged_src.is_ipv4() {
        (libc::SOL_IP, libc::IP_TRANSPARENT)
    } else {
        (libc::SOL_IPV6, IPV6_TRANSPARENT_OPT)
    };
    // SAFETY: `sock` is a valid open socket FD and `one` points to a valid `c_int` on stack.
    let rc = unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            level,
            optname,
            (&one as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return None;
    }
    sock.set_reuse_address(true).ok()?;
    sock.set_reuse_port(true).ok()?;
    if mark != 0 {
        let _ = sock.set_mark(mark);
    }
    sock.set_nonblocking(true).ok()?;
    sock.bind(&forged_src.into()).ok()?;
    sock.connect(&lan_client.into()).ok()?;
    let std_udp: std::net::UdpSocket = sock.into();
    tokio::net::UdpSocket::from_std(std_udp).ok()
}

pub struct DokodemoInbound {
    fixed_address: Option<Address>,
    fixed_port: u16,
    networks: &'static [Network],
    follow_redirect: bool,
    user_level: u32,
    timeout_override: Option<Duration>,
    instance: InstanceHandle,
}

impl DokodemoInbound {
    #[allow(deprecated)]
    pub fn new(cfg: &Config, instance: InstanceHandle) -> V2Result<Self> {
        let mut net_codes: Vec<i32> = cfg.networks.clone();
        if net_codes.is_empty() {
            if let Some(nl) = &cfg.network_list {
                net_codes.clone_from(&nl.network);
            }
        }
        let mut has_tcp = false;
        let mut has_udp = false;
        for code in net_codes {
            match Network::from_proto(code) {
                Some(Network::Tcp | Network::Unix) => has_tcp = true,
                Some(Network::Udp) => has_udp = true,
                None => {}
            }
        }
        if !has_tcp && !has_udp {
            return Err(V2Error::config("Dokodemo-Door config specifies no networks"));
        }
        let networks = match (has_tcp, has_udp) {
            (true, true) => NET_TCP_UDP,
            (false, true) => NET_UDP_ONLY,
            _ => NET_TCP_ONLY,
        };

        let fixed_address = match &cfg.address {
            Some(a) => {
                let parsed = Address::from_proto(a)?;
                if matches!(
                    parsed,
                    Address::Ip(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
                        | Address::Ip(IpAddr::V6(Ipv6Addr::UNSPECIFIED))
                ) {
                    None
                } else {
                    Some(parsed)
                }
            }
            None => None,
        };
        let fixed_port = u16::try_from(cfg.port)
            .map_err(|_| V2Error::config("Dokodemo port out of u16 range"))?;
        let timeout_override = if cfg.timeout > 0 && cfg.user_level == 0 {
            Some(Duration::from_secs(u64::from(cfg.timeout)))
        } else {
            None
        };

        Ok(Self {
            fixed_address,
            fixed_port,
            networks,
            follow_redirect: cfg.follow_redirect,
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

    fn resolve_target(
        &self,
        ctx: &SessionContext,
        network: Network,
        meta: &ConnectionMeta,
    ) -> V2Result<(Destination, bool)> {
        let mut overridden = false;
        if self.follow_redirect {
            if let Some(orig) = &meta.original_dst {
                let mut d = unmap_destination(orig.clone());
                d.network = network;
                if d.port != 0 {
                    return Ok((d, true));
                }
            }
            if let Some(out) = &ctx.outbound {
                if out.target.port != 0 {
                    let mut d = unmap_destination(out.target.clone());
                    d.network = network;
                    return Ok((d, true));
                }
            }
            if let Some(sni) = &meta.sni {
                if !sni.is_empty() && self.fixed_port != 0 {
                    overridden = true;
                    return Ok((
                        Destination::new(network, Address::Domain(Arc::clone(sni)), self.fixed_port),
                        overridden,
                    ));
                }
            }
        }

        let addr = self
            .fixed_address
            .clone()
            .ok_or_else(|| V2Error::protocol("Dokodemo unable to determine target destination"))?;
        Ok((
            Destination::new(network, addr, self.fixed_port),
            overridden,
        ))
    }
}

#[async_trait]
impl InboundProxy for DokodemoInbound {
    fn supported_networks(&self) -> &'static [Network] {
        self.networks
    }

    async fn process(
        &self,
        mut ctx: SessionContext,
        network: Network,
        conn: BoxedTransportStream,
        meta: ConnectionMeta,
        dispatcher: Arc<dyn Dispatcher>,
    ) -> V2Result<()> {
        let (dest, dest_overridden) = self.resolve_target(&ctx, network, &meta)?;
        let inb = ctx
            .inbound
            .get_or_insert_with(|| InboundSessionInfo::new(""));
        if inb.source.is_none() {
            inb.source = meta
                .remote_addr
                .map(|sa| Destination::from_socket_addr(network, sa));
        }
        inb.user_level = self.user_level;

        let policy = self.policy();
        let link = dispatcher.dispatch(ctx.clone(), dest.clone()).await?;

        if network != Network::Udp {
            return relay_stream_and_link(&ctx, conn, link, policy, true).await;
        }

        // UDP Dokodemo-Door (with optional Linux `IP_TRANSPARENT` forged-source socket in `follow_redirect` mode)
        let cancel = CancellationToken::new();
        let timer = ActivityTimer::spawn(policy.timeouts.connection_idle, cancel.clone());
        let (mut c_read, mut c_write) = tokio::io::split(conn);
        let l_reader = link.reader.clone();
        let l_writer = link.writer.clone();

        #[cfg(target_os = "linux")]
        let tproxy_sock = if dest_overridden {
            match (dest.to_socket_addr(), meta.remote_addr) {
                (Some(orig_sa), Some(client_sa)) => {
                    try_open_linux_tproxy_udp_socket(orig_sa, client_sa, ctx.sockopt.mark)
                        .map(Arc::new)
                }
                _ => None,
            }
        } else {
            None
        };
        #[cfg(not(target_os = "linux"))]
        let tproxy_sock: Option<Arc<tokio::net::UdpSocket>> = {
            let _ = dest_overridden;
            None
        };

        let active_up_readers = Arc::new(AtomicUsize::new(if tproxy_sock.is_some() { 2 } else { 1 }));
        let half_closed = Arc::new(AtomicBool::new(false));

        let cnt1 = Arc::clone(&active_up_readers);
        let hc1 = Arc::clone(&half_closed);
        let lw1 = l_writer.clone();
        let t1 = timer.clone();
        let dest_ep1 = dest.clone();
        let hub_uplink = async move {
            let mut buf = vec![0u8; 65536];
            loop {
                let n = c_read.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                t1.update();
                let mut ob = IoBuffer::from_slice(&buf[..n]);
                ob.endpoint = Some(dest_ep1.clone());
                let mut mb = MultiBuffer::new();
                mb.push(ob);
                lw1.write_multi_buffer(mb).await?;
            }
            if cnt1.fetch_sub(1, Ordering::AcqRel) == 1 {
                lw1.close();
                hc1.store(true, Ordering::Release);
                t1.set_timeout(policy.timeouts.downlink_only);
            }
            Ok::<(), V2Error>(())
        };

        let tproxy_up_sock = tproxy_sock.clone();
        let cnt2 = Arc::clone(&active_up_readers);
        let hc2 = Arc::clone(&half_closed);
        let lw2 = l_writer.clone();
        let t_tp = timer.clone();
        let dest_ep2 = dest.clone();
        let tproxy_uplink = async move {
            let Some(sock) = tproxy_up_sock else {
                return Ok::<(), V2Error>(());
            };
            let mut buf = vec![0u8; 65536];
            loop {
                let n = sock.recv(&mut buf).await?;
                if n == 0 {
                    break;
                }
                t_tp.update();
                let mut ob = IoBuffer::from_slice(&buf[..n]);
                ob.endpoint = Some(dest_ep2.clone());
                let mut mb = MultiBuffer::new();
                mb.push(ob);
                lw2.write_multi_buffer(mb).await?;
            }
            if cnt2.fetch_sub(1, Ordering::AcqRel) == 1 {
                lw2.close();
                hc2.store(true, Ordering::Release);
                t_tp.set_timeout(policy.timeouts.downlink_only);
            }
            Ok(())
        };

        let t2 = timer.clone();
        let hc3 = Arc::clone(&half_closed);
        let downlink = async move {
            while let Some(mb) = l_reader.read_multi_buffer().await? {
                t2.update();
                for b in mb {
                    if b.is_empty() {
                        continue;
                    }
                    if let Some(sock) = &tproxy_sock {
                        sock.send(b.as_slice()).await?;
                    } else {
                        c_write.write_all(b.as_slice()).await?;
                        c_write.flush().await?;
                    }
                }
            }
            hc3.store(true, Ordering::Release);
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
            r = async { tokio::try_join!(hub_uplink, tproxy_uplink, downlink) } => r.map(|_| ()),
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
}

pub fn register(reg: &mut ComponentRegistry) {
    reg.register_inbound_proxy(
        <Config as prost::Name>::full_name(),
        |any: &Any, _env: ProxyEnv, handle: InstanceHandle| {
            let cfg: Config = unpack_any(any)?;
            Ok(Arc::new(DokodemoInbound::new(&cfg, handle)?))
        },
    );

    reg.register_simplified_converter(
        <SimplifiedConfig as prost::Name>::full_name(),
        |any: &Any| {
            let sim: SimplifiedConfig = unpack_any(any)?;
            let networks = sim.networks.map_or_else(Vec::new, |nl| nl.network);
            #[allow(deprecated)]
            let full = Config {
                address: sim.address,
                port: sim.port,
                network_list: None,
                networks,
                timeout: 0,
                follow_redirect: sim.follow_redirect,
                user_level: 0,
            };
            Ok(pack_any(&full))
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use v2ray_common::{link_pair, Link, LinkAsyncStream, PipeOptions};
    use v2ray_core::Feature;
    use v2ray_proto::v2ray::core::common::net::{ip_or_domain, IpOrDomain, Network as ProtoNetwork};

    struct CaptureDispatcher {
        seen: Mutex<Vec<Destination>>,
    }
    impl Feature for CaptureDispatcher {
        fn name(&self) -> &'static str {
            "dokodemo-cap"
        }
    }
    #[async_trait]
    impl Dispatcher for CaptureDispatcher {
        async fn dispatch(&self, _ctx: SessionContext, dest: Destination) -> V2Result<Link> {
            self.seen.lock().unwrap().push(dest);
            let (c_link, s_link) = link_pair(PipeOptions::default());
            tokio::spawn(async move {
                let mut s = LinkAsyncStream::new(s_link);
                let mut b = vec![0u8; 1024];
                while let Ok(n) = s.read(&mut b).await {
                    if n == 0 || s.write_all(&b[..n]).await.is_err() {
                        break;
                    }
                }
                let _ = s.shutdown().await;
            });
            Ok(c_link)
        }
    }

    #[tokio::test]
    async fn dokodemo_fixed_target_and_follow_redirect_original_dst_and_sni() {
        let inst = v2ray_core::Instance::new(
            v2ray_proto::v2ray::core::Config::default(),
            Arc::new(ComponentRegistry::new()),
        )
        .await
        .unwrap();
        let handle = inst.handle();

        #[allow(deprecated)]
        let door = DokodemoInbound::new(
            &Config {
                address: Some(IpOrDomain {
                    address: Some(ip_or_domain::Address::Ip(vec![10, 0, 0, 1])),
                }),
                port: 8443,
                network_list: None,
                networks: vec![ProtoNetwork::Tcp as i32],
                timeout: 0,
                follow_redirect: true,
                user_level: 0,
            },
            handle,
        )
        .unwrap();

        let disp = Arc::new(CaptureDispatcher {
            seen: Mutex::new(Vec::new()),
        });

        // 1. FollowRedirect via `meta.original_dst`
        {
            let (mut c, s) = tokio::io::duplex(4096);
            let mut meta = ConnectionMeta::default();
            meta.original_dst = Some(Destination::tcp(Address::parse("93.184.216.34"), 443));
            let fut = door.process(
                SessionContext::new(),
                Network::Tcp,
                Box::new(s),
                meta,
                Arc::clone(&disp) as _,
            );
            let (_, res) = tokio::join!(
                async {
                    c.write_all(b"doko").await.unwrap();
                    c.shutdown().await.unwrap();
                    let mut out = Vec::new();
                    c.read_to_end(&mut out).await.unwrap();
                    assert_eq!(out, b"doko");
                },
                fut
            );
            res.unwrap();
        }

        // 2. FollowRedirect fallback to `meta.sni` + `fixed_port`
        {
            let (mut c, s) = tokio::io::duplex(4096);
            let mut meta = ConnectionMeta::default();
            meta.sni = Some("sni.v2fly.org".into());
            let fut = door.process(
                SessionContext::new(),
                Network::Tcp,
                Box::new(s),
                meta,
                Arc::clone(&disp) as _,
            );
            let (_, res) = tokio::join!(
                async {
                    c.write_all(b"sni").await.unwrap();
                    c.shutdown().await.unwrap();
                    let mut out = Vec::new();
                    c.read_to_end(&mut out).await.unwrap();
                    assert_eq!(out, b"sni");
                },
                fut
            );
            res.unwrap();
        }

        // 3. FollowRedirect unmaps IPv4-mapped IPv6 (`::ffff:93.184.216.34`) original_dst!
        {
            let mut meta = ConnectionMeta::default();
            meta.original_dst = Some(Destination::udp(
                Address::Ip(IpAddr::V6("::ffff:93.184.216.34".parse().unwrap())),
                53,
            ));
            let (resolved, overridden) = door
                .resolve_target(&SessionContext::new(), Network::Udp, &meta)
                .unwrap();
            assert!(overridden);
            assert_eq!(
                resolved,
                Destination::udp(Address::Ip(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))), 53)
            );
        }

        let seen = disp.seen.lock().unwrap().clone();
        assert_eq!(seen[0], Destination::tcp(Address::parse("93.184.216.34"), 443));
        assert_eq!(seen[1], Destination::tcp(Address::parse("sni.v2fly.org"), 8443));
    }
}
