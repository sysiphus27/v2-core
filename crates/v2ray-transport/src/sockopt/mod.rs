use socket2::{Domain, Protocol, SockAddr, Socket, TcpKeepalive, Type};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tracing::warn;
use v2ray_common::{Address, Destination, Network, SessionContext, V2Error, V2Result};
use v2ray_core::features::{DnsClient, IpOption};
use v2ray_core::InstanceHandle;
use v2ray_proto::v2ray::core::transport::internet::{
    socket_config::{TProxyMode, TcpFastOpenState},
    MptcpState, SocketConfig,
};

/// Linux `IPPROTO_MPTCP` protocol constant (262).
pub const IPPROTO_MPTCP_NUM: i32 = 262;
/// Linux `TCP_FASTOPEN` socket option (inbound listener queue size).
pub const LINUX_TCP_FASTOPEN: libc::c_int = 23;
/// Linux `TCP_FASTOPEN_CONNECT` socket option (outbound SYN data).
pub const LINUX_TCP_FASTOPEN_CONNECT: libc::c_int = 30;
/// Default TFO listener queue length matching Go `v2ray-core` (`4096`).
pub const DEFAULT_TFO_QUEUE_LEN: libc::c_int = 4096;

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn set_raw_int_sockopt<Fd: std::os::fd::AsRawFd>(
    fd: &Fd,
    level: libc::c_int,
    optname: libc::c_int,
    val: libc::c_int,
) -> io::Result<()> {
    let rc = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            level,
            optname,
            (&val as *const libc::c_int).cast::<libc::c_void>(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

async fn resolve_destination_addrs_inner(
    dest: &Destination,
    instance: &InstanceHandle,
    skip_dns_resolve: bool,
    ip_opt: IpOption,
) -> V2Result<Vec<SocketAddr>> {
    match &dest.address {
        Address::Ip(ip) => Ok(vec![SocketAddr::new(*ip, dest.port)]),
        Address::Domain(domain) => {
            if let Ok(ip) = domain.parse::<IpAddr>() {
                return Ok(vec![SocketAddr::new(ip, dest.port)]);
            }
            if !skip_dns_resolve {
                if let Some(dns) = instance.get_feature::<dyn DnsClient>() {
                    let ips = dns.lookup_ip(domain, ip_opt).await?;
                    if !ips.is_empty() {
                        return Ok(ips
                            .into_iter()
                            .map(|ip| SocketAddr::new(ip, dest.port))
                            .collect());
                    }
                }
            }
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((domain.as_ref(), dest.port))
                .await?
                .filter(|a| match a.ip() {
                    IpAddr::V4(_) => ip_opt.ipv4_enable,
                    IpAddr::V6(_) => ip_opt.ipv6_enable,
                })
                .collect();
            if addrs.is_empty() {
                return Err(V2Error::NotFound(format!(
                    "DNS lookup returned no addresses for `{domain}`"
                )));
            }
            Ok(addrs)
        }
    }
}

/// Resolve a `Destination` to one or more concrete `SocketAddr`s via `DnsClient` (if registered on `InstanceHandle`)
/// or `tokio::net::lookup_host` fallback.
pub async fn resolve_destination_addrs(
    dest: &Destination,
    instance: &InstanceHandle,
) -> V2Result<Vec<SocketAddr>> {
    resolve_destination_addrs_inner(dest, instance, false, IpOption::default()).await
}

/// Resolve a `Destination` honoring `ctx.content.skip_dns_resolve` and `__v2ray.domain_strategy`:
/// when `skip_dns_resolve` is `true`, resolves directly via OS `tokio::net::lookup_host` without
/// re-entering `DnsClient` (preventing DNS self-recursion deadlock).
pub async fn resolve_destination_addrs_with_ctx(
    ctx: &SessionContext,
    dest: &Destination,
    instance: &InstanceHandle,
) -> V2Result<Vec<SocketAddr>> {
    let ip_opt = match ctx
        .content
        .attributes
        .get("__v2ray.domain_strategy")
        .map(String::as_str)
    {
        Some("UseIP4") => IpOption {
            ipv4_enable: true,
            ipv6_enable: false,
            fake_enable: false,
        },
        Some("UseIP6") => IpOption {
            ipv4_enable: false,
            ipv6_enable: true,
            fake_enable: false,
        },
        _ => IpOption::default(),
    };
    resolve_destination_addrs_inner(dest, instance, ctx.content.skip_dns_resolve, ip_opt).await
}

/// Create a non-blocking `socket2::Socket` for TCP, attempting Linux `IPPROTO_MPTCP` (`Protocol::from(262)`)
/// when `mptcp == Enable` and gracefully falling back to standard `Protocol::TCP` on unsupported kernels.
pub fn create_tcp_socket(domain: Domain, cfg: Option<&SocketConfig>) -> io::Result<(Socket, bool)> {
    let want_mptcp = cfg
        .and_then(|c| MptcpState::try_from(c.mptcp).ok())
        .is_some_and(|s| s == MptcpState::Enable);

    #[cfg(target_os = "linux")]
    let (sock, used_mptcp) = if want_mptcp {
        match Socket::new(domain, Type::STREAM, Some(Protocol::from(IPPROTO_MPTCP_NUM))) {
            Ok(s) => (s, true),
            Err(err) => {
                warn!("MPTCP socket creation failed ({err}), falling back to standard TCP");
                (Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?, false)
            }
        }
    } else {
        (Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?, false)
    };

    #[cfg(not(target_os = "linux"))]
    let (sock, used_mptcp) = {
        let _ = want_mptcp;
        (Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?, false)
    };

    sock.set_nonblocking(true)?;
    // Match Go `net.TCPConn` default: enable TCP_NODELAY by default.
    let _ = sock.set_nodelay(true);
    Ok((sock, used_mptcp))
}

/// Create a non-blocking `socket2::Socket` for UDP.
pub fn create_udp_socket(domain: Domain) -> io::Result<Socket> {
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_nonblocking(true)?;
    Ok(sock)
}

fn apply_buffer_sizes(sock: &Socket, cfg: &SocketConfig) -> io::Result<()> {
    if cfg.tx_buf_size > 0 {
        let size = usize::try_from(cfg.tx_buf_size).unwrap_or(i32::MAX as usize);
        #[cfg(target_os = "linux")]
        if cfg.force_buf_size {
            let c_val = i32::try_from(cfg.tx_buf_size).unwrap_or(i32::MAX);
            match set_raw_int_sockopt(sock, libc::SOL_SOCKET, libc::SO_SNDBUFFORCE, c_val) {
                Ok(()) => {}
                Err(e)
                    if e.raw_os_error() == Some(libc::EPERM)
                        || e.raw_os_error() == Some(libc::EACCES) =>
                {
                    warn!(
                        "SO_SNDBUFFORCE({c_val}) denied without CAP_NET_ADMIN ({e}); falling back to SO_SNDBUF"
                    );
                    sock.set_send_buffer_size(size)?;
                }
                Err(e) => return Err(e),
            }
        } else {
            sock.set_send_buffer_size(size)?;
        }

        #[cfg(not(target_os = "linux"))]
        sock.set_send_buffer_size(size)?;
    }

    if cfg.rx_buf_size > 0 {
        let size = usize::try_from(cfg.rx_buf_size).unwrap_or(i32::MAX as usize);
        #[cfg(target_os = "linux")]
        if cfg.force_buf_size {
            let c_val = i32::try_from(cfg.rx_buf_size).unwrap_or(i32::MAX);
            match set_raw_int_sockopt(sock, libc::SOL_SOCKET, libc::SO_RCVBUFFORCE, c_val) {
                Ok(()) => {}
                Err(e)
                    if e.raw_os_error() == Some(libc::EPERM)
                        || e.raw_os_error() == Some(libc::EACCES) =>
                {
                    warn!(
                        "SO_RCVBUFFORCE({c_val}) denied without CAP_NET_ADMIN ({e}); falling back to SO_RCVBUF"
                    );
                    sock.set_recv_buffer_size(size)?;
                }
                Err(e) => return Err(e),
            }
        } else {
            sock.set_recv_buffer_size(size)?;
        }

        #[cfg(not(target_os = "linux"))]
        sock.set_recv_buffer_size(size)?;
    }

    Ok(())
}

fn apply_tcp_keepalive(sock: &Socket, cfg: &SocketConfig) -> io::Result<()> {
    if cfg.tcp_keep_alive_idle > 0 || cfg.tcp_keep_alive_interval > 0 {
        sock.set_keepalive(true)?;
        let mut ka = TcpKeepalive::new();
        if cfg.tcp_keep_alive_idle > 0 {
            ka = ka.with_time(Duration::from_secs(cfg.tcp_keep_alive_idle as u64));
        }
        if cfg.tcp_keep_alive_interval > 0 {
            ka = ka.with_interval(Duration::from_secs(cfg.tcp_keep_alive_interval as u64));
        }
        sock.set_tcp_keepalive(&ka)?;
    }
    Ok(())
}

/// True if interface name is a Darwin `utun*` virtual tunnel (never bind direct/proxy sockets to it).
pub fn is_utun_name(name: &str) -> bool {
    name.trim().to_ascii_lowercase().starts_with("utun")
}

/// Parse `route -n get default` output on macOS to recover the physical non-`utun` interface name.
pub fn parse_darwin_default_interface(stdout: &str) -> Option<String> {
    for line in stdout.lines() {
        let line = line.trim();
        let Some(name) = line
            .strip_prefix("interface:")
            .or_else(|| line.strip_prefix("Interface:"))
        else {
            continue;
        };
        let name = name.trim();
        if !name.is_empty() && !is_utun_name(name) {
            return Some(name.to_string());
        }
    }
    None
}

#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
fn bind_darwin_interface(sock: &Socket, iface_spec: &str, is_ipv6: bool) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    let resolved = if iface_spec.eq_ignore_ascii_case("auto") {
        let out = std::process::Command::new("route")
            .args(["-n", "get", "default"])
            .output()?;
        if !out.status.success() {
            return Err(io::Error::other(format!(
                "route -n get default failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        parse_darwin_default_interface(&String::from_utf8_lossy(&out.stdout)).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "no non-utun default interface found on macOS",
            )
        })?
    } else {
        if is_utun_name(iface_spec) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("refusing to bind outbound socket to utun `{iface_spec}`"),
            ));
        }
        iface_spec.to_string()
    };

    let cname = std::ffi::CString::new(resolved.as_str())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let idx = unsafe { libc::if_nametoindex(cname.as_ptr()) };
    if idx == 0 {
        return Err(io::Error::last_os_error());
    }
    let idx_u32 = idx as libc::c_uint;
    let (level, opt) = if is_ipv6 {
        (libc::IPPROTO_IPV6, libc::IPV6_BOUND_IF)
    } else {
        (libc::IPPROTO_IP, libc::IP_BOUND_IF)
    };
    let rc = unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            level,
            opt,
            (&idx_u32 as *const libc::c_uint).cast::<libc::c_void>(),
            std::mem::size_of::<libc::c_uint>() as libc::socklen_t,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn apply_common_linux_options(
    sock: &Socket,
    is_ipv6: bool,
    cfg: &SocketConfig,
    session_mark: u32,
) -> io::Result<()> {
    let effective_mark = if cfg.mark != 0 { cfg.mark } else { session_mark };

    #[cfg(target_os = "linux")]
    {
        if effective_mark != 0 {
            sock.set_mark(effective_mark)?;
        }
        if !cfg.bind_to_device.is_empty() && !cfg.bind_to_device.eq_ignore_ascii_case("auto") {
            sock.bind_device(Some(cfg.bind_to_device.as_bytes()))?;
        }
        let tproxy_enabled = TProxyMode::try_from(cfg.tproxy)
            .ok()
            .is_some_and(|m| m != TProxyMode::Off);
        if tproxy_enabled {
            if is_ipv6 {
                let _ = set_raw_int_sockopt(sock, libc::SOL_IP, libc::IP_TRANSPARENT, 1);
                // IPV6_TRANSPARENT = 75
                set_raw_int_sockopt(sock, libc::SOL_IPV6, 75, 1)?;
            } else {
                set_raw_int_sockopt(sock, libc::SOL_IP, libc::IP_TRANSPARENT, 1)?;
            }
        }
    }

    #[cfg(target_os = "macos")]
    {
        let _ = effective_mark;
        if !cfg.bind_to_device.is_empty() {
            bind_darwin_interface(sock, &cfg.bind_to_device, is_ipv6)?;
        }
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (sock, is_ipv6, cfg, effective_mark);
    }

    apply_buffer_sizes(sock, cfg)?;
    Ok(())
}

/// Apply outbound `SocketConfig` options onto a newly created `socket2::Socket` prior to `connect()`.
pub fn apply_outbound_sockopt(
    sock: &Socket,
    is_tcp: bool,
    is_ipv6: bool,
    cfg: Option<&SocketConfig>,
    session_mark: u32,
) -> io::Result<()> {
    if is_tcp {
        let _ = sock.set_nodelay(true);
    }
    let Some(cfg) = cfg else {
        #[cfg(target_os = "linux")]
        if session_mark != 0 {
            sock.set_mark(session_mark)?;
        }
        return Ok(());
    };

    if is_tcp {
        apply_tcp_keepalive(sock, cfg)?;
        #[cfg(target_os = "linux")]
        match TcpFastOpenState::try_from(cfg.tfo).unwrap_or(TcpFastOpenState::AsIs) {
            TcpFastOpenState::Enable => {
                set_raw_int_sockopt(sock, libc::IPPROTO_TCP, LINUX_TCP_FASTOPEN_CONNECT, 1)?;
            }
            TcpFastOpenState::Disable => {
                set_raw_int_sockopt(sock, libc::IPPROTO_TCP, LINUX_TCP_FASTOPEN_CONNECT, 0)?;
            }
            TcpFastOpenState::AsIs => {}
        }
    }

    apply_common_linux_options(sock, is_ipv6, cfg, session_mark)?;
    Ok(())
}

/// Apply inbound listener `SocketConfig` options onto a `socket2::Socket` prior to `bind()`/`listen()`.
pub fn apply_inbound_sockopt(
    sock: &Socket,
    is_tcp: bool,
    is_udp: bool,
    is_ipv6: bool,
    cfg: Option<&SocketConfig>,
) -> io::Result<()> {
    sock.set_reuse_address(true)?;
    #[cfg(unix)]
    {
        let _ = sock.set_reuse_port(true);
    }
    if is_tcp {
        let _ = sock.set_nodelay(true);
    }

    let Some(cfg) = cfg else {
        return Ok(());
    };

    if is_tcp {
        apply_tcp_keepalive(sock, cfg)?;
        #[cfg(target_os = "linux")]
        match TcpFastOpenState::try_from(cfg.tfo).unwrap_or(TcpFastOpenState::AsIs) {
            TcpFastOpenState::Enable => {
                let qlen = if cfg.tfo_queue_length > 0 {
                    cfg.tfo_queue_length as libc::c_int
                } else {
                    DEFAULT_TFO_QUEUE_LEN
                };
                set_raw_int_sockopt(sock, libc::IPPROTO_TCP, LINUX_TCP_FASTOPEN, qlen)?;
            }
            TcpFastOpenState::Disable => {
                set_raw_int_sockopt(sock, libc::IPPROTO_TCP, LINUX_TCP_FASTOPEN, 0)?;
            }
            TcpFastOpenState::AsIs => {}
        }
    }

    #[cfg(target_os = "linux")]
    if is_udp && cfg.receive_original_dest_address {
        // IP_RECVORIGDSTADDR = 20, IPV6_RECVORIGDSTADDR = 74
        let res_v4 = set_raw_int_sockopt(sock, libc::SOL_IP, libc::IP_RECVORIGDSTADDR, 1);
        let res_v6 = if is_ipv6 {
            set_raw_int_sockopt(sock, libc::SOL_IPV6, libc::IPV6_RECVORIGDSTADDR, 1)
        } else {
            Err(io::Error::new(io::ErrorKind::InvalidInput, "not ipv6"))
        };
        if res_v4.is_err() && res_v6.is_err() {
            res_v4?;
        }
    }

    #[cfg(not(target_os = "linux"))]
    let _ = is_udp;

    apply_common_linux_options(sock, is_ipv6, cfg, 0)?;
    Ok(())
}

fn parse_bind_ip(bytes: &[u8]) -> Option<IpAddr> {
    match bytes.len() {
        4 => {
            let arr: [u8; 4] = bytes.try_into().ok()?;
            Some(IpAddr::V4(Ipv4Addr::from(arr)))
        }
        16 => {
            let arr: [u8; 16] = bytes.try_into().ok()?;
            Some(IpAddr::V6(Ipv6Addr::from(arr)))
        }
        _ => None,
    }
}

fn bind_outbound_local_if_configured(
    sock: &Socket,
    target: SocketAddr,
    ctx: &SessionContext,
    cfg: Option<&SocketConfig>,
) -> io::Result<()> {
    let cfg_ip = cfg.and_then(|c| parse_bind_ip(&c.bind_address));
    let cfg_port = cfg.map_or(0u16, |c| u16::try_from(c.bind_port).unwrap_or(0));
    let gw_ip = ctx.outbound.as_ref().and_then(|o| o.gateway);

    let bind_ip = cfg_ip.or(gw_ip);
    if bind_ip.is_none() && cfg_port == 0 {
        return Ok(());
    }

    let ip = bind_ip.unwrap_or_else(|| {
        if target.is_ipv6() {
            IpAddr::V6(Ipv6Addr::UNSPECIFIED)
        } else {
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        }
    });
    if ip.is_ipv4() != target.is_ipv4() {
        return Ok(());
    }
    let _ = sock.set_reuse_address(true);
    #[cfg(unix)]
    let _ = sock.set_reuse_port(true);
    sock.bind(&SockAddr::from(SocketAddr::new(ip, cfg_port)))
}

/// Dial an outbound `tokio::net::TcpStream` honoring all `SocketConfig` and `SessionContext` options.
pub async fn dial_tcp_with_sockopt(
    ctx: &SessionContext,
    dest: &Destination,
    cfg: Option<&SocketConfig>,
    instance: &InstanceHandle,
) -> V2Result<TcpStream> {
    let addrs = resolve_destination_addrs_with_ctx(ctx, dest, instance).await?;
    let mut last_err = None;

    for target in addrs {
        let domain = Domain::for_address(target);
        let (sock, _) = match create_tcp_socket(domain, cfg) {
            Ok(s) => s,
            Err(e) => {
                last_err = Some(V2Error::Io(e));
                continue;
            }
        };
        if let Err(e) =
            apply_outbound_sockopt(&sock, true, target.is_ipv6(), cfg, ctx.sockopt.mark)
        {
            last_err = Some(V2Error::Io(e));
            continue;
        }
        if let Err(e) = bind_outbound_local_if_configured(&sock, target, ctx, cfg) {
            last_err = Some(V2Error::Io(e));
            continue;
        }

        let std_sock = match sock.connect(&SockAddr::from(target)) {
            Ok(()) => std::net::TcpStream::from(sock),
            Err(e)
                if e.raw_os_error() == Some(libc::EINPROGRESS)
                    || e.kind() == io::ErrorKind::WouldBlock =>
            {
                std::net::TcpStream::from(sock)
            }
            Err(e) => {
                last_err = Some(V2Error::Io(e));
                continue;
            }
        };

        let tokio_stream = match TcpStream::from_std(std_sock) {
            Ok(s) => s,
            Err(e) => {
                last_err = Some(V2Error::Io(e));
                continue;
            }
        };

        tokio::select! {
            _ = ctx.cancel.cancelled() => return Err(V2Error::Canceled),
            res = tokio_stream.writable() => {
                if let Err(e) = res {
                    last_err = Some(V2Error::Io(e));
                    continue;
                }
                if let Some(err) = tokio_stream.take_error()? {
                    last_err = Some(V2Error::Io(err));
                    continue;
                }
                return Ok(tokio_stream);
            }
        }
    }

    Err(last_err.unwrap_or_else(|| V2Error::NotFound(format!("unable to dial `{dest}`"))))
}

/// Create and bind an inbound `tokio::net::TcpListener` honoring all `SocketConfig` options.
pub fn listen_tcp_with_sockopt(
    bind_addr: SocketAddr,
    cfg: Option<&SocketConfig>,
) -> V2Result<TcpListener> {
    let domain = Domain::for_address(bind_addr);
    let (sock, _) = create_tcp_socket(domain, cfg)?;
    apply_inbound_sockopt(&sock, true, false, bind_addr.is_ipv6(), cfg)?;
    if bind_addr.is_ipv6() {
        let _ = sock.set_only_v6(false);
    }
    sock.bind(&SockAddr::from(bind_addr))?;
    sock.listen(1024)?;
    let std_listener: std::net::TcpListener = sock.into();
    Ok(TcpListener::from_std(std_listener)?)
}

/// Create and bind a `tokio::net::UdpSocket` honoring outbound or inbound `SocketConfig` options.
pub fn bind_udp_with_sockopt(
    bind_addr: SocketAddr,
    is_inbound: bool,
    cfg: Option<&SocketConfig>,
    session_mark: u32,
) -> V2Result<UdpSocket> {
    let domain = Domain::for_address(bind_addr);
    let sock = create_udp_socket(domain)?;
    if is_inbound {
        apply_inbound_sockopt(&sock, false, true, bind_addr.is_ipv6(), cfg)?;
    } else {
        if bind_addr.port() != 0 {
            let _ = sock.set_reuse_address(true);
            #[cfg(unix)]
            let _ = sock.set_reuse_port(true);
        }
        apply_outbound_sockopt(&sock, false, bind_addr.is_ipv6(), cfg, session_mark)?;
    }
    if bind_addr.is_ipv6() {
        let _ = sock.set_only_v6(false);
    }
    sock.bind(&SockAddr::from(bind_addr))?;
    let std_udp: std::net::UdpSocket = sock.into();
    Ok(UdpSocket::from_std(std_udp)?)
}

/// Recover original destination on Linux for `iptables REDIRECT` (`SO_ORIGINAL_DST`) or `TPROXY` (`local_addr()`).
pub fn recover_tcp_original_dst(
    stream: &TcpStream,
    cfg: Option<&SocketConfig>,
) -> Option<Destination> {
    let mode = TProxyMode::try_from(cfg?.tproxy).ok()?;
    match mode {
        TProxyMode::Off => None,
        TProxyMode::TProxy => stream
            .local_addr()
            .ok()
            .map(|sa| Destination::from_socket_addr(Network::Tcp, sa)),
        TProxyMode::Redirect => get_linux_so_original_dst(stream)
            .map(|sa| Destination::from_socket_addr(Network::Tcp, sa)),
    }
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn get_linux_so_original_dst<Fd: std::os::fd::AsRawFd>(fd: &Fd) -> Option<SocketAddr> {
    const SO_ORIGINAL_DST: libc::c_int = 80;
    let raw_fd = fd.as_raw_fd();

    // Try IPv4 `SOL_IP` + `SO_ORIGINAL_DST`
    let mut addr4: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    let mut len4 = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
    let rc4 = unsafe {
        libc::getsockopt(
            raw_fd,
            libc::SOL_IP,
            SO_ORIGINAL_DST,
            (&mut addr4 as *mut libc::sockaddr_in).cast::<libc::c_void>(),
            &mut len4,
        )
    };
    if rc4 == 0 && addr4.sin_family == libc::AF_INET as libc::sa_family_t {
        let ip = Ipv4Addr::from(u32::from_be(addr4.sin_addr.s_addr));
        let port = u16::from_be(addr4.sin_port);
        return Some(SocketAddr::new(IpAddr::V4(ip), port));
    }

    // Try IPv6 `SOL_IPV6` + `IP6T_SO_ORIGINAL_DST` (80)
    let mut addr6: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
    let mut len6 = std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t;
    let rc6 = unsafe {
        libc::getsockopt(
            raw_fd,
            libc::SOL_IPV6,
            SO_ORIGINAL_DST,
            (&mut addr6 as *mut libc::sockaddr_in6).cast::<libc::c_void>(),
            &mut len6,
        )
    };
    if rc6 == 0 && addr6.sin6_family == libc::AF_INET6 as libc::sa_family_t {
        let ip = Ipv6Addr::from(addr6.sin6_addr.s6_addr);
        let port = u16::from_be(addr6.sin6_port);
        return Some(SocketAddr::new(IpAddr::V6(ip), port));
    }

    None
}

#[cfg(not(target_os = "linux"))]
fn get_linux_so_original_dst<T>(_fd: &T) -> Option<SocketAddr> {
    None
}

/// Properly aligned ancillary control message buffer for `libc::recvmsg` / `CMSG_FIRSTHDR`.
#[cfg(target_os = "linux")]
#[repr(C, align(8))]
struct AlignedCmsgBuf([u8; 128]);

/// Receive a UDP datagram along with its `IP_ORIGDSTADDR` / `IPV6_ORIGDSTADDR` ancillary address when available.
#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
pub fn try_recv_udp_with_orig_dst(
    sock: &UdpSocket,
    buf: &mut [u8],
) -> io::Result<(usize, SocketAddr, Option<Destination>)> {
    use std::os::fd::AsRawFd;

    sock.try_io(tokio::io::Interest::READABLE, || {
        let mut src_storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let mut iov = libc::iovec {
            iov_base: buf.as_mut_ptr().cast::<libc::c_void>(),
            iov_len: buf.len(),
        };
        let mut cmsg_buf = AlignedCmsgBuf([0u8; 128]);
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_name = (&mut src_storage as *mut libc::sockaddr_storage).cast::<libc::c_void>();
        msg.msg_namelen = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1 as _;
        msg.msg_control = cmsg_buf.0.as_mut_ptr().cast::<libc::c_void>();
        msg.msg_controllen = cmsg_buf.0.len() as _;

        let n = unsafe { libc::recvmsg(sock.as_raw_fd(), &mut msg, 0) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }

        let src_addr = sockaddr_storage_to_socket_addr(&src_storage, msg.msg_namelen)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid UDP source sockaddr"))?;

        let cmsg_start = cmsg_buf.0.as_ptr() as usize;
        let cmsg_valid_len = (msg.msg_controllen as usize).min(cmsg_buf.0.len());
        let cmsg_end = cmsg_start + cmsg_valid_len;
        let req_v4_len =
            unsafe { libc::CMSG_LEN(std::mem::size_of::<libc::sockaddr_in>() as _) } as usize;
        let req_v6_len =
            unsafe { libc::CMSG_LEN(std::mem::size_of::<libc::sockaddr_in6>() as _) } as usize;

        let mut orig_dst = None;
        let mut cmsg_ptr = unsafe { libc::CMSG_FIRSTHDR(&msg) };
        while !cmsg_ptr.is_null() {
            let ptr_addr = cmsg_ptr as usize;
            if ptr_addr < cmsg_start
                || ptr_addr.saturating_add(std::mem::size_of::<libc::cmsghdr>()) > cmsg_end
            {
                break;
            }
            let cmsg = unsafe { &*cmsg_ptr };
            let cmsg_len = cmsg.cmsg_len as usize;
            let data_ptr = unsafe { libc::CMSG_DATA(cmsg_ptr) };
            let data_addr = data_ptr as usize;

            if cmsg.cmsg_level == libc::SOL_IP && cmsg.cmsg_type == libc::IP_ORIGDSTADDR {
                if cmsg_len >= req_v4_len
                    && data_addr >= cmsg_start
                    && data_addr.saturating_add(std::mem::size_of::<libc::sockaddr_in>())
                        <= cmsg_end
                {
                    let sin: libc::sockaddr_in =
                        unsafe { std::ptr::read_unaligned(data_ptr.cast::<libc::sockaddr_in>()) };
                    let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                    let port = u16::from_be(sin.sin_port);
                    orig_dst = Some(Destination::from_socket_addr(
                        Network::Udp,
                        SocketAddr::new(IpAddr::V4(ip), port),
                    ));
                    break;
                }
            } else if cmsg.cmsg_level == libc::SOL_IPV6
                && cmsg.cmsg_type == libc::IPV6_ORIGDSTADDR
            {
                if cmsg_len >= req_v6_len
                    && data_addr >= cmsg_start
                    && data_addr.saturating_add(std::mem::size_of::<libc::sockaddr_in6>())
                        <= cmsg_end
                {
                    let sin6: libc::sockaddr_in6 = unsafe {
                        std::ptr::read_unaligned(data_ptr.cast::<libc::sockaddr_in6>())
                    };
                    let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
                    let port = u16::from_be(sin6.sin6_port);
                    orig_dst = Some(Destination::from_socket_addr(
                        Network::Udp,
                        SocketAddr::new(IpAddr::V6(ip), port),
                    ));
                    break;
                }
            }
            cmsg_ptr = unsafe { libc::CMSG_NXTHDR(&msg, cmsg_ptr) };
        }

        Ok((n as usize, src_addr, orig_dst))
    })
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn sockaddr_storage_to_socket_addr(
    storage: &libc::sockaddr_storage,
    len: libc::socklen_t,
) -> Option<SocketAddr> {
    if storage.ss_family == libc::AF_INET as libc::sa_family_t
        && (len as usize) >= std::mem::size_of::<libc::sockaddr_in>()
    {
        let sin = unsafe { &*(storage as *const _ as *const libc::sockaddr_in) };
        let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
        let port = u16::from_be(sin.sin_port);
        Some(SocketAddr::new(IpAddr::V4(ip), port))
    } else if storage.ss_family == libc::AF_INET6 as libc::sa_family_t
        && (len as usize) >= std::mem::size_of::<libc::sockaddr_in6>()
    {
        let sin6 = unsafe { &*(storage as *const _ as *const libc::sockaddr_in6) };
        let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
        let port = u16::from_be(sin6.sin6_port);
        Some(SocketAddr::new(IpAddr::V6(ip), port))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mptcp_creation_or_graceful_fallback() {
        let cfg = SocketConfig {
            mptcp: MptcpState::Enable as i32,
            ..Default::default()
        };
        let (sock, _used_mptcp) =
            create_tcp_socket(Domain::IPV4, Some(&cfg)).expect("create_tcp_socket must succeed");
        assert!(sock.nodelay().unwrap_or(false));
    }

    #[test]
    fn test_unprivileged_force_buf_size_graceful_fallback() {
        let cfg = SocketConfig {
            tx_buf_size: 64 * 1024,
            rx_buf_size: 64 * 1024,
            force_buf_size: true,
            tcp_keep_alive_idle: 30,
            tcp_keep_alive_interval: 10,
            tfo: TcpFastOpenState::Enable as i32,
            ..Default::default()
        };
        let (sock, _) = create_tcp_socket(Domain::IPV4, Some(&cfg)).unwrap();
        // Should succeed even without root / CAP_NET_ADMIN by falling back to SO_SNDBUF / SO_RCVBUF.
        apply_outbound_sockopt(&sock, true, false, Some(&cfg), 0)
            .expect("apply_outbound_sockopt with force_buf_size fallback must succeed");
        assert!(sock.send_buffer_size().unwrap() >= 32 * 1024);
        assert!(sock.recv_buffer_size().unwrap() >= 32 * 1024);
    }

    #[tokio::test]
    async fn test_listen_and_dial_tcp_with_sockopt() {
        let cfg = SocketConfig {
            tfo: TcpFastOpenState::Enable as i32,
            tfo_queue_length: 128,
            tcp_keep_alive_idle: 15,
            tcp_keep_alive_interval: 5,
            ..Default::default()
        };
        let listener =
            listen_tcp_with_sockopt("127.0.0.1:0".parse().unwrap(), Some(&cfg)).unwrap();
        let addr = listener.local_addr().unwrap();

        let reg = std::sync::Arc::new(v2ray_core::ComponentRegistry::new());
        let inst = v2ray_core::Instance::new(Default::default(), reg)
            .await
            .unwrap();
        let ctx = SessionContext::new();
        let dest = Destination::from_socket_addr(Network::Tcp, addr);
        let handle = inst.handle();

        let (client_res, accept_res) = tokio::join!(
            dial_tcp_with_sockopt(&ctx, &dest, Some(&cfg), &handle),
            listener.accept()
        );
        let client = client_res.unwrap();
        let (server, _) = accept_res.unwrap();
        assert_eq!(client.peer_addr().unwrap(), addr);
        assert_eq!(server.local_addr().unwrap(), addr);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_aligned_cmsg_buf_alignment() {
        assert!(std::mem::align_of::<AlignedCmsgBuf>() >= std::mem::align_of::<libc::cmsghdr>());
        assert!(std::mem::align_of::<AlignedCmsgBuf>() >= 8);
    }

    #[tokio::test]
    async fn test_skip_dns_resolve_bypasses_dns_client_feature() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        struct SentinelDns(Arc<AtomicUsize>);

        #[async_trait::async_trait]
        impl v2ray_core::Feature for SentinelDns {
            fn name(&self) -> &'static str {
                "sentinel-dns"
            }
        }

        #[async_trait::async_trait]
        impl DnsClient for SentinelDns {
            async fn lookup_ip(&self, _domain: &str, _option: IpOption) -> V2Result<Vec<IpAddr>> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Ok(vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99))])
            }
        }

        let calls = Arc::new(AtomicUsize::new(0));
        let reg = Arc::new(v2ray_core::ComponentRegistry::new());
        let inst = v2ray_core::Instance::new(Default::default(), reg)
            .await
            .unwrap();
        let sentinel = Arc::new(SentinelDns(Arc::clone(&calls)));
        let dns_feat: Arc<dyn DnsClient> = sentinel.clone();
        let life_feat: Arc<dyn v2ray_core::Feature> = sentinel;
        inst.handle()
            .add_feature::<dyn DnsClient>(dns_feat, life_feat)
            .unwrap();

        let dest = Destination::tcp(Address::Domain(Arc::from("localhost")), 443);

        // 1. Default ctx (`skip_dns_resolve == false`) uses registered `DnsClient`
        let ctx_normal = SessionContext::new();
        let addrs_dns = resolve_destination_addrs_with_ctx(&ctx_normal, &dest, &inst.handle())
            .await
            .unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(addrs_dns, vec!["198.51.100.99:443".parse().unwrap()]);

        // 2. `skip_dns_resolve == true` bypasses `DnsClient` and uses OS `lookup_host`
        let mut ctx_skip = SessionContext::new();
        ctx_skip.content.skip_dns_resolve = true;
        let addrs_os = resolve_destination_addrs_with_ctx(&ctx_skip, &dest, &inst.handle())
            .await
            .unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1); // NOT incremented!
        assert!(addrs_os.iter().any(|sa| sa.ip().is_loopback() && sa.port() == 443));
    }

    #[test]
    fn darwin_default_iface_parser_skips_utun() {
        let sample = "   route to: default\n destination: default\n  interface: en0\n";
        assert_eq!(parse_darwin_default_interface(sample).as_deref(), Some("en0"));
        let utun_only = "  interface: utun3\n";
        assert_eq!(parse_darwin_default_interface(utun_only), None);
        assert!(is_utun_name("utun123"));
        assert!(!is_utun_name("en0"));
    }
}
