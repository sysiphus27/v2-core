//! macOS (`darwin`) native `utun` device creation, IP/MTU/route setup, and optional DNS magnet restore.

use crate::tun::plan::{
    cidr_to_v4, cidr_to_v6, darwin_expand_v4_routes, darwin_expand_v6_routes, darwin_v6_p2p_dst,
    is_utun_name, parse_hardware_ports, parse_saved_dnsservers, parse_utun_unit,
    service_for_device, set_dnsservers_argv, v4_mask, v6_mask, DarwinDnsRestore, MAGNET_DNS,
    MAGNET_DNS_IPV4,
};
use std::io;
use std::mem;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::fd::{FromRawFd, OwnedFd, RawFd};
use std::process::Command;
use v2ray_proto::v2ray::core::app::tun::Config as TunProtoConfig;

const UTUN_CONTROL: &[u8] = b"com.apple.net.utun_control\0";
const SIOCAIFADDR_IN6: libc::c_ulong = 2_155_899_162;
const IN6_IFF_NODAD: u32 = 0x0020;
const IN6_IFF_SECURED: u32 = 0x0400;
const ND6_INFINITE: u32 = 0xFFFF_FFFF;

const RTM_VERSION: u8 = 5;
const RTM_ADD: u8 = 1;
const RTF_UP: i32 = 0x1;
const RTF_GATEWAY: i32 = 0x2;
const RTF_STATIC: i32 = 0x800;
const RTA_DST: i32 = 0x1;
const RTA_GATEWAY: i32 = 0x2;
const RTA_NETMASK: i32 = 0x4;

#[repr(C)]
struct IfAliasReq {
    name: [libc::c_char; libc::IFNAMSIZ],
    addr: libc::sockaddr_in,
    dstaddr: libc::sockaddr_in,
    mask: libc::sockaddr_in,
}

#[repr(C)]
struct AddrLifetime6 {
    expire: f64,
    preferred: f64,
    vltime: u32,
    pltime: u32,
}

#[repr(C)]
struct IfAliasReq6 {
    name: [u8; 16],
    addr: libc::sockaddr_in6,
    dstaddr: libc::sockaddr_in6,
    mask: libc::sockaddr_in6,
    flags: u32,
    lifetime: AddrLifetime6,
}

pub struct DarwinTunGuard {
    dns_restore: Option<DarwinDnsRestore>,
}

impl DarwinTunGuard {
    pub fn teardown(&mut self) {
        if let Some(r) = self.dns_restore.take() {
            r.restore();
        }
    }
}

impl Drop for DarwinTunGuard {
    fn drop(&mut self) {
        self.teardown();
    }
}

fn last_err() -> io::Error {
    io::Error::last_os_error()
}

fn name_bytes(name: &str) -> io::Result<[libc::c_char; libc::IFNAMSIZ]> {
    let mut buf = [0 as libc::c_char; libc::IFNAMSIZ];
    let nb = name.as_bytes();
    if nb.len() >= libc::IFNAMSIZ {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "interface name too long",
        ));
    }
    for (i, b) in nb.iter().enumerate() {
        buf[i] = *b as libc::c_char;
    }
    Ok(buf)
}

#[allow(unsafe_code)]
fn sockaddr_in4(addr: Ipv4Addr) -> libc::sockaddr_in {
    let mut s: libc::sockaddr_in = unsafe { mem::zeroed() };
    s.sin_len = mem::size_of::<libc::sockaddr_in>() as u8;
    s.sin_family = libc::AF_INET as u8;
    s.sin_addr = libc::in_addr {
        s_addr: u32::from(addr).to_be(),
    };
    s
}

#[allow(unsafe_code)]
fn sockaddr_in6(addr: Ipv6Addr) -> libc::sockaddr_in6 {
    let mut s: libc::sockaddr_in6 = unsafe { mem::zeroed() };
    s.sin6_len = mem::size_of::<libc::sockaddr_in6>() as u8;
    s.sin6_family = libc::AF_INET6 as u8;
    s.sin6_addr = libc::in6_addr {
        s6_addr: addr.octets(),
    };
    s
}

#[allow(unsafe_code)]
fn use_socket(
    domain: libc::c_int,
    typ: libc::c_int,
    proto: libc::c_int,
    f: impl FnOnce(RawFd) -> io::Result<()>,
) -> io::Result<()> {
    let fd = unsafe { libc::socket(domain, typ, proto) };
    if fd < 0 {
        return Err(last_err());
    }
    let r = f(fd);
    unsafe { libc::close(fd) };
    r
}

#[allow(unsafe_code)]
fn set_cloexec(fd: RawFd) -> io::Result<()> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags < 0 {
        return Err(last_err());
    }
    if unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) } < 0 {
        return Err(last_err());
    }
    Ok(())
}

#[allow(unsafe_code)]
fn set_mtu(name: &str, mtu: u32) -> io::Result<()> {
    use_socket(libc::AF_INET, libc::SOCK_DGRAM, 0, |s| {
        let mut ifr: libc::ifreq = unsafe { mem::zeroed() };
        ifr.ifr_name = name_bytes(name)?;
        ifr.ifr_ifru.ifru_mtu = mtu as libc::c_int;
        if unsafe { libc::ioctl(s, libc::SIOCSIFMTU, &mut ifr) } < 0 {
            return Err(io::Error::other(format!("SIOCSIFMTU: {}", last_err())));
        }
        Ok(())
    })
}

#[allow(unsafe_code)]
fn add_v4(name: &str, addr: Ipv4Addr, bits: u8) -> io::Result<()> {
    use_socket(libc::AF_INET, libc::SOCK_DGRAM, 0, |s| {
        let mut req = IfAliasReq {
            name: name_bytes(name)?,
            addr: sockaddr_in4(addr),
            dstaddr: sockaddr_in4(addr),
            mask: sockaddr_in4(v4_mask(bits)),
        };
        if unsafe { libc::ioctl(s, libc::SIOCAIFADDR, &mut req) } < 0 {
            return Err(io::Error::other(format!("SIOCAIFADDR: {}", last_err())));
        }
        Ok(())
    })
}

#[allow(unsafe_code)]
fn add_v6(name: &str, addr: Ipv6Addr, bits: u8) -> io::Result<()> {
    use_socket(libc::AF_INET6, libc::SOCK_DGRAM, 0, |s| {
        let mut nb = [0u8; 16];
        let raw = name.as_bytes();
        let copy_len = raw.len().min(15);
        nb[..copy_len].copy_from_slice(&raw[..copy_len]);
        let dst = match darwin_v6_p2p_dst(addr, bits) {
            Some(p) => sockaddr_in6(p),
            None => unsafe { mem::zeroed() },
        };
        let mut req = IfAliasReq6 {
            name: nb,
            addr: sockaddr_in6(addr),
            dstaddr: dst,
            mask: sockaddr_in6(v6_mask(bits)),
            flags: IN6_IFF_NODAD | IN6_IFF_SECURED,
            lifetime: AddrLifetime6 {
                expire: 0.0,
                preferred: 0.0,
                vltime: ND6_INFINITE,
                pltime: ND6_INFINITE,
            },
        };
        if unsafe { libc::ioctl(s, SIOCAIFADDR_IN6, &mut req) } < 0 {
            return Err(io::Error::other(format!("SIOCAIFADDR_IN6: {}", last_err())));
        }
        Ok(())
    })
}

fn roundup(n: usize) -> usize {
    if n == 0 {
        4
    } else {
        (n + 3) & !3
    }
}

#[allow(unsafe_code)]
fn write_rtm4(
    dst: libc::sockaddr_in,
    gw: libc::sockaddr_in,
    mask: libc::sockaddr_in,
) -> io::Result<()> {
    let hdr_len = mem::size_of::<libc::rt_msghdr>();
    let dlen = roundup(dst.sin_len as usize);
    let glen = roundup(gw.sin_len as usize);
    let mlen = roundup(mask.sin_len as usize);
    let total = hdr_len + dlen + glen + mlen;
    let mut buf = vec![0u8; total];
    let hdr = buf.as_mut_ptr() as *mut libc::rt_msghdr;
    unsafe {
        (*hdr).rtm_msglen = total as u16;
        (*hdr).rtm_version = RTM_VERSION;
        (*hdr).rtm_type = RTM_ADD;
        (*hdr).rtm_flags = RTF_UP | RTF_STATIC | RTF_GATEWAY;
        (*hdr).rtm_addrs = RTA_DST | RTA_GATEWAY | RTA_NETMASK;
        (*hdr).rtm_seq = 1;
        let mut off = hdr_len;
        std::ptr::copy_nonoverlapping(
            &dst as *const _ as *const u8,
            buf.as_mut_ptr().add(off),
            dst.sin_len as usize,
        );
        off += dlen;
        std::ptr::copy_nonoverlapping(
            &gw as *const _ as *const u8,
            buf.as_mut_ptr().add(off),
            gw.sin_len as usize,
        );
        off += glen;
        std::ptr::copy_nonoverlapping(
            &mask as *const _ as *const u8,
            buf.as_mut_ptr().add(off),
            mask.sin_len as usize,
        );
    }
    use_socket(libc::AF_ROUTE, libc::SOCK_RAW, 0, |s| {
        let n = unsafe { libc::write(s, buf.as_ptr() as *const _, buf.len()) };
        if n < 0 {
            let err = last_err();
            if err.kind() == io::ErrorKind::AlreadyExists {
                return Ok(());
            }
            return Err(io::Error::new(err.kind(), format!("RTM_ADD: {err}")));
        }
        Ok(())
    })
}

#[allow(unsafe_code)]
fn write_rtm6(
    dst: libc::sockaddr_in6,
    gw: libc::sockaddr_in6,
    mask: libc::sockaddr_in6,
) -> io::Result<()> {
    let hdr_len = mem::size_of::<libc::rt_msghdr>();
    let dlen = roundup(dst.sin6_len as usize);
    let glen = roundup(gw.sin6_len as usize);
    let mlen = roundup(mask.sin6_len as usize);
    let total = hdr_len + dlen + glen + mlen;
    let mut buf = vec![0u8; total];
    let hdr = buf.as_mut_ptr() as *mut libc::rt_msghdr;
    unsafe {
        (*hdr).rtm_msglen = total as u16;
        (*hdr).rtm_version = RTM_VERSION;
        (*hdr).rtm_type = RTM_ADD;
        (*hdr).rtm_flags = RTF_UP | RTF_STATIC | RTF_GATEWAY;
        (*hdr).rtm_addrs = RTA_DST | RTA_GATEWAY | RTA_NETMASK;
        (*hdr).rtm_seq = 1;
        let mut off = hdr_len;
        std::ptr::copy_nonoverlapping(
            &dst as *const _ as *const u8,
            buf.as_mut_ptr().add(off),
            dst.sin6_len as usize,
        );
        off += dlen;
        std::ptr::copy_nonoverlapping(
            &gw as *const _ as *const u8,
            buf.as_mut_ptr().add(off),
            gw.sin6_len as usize,
        );
        off += glen;
        std::ptr::copy_nonoverlapping(
            &mask as *const _ as *const u8,
            buf.as_mut_ptr().add(off),
            mask.sin6_len as usize,
        );
    }
    use_socket(libc::AF_ROUTE, libc::SOCK_RAW, 0, |s| {
        let n = unsafe { libc::write(s, buf.as_ptr() as *const _, buf.len()) };
        if n < 0 {
            let err = last_err();
            if err.kind() == io::ErrorKind::AlreadyExists {
                return Ok(());
            }
            return Err(io::Error::new(err.kind(), format!("RTM_ADD6: {err}")));
        }
        Ok(())
    })
}

fn add_route_v4(dst: Ipv4Addr, bits: u8, gw: Ipv4Addr) -> io::Result<()> {
    let mask = if bits == 0 { 0 } else { !0u32 << (32 - bits) };
    let net = Ipv4Addr::from(u32::from(dst) & mask);
    write_rtm4(sockaddr_in4(net), sockaddr_in4(gw), sockaddr_in4(v4_mask(bits)))
}

fn add_route_v6(dst: Ipv6Addr, bits: u8, gw: Ipv6Addr) -> io::Result<()> {
    let mask = if bits == 0 {
        0u128
    } else {
        !0u128 << (128 - bits)
    };
    let net = Ipv6Addr::from(u128::from(dst) & mask);
    write_rtm6(
        sockaddr_in6(net),
        sockaddr_in6(gw),
        sockaddr_in6(v6_mask(bits)),
    )
}

fn discover_physical_default_iface() -> Option<String> {
    let out = Command::new("route")
        .args(["-n", "get", "default"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    for line in String::from_utf8_lossy(&out.stdout).lines() {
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

fn hijack_system_dns(device: &str) -> io::Result<DarwinDnsRestore> {
    let out = Command::new("networksetup")
        .arg("-listallhardwareports")
        .output()?;
    if !out.status.success() {
        return Err(io::Error::other(format!(
            "networksetup -listallhardwareports failed: {}",
            String::from_utf8_lossy(&out.stderr)
        )));
    }
    let ports = parse_hardware_ports(&String::from_utf8_lossy(&out.stdout));
    let service = service_for_device(&ports, device).map_err(io::Error::other)?;
    let saved = match Command::new("networksetup")
        .args(["-getdnsservers", &service])
        .output()
    {
        Ok(o) if o.status.success() => parse_saved_dnsservers(&String::from_utf8_lossy(&o.stdout)),
        _ => vec!["empty".into()],
    };
    let argv = set_dnsservers_argv(&service);
    let set_out = Command::new(&argv[0]).args(&argv[1..]).output()?;
    if !set_out.status.success() {
        return Err(io::Error::other(format!(
            "{} failed: {}",
            argv.join(" "),
            String::from_utf8_lossy(&set_out.stderr)
        )));
    }
    tracing::info!(
        device,
        service = %service,
        dns = MAGNET_DNS,
        restore = %saved.join(","),
        "darwin system DNS magnet enabled"
    );
    Ok(DarwinDnsRestore::with_saved(service, saved))
}

/// Open and configure macOS `utun<N>` according to `v2ray.core.app.tun.Config`.
/// On any configuration error the kernel socket is closed cleanly so no dangling `utun` remains.
#[allow(unsafe_code)]
pub fn open_and_configure_darwin_utun(cfg: &TunProtoConfig) -> io::Result<(OwnedFd, DarwinTunGuard)> {
    let name = if cfg.name.is_empty() {
        "utun123"
    } else {
        cfg.name.as_str()
    };
    let unit = parse_utun_unit(name)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;

    // Discover physical NIC BEFORE installing utun routes if DNS magnet is requested.
    let want_dns_magnet = std::env::var("V2RAY_TUN_DARWIN_DNS_MAGNET").as_deref() == Ok("1");
    let phys_iface = if want_dns_magnet {
        discover_physical_default_iface()
    } else {
        None
    };

    let raw_fd = unsafe { libc::socket(libc::AF_SYSTEM, libc::SOCK_DGRAM, libc::SYSPROTO_CONTROL) };
    if raw_fd < 0 {
        return Err(last_err());
    }
    // Wrap immediately in `OwnedFd` so any early error closes the socket & destroys `utun<N>`.
    let owned = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    let _ = set_cloexec(raw_fd);

    let mut info: libc::ctl_info = unsafe { mem::zeroed() };
    for (i, b) in UTUN_CONTROL.iter().enumerate() {
        if i >= info.ctl_name.len() {
            break;
        }
        info.ctl_name[i] = *b as libc::c_char;
    }
    if unsafe { libc::ioctl(raw_fd, libc::CTLIOCGINFO, &mut info) } < 0 {
        return Err(io::Error::other(format!("CTLIOCGINFO: {}", last_err())));
    }

    let mut addr: libc::sockaddr_ctl = unsafe { mem::zeroed() };
    addr.sc_len = mem::size_of::<libc::sockaddr_ctl>() as u8;
    addr.sc_family = libc::AF_SYSTEM as u8;
    addr.ss_sysaddr = libc::AF_SYS_CONTROL as u16;
    addr.sc_id = info.ctl_id;
    addr.sc_unit = unit + 1;
    let cr = unsafe {
        libc::connect(
            raw_fd,
            &addr as *const _ as *const libc::sockaddr,
            mem::size_of::<libc::sockaddr_ctl>() as libc::socklen_t,
        )
    };
    if cr < 0 {
        return Err(io::Error::other(format!("connect {name}: {}", last_err())));
    }

    let mtu = if cfg.mtu == 0 { 1500 } else { cfg.mtu };
    set_mtu(name, mtu)?;

    let v4_ips: Vec<(Ipv4Addr, u8)> = cfg.ips.iter().filter_map(cidr_to_v4).collect();
    let v6_ips: Vec<(Ipv6Addr, u8)> = cfg.ips.iter().filter_map(cidr_to_v6).collect();
    let (gw4, gw4_bits) = v4_ips
        .first()
        .copied()
        .unwrap_or((Ipv4Addr::new(100, 100, 100, 101), 30));
    add_v4(name, gw4, gw4_bits)?;
    for &(extra_ip, bits) in v4_ips.iter().skip(1) {
        add_v4(name, extra_ip, bits)?;
    }

    let mut gw6: Option<Ipv6Addr> = None;
    for &(ip6, bits) in &v6_ips {
        add_v6(name, ip6, bits)?;
        if gw6.is_none() {
            gw6 = Some(ip6);
        }
    }

    let raw_v4_routes: Vec<(Ipv4Addr, u8)> = cfg.routes.iter().filter_map(cidr_to_v4).collect();
    let raw_v6_routes: Vec<(Ipv6Addr, u8)> = cfg.routes.iter().filter_map(cidr_to_v6).collect();
    let mut routes_changed = false;

    for (dst, bits) in darwin_expand_v4_routes(&raw_v4_routes) {
        add_route_v4(dst, bits, gw4)?;
        routes_changed = true;
    }
    if let Some(g6) = gw6 {
        for (dst, bits) in darwin_expand_v6_routes(&raw_v6_routes) {
            add_route_v6(dst, bits, g6)?;
            routes_changed = true;
        }
    }

    let mut dns_restore = None;
    if want_dns_magnet {
        add_route_v4(MAGNET_DNS_IPV4, 32, gw4)?;
        routes_changed = true;
        if let Some(dev) = phys_iface.as_deref() {
            match hijack_system_dns(dev) {
                Ok(guard) => dns_restore = Some(guard),
                Err(e) => {
                    tracing::warn!("darwin DNS magnet setup skipped: {e}");
                }
            }
        }
    }

    if routes_changed {
        let _ = Command::new("dscacheutil").arg("-flushcache").status();
    }

    Ok((owned, DarwinTunGuard { dns_restore }))
}
