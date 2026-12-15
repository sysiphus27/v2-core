//! Portable TUN / Darwin `utun` planning helpers (no OS syscalls, unit-testable on Linux).
//!
//! Covers:
//! - Darwin `utun<N>` name parsing & 4-byte AF family header framing (`AF_INET = 2`, `AF_INET6 = 30`)
//! - V2Ray protobuf `CIDR` conversion & split-default CIDR subtraction (`0.0.0.0/8` / `::/8` always
//!   stripped on Darwin so `IP_BOUND_IF` direct sockets never hit `ENETUNREACH`)
//! - Darwin system DNS magnet (`198.18.0.2`) `networksetup` parsing & RAII restore guard

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, Ordering};
use v2ray_proto::v2ray::core::app::router::routercommon::Cidr;

/// Length in bytes of the Darwin `utun` 4-byte protocol family header.
pub const DARWIN_FAMILY_LEN: usize = 4;
/// Darwin `AF_INET` (2).
pub const DARWIN_AF_INET: u8 = 2;
/// Darwin `AF_INET6` (30 — distinct from Linux's 10).
pub const DARWIN_AF_INET6: u8 = 30;

/// Non-public RFC 2544 benchmark IP used as macOS DNS magnet (avoids browser DoH auto-upgrade on 1.1.1.1).
pub const MAGNET_DNS: &str = "198.18.0.2";
/// Typed IPv4 form of [`MAGNET_DNS`].
pub const MAGNET_DNS_IPV4: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 2);

/// Parse `utun<N>` into its unit number `N` (strictly `utun` followed by ASCII digits).
pub fn parse_utun_unit(name: &str) -> Result<u32, String> {
    let rest = name
        .strip_prefix("utun")
        .ok_or_else(|| format!("Darwin TUN name must be `utun<N>`, got `{name}`"))?;
    if rest.is_empty() || !rest.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("Darwin TUN name must be `utun<N>`, got `{name}`"));
    }
    rest.parse::<u32>()
        .map_err(|_| format!("invalid Darwin utun unit in `{name}`"))
}

/// True if interface name is a Darwin `utun*` virtual interface.
pub fn is_utun_name(name: &str) -> bool {
    name.trim().to_ascii_lowercase().starts_with("utun")
}

/// Strip the 4-byte Darwin `utun` protocol-family prefix from a raw read frame.
pub fn strip_darwin_family(frame: &[u8]) -> Option<&[u8]> {
    if frame.len() <= DARWIN_FAMILY_LEN {
        return None;
    }
    Some(&frame[DARWIN_FAMILY_LEN..])
}

/// Prepend the 4-byte Darwin `utun` protocol-family header (`[0,0,0,2]` or `[0,0,0,30]`) to a raw IP packet.
pub fn prepend_darwin_family(ip_pkt: &[u8]) -> Vec<u8> {
    let fam = match ip_pkt.first().map(|b| b >> 4) {
        Some(6) => DARWIN_AF_INET6,
        _ => DARWIN_AF_INET,
    };
    let mut out = Vec::with_capacity(DARWIN_FAMILY_LEN + ip_pkt.len());
    out.extend_from_slice(&[0, 0, 0, fam]);
    out.extend_from_slice(ip_pkt);
    out
}

/// Decode a V2Ray protobuf `CIDR` into an IPv4 `(addr, prefix)` pair if it is a valid IPv4 CIDR.
pub fn cidr_to_v4(cidr: &Cidr) -> Option<(Ipv4Addr, u8)> {
    if cidr.ip.len() == 4 && cidr.prefix <= 32 {
        let octets: [u8; 4] = cidr.ip.as_slice().try_into().ok()?;
        Some((Ipv4Addr::from(octets), cidr.prefix as u8))
    } else {
        None
    }
}

/// Decode a V2Ray protobuf `CIDR` into an IPv6 `(addr, prefix)` pair if it is a valid IPv6 CIDR.
pub fn cidr_to_v6(cidr: &Cidr) -> Option<(Ipv6Addr, u8)> {
    if cidr.ip.len() == 16 && cidr.prefix <= 128 {
        let octets: [u8; 16] = cidr.ip.as_slice().try_into().ok()?;
        Some((Ipv6Addr::from(octets), cidr.prefix as u8))
    } else {
        None
    }
}

/// Split IPv4 default route excluding `0.0.0.0/8` (`1.0.0.0/8` .. `128.0.0.0/1`).
pub fn darwin_default_ipv4() -> Vec<(Ipv4Addr, u8)> {
    vec![
        (Ipv4Addr::new(1, 0, 0, 0), 8),
        (Ipv4Addr::new(2, 0, 0, 0), 7),
        (Ipv4Addr::new(4, 0, 0, 0), 6),
        (Ipv4Addr::new(8, 0, 0, 0), 5),
        (Ipv4Addr::new(16, 0, 0, 0), 4),
        (Ipv4Addr::new(32, 0, 0, 0), 3),
        (Ipv4Addr::new(64, 0, 0, 0), 2),
        (Ipv4Addr::new(128, 0, 0, 0), 1),
    ]
}

/// Split IPv6 default route excluding `::/8`.
pub fn darwin_default_ipv6() -> Vec<(Ipv6Addr, u8)> {
    let mk = |b0: u8, bits: u8| {
        let mut o = [0u8; 16];
        o[0] = b0;
        (Ipv6Addr::from(o), bits)
    };
    vec![
        mk(1, 8),
        mk(2, 7),
        mk(4, 6),
        mk(8, 5),
        mk(16, 4),
        mk(32, 3),
        mk(64, 2),
        mk(128, 1),
    ]
}

pub fn v4_mask(bits: u8) -> Ipv4Addr {
    Ipv4Addr::from(mask32(bits))
}

pub fn v6_mask(bits: u8) -> Ipv6Addr {
    Ipv6Addr::from(mask128(bits))
}

/// Darwin IPv6 P2P destination for `SIOCAIFADDR_IN6`: `/128` -> `addr + 1`, otherwise zeroed.
pub fn darwin_v6_p2p_dst(addr: Ipv6Addr, bits: u8) -> Option<Ipv6Addr> {
    if bits == 128 {
        Some(Ipv6Addr::from(u128::from(addr).wrapping_add(1)))
    } else {
        None
    }
}

fn mask32(bits: u8) -> u32 {
    if bits == 0 {
        0
    } else {
        !0u32 << (32 - bits)
    }
}

fn net32(addr: Ipv4Addr, bits: u8) -> u32 {
    u32::from(addr) & mask32(bits)
}

fn subtract32(base: (u32, u8), excl: (u32, u8)) -> Vec<(u32, u8)> {
    let (bn, bb) = base;
    let (en, eb) = excl;
    let maxb = bb.min(eb);
    if (bn ^ en) & mask32(maxb) != 0 {
        return vec![base];
    }
    if eb <= bb {
        return vec![];
    }
    let mut out = Vec::new();
    let mut cur_bits = bb;
    let mut cur_net = bn;
    while cur_bits < eb {
        let next_bits = cur_bits + 1;
        let half = 1u32 << (32 - next_bits);
        let left = cur_net;
        let right = cur_net + half;
        if (en & mask32(next_bits)) == right {
            out.push((left, next_bits));
            cur_net = right;
        } else {
            out.push((right, next_bits));
            cur_net = left;
        }
        cur_bits = next_bits;
    }
    out
}

pub fn subtract_ipv4(bases: &[(Ipv4Addr, u8)], excludes: &[(Ipv4Addr, u8)]) -> Vec<(Ipv4Addr, u8)> {
    let mut cur: Vec<(u32, u8)> = bases.iter().map(|(a, b)| (net32(*a, *b), *b)).collect();
    for (ea, eb) in excludes {
        let e = (net32(*ea, *eb), *eb);
        let mut next = Vec::new();
        for b in cur {
            next.extend(subtract32(b, e));
        }
        cur = next;
    }
    cur.into_iter().map(|(n, b)| (Ipv4Addr::from(n), b)).collect()
}

fn mask128(bits: u8) -> u128 {
    if bits == 0 {
        0
    } else {
        !0u128 << (128 - bits)
    }
}

fn net128(addr: Ipv6Addr, bits: u8) -> u128 {
    u128::from(addr) & mask128(bits)
}

fn subtract128(base: (u128, u8), excl: (u128, u8)) -> Vec<(u128, u8)> {
    let (bn, bb) = base;
    let (en, eb) = excl;
    let maxb = bb.min(eb);
    if (bn ^ en) & mask128(maxb) != 0 {
        return vec![base];
    }
    if eb <= bb {
        return vec![];
    }
    let mut out = Vec::new();
    let mut cur_bits = bb;
    let mut cur_net = bn;
    while cur_bits < eb {
        let next_bits = cur_bits + 1;
        let half = 1u128 << (128 - next_bits);
        let left = cur_net;
        let right = cur_net + half;
        if (en & mask128(next_bits)) == right {
            out.push((left, next_bits));
            cur_net = right;
        } else {
            out.push((right, next_bits));
            cur_net = left;
        }
        cur_bits = next_bits;
    }
    out
}

pub fn subtract_ipv6(bases: &[(Ipv6Addr, u8)], excludes: &[(Ipv6Addr, u8)]) -> Vec<(Ipv6Addr, u8)> {
    let mut cur: Vec<(u128, u8)> = bases.iter().map(|(a, b)| (net128(*a, *b), *b)).collect();
    for (ea, eb) in excludes {
        let e = (net128(*ea, *eb), *eb);
        let mut next = Vec::new();
        for b in cur {
            next.extend(subtract128(b, e));
        }
        cur = next;
    }
    cur.into_iter().map(|(n, b)| (Ipv6Addr::from(n), b)).collect()
}

/// Expand user IPv4 routes for Darwin `utun`: any `0.0.0.0/0` expands to [`darwin_default_ipv4`],
/// and `0.0.0.0/8` is ALWAYS stripped so XNU `IP_BOUND_IF` direct sockets never hit `ENETUNREACH`.
pub fn darwin_expand_v4_routes(routes: &[(Ipv4Addr, u8)]) -> Vec<(Ipv4Addr, u8)> {
    let mut bases = Vec::new();
    for &(addr, bits) in routes {
        if bits == 0 {
            bases.extend(darwin_default_ipv4());
        } else {
            bases.push((addr, bits));
        }
    }
    subtract_ipv4(&bases, &[(Ipv4Addr::UNSPECIFIED, 8)])
}

/// Expand user IPv6 routes for Darwin `utun`: any `::/0` expands to [`darwin_default_ipv6`],
/// and `::/8` is ALWAYS stripped.
pub fn darwin_expand_v6_routes(routes: &[(Ipv6Addr, u8)]) -> Vec<(Ipv6Addr, u8)> {
    let mut bases = Vec::new();
    for &(addr, bits) in routes {
        if bits == 0 {
            bases.extend(darwin_default_ipv6());
        } else {
            bases.push((addr, bits));
        }
    }
    subtract_ipv6(&bases, &[(Ipv6Addr::UNSPECIFIED, 8)])
}

/// Parse `networksetup -listallhardwareports` into `(device, hardware_port)` pairs (skipping `utun*`).
pub fn parse_hardware_ports(stdout: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut port: Option<String> = None;
    for line in stdout.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("Hardware Port:") {
            port = Some(rest.trim().to_string());
            continue;
        }
        if let Some(rest) = line.strip_prefix("Device:") {
            let dev = rest.trim().to_string();
            if let Some(p) = port.take() {
                if p.is_empty() || dev.is_empty() || is_utun_name(&dev) {
                    continue;
                }
                out.push((dev, p));
            }
        }
    }
    out
}

/// Lookup macOS `networksetup` service name for a physical device (rejects `utun*`).
pub fn service_for_device(ports: &[(String, String)], device: &str) -> Result<String, String> {
    if is_utun_name(device) {
        return Err(format!("refusing networksetup on utun `{device}`"));
    }
    ports
        .iter()
        .find(|(dev, _)| dev == device)
        .map(|(_, port)| port.clone())
        .ok_or_else(|| format!("no Hardware Port for Device `{device}`"))
}

/// Parse `networksetup -getdnsservers <service>` stdout into restore arguments.
/// DHCP or crash-leftover `198.18.0.2` self-heals to `["empty"]`.
pub fn parse_saved_dnsservers(stdout: &str) -> Vec<String> {
    let mut servers = Vec::new();
    for line in stdout.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        if t.to_ascii_lowercase().contains("aren't any dns servers") {
            return vec!["empty".into()];
        }
        if t.parse::<IpAddr>().is_ok() && t != MAGNET_DNS {
            servers.push(t.to_string());
        }
    }
    if servers.is_empty() {
        vec!["empty".into()]
    } else {
        servers
    }
}

pub fn set_dnsservers_argv(service: &str) -> Vec<String> {
    vec![
        "networksetup".into(),
        "-setdnsservers".into(),
        service.into(),
        MAGNET_DNS.into(),
    ]
}

pub fn restore_dnsservers_with_argv(service: &str, saved: &[String]) -> Vec<String> {
    let mut argv = vec![
        "networksetup".into(),
        "-setdnsservers".into(),
        service.into(),
    ];
    if saved.is_empty() {
        argv.push("empty".into());
    } else {
        argv.extend(saved.iter().cloned());
    }
    argv
}

/// RAII guard restoring macOS physical NIC DNS settings when `TunService` closes or drops.
pub struct DarwinDnsRestore {
    service: String,
    saved: Vec<String>,
    done: AtomicBool,
}

impl DarwinDnsRestore {
    pub fn with_saved(service: String, saved: Vec<String>) -> Self {
        let saved = if saved.is_empty() {
            vec!["empty".into()]
        } else {
            saved
        };
        Self {
            service,
            saved,
            done: AtomicBool::new(false),
        }
    }

    pub fn restore(&self) {
        if self.done.swap(true, Ordering::SeqCst) {
            return;
        }
        #[cfg(target_os = "macos")]
        {
            let argv = restore_dnsservers_with_argv(&self.service, &self.saved);
            match std::process::Command::new(&argv[0]).args(&argv[1..]).output() {
                Ok(out) if out.status.success() => {
                    tracing::info!(service = %self.service, "restored Darwin DNS servers");
                }
                Ok(out) => {
                    tracing::error!(
                        service = %self.service,
                        stderr = %String::from_utf8_lossy(&out.stderr),
                        "failed to restore Darwin DNS servers"
                    );
                }
                Err(e) => {
                    tracing::error!(service = %self.service, error = %e, "failed to invoke networksetup");
                }
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = (&self.service, &self.saved);
        }
    }
}

impl Drop for DarwinDnsRestore {
    fn drop(&mut self) {
        self.restore();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utun_unit_parsing_and_family_header() {
        assert_eq!(parse_utun_unit("utun0").unwrap(), 0);
        assert_eq!(parse_utun_unit("utun123").unwrap(), 123);
        assert!(parse_utun_unit("utun").is_err());
        assert!(parse_utun_unit("v2tun0").is_err());
        assert!(parse_utun_unit("utun1a").is_err());

        let v4_pkt = [0x45u8, 0, 0, 20];
        let framed4 = prepend_darwin_family(&v4_pkt);
        assert_eq!(&framed4[..4], &[0, 0, 0, DARWIN_AF_INET]);
        assert_eq!(strip_darwin_family(&framed4), Some(v4_pkt.as_slice()));

        let v6_pkt = [0x60u8, 0, 0, 0];
        let framed6 = prepend_darwin_family(&v6_pkt);
        assert_eq!(&framed6[..4], &[0, 0, 0, DARWIN_AF_INET6]);
        assert_eq!(strip_darwin_family(&framed6), Some(v6_pkt.as_slice()));
        assert_eq!(strip_darwin_family(&[0, 0, 0, 2]), None);
    }

    #[test]
    fn darwin_route_expansion_never_installs_zero_slash_eight() {
        let routes = darwin_expand_v4_routes(&[(Ipv4Addr::UNSPECIFIED, 0)]);
        assert!(!routes.is_empty());
        let covers = |host: Ipv4Addr| {
            routes.iter().any(|&(a, bits)| {
                let m = mask32(bits);
                (u32::from(a) & m) == (u32::from(host) & m)
            })
        };
        assert!(!covers(Ipv4Addr::new(0, 0, 0, 1)));
        assert!(covers(Ipv4Addr::new(1, 1, 1, 1)));
        assert!(covers(Ipv4Addr::new(180, 101, 51, 73)));

        assert!(darwin_expand_v4_routes(&[(Ipv4Addr::UNSPECIFIED, 8)]).is_empty());
        let v6 = darwin_expand_v6_routes(&[(Ipv6Addr::UNSPECIFIED, 0)]);
        assert!(!v6.iter().any(|&(a, bits)| (u128::from(a) & mask128(bits)) == 0));
    }

    #[test]
    fn darwin_dns_parsers_preserve_static_and_heal_magnet() {
        let hw = "Hardware Port: Wi-Fi\nDevice: en0\n\nHardware Port: VPN\nDevice: utun2\n";
        let ports = parse_hardware_ports(hw);
        assert_eq!(ports, vec![("en0".to_string(), "Wi-Fi".to_string())]);
        assert_eq!(service_for_device(&ports, "en0").unwrap(), "Wi-Fi");
        assert!(service_for_device(&ports, "utun2").is_err());

        assert_eq!(
            parse_saved_dnsservers("There aren't any DNS Servers set on Wi-Fi.\n"),
            vec!["empty".to_string()]
        );
        assert_eq!(
            parse_saved_dnsservers("198.18.0.2\n"),
            vec!["empty".to_string()]
        );
        assert_eq!(
            parse_saved_dnsservers("223.5.5.5\n119.29.29.29\n"),
            vec!["223.5.5.5".to_string(), "119.29.29.29".to_string()]
        );
        assert_eq!(
            set_dnsservers_argv("Wi-Fi"),
            vec!["networksetup", "-setdnsservers", "Wi-Fi", "198.18.0.2"]
        );
        assert_eq!(
            restore_dnsservers_with_argv("Wi-Fi", &["223.5.5.5".into()]),
            vec!["networksetup", "-setdnsservers", "Wi-Fi", "223.5.5.5"]
        );
    }
}
