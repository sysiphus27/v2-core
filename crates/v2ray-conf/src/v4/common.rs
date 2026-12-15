use crate::geodata::GeoDataLoader;
use crate::v5::{parse_port_range_str, PortRangeDto};
use serde::{Deserialize, Deserializer};
use std::net::IpAddr;
use std::path::Path;
use v2ray_common::{V2Error, V2Result};
use v2ray_core::FileSystemCapability;
use v2ray_proto::v2ray::core::{
    app::router::routercommon::{domain::Type as DomainType, Cidr, Domain, GeoIp},
    common::net::{Network as ProtoNetwork, PortList as ProtoPortList, PortRange as ProtoPortRange},
    net::packetaddr::PacketAddrType,
};

/// Matches Go `cfgcommon.StringList`: accepts either `["a", "b"]` or comma-separated `"a,b"`.
#[derive(Debug, Clone, Default)]
pub struct CommaStringList(pub Vec<String>);

impl<'de> Deserialize<'de> for CommaStringList {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Raw {
            Arr(Vec<String>),
            Str(String),
        }
        match Raw::deserialize(deserializer)? {
            Raw::Arr(v) => Ok(Self(v)),
            Raw::Str(s) => {
                if s.trim().is_empty() {
                    Ok(Self(Vec::new()))
                } else {
                    Ok(Self(
                        s.split(',')
                            .map(|item| item.trim().to_owned())
                            .filter(|item| !item.is_empty())
                            .collect(),
                    ))
                }
            }
        }
    }
}

/// Matches Go `cfgcommon.NetworkList`: accepts `["tcp", "udp"]` or `"tcp,udp"`.
#[derive(Debug, Clone)]
pub struct NetworkListDto(pub Vec<String>);

impl<'de> Deserialize<'de> for NetworkListDto {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let c = CommaStringList::deserialize(deserializer)?;
        Ok(Self(c.0))
    }
}

pub fn parse_proto_network(s: &str) -> i32 {
    match s.trim().to_ascii_lowercase().as_str() {
        "tcp" => ProtoNetwork::Tcp as i32,
        "udp" => ProtoNetwork::Udp as i32,
        "unix" => ProtoNetwork::Unix as i32,
        _ => ProtoNetwork::Unknown as i32,
    }
}

pub fn build_network_list(opt: Option<&NetworkListDto>) -> Vec<i32> {
    match opt {
        None => vec![ProtoNetwork::Tcp as i32],
        Some(nl) => nl.0.iter().map(|s| parse_proto_network(s)).collect(),
    }
}

/// Matches Go `cfgcommon.PortList`: accepts `80`, `"80"`, `"80-90"`, `"53,80,100-200"`, `"env:PORT"`, or `[80, "100-200"]`.
#[derive(Debug, Clone, Default)]
pub struct PortListDto(pub Vec<PortRangeDto>);

impl<'de> Deserialize<'de> for PortListDto {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Elem {
            Num(u32),
            Str(String),
        }

        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Raw {
            SingleNum(u32),
            SingleStr(String),
            Many(Vec<Elem>),
        }

        fn parse_one_str(raw: &str, out: &mut Vec<PortRangeDto>) -> Result<(), String> {
            let resolved = if let Some(var) = raw.trim().strip_prefix("env:") {
                std::env::var(var.trim())
                    .map_err(|_| format!("environment variable `{var}` not set for port"))?
            } else {
                raw.to_owned()
            };
            for seg in resolved.split(',') {
                let t = seg.trim();
                if t.is_empty() {
                    continue;
                }
                out.push(parse_port_range_str(t)?);
            }
            Ok(())
        }

        let mut out = Vec::new();
        match Raw::deserialize(deserializer)? {
            Raw::SingleNum(p) => {
                if p > 65535 {
                    return Err(serde::de::Error::custom(format!("port out of range: {p}")));
                }
                out.push(PortRangeDto { from: p, to: p });
            }
            Raw::SingleStr(s) => {
                parse_one_str(&s, &mut out).map_err(serde::de::Error::custom)?;
            }
            Raw::Many(items) => {
                for item in items {
                    match item {
                        Elem::Num(p) => {
                            if p > 65535 {
                                return Err(serde::de::Error::custom(format!(
                                    "port out of range: {p}"
                                )));
                            }
                            out.push(PortRangeDto { from: p, to: p });
                        }
                        Elem::Str(s) => {
                            parse_one_str(&s, &mut out).map_err(serde::de::Error::custom)?;
                        }
                    }
                }
            }
        }
        Ok(Self(out))
    }
}

impl PortListDto {
    pub fn build(&self) -> ProtoPortList {
        ProtoPortList {
            range: self
                .0
                .iter()
                .map(|r| ProtoPortRange {
                    from: r.from,
                    to: r.to,
                })
                .collect(),
        }
    }
}

/// Go `time.ParseDuration` compatible duration yielding nanoseconds (`i64`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct GoDuration(pub i64);

impl<'de> Deserialize<'de> for GoDuration {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Raw {
            Str(String),
            Int(i64),
        }
        match Raw::deserialize(deserializer)? {
            Raw::Int(ns) => Ok(Self(ns)),
            Raw::Str(s) => parse_go_duration_ns(&s)
                .map(Self)
                .map_err(serde::de::Error::custom),
        }
    }
}

pub fn parse_go_duration_ns(input: &str) -> Result<i64, String> {
    let mut s = input.trim();
    if s.is_empty() || s == "0" {
        return Ok(0);
    }
    let mut neg = false;
    if let Some(rest) = s.strip_prefix('-') {
        neg = true;
        s = rest;
    } else if let Some(rest) = s.strip_prefix('+') {
        s = rest;
    }
    if s == "0" {
        return Ok(0);
    }

    let mut total_ns: f64 = 0.0;
    let mut idx = 0usize;
    let bytes = s.as_bytes();

    while idx < bytes.len() {
        let num_start = idx;
        let mut saw_dot = false;
        while idx < bytes.len() && (bytes[idx].is_ascii_digit() || (bytes[idx] == b'.' && !saw_dot))
        {
            if bytes[idx] == b'.' {
                saw_dot = true;
            }
            idx += 1;
        }
        if idx == num_start {
            return Err(format!("invalid Go duration `{input}`"));
        }
        let val: f64 = s[num_start..idx]
            .parse()
            .map_err(|_| format!("invalid duration number in `{input}`"))?;

        let unit_start = idx;
        while idx < bytes.len() && !bytes[idx].is_ascii_digit() && bytes[idx] != b'.' {
            idx += 1;
        }
        let unit = &s[unit_start..idx];
        let mult_ns: f64 = match unit {
            "ns" => 1.0,
            "us" | "µs" | "μs" => 1_000.0,
            "ms" => 1_000_000.0,
            "s" => 1_000_000_000.0,
            "m" => 60.0 * 1_000_000_000.0,
            "h" => 3600.0 * 1_000_000_000.0,
            "" => return Err(format!("missing unit in duration `{input}`")),
            other => return Err(format!("unknown duration unit `{other}` in `{input}`")),
        };
        total_ns += val * mult_ns;
    }

    let signed = if neg { -total_ns } else { total_ns };
    Ok(signed.round() as i64)
}

pub fn parse_packet_encoding(s: &str) -> i32 {
    match s.trim() {
        "Packet" | "packet" => PacketAddrType::Packet as i32,
        "Stream" | "stream" => PacketAddrType::Stream as i32,
        _ => PacketAddrType::None as i32,
    }
}

/// Expand a V4 domain rule (`geosite:`, `ext:`, `ext-domain:`, `regexp:`, `domain:`, `full:`, `keyword:`, `dotless:`, or plain)
/// into `Vec<Domain>` (`infra/conf/rule/rule.go:17-111`).
pub fn parse_domain_rule(
    fs: Option<&dyn FileSystemCapability>,
    geo_loader: &dyn GeoDataLoader,
    domain: &str,
) -> V2Result<Vec<Domain>> {
    if let Some(list) = domain.strip_prefix("geosite:") {
        if list.is_empty() {
            return Err(V2Error::config(format!(
                "empty listname in rule `{domain}`"
            )));
        }
        return geo_loader.load_geosite(fs, list);
    }

    let ext_rest = domain
        .strip_prefix("ext-domain:")
        .or_else(|| domain.strip_prefix("ext:"));
    if let Some(rest) = ext_rest {
        let parts: Vec<&str> = rest.split(':').collect();
        if parts.len() != 2 || parts[0].is_empty() || parts[1].is_empty() {
            return Err(V2Error::config(format!(
                "invalid external domain resource `{domain}`"
            )));
        }
        return geo_loader.load_geosite_with_attr(fs, parts[0], parts[1]);
    }

    let (dtype, val) = if let Some(re) = domain.strip_prefix("regexp:") {
        if re.is_empty() {
            return Err(V2Error::config(format!("empty regexp rule `{domain}`")));
        }
        (DomainType::Regex, re.to_owned())
    } else if let Some(root) = domain.strip_prefix("domain:") {
        if root.is_empty() {
            return Err(V2Error::config(format!("empty domain rule `{domain}`")));
        }
        (DomainType::RootDomain, root.to_owned())
    } else if let Some(full) = domain.strip_prefix("full:") {
        if full.is_empty() {
            return Err(V2Error::config(format!("empty full domain rule `{domain}`")));
        }
        (DomainType::Full, full.to_owned())
    } else if let Some(kw) = domain.strip_prefix("keyword:") {
        if kw.is_empty() {
            return Err(V2Error::config(format!("empty keyword rule `{domain}`")));
        }
        (DomainType::Plain, kw.to_owned())
    } else if let Some(substr) = domain.strip_prefix("dotless:") {
        if substr.is_empty() {
            (DomainType::Regex, "^[^.]*$".to_owned())
        } else if !substr.contains('.') {
            (DomainType::Regex, format!("^[^.]*{substr}[^.]*$"))
        } else {
            return Err(V2Error::config(format!(
                "substr in dotless rule must not contain a dot: `{substr}`"
            )));
        }
    } else {
        (DomainType::Plain, domain.to_owned())
    };

    Ok(vec![Domain {
        r#type: dtype as i32,
        value: val,
        attribute: Vec::new(),
    }])
}

/// Parse an IP or CIDR string (`1.2.3.4`, `192.168.0.0/16`, `2001:db8::/32`) into `Cidr` (`rule.go:333-379`).
pub fn parse_cidr_ip(s: &str) -> V2Result<Cidr> {
    let trimmed = s.trim();
    let (addr_part, mask_opt) = match trimmed.split_once('/') {
        Some((a, m)) => (a.trim(), Some(m.trim())),
        None => (trimmed, None),
    };
    let unbracketed = addr_part
        .strip_prefix('[')
        .and_then(|x| x.strip_suffix(']'))
        .unwrap_or(addr_part);
    let ip: IpAddr = unbracketed
        .parse()
        .map_err(|_| V2Error::config(format!("unsupported IP/CIDR address `{s}`")))?;

    match ip {
        IpAddr::V4(v4) => {
            let prefix = match mask_opt {
                Some(m) if !m.is_empty() => {
                    let bits: u32 = m
                        .parse()
                        .map_err(|_| V2Error::config(format!("invalid IPv4 mask `{m}` in `{s}`")))?;
                    if bits > 32 {
                        return Err(V2Error::config(format!(
                            "IPv4 prefix `{bits}` exceeds 32 in `{s}`"
                        )));
                    }
                    bits
                }
                _ => 32,
            };
            Ok(Cidr {
                ip: v4.octets().to_vec(),
                prefix,
                ip_addr: String::new(),
            })
        }
        IpAddr::V6(v6) => {
            let prefix = match mask_opt {
                Some(m) if !m.is_empty() => {
                    let bits: u32 = m
                        .parse()
                        .map_err(|_| V2Error::config(format!("invalid IPv6 mask `{m}` in `{s}`")))?;
                    if bits > 128 {
                        return Err(V2Error::config(format!(
                            "IPv6 prefix `{bits}` exceeds 128 in `{s}`"
                        )));
                    }
                    bits
                }
                _ => 128,
            };
            Ok(Cidr {
                ip: v6.octets().to_vec(),
                prefix,
                ip_addr: String::new(),
            })
        }
    }
}

/// Expand a list of IP / CIDR / `geoip:` / `geoip:!` / `ext:` / `ext-ip:` entries into `Vec<GeoIp>` (`rule.go:113-202`).
pub fn to_cidr_list(
    fs: Option<&dyn FileSystemCapability>,
    geo_loader: &dyn GeoDataLoader,
    ips: &[String],
) -> V2Result<Vec<GeoIp>> {
    let mut geoip_list = Vec::new();
    let mut custom_cidrs = Vec::new();

    for ip in ips {
        if let Some(rest) = ip.strip_prefix("geoip:") {
            let (country, inverse_match) = match rest.strip_prefix('!') {
                Some(c) => (c, true),
                None => (rest, false),
            };
            if country.is_empty() {
                return Err(V2Error::config("empty country name in `geoip:` rule"));
            }
            let cidrs = geo_loader.load_geoip(fs, country)?;
            geoip_list.push(GeoIp {
                country_code: country.to_ascii_uppercase(),
                cidr: cidrs,
                inverse_match,
                ..Default::default()
            });
            continue;
        }

        let ext_rest = ip
            .strip_prefix("ext-ip:")
            .or_else(|| ip.strip_prefix("ext:"));
        if let Some(rest) = ext_rest {
            let kv: Vec<&str> = rest.split(':').collect();
            if kv.len() != 2 || kv[0].is_empty() || kv[1].is_empty() {
                return Err(V2Error::config(format!(
                    "invalid external geoip resource `{ip}`"
                )));
            }
            let filename = kv[0];
            let (country, inverse_match) = match kv[1].strip_prefix('!') {
                Some(c) => (c, true),
                None => (kv[1], false),
            };
            if country.is_empty() {
                return Err(V2Error::config("empty country in external geoip rule"));
            }
            let cidrs = geo_loader.load_ip(fs, filename, country)?;
            geoip_list.push(GeoIp {
                country_code: format!("{filename}_{country}").to_ascii_uppercase(),
                cidr: cidrs,
                inverse_match,
                ..Default::default()
            });
            continue;
        }

        custom_cidrs.push(parse_cidr_ip(ip)?);
    }

    if !custom_cidrs.is_empty() {
        geoip_list.push(GeoIp {
            cidr: custom_cidrs,
            ..Default::default()
        });
    }

    Ok(geoip_list)
}

/// Normalize VLESS / Trojan fallback destination & type (`vless.go:67-117`, `trojan.go:120-170`).
pub fn normalize_fallback_entry(
    path: &str,
    mut fb_type: String,
    dest_raw: &serde_json::Value,
    xver: u64,
) -> V2Result<(String, String)> {
    if !path.is_empty() && !path.starts_with('/') {
        return Err(V2Error::config(
            "fallback `path` must be empty or start with `/`",
        ));
    }
    let mut dest = match dest_raw {
        serde_json::Value::Number(n) => {
            let port = n
                .as_u64()
                .and_then(|v| u16::try_from(v).ok())
                .ok_or_else(|| V2Error::config(format!("invalid fallback numeric dest `{n}`")))?;
            port.to_string()
        }
        serde_json::Value::String(s) => s.clone(),
        _ => String::new(),
    };

    if fb_type.is_empty() && !dest.is_empty() {
        if dest == "serve-ws-none" {
            fb_type = "serve".to_owned();
        } else if Path::new(&dest).is_absolute() || dest.starts_with('@') {
            fb_type = "unix".to_owned();
        } else {
            if dest.parse::<u16>().is_ok() {
                dest = format!("127.0.0.1:{dest}");
            }
            if split_host_port_valid(&dest) {
                fb_type = "tcp".to_owned();
            }
        }
    }

    if fb_type.is_empty() {
        return Err(V2Error::config("fallback requires a valid `dest`"));
    }
    if xver > 2 {
        return Err(V2Error::config(
            "invalid PROXY protocol version: `xver` only accepts 0, 1, or 2",
        ));
    }

    Ok((fb_type, dest))
}

fn split_host_port_valid(s: &str) -> bool {
    if let Some(rest) = s.strip_prefix('[') {
        if let Some((host, port_str)) = rest.split_once("]:") {
            return !host.is_empty()
                && !host.contains('[')
                && !host.contains(']')
                && port_str.parse::<u16>().is_ok();
        }
        return false;
    }
    if let Some((host, port_str)) = s.split_once(':') {
        if host.contains(':')
            || host.contains('[')
            || host.contains(']')
            || port_str.contains(':')
        {
            return false;
        }
        port_str.parse::<u16>().is_ok()
    } else {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_split_host_port_valid_ipv6() {
        assert!(split_host_port_valid("127.0.0.1:80"));
        assert!(split_host_port_valid("[::1]:80"));
        assert!(split_host_port_valid("[2001:db8::1]:443"));
        assert!(split_host_port_valid("example.com:8080"));
        assert!(!split_host_port_valid("::1"));
        assert!(!split_host_port_valid("2001:db8::80"));
        assert!(!split_host_port_valid("[::1]"));
        assert!(!split_host_port_valid("example.com:70000"));
    }
}
