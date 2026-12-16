use dashmap::DashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, OnceLock, Weak};
use v2ray_common::{V2Error, V2Result};
use v2ray_proto::v2ray::core::app::router::routercommon::{Cidr, GeoIp};

/// Merged, non-overlapping sorted closed intervals `[lo, hi]` for IPv4 (`u32`) and IPv6 (`u128`).
///
/// Shared via `Arc<IpRangeSet>` across both normal (`geoip:cn`) and inverse (`geoip:!cn`) rules!
#[derive(Debug, Clone)]
pub struct IpRangeSet {
    v4: Box<[(u32, u32)]>,
    v6: Box<[(u128, u128)]>,
}

impl IpRangeSet {
    pub fn empty() -> Self {
        Self {
            v4: Box::new([]),
            v6: Box::new([]),
        }
    }

    pub fn from_intervals(mut v4: Vec<(u32, u32)>, mut v6: Vec<(u128, u128)>) -> Self {
        let merged_v4 = merge_u32_intervals(&mut v4);
        let merged_v6 = merge_u128_intervals(&mut v6);
        Self {
            v4: merged_v4.into_boxed_slice(),
            v6: merged_v6.into_boxed_slice(),
        }
    }

    pub fn from_proto_cidrs(cidrs: &[Cidr]) -> V2Result<Self> {
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();

        for cidr in cidrs {
            match cidr.ip.len() {
                4 => {
                    if cidr.prefix > 32 {
                        return Err(V2Error::config(format!(
                            "invalid IPv4 CIDR prefix length: {}",
                            cidr.prefix
                        )));
                    }
                    let ip = Ipv4Addr::new(cidr.ip[0], cidr.ip[1], cidr.ip[2], cidr.ip[3]);
                    v4.push(ipv4_cidr_range(ip, cidr.prefix));
                }
                16 => {
                    if cidr.prefix > 128 {
                        return Err(V2Error::config(format!(
                            "invalid IPv6 CIDR prefix length: {}",
                            cidr.prefix
                        )));
                    }
                    let mut oct = [0u8; 16];
                    oct.copy_from_slice(&cidr.ip);
                    let ip6 = Ipv6Addr::from(oct);
                    // Unmap specific IPv4-mapped IPv6 subnets (`::ffff:a.b.c.d/97..=128`) into `v4`,
                    // while keeping `::ffff:0:0/96` (`prefix <= 96`, RFC 4291 IPv4-mapped IPv6 block)
                    // in `v6` so it matches `IpAddr::V6(::ffff:...)` without hijacking native `0.0.0.0/0` IPv4.
                    if let (Some(mapped_v4), true) = (ip6.to_ipv4_mapped(), cidr.prefix > 96) {
                        v4.push(ipv4_cidr_range(mapped_v4, cidr.prefix - 96));
                    } else {
                        v6.push(ipv6_cidr_range(ip6, cidr.prefix));
                    }
                }
                len => {
                    return Err(V2Error::config(format!(
                        "invalid CIDR IP byte length: {len}"
                    )));
                }
            }
        }

        Ok(Self::from_intervals(v4, v6))
    }

    pub fn from_cidr_strs<I, S>(iter: I) -> V2Result<Self>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        for item in iter {
            let s = item.as_ref().trim();
            let (ip_str, prefix_opt) = match s.split_once('/') {
                Some((a, p)) => (
                    a.trim(),
                    Some(
                        p.trim()
                            .parse::<u32>()
                            .map_err(|_| V2Error::config(format!("invalid CIDR prefix in `{s}`")))?,
                    ),
                ),
                None => (s, None),
            };
            let ip: IpAddr = ip_str
                .parse()
                .map_err(|_| V2Error::config(format!("invalid IP in CIDR `{s}`")))?;
            match ip {
                IpAddr::V4(ip4) => {
                    let prefix = prefix_opt.unwrap_or(32);
                    if prefix > 32 {
                        return Err(V2Error::config(format!(
                            "IPv4 CIDR prefix > 32 in `{s}`"
                        )));
                    }
                    v4.push(ipv4_cidr_range(ip4, prefix));
                }
                IpAddr::V6(ip6) => {
                    let prefix = prefix_opt.unwrap_or(128);
                    if prefix > 128 {
                        return Err(V2Error::config(format!(
                            "IPv6 CIDR prefix > 128 in `{s}`"
                        )));
                    }
                    if let (Some(mapped_v4), true) = (ip6.to_ipv4_mapped(), prefix > 96) {
                        v4.push(ipv4_cidr_range(mapped_v4, prefix - 96));
                    } else {
                        v6.push(ipv6_cidr_range(ip6, prefix));
                    }
                }
            }
        }
        Ok(Self::from_intervals(v4, v6))
    }

    #[inline]
    pub fn v4_interval_count(&self) -> usize {
        self.v4.len()
    }

    #[inline]
    pub fn v6_interval_count(&self) -> usize {
        self.v6.len()
    }

    #[inline]
    fn contains_v4(&self, v4: Ipv4Addr) -> bool {
        let x = v4.to_bits();
        let i = self.v4.partition_point(|&(lo, _)| lo <= x);
        i > 0 && x <= self.v4[i - 1].1
    }

    #[inline]
    fn contains_v6(&self, v6: Ipv6Addr) -> bool {
        let x = v6.to_bits();
        let i = self.v6.partition_point(|&(lo, _)| lo <= x);
        i > 0 && x <= self.v6[i - 1].1
    }

    /// $O(\log N)$ binary-search membership lookup via `slice::partition_point`,
    /// automatically unwrapping IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) while also
    /// checking 128-bit IPv6 ranges (e.g. `::ffff:0:0/96` in `bypass-tun` / IPv6 bogon rules).
    #[inline]
    pub fn contains(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => self.contains_v4(v4),
            IpAddr::V6(v6) => {
                if let Some(mapped) = v6.to_ipv4_mapped() {
                    if self.contains_v4(mapped) {
                        return true;
                    }
                }
                self.contains_v6(v6)
            }
        }
    }
}

#[inline]
pub fn ipv4_cidr_range(ip: Ipv4Addr, prefix: u32) -> (u32, u32) {
    let bits = ip.to_bits();
    if prefix == 0 {
        (0, u32::MAX)
    } else if prefix >= 32 {
        (bits, bits)
    } else {
        let mask = !0u32 << (32 - prefix);
        let lo = bits & mask;
        let hi = lo | !mask;
        (lo, hi)
    }
}

#[inline]
pub fn ipv6_cidr_range(ip: Ipv6Addr, prefix: u32) -> (u128, u128) {
    let bits = ip.to_bits();
    if prefix == 0 {
        (0, u128::MAX)
    } else if prefix >= 128 {
        (bits, bits)
    } else {
        let mask = !0u128 << (128 - prefix);
        let lo = bits & mask;
        let hi = lo | !mask;
        (lo, hi)
    }
}

fn merge_u32_intervals(ranges: &mut Vec<(u32, u32)>) -> Vec<(u32, u32)> {
    if ranges.is_empty() {
        return Vec::new();
    }
    ranges.sort_unstable_by_key(|&(lo, hi)| (lo, hi));
    let mut out = Vec::with_capacity(ranges.len());
    let (mut cur_lo, mut cur_hi) = ranges[0];
    for &(lo, hi) in &ranges[1..] {
        if lo <= cur_hi.saturating_add(1) {
            if hi > cur_hi {
                cur_hi = hi;
            }
        } else {
            out.push((cur_lo, cur_hi));
            cur_lo = lo;
            cur_hi = hi;
        }
    }
    out.push((cur_lo, cur_hi));
    out
}

fn merge_u128_intervals(ranges: &mut Vec<(u128, u128)>) -> Vec<(u128, u128)> {
    if ranges.is_empty() {
        return Vec::new();
    }
    ranges.sort_unstable_by_key(|&(lo, hi)| (lo, hi));
    let mut out = Vec::with_capacity(ranges.len());
    let (mut cur_lo, mut cur_hi) = ranges[0];
    for &(lo, hi) in &ranges[1..] {
        if lo <= cur_hi.saturating_add(1) {
            if hi > cur_hi {
                cur_hi = hi;
            }
        } else {
            out.push((cur_lo, cur_hi));
            cur_lo = lo;
            cur_hi = hi;
        }
    }
    out.push((cur_lo, cur_hi));
    out
}

/// Process-wide GeoIP range set deduplication pool keyed by `(file_path, normalized_code)`.
/// Ensures `geoip:cn` and `geoip:!cn` from the same file share a single `Arc<IpRangeSet>`
/// without colliding across custom external `.dat` files (`ext:custom.dat:cn` vs `geoip.dat:cn`).
fn global_geoip_cache() -> &'static DashMap<(Arc<str>, Arc<str>), Weak<IpRangeSet>> {
    static CACHE: OnceLock<DashMap<(Arc<str>, Arc<str>), Weak<IpRangeSet>>> = OnceLock::new();
    CACHE.get_or_init(DashMap::new)
}

pub fn get_or_build_geoip_set(geo: &GeoIp) -> V2Result<(Arc<IpRangeSet>, bool)> {
    let raw_code = if !geo.country_code.is_empty() {
        geo.country_code.as_str()
    } else {
        geo.code.as_str()
    };
    let key_code = raw_code.trim().to_ascii_uppercase();
    let key_file = if geo.file_path.trim().is_empty() {
        "geoip.dat"
    } else {
        geo.file_path.trim()
    };

    if !key_code.is_empty() && !geo.cidr.is_empty() {
        let cache = global_geoip_cache();
        let cache_key = (Arc::from(key_file), Arc::from(key_code.as_str()));
        if let Some(existing_weak) = cache.get(&cache_key) {
            if let Some(strong) = existing_weak.value().upgrade() {
                return Ok((strong, geo.inverse_match));
            }
        }
        let built = Arc::new(IpRangeSet::from_proto_cidrs(&geo.cidr)?);
        let mut entry = cache
            .entry(cache_key)
            .or_insert_with(|| Arc::downgrade(&built));
        if let Some(strong) = entry.value().upgrade() {
            return Ok((strong, geo.inverse_match));
        }
        *entry.value_mut() = Arc::downgrade(&built);
        return Ok((built, geo.inverse_match));
    }

    let built = Arc::new(IpRangeSet::from_proto_cidrs(&geo.cidr)?);
    Ok((built, geo.inverse_match))
}

#[derive(Debug, Clone)]
pub struct GeoIpMatcher {
    pub ranges: Arc<IpRangeSet>,
    pub inverse_match: bool,
}

impl GeoIpMatcher {
    pub fn from_proto(geo: &GeoIp) -> V2Result<Self> {
        let (ranges, inverse_match) = get_or_build_geoip_set(geo)?;
        Ok(Self {
            ranges,
            inverse_match,
        })
    }

    #[inline]
    pub fn matches(&self, ip: IpAddr) -> bool {
        let hit = self.ranges.contains(ip);
        if self.inverse_match {
            !hit
        } else {
            hit
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ip_range_set_merges_adjacent_cidrs_handles_ipv4_mapped_and_shares_cache() {
        let set = IpRangeSet::from_cidr_strs([
            "10.0.0.128/25",
            "10.0.0.0/25",
            "10.0.0.64/26", // overlapping inside 10.0.0.0..=10.0.0.255
            "192.168.1.0/24",
            "2001:db8::/33",
            "2001:db8:8000::/33", // merges with 2001:db8::/33 into 2001:db8::/32!
        ])
        .unwrap();

        // Adjacent + overlapping subnets must collapse to minimal intervals!
        assert_eq!(set.v4_interval_count(), 2);
        assert_eq!(set.v6_interval_count(), 1);

        assert!(set.contains("10.0.0.0".parse().unwrap()));
        assert!(set.contains("10.0.0.255".parse().unwrap()));
        assert!(!set.contains("10.0.1.0".parse().unwrap()));
        assert!(set.contains("192.168.1.42".parse().unwrap()));
        assert!(set.contains("2001:db8:ffff::1".parse().unwrap()));
        assert!(!set.contains("2001:db9::1".parse().unwrap()));

        // IPv4-mapped IPv6 `::ffff:192.168.1.99` MUST hit IPv4 range!
        assert!(set.contains("::ffff:192.168.1.99".parse().unwrap()));
        assert!(!set.contains("::ffff:8.8.8.8".parse().unwrap()));

        // Verify `geoip:test_cc` and `geoip:!test_cc` share the exact same `Arc<IpRangeSet>`.
        let proto_pos = GeoIp {
            country_code: "TEST_SHARED_CC".to_owned(),
            cidr: vec![Cidr {
                ip: vec![1, 1, 1, 0],
                prefix: 24,
                ip_addr: String::new(),
            }],
            inverse_match: false,
            ..GeoIp::default()
        };
        let mut proto_neg = proto_pos.clone();
        proto_neg.inverse_match = true;

        let m_pos = GeoIpMatcher::from_proto(&proto_pos).unwrap();
        let m_neg = GeoIpMatcher::from_proto(&proto_neg).unwrap();
        assert!(Arc::ptr_eq(&m_pos.ranges, &m_neg.ranges));
        assert!(m_pos.matches("1.1.1.1".parse().unwrap()));
        assert!(!m_neg.matches("1.1.1.1".parse().unwrap()));
        assert!(m_neg.matches("8.8.8.8".parse().unwrap()));
    }

    #[test]
    fn ipv4_mapped_slash_96_matches_v6_mapped_without_hijacking_native_ipv4() {
        // `::ffff:0:0/96` (and `::ffff:0.0.0.0/96`) appears in Shadowrocket `sr_cnip.conf` `bypass-tun`.
        // It MUST NOT turn into `0.0.0.0/0` for native IPv4 packets, while still matching `IpAddr::V6(::ffff:...)`.
        let proto_cidrs = vec![
            Cidr {
                ip: Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0, 0).octets().to_vec(),
                prefix: 96,
                ip_addr: String::new(),
            },
            Cidr {
                ip: Ipv4Addr::new(10, 0, 0, 0).octets().to_vec(),
                prefix: 8,
                ip_addr: String::new(),
            },
        ];
        let set = IpRangeSet::from_proto_cidrs(&proto_cidrs).unwrap();
        assert!(set.contains("10.1.2.3".parse().unwrap()));
        assert!(!set.contains("8.8.8.8".parse().unwrap()));
        assert!(!set.contains("142.250.80.46".parse().unwrap()));
        assert!(set.contains("::ffff:8.8.8.8".parse().unwrap()));
        assert!(!set.contains("2001:4860:4860::8888".parse().unwrap()));

        // Specific mapped subnets (`/97..=128`) still unmap and match both native IPv4 and mapped IPv6.
        let sub = IpRangeSet::from_cidr_strs(["::ffff:192.168.1.0/120"]).unwrap();
        assert!(sub.contains("192.168.1.42".parse().unwrap()));
        assert!(sub.contains("::ffff:192.168.1.42".parse().unwrap()));
        assert!(!sub.contains("192.168.2.1".parse().unwrap()));
        assert!(!sub.contains("8.8.8.8".parse().unwrap()));
    }
}
