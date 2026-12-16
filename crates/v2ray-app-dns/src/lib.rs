#![forbid(unsafe_code)]

pub mod cache;
pub mod fakedns;
pub mod hosts;
pub mod transport;

pub use cache::{
    decode_dns_response, encode_dns_query, mask_edns0_client_ip, to_fqdn, CachedDnsRecord,
    CachedTransportResolver, DnsCacheKey, DnsWireTransport, DEFAULT_DNS_QUERY_TIMEOUT,
};
pub use fakedns::{
    FakeDnsHolder, MultiFakeDnsPool, SlabBiLru, DEFAULT_FAKE_LRU_SIZE, DEFAULT_IPV4_FAKE_POOL,
    DEFAULT_IPV6_FAKE_POOL,
};
pub use hosts::{build_dns_matcher, StaticHosts, StaticLookupResult};
pub use transport::{
    DohDnsTransport, DoqDnsTransport, LocalDnsServer, TcpDnsTransport, UdpDnsTransport,
};

use ahash::AHashSet;
use async_trait::async_trait;
use prost::{Message as _, Name};
use rand::Rng;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio_util::sync::CancellationToken;
use url::Url;
use v2ray_common::strmatcher::MphIndexMatcher;
use v2ray_common::{Address, Destination, Network, SessionContext, V2Error, V2Result};
use v2ray_core::{
    ComponentRegistry, DnsClient, FakeDnsEngine, Feature, FileSystemCapability, InstanceHandle,
    IpOption,
};
use v2ray_proto::v2ray::core::app::dns::fakedns::{
    FakeDnsPool as ProtoFakeDnsPool, FakeDnsPoolMulti as ProtoFakeDnsPoolMulti,
};
use v2ray_proto::v2ray::core::app::dns::{
    name_server::PriorityDomain, CacheStrategy, Config as DnsConfig, DomainMatchingType,
    FallbackStrategy, HostMapping, NameServer as ProtoNameServer, QueryStrategy,
    SimplifiedConfig as SimplifiedDnsConfig,
};
use v2ray_proto::v2ray::core::app::router::routercommon::{
    domain, Cidr, Domain, GeoIp, GeoIpList, GeoSite, GeoSiteList,
};
use v2ray_proto::{pack_any, unpack_any};

pub const DNS_CACHE_CLEANUP_INTERVAL: Duration = Duration::from_secs(60);

// ============================================================================
// Merged Interval Set & O(log N) Binary-Search `ExpectedIpMatcher` (`REV-P2-05`)
// ============================================================================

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

#[derive(Debug, Clone)]
struct ExpectedIpMatcher {
    v4: Box<[(u32, u32)]>,
    v6: Box<[(u128, u128)]>,
    inverse: bool,
}

impl ExpectedIpMatcher {
    fn from_proto(geo: &GeoIp) -> V2Result<Self> {
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        for cidr in &geo.cidr {
            Self::push_cidr(cidr, &mut v4, &mut v6)?;
        }
        let merged_v4 = merge_u32_intervals(&mut v4);
        let merged_v6 = merge_u128_intervals(&mut v6);
        Ok(Self {
            v4: merged_v4.into_boxed_slice(),
            v6: merged_v6.into_boxed_slice(),
            inverse: geo.inverse_match,
        })
    }

    fn push_ipv4(ip4: Ipv4Addr, prefix: u32, v4: &mut Vec<(u32, u32)>) -> V2Result<()> {
        if prefix > 32 {
            return Err(V2Error::config("DNS expectIPs IPv4 prefix > 32"));
        }
        let bits = ip4.to_bits();
        let (lo, hi) = if prefix == 0 {
            (0, u32::MAX)
        } else if prefix == 32 {
            (bits, bits)
        } else {
            let mask = !0u32 << (32 - prefix);
            let lo = bits & mask;
            (lo, lo | !mask)
        };
        v4.push((lo, hi));
        Ok(())
    }

    fn push_ipv6(
        ip6: Ipv6Addr,
        prefix: u32,
        v4: &mut Vec<(u32, u32)>,
        v6: &mut Vec<(u128, u128)>,
    ) -> V2Result<()> {
        if prefix > 128 {
            return Err(V2Error::config("DNS expectIPs IPv6 prefix > 128"));
        }
        if let (Some(mapped), true) = (ip6.to_ipv4_mapped(), prefix > 96) {
            return Self::push_ipv4(mapped, prefix - 96, v4);
        }
        let bits = ip6.to_bits();
        let (lo, hi) = if prefix == 0 {
            (0, u128::MAX)
        } else if prefix == 128 {
            (bits, bits)
        } else {
            let mask = !0u128 << (128 - prefix);
            let lo = bits & mask;
            (lo, lo | !mask)
        };
        v6.push((lo, hi));
        Ok(())
    }

    fn push_cidr(
        cidr: &Cidr,
        v4: &mut Vec<(u32, u32)>,
        v6: &mut Vec<(u128, u128)>,
    ) -> V2Result<()> {
        match cidr.ip.len() {
            4 => Self::push_ipv4(
                Ipv4Addr::new(cidr.ip[0], cidr.ip[1], cidr.ip[2], cidr.ip[3]),
                cidr.prefix,
                v4,
            ),
            16 => {
                let mut oct = [0u8; 16];
                oct.copy_from_slice(&cidr.ip);
                Self::push_ipv6(Ipv6Addr::from(oct), cidr.prefix, v4, v6)
            }
            0 if !cidr.ip_addr.trim().is_empty() => {
                let ip: IpAddr = cidr.ip_addr.trim().parse().map_err(|_| {
                    V2Error::config(format!(
                        "invalid IP string `{}` in DNS expectIPs",
                        cidr.ip_addr
                    ))
                })?;
                match ip {
                    IpAddr::V4(ip4) => Self::push_ipv4(ip4, cidr.prefix, v4),
                    IpAddr::V6(ip6) => Self::push_ipv6(ip6, cidr.prefix, v4, v6),
                }
            }
            n => Err(V2Error::config(format!(
                "invalid IP byte length `{n}` in DNS expectIPs"
            ))),
        }
    }

    #[inline]
    fn contains_v4(&self, x: u32) -> bool {
        let i = self.v4.partition_point(|&(lo, _)| lo <= x);
        i > 0 && x <= self.v4[i - 1].1
    }

    #[inline]
    fn contains_v6(&self, x: u128) -> bool {
        let i = self.v6.partition_point(|&(lo, _)| lo <= x);
        i > 0 && x <= self.v6[i - 1].1
    }

    #[inline]
    fn matches(&self, ip: IpAddr) -> bool {
        let hit = match ip {
            IpAddr::V4(ip4) => self.contains_v4(ip4.to_bits()),
            IpAddr::V6(ip6) => {
                if let Some(mapped) = ip6.to_ipv4_mapped() {
                    self.contains_v4(mapped.to_bits()) || self.contains_v6(ip6.to_bits())
                } else {
                    self.contains_v6(ip6.to_bits())
                }
            }
        };
        if self.inverse {
            !hit
        } else {
            hit
        }
    }
}

// ============================================================================
// GeoIP / GeoSite Asset Hydration (`REV-P0-14`)
// ============================================================================

fn builtin_private_cidrs() -> Vec<Cidr> {
    let v4_ranges: &[(Ipv4Addr, u32)] = &[
        (Ipv4Addr::new(0, 0, 0, 0), 8),
        (Ipv4Addr::new(10, 0, 0, 0), 8),
        (Ipv4Addr::new(100, 64, 0, 0), 10),
        (Ipv4Addr::new(127, 0, 0, 0), 8),
        (Ipv4Addr::new(169, 254, 0, 0), 16),
        (Ipv4Addr::new(172, 16, 0, 0), 12),
        (Ipv4Addr::new(192, 0, 0, 0), 24),
        (Ipv4Addr::new(192, 0, 2, 0), 24),
        (Ipv4Addr::new(192, 88, 99, 0), 24),
        (Ipv4Addr::new(192, 168, 0, 0), 16),
        (Ipv4Addr::new(198, 18, 0, 0), 15),
        (Ipv4Addr::new(198, 51, 100, 0), 24),
        (Ipv4Addr::new(203, 0, 113, 0), 24),
        (Ipv4Addr::new(224, 0, 0, 0), 4),
        (Ipv4Addr::new(240, 0, 0, 0), 4),
        (Ipv4Addr::new(255, 255, 255, 255), 32),
    ];
    let v6_ranges: &[(Ipv6Addr, u32)] = &[
        (Ipv6Addr::LOCALHOST, 128),
        (Ipv6Addr::UNSPECIFIED, 128),
        (Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7),
        (Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10),
        (Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0), 8),
    ];

    let mut out = Vec::with_capacity(v4_ranges.len() + v6_ranges.len());
    for &(ip, prefix) in v4_ranges {
        out.push(Cidr {
            ip: ip.octets().to_vec(),
            prefix,
            ip_addr: String::new(),
        });
    }
    for &(ip, prefix) in v6_ranges {
        out.push(Cidr {
            ip: ip.octets().to_vec(),
            prefix,
            ip_addr: String::new(),
        });
    }
    out
}

fn hydrate_geoip(geo: &GeoIp, fs: Option<&dyn FileSystemCapability>) -> V2Result<GeoIp> {
    if !geo.cidr.is_empty() {
        return Ok(geo.clone());
    }
    let raw_code = if !geo.code.trim().is_empty() {
        geo.code.trim()
    } else {
        geo.country_code.trim()
    };
    if raw_code.is_empty() {
        return Ok(geo.clone());
    }
    let (inverse_from_code, code) = if let Some(stripped) = raw_code.strip_prefix('!') {
        (true, stripped.trim())
    } else {
        (false, raw_code)
    };
    let asset_name = if geo.file_path.trim().is_empty() {
        "geoip.dat"
    } else {
        geo.file_path.trim()
    };
    let is_builtin_private =
        asset_name.eq_ignore_ascii_case("geoip.dat") && code.eq_ignore_ascii_case("private");

    let cidrs = match fs {
        Some(fs_cap) => match fs_cap.read_asset(asset_name) {
            Ok(bytes) => {
                let list = GeoIpList::decode(bytes.as_slice())?;
                let target = code.to_ascii_uppercase();
                match list.entry.into_iter().find(|e| {
                    e.country_code.trim().eq_ignore_ascii_case(&target)
                        || e.code.trim().eq_ignore_ascii_case(&target)
                }) {
                    Some(matched) => matched.cidr,
                    None if is_builtin_private => builtin_private_cidrs(),
                    None => {
                        return Err(V2Error::config(format!(
                            "DNS GeoIP code `{code}` not found in asset `{asset_name}`"
                        )));
                    }
                }
            }
            Err(_) if is_builtin_private => builtin_private_cidrs(),
            Err(e) => return Err(e),
        },
        None if is_builtin_private => builtin_private_cidrs(),
        None => return Ok(geo.clone()),
    };

    let mut out = geo.clone();
    out.cidr = cidrs;
    if out.country_code.is_empty() {
        out.country_code = code.to_ascii_uppercase();
    }
    if inverse_from_code {
        out.inverse_match = !out.inverse_match;
    }
    Ok(out)
}

fn domain_matches_geosite_attrs(d: &Domain, required_attrs: &[&str]) -> bool {
    for &req in required_attrs {
        let req_lower = req.to_ascii_lowercase();
        let (negated, key) = if let Some(k) = req_lower.strip_prefix('!') {
            (true, k)
        } else {
            (false, req_lower.as_str())
        };
        let has_attr = d.attribute.iter().any(|a| {
            if !a.key.eq_ignore_ascii_case(key) {
                return false;
            }
            match a.typed_value {
                Some(domain::attribute::TypedValue::BoolValue(b)) => b,
                Some(domain::attribute::TypedValue::IntValue(v)) => v != 0,
                None => true,
            }
        });
        if negated {
            if has_attr {
                return false;
            }
        } else if !has_attr {
            return false;
        }
    }
    true
}

fn hydrate_geosite(gs: &GeoSite, fs: Option<&dyn FileSystemCapability>) -> V2Result<Vec<Domain>> {
    if !gs.domain.is_empty() {
        return Ok(gs.domain.clone());
    }
    let raw_code = if !gs.code.trim().is_empty() {
        gs.code.trim()
    } else {
        gs.country_code.trim()
    };
    if raw_code.is_empty() {
        return Ok(Vec::new());
    }
    let Some(fs_cap) = fs else {
        return Ok(Vec::new());
    };
    let mut parts = raw_code.split('@');
    let base_code = parts.next().unwrap_or("").trim();
    let attrs: Vec<&str> = parts.map(str::trim).filter(|s| !s.is_empty()).collect();
    let asset_name = if gs.file_path.trim().is_empty() {
        "geosite.dat"
    } else {
        gs.file_path.trim()
    };
    let bytes = fs_cap.read_asset(asset_name)?;
    let list = GeoSiteList::decode(bytes.as_slice())?;
    let matched = list
        .entry
        .into_iter()
        .find(|e| {
            e.country_code.trim().eq_ignore_ascii_case(base_code)
                || e.code.trim().eq_ignore_ascii_case(base_code)
        })
        .ok_or_else(|| {
            V2Error::config(format!(
                "DNS GeoSite code `{base_code}` not found in asset `{asset_name}`"
            ))
        })?;
    if attrs.is_empty() {
        Ok(matched.domain)
    } else {
        Ok(matched
            .domain
            .into_iter()
            .filter(|d| domain_matches_geosite_attrs(d, &attrs))
            .collect())
    }
}

fn router_domain_to_priority_domain(d: Domain) -> PriorityDomain {
    let dtype = match domain::Type::try_from(d.r#type) {
        Ok(domain::Type::Plain) => DomainMatchingType::Keyword as i32,
        Ok(domain::Type::Regex) => DomainMatchingType::Regex as i32,
        Ok(domain::Type::RootDomain) => DomainMatchingType::Subdomain as i32,
        Ok(domain::Type::Full) => DomainMatchingType::Full as i32,
        Err(_) => DomainMatchingType::Subdomain as i32,
    };
    PriorityDomain {
        r#type: dtype,
        domain: d.value,
    }
}

/// Parse an unexpanded `geosite:<code>` or `ext:<file_path>:<code>` marker inside `PriorityDomain`.
fn parse_geosite_priority_marker(raw: &str) -> Option<(String, String)> {
    let trimmed = raw.trim();
    if let Some(code) = trimmed.strip_prefix("geosite:") {
        let code = code.trim();
        if !code.is_empty() {
            return Some((String::new(), code.to_owned()));
        }
    } else if let Some(rest) = trimmed.strip_prefix("ext:") {
        if let Some((file, code)) = rest.rsplit_once(':') {
            let file = file.trim();
            let code = code.trim();
            if !file.is_empty() && !code.is_empty() {
                return Some((file.to_owned(), code.to_owned()));
            }
        }
    }
    None
}

// ============================================================================
// Upstream `NameServerClient`, FakeDNS Sharing (`REV-P0-18` / `REV-P1-09`), & `DnsEngine`
// ============================================================================

#[derive(Debug)]
enum QueryError {
    /// Retriable failure (`Timeout`, `Canceled`, network I/O failure, or `expectIPs` non-match):
    /// `DnsEngine` falls back to the next prioritized / fallback `NameServer`!
    Fallback(V2Error),
    /// Authoritative failure (`NXDOMAIN` / RCode error) or filtered empty response:
    /// `DnsEngine` stops immediately without cascading to fallback servers!
    Authoritative(V2Error),
}

enum UpstreamBackend {
    Local,
    FakeDns(Arc<dyn FakeDnsEngine>),
    CachedWire(Arc<CachedTransportResolver>),
}

impl UpstreamBackend {
    fn is_pure_fakedns(&self) -> bool {
        matches!(self, Self::FakeDns(_))
    }
}

struct NameServerClient {
    backend: UpstreamBackend,
    fake_override: Option<Arc<dyn FakeDnsEngine>>,
    tag: Arc<str>,
    client_ip: Option<IpAddr>,
    query_strategy: IpOption,
    disable_cache: bool,
    fallback_strategy: FallbackStrategy,
    expect_ips: Vec<ExpectedIpMatcher>,
}

impl NameServerClient {
    fn effective_fake_engine(&self) -> Option<&Arc<dyn FakeDnsEngine>> {
        if let Some(fk) = &self.fake_override {
            return Some(fk);
        }
        match &self.backend {
            UpstreamBackend::FakeDns(fk) => Some(fk),
            _ => None,
        }
    }

    async fn query_ip(&self, domain: &str, caller_opt: IpOption) -> Result<Vec<IpAddr>, QueryError> {
        let eff_opt = IpOption {
            ipv4_enable: caller_opt.ipv4_enable && self.query_strategy.ipv4_enable,
            ipv6_enable: caller_opt.ipv6_enable && self.query_strategy.ipv6_enable,
            fake_enable: caller_opt.fake_enable && self.query_strategy.fake_enable,
        };
        if !eff_opt.ipv4_enable && !eff_opt.ipv6_enable {
            return Ok(Vec::new());
        }

        // If `FakeEnable == true` and this NameServer has a dedicated FakeDNS pool (or IS a FakeDNS server):
        if eff_opt.fake_enable {
            if let Some(fk) = &self.fake_override {
                return Ok(fk.get_fake_ip_for_domain3(
                    domain,
                    eff_opt.ipv4_enable,
                    eff_opt.ipv6_enable,
                ));
            }
        }

        let ips = match &self.backend {
            UpstreamBackend::FakeDns(fk) => {
                if !caller_opt.fake_enable {
                    return Ok(Vec::new());
                }
                return Ok(fk.get_fake_ip_for_domain3(
                    domain,
                    eff_opt.ipv4_enable,
                    eff_opt.ipv6_enable,
                ));
            }
            UpstreamBackend::Local => LocalDnsServer::query_ip(domain, eff_opt)
                .await
                .map_err(Self::classify_err)?,
            UpstreamBackend::CachedWire(resolver) => resolver
                .query_ip(
                    domain,
                    self.client_ip,
                    eff_opt,
                    &self.tag,
                    self.disable_cache,
                    DEFAULT_DNS_QUERY_TIMEOUT,
                )
                .await
                .map_err(Self::classify_err)?,
        };

        if self.expect_ips.is_empty() || ips.is_empty() {
            return Ok(ips);
        }

        let filtered: Vec<IpAddr> = ips
            .into_iter()
            .filter(|&ip| self.expect_ips.iter().any(|m| m.matches(ip)))
            .collect();
        if filtered.is_empty() {
            return Err(QueryError::Fallback(V2Error::NotFound(
                "DNS expectIPs geographic fence mismatch".into(),
            )));
        }
        Ok(filtered)
    }

    fn classify_err(err: V2Error) -> QueryError {
        match &err {
            V2Error::Timeout | V2Error::Canceled | V2Error::Io(_) | V2Error::PipeClosed => {
                QueryError::Fallback(err)
            }
            V2Error::Protocol(msg) if msg.starts_with("authoritative DNS RCode") => {
                QueryError::Authoritative(err)
            }
            // Wire framing/handshake errors on TCP/DoH/DoQ should fall back cleanly to backup resolvers.
            V2Error::Protocol(_) => QueryError::Fallback(err),
            _ => QueryError::Authoritative(err),
        }
    }
}

/// Deferred FakeDNS reference (`REV-P0-18`): reuses any standalone `dyn FakeDnsEngine` feature
/// registered on `InstanceHandle` (regardless of app registration order in `master.app`),
/// falling back to the synthesized default pool only if no standalone `FakeDnsEngine` was registered.
struct InstanceDeferredFakeDns {
    instance: InstanceHandle,
    self_adapter_ptr: Arc<OnceLock<usize>>,
    fallback: Arc<dyn FakeDnsEngine>,
}

impl InstanceDeferredFakeDns {
    fn resolve_active(&self) -> Arc<dyn FakeDnsEngine> {
        if let Some(feat) = self.instance.get_feature::<dyn FakeDnsEngine>() {
            let feat_ptr = Arc::as_ptr(&feat) as *const () as usize;
            if self.self_adapter_ptr.get().copied() != Some(feat_ptr) {
                return feat;
            }
        }
        Arc::clone(&self.fallback)
    }
}

impl Feature for InstanceDeferredFakeDns {
    fn name(&self) -> &'static str {
        "dns-deferred-fakedns"
    }
}

impl FakeDnsEngine for InstanceDeferredFakeDns {
    fn get_fake_ip_for_domain(&self, domain: &str) -> Vec<IpAddr> {
        self.resolve_active().get_fake_ip_for_domain(domain)
    }

    fn get_fake_ip_for_domain3(&self, domain: &str, ipv4: bool, ipv6: bool) -> Vec<IpAddr> {
        self.resolve_active()
            .get_fake_ip_for_domain3(domain, ipv4, ipv6)
    }

    fn get_domain_from_fake_dns(&self, ip: IpAddr) -> Option<Arc<str>> {
        self.resolve_active().get_domain_from_fake_dns(ip)
    }

    fn is_ip_in_ip_pool(&self, ip: IpAddr) -> bool {
        self.resolve_active().is_ip_in_ip_pool(ip)
    }
}

fn generate_system_dns_tag() -> String {
    let r: u128 = rand::thread_rng().gen();
    format!("v2ray.system.{r:032x}")
}

fn parse_client_ip_bytes(raw: &[u8]) -> V2Result<Option<IpAddr>> {
    match raw.len() {
        0 => Ok(None),
        4 => Ok(Some(IpAddr::V4(Ipv4Addr::new(
            raw[0], raw[1], raw[2], raw[3],
        )))),
        16 => {
            let mut oct = [0u8; 16];
            oct.copy_from_slice(raw);
            Ok(Some(IpAddr::V6(Ipv6Addr::from(oct))))
        }
        n => Err(V2Error::config(format!(
            "invalid DNS client_ip byte length `{n}` (must be 4 or 16)"
        ))),
    }
}

fn query_strategy_to_ip_option(qs: QueryStrategy) -> IpOption {
    IpOption {
        ipv4_enable: matches!(qs, QueryStrategy::UseIp | QueryStrategy::UseIp4),
        ipv6_enable: matches!(qs, QueryStrategy::UseIp | QueryStrategy::UseIp6),
        fake_enable: false,
    }
}

fn default_localhost_priority_domains() -> Vec<PriorityDomain> {
    let mut out = vec![PriorityDomain {
        r#type: DomainMatchingType::Regex as i32,
        domain: "^[^.]+$".to_owned(),
    }];
    for tld in [
        "local",
        "localdomain",
        "localhost",
        "lan",
        "home.arpa",
        "example",
        "invalid",
        "test",
    ] {
        out.push(PriorityDomain {
            r#type: DomainMatchingType::Subdomain as i32,
            domain: tld.to_owned(),
        });
    }
    out
}

fn build_upstream_backend(
    dest: Destination,
    fake_pool: Option<Arc<dyn FakeDnsEngine>>,
    instance: Option<InstanceHandle>,
) -> V2Result<UpstreamBackend> {
    if let Some(domain_or_url) = dest.address.as_domain() {
        let trimmed = domain_or_url.trim();
        if trimmed.eq_ignore_ascii_case("localhost") {
            return Ok(UpstreamBackend::Local);
        }
        if trimmed.eq_ignore_ascii_case("fakedns") {
            let fk = fake_pool.ok_or_else(|| {
                V2Error::config("`fakedns` NameServer used without a FakeDNS pool")
            })?;
            return Ok(UpstreamBackend::FakeDns(fk));
        }
        if trimmed.contains("://") {
            let parsed = Url::parse(trimmed).map_err(|e| {
                V2Error::config(format!("invalid NameServer URL `{trimmed}`: {e}"))
            })?;
            let scheme = parsed.scheme().to_ascii_lowercase();
            let host = parsed.host_str().unwrap_or_default();
            match scheme.as_str() {
                "https" | "https+local" | "h2c" | "h2c+local" => {
                    let doh = DohDnsTransport::from_url(trimmed, instance)?;
                    return Ok(UpstreamBackend::CachedWire(Arc::new(
                        CachedTransportResolver::new(Arc::new(doh)),
                    )));
                }
                "quic+local" => {
                    let doq = DoqDnsTransport::from_url(trimmed)?;
                    return Ok(UpstreamBackend::CachedWire(Arc::new(
                        CachedTransportResolver::new(Arc::new(doq)),
                    )));
                }
                "quic" => {
                    return Err(V2Error::config(
                        "non-local `quic://` DNS servers are not supported (use `quic+local://` to match Go v2ray-core and prevent DNS leaks)",
                    ));
                }
                "tcp" | "tcp+local" => {
                    let local_mode = scheme.ends_with("+local");
                    let port = parsed
                        .port()
                        .unwrap_or(if dest.port != 0 { dest.port } else { 53 });
                    let tcp = TcpDnsTransport::new(
                        Destination::tcp(Address::parse(host), port),
                        local_mode,
                        instance,
                    );
                    return Ok(UpstreamBackend::CachedWire(Arc::new(
                        CachedTransportResolver::new(Arc::new(tcp)),
                    )));
                }
                "udp" | "udp+local" => {
                    let local_mode = scheme.ends_with("+local");
                    let port = parsed
                        .port()
                        .unwrap_or(if dest.port != 0 { dest.port } else { 53 });
                    let udp = UdpDnsTransport::new(
                        Destination::udp(Address::parse(host), port),
                        local_mode,
                        instance,
                    );
                    return Ok(UpstreamBackend::CachedWire(Arc::new(
                        CachedTransportResolver::new(Arc::new(udp)),
                    )));
                }
                other => {
                    return Err(V2Error::config(format!(
                        "unsupported DNS server URL scheme `{other}`"
                    )));
                }
            }
        }
    }

    // Classic endpoint (defaulting to UDP port 53, or TCP if explicitly `Network::Tcp`).
    let port = if dest.port == 0 { 53 } else { dest.port };
    match dest.network {
        Network::Tcp => {
            let tcp = TcpDnsTransport::new(Destination::tcp(dest.address, port), false, instance);
            Ok(UpstreamBackend::CachedWire(Arc::new(
                CachedTransportResolver::new(Arc::new(tcp)),
            )))
        }
        Network::Udp | Network::Unix => {
            let udp = UdpDnsTransport::new(Destination::udp(dest.address, port), false, instance);
            Ok(UpstreamBackend::CachedWire(Arc::new(
                CachedTransportResolver::new(Arc::new(udp)),
            )))
        }
    }
}

struct DnsEngineCore {
    hosts: StaticHosts,
    clients: Vec<NameServerClient>,
    cached_resolvers: Vec<Arc<CachedTransportResolver>>,
    client_tags: AHashSet<Arc<str>>,
    domain_matcher: MphIndexMatcher,
    /// Maps 1-based `MphIndexMatcher` rule index -> index into `self.clients`.
    rule_to_client: Vec<usize>,
}

impl DnsEngineCore {
    /// Two-stage upstream sorting (`dns.go:sortClients`):
    /// 1. Domain-prioritized servers ordered by `Full > Subdomain > Keyword > Regex`.
    /// 2. Fallback servers filtered by `FallbackStrategy` (`Enabled` / `Disabled` / `DisabledIfAnyMatch`).
    ///    Pure `fakedns` servers are automatically skipped whenever `opt.fake_enable == false`!
    fn sort_client_indices(&self, domain: &str, opt: IpOption) -> Vec<usize> {
        let mut order = Vec::with_capacity(self.clients.len());
        let mut used = vec![false; self.clients.len()];

        let lower = domain.to_ascii_lowercase();
        for rule_id in self.domain_matcher.match_str(&lower) {
            let Some(&cidx) = self.rule_to_client.get(rule_id as usize) else {
                continue;
            };
            if used[cidx] {
                continue;
            }
            if !opt.fake_enable && self.clients[cidx].backend.is_pure_fakedns() {
                continue;
            }
            used[cidx] = true;
            order.push(cidx);
        }

        let has_domain_match = !order.is_empty();
        for (idx, client) in self.clients.iter().enumerate() {
            if used[idx] {
                continue;
            }
            if !opt.fake_enable && client.backend.is_pure_fakedns() {
                continue;
            }
            match client.fallback_strategy {
                FallbackStrategy::Disabled => continue,
                FallbackStrategy::DisabledIfAnyMatch if has_domain_match => continue,
                _ => {}
            }
            used[idx] = true;
            order.push(idx);
        }

        order
    }
}

/// Domain-aware `FakeDnsEngine` adapter matching Go `app/dns/fakedns.go:FakeDNSEngine` (`REV-P1-09`):
/// selects the matching FakeDNS pool via `DnsEngineCore::sort_client_indices` for forward lookups,
/// and searches all aggregated & external pools for reverse IP-to-domain lookups.
struct DnsFakeDnsAdapter {
    core: Arc<DnsEngineCore>,
    fake_holders: Arc<MultiFakeDnsPool>,
    external_pools: Vec<Arc<dyn FakeDnsEngine>>,
    fake_default: Option<Arc<dyn FakeDnsEngine>>,
}

impl Feature for DnsFakeDnsAdapter {
    fn name(&self) -> &'static str {
        "dns-fakedns-engine"
    }
}

impl FakeDnsEngine for DnsFakeDnsAdapter {
    fn get_fake_ip_for_domain(&self, domain: &str) -> Vec<IpAddr> {
        self.get_fake_ip_for_domain3(domain, true, true)
    }

    fn get_fake_ip_for_domain3(&self, domain: &str, ipv4: bool, ipv6: bool) -> Vec<IpAddr> {
        let norm = domain.trim().trim_end_matches('.');
        let opt = IpOption {
            ipv4_enable: ipv4,
            ipv6_enable: ipv6,
            fake_enable: true,
        };
        for idx in self.core.sort_client_indices(norm, opt) {
            if let Some(fk) = self.core.clients[idx].effective_fake_engine() {
                return fk.get_fake_ip_for_domain3(norm, ipv4, ipv6);
            }
        }
        if let Some(def) = &self.fake_default {
            return def.get_fake_ip_for_domain3(norm, ipv4, ipv6);
        }
        Vec::new()
    }

    fn get_domain_from_fake_dns(&self, ip: IpAddr) -> Option<Arc<str>> {
        if let Some(d) = self.fake_holders.get_domain_from_fake_dns(ip) {
            return Some(d);
        }
        for ext in &self.external_pools {
            if let Some(d) = ext.get_domain_from_fake_dns(ip) {
                return Some(d);
            }
        }
        None
    }

    fn is_ip_in_ip_pool(&self, ip: IpAddr) -> bool {
        self.fake_holders.is_ip_in_ip_pool(ip)
            || self.external_pools.iter().any(|ext| ext.is_ip_in_ip_pool(ip))
    }
}

/// Complete V2Ray multi-upstream DNS router & FakeDNS coordinator (`v2ray-app-dns`).
pub struct DnsEngine {
    core: Arc<DnsEngineCore>,
    fake_dns_engine: Option<Arc<dyn FakeDnsEngine>>,
    cancel: CancellationToken,
    cleanup_started: AtomicBool,
}

impl Drop for DnsEngine {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

impl DnsEngine {
    pub fn build(cfg: &DnsConfig, instance: Option<InstanceHandle>) -> V2Result<Self> {
        Self::build_with_fs(cfg, instance, None)
    }

    #[allow(deprecated)]
    pub fn build_with_fs(
        cfg: &DnsConfig,
        instance: Option<InstanceHandle>,
        fs: Option<&dyn FileSystemCapability>,
    ) -> V2Result<Self> {
        let hosts = StaticHosts::from_proto(&cfg.static_hosts, &cfg.hosts)?;
        let global_client_ip = parse_client_ip_bytes(&cfg.client_ip)?;
        let global_qs =
            QueryStrategy::try_from(cfg.query_strategy).unwrap_or(QueryStrategy::UseIp);
        let global_disable_cache = cfg.disable_cache
            || CacheStrategy::try_from(cfg.cache_strategy) == Ok(CacheStrategy::CacheDisabled);
        let global_fallback = match FallbackStrategy::try_from(cfg.fallback_strategy) {
            Ok(fb) if fb != FallbackStrategy::Enabled => fb,
            _ if cfg.disable_fallback => FallbackStrategy::Disabled,
            _ if cfg.disable_fallback_if_match => FallbackStrategy::DisabledIfAnyMatch,
            _ => FallbackStrategy::Enabled,
        };

        // Synthesize unified `NameServer` list from deprecated `NameServers` + canonical `name_server`.
        let mut normalized_servers: Vec<ProtoNameServer> = cfg
            .name_servers
            .iter()
            .cloned()
            .map(|ep| ProtoNameServer {
                address: Some(ep),
                ..ProtoNameServer::default()
            })
            .collect();
        normalized_servers.extend(cfg.name_server.iter().cloned());

        if normalized_servers.is_empty() {
            normalized_servers.push(ProtoNameServer {
                address: Some(Destination::udp(Address::parse("localhost"), 53).to_proto()),
                ..ProtoNameServer::default()
            });
        }

        // Aggregate all inline FakeDNS pools across global `cfg.fake_dns` and per-server `ns.fake_dns`.
        let mut master_fake_holders = MultiFakeDnsPool::new();
        let mut fake_default: Option<Arc<dyn FakeDnsEngine>> = None;
        if let Some(global_fk) = &cfg.fake_dns {
            if !global_fk.pools.is_empty() {
                let default_multi = master_fake_holders.add_pool_multi(global_fk)?;
                fake_default = Some(Arc::new(default_multi) as Arc<dyn FakeDnsEngine>);
            }
        }

        let self_adapter_ptr = Arc::new(OnceLock::new());
        let mut external_fake_pools: Vec<Arc<dyn FakeDnsEngine>> = Vec::new();
        let mut clients = Vec::with_capacity(normalized_servers.len());
        let mut cached_resolvers = Vec::new();
        let mut client_tags = AHashSet::new();
        let mut domain_matcher = MphIndexMatcher::new();
        let mut rule_to_client = vec![0usize]; // index 0 is unused sentinel in `MphIndexMatcher`

        for mut ns in normalized_servers {
            let dest = match &ns.address {
                Some(ep) => {
                    // Note: proto `Endpoint` with `network == Unknown (0)` defaults to `Udp` in DNS!
                    let mut d = Destination::from_proto(ep)?;
                    if ep.network == 0 {
                        d.network = Network::Udp;
                    }
                    d
                }
                None => Destination::udp(Address::parse("localhost"), 53),
            };

            let is_localhost = dest
                .address
                .as_domain()
                .is_some_and(|d| d.eq_ignore_ascii_case("localhost"));
            let is_fakedns_addr = dest
                .address
                .as_domain()
                .is_some_and(|d| d.eq_ignore_ascii_case("fakedns"));

            if is_localhost {
                ns.prioritized_domain
                    .extend(default_localhost_priority_domains());
            }

            let qs = ns
                .query_strategy
                .and_then(|v| QueryStrategy::try_from(v).ok())
                .unwrap_or(global_qs);
            let mut query_opt = query_strategy_to_ip_option(qs);

            // Resolve per-server FakeDNS pool if `address == "fakedns"` or `ns.fake_dns.is_some()`.
            // REV-P0-18: Reuse any standalone registered `dyn FakeDnsEngine` feature on `InstanceHandle`
            // whenever no explicit inline pool is configured, eliminating FakeDNS split-brain!
            let server_fake_pool: Option<Arc<dyn FakeDnsEngine>> =
                if is_fakedns_addr || ns.fake_dns.is_some() {
                    let inline_proto = match ns.fake_dns.take() {
                        Some(p) if !p.pools.is_empty() => Some(p),
                        _ => match &cfg.fake_dns {
                            Some(g) if !g.pools.is_empty() => Some(g.clone()),
                            _ => None,
                        },
                    };
                    query_opt.fake_enable = true;

                    if let Some(pool_proto) = inline_proto {
                        let sub_multi = master_fake_holders.add_pool_multi(&pool_proto)?;
                        Some(Arc::new(sub_multi) as Arc<dyn FakeDnsEngine>)
                    } else if let Some(existing_standalone) = instance
                        .as_ref()
                        .and_then(|h| h.get_feature::<dyn FakeDnsEngine>())
                    {
                        external_fake_pools.push(Arc::clone(&existing_standalone));
                        Some(existing_standalone)
                    } else {
                        let mut synth = ProtoFakeDnsPoolMulti::default();
                        if query_opt.ipv4_enable {
                            synth.pools.push(ProtoFakeDnsPool {
                                ip_pool: DEFAULT_IPV4_FAKE_POOL.to_owned(),
                                lru_size: DEFAULT_FAKE_LRU_SIZE,
                            });
                        }
                        if query_opt.ipv6_enable {
                            synth.pools.push(ProtoFakeDnsPool {
                                ip_pool: DEFAULT_IPV6_FAKE_POOL.to_owned(),
                                lru_size: DEFAULT_FAKE_LRU_SIZE,
                            });
                        }
                        let sub_multi = master_fake_holders.add_pool_multi(&synth)?;
                        let fallback: Arc<dyn FakeDnsEngine> = Arc::new(sub_multi);
                        if let Some(inst) = &instance {
                            let deferred: Arc<dyn FakeDnsEngine> =
                                Arc::new(InstanceDeferredFakeDns {
                                    instance: inst.clone(),
                                    self_adapter_ptr: Arc::clone(&self_adapter_ptr),
                                    fallback,
                                });
                            external_fake_pools.push(Arc::clone(&deferred));
                            Some(deferred)
                        } else {
                            Some(fallback)
                        }
                    }
                } else {
                    None
                };

            let tag_str = if !ns.tag.is_empty() {
                ns.tag.clone()
            } else if !cfg.tag.is_empty() {
                cfg.tag.clone()
            } else {
                generate_system_dns_tag()
            };
            let tag_arc: Arc<str> = Arc::from(tag_str.as_str());
            client_tags.insert(Arc::clone(&tag_arc));

            let client_ip = if !ns.client_ip.is_empty() {
                parse_client_ip_bytes(&ns.client_ip)?
            } else {
                global_client_ip
            };

            let disable_cache = match ns
                .cache_strategy
                .and_then(|v| CacheStrategy::try_from(v).ok())
            {
                Some(cs) => cs == CacheStrategy::CacheDisabled,
                None => global_disable_cache,
            };

            let fallback_strategy = match ns
                .fallback_strategy
                .and_then(|v| FallbackStrategy::try_from(v).ok())
            {
                Some(fb) => fb,
                None if ns.skip_fallback => FallbackStrategy::Disabled,
                None => global_fallback,
            };

            // REV-P0-14: Hydrate any unexpanded `GeoIp` entries using `AppEnv::fs().read_asset(...)`!
            let mut expect_ips = Vec::with_capacity(ns.geoip.len());
            for g in &ns.geoip {
                let hydrated = hydrate_geoip(g, fs)?;
                expect_ips.push(ExpectedIpMatcher::from_proto(&hydrated)?);
            }

            let backend =
                build_upstream_backend(dest, server_fake_pool.clone(), instance.clone())?;
            if let UpstreamBackend::CachedWire(ref resolver) = backend {
                cached_resolvers.push(Arc::clone(resolver));
            }
            let fake_override = if backend.is_pure_fakedns() {
                None
            } else {
                server_fake_pool
            };

            let client_idx = clients.len();
            // REV-P0-14: Hydrate any unexpanded `geosite:`/`ext:` priority domain entries via `fs`!
            for pd in &ns.prioritized_domain {
                if pd.r#type != DomainMatchingType::Regex as i32 {
                    if let Some((file_path, code)) = parse_geosite_priority_marker(&pd.domain) {
                        let gs = GeoSite {
                            code,
                            file_path,
                            ..GeoSite::default()
                        };
                        for hydrated_dom in hydrate_geosite(&gs, fs)? {
                            let hpd = router_domain_to_priority_domain(hydrated_dom);
                            let matcher = build_dns_matcher(hpd.r#type, &hpd.domain)?;
                            let rule_id = domain_matcher.add(matcher) as usize;
                            if rule_to_client.len() <= rule_id {
                                rule_to_client.resize(rule_id + 1, 0);
                            }
                            rule_to_client[rule_id] = client_idx;
                        }
                        continue;
                    }
                }
                let matcher = build_dns_matcher(pd.r#type, &pd.domain)?;
                let rule_id = domain_matcher.add(matcher) as usize;
                if rule_to_client.len() <= rule_id {
                    rule_to_client.resize(rule_id + 1, 0);
                }
                rule_to_client[rule_id] = client_idx;
            }

            clients.push(NameServerClient {
                backend,
                fake_override,
                tag: tag_arc,
                client_ip,
                query_strategy: query_opt,
                disable_cache,
                fallback_strategy,
                expect_ips,
            });
        }

        domain_matcher.build();

        let core = Arc::new(DnsEngineCore {
            hosts,
            clients,
            cached_resolvers,
            client_tags,
            domain_matcher,
            rule_to_client,
        });

        let fake_dns_engine =
            if master_fake_holders.is_empty() && external_fake_pools.is_empty() {
                None
            } else {
                let adapter: Arc<dyn FakeDnsEngine> = Arc::new(DnsFakeDnsAdapter {
                    core: Arc::clone(&core),
                    fake_holders: Arc::new(master_fake_holders),
                    external_pools: external_fake_pools,
                    fake_default,
                });
                let _ = self_adapter_ptr.set(Arc::as_ptr(&adapter) as *const () as usize);
                Some(adapter)
            };

        Ok(Self {
            core,
            fake_dns_engine,
            cancel: CancellationToken::new(),
            cleanup_started: AtomicBool::new(false),
        })
    }

    pub fn evict_expired_caches(&self) -> usize {
        self.core
            .cached_resolvers
            .iter()
            .map(|r| r.evict_expired())
            .sum()
    }
}

#[async_trait]
impl Feature for DnsEngine {
    fn name(&self) -> &'static str {
        "v2ray-app-dns"
    }

    async fn start(&self) -> V2Result<()> {
        // REV-P1-09: Periodic 60s expired DNS cache eviction task, cancelled cleanly on `close()` / `Drop`.
        if !self.core.cached_resolvers.is_empty()
            && self
                .cleanup_started
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        {
            let resolvers = self.core.cached_resolvers.clone();
            let cancel = self.cancel.clone();
            tokio::spawn(async move {
                let mut ticker = tokio::time::interval(DNS_CACHE_CLEANUP_INTERVAL);
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                // Skip immediate tick at t = 0
                ticker.tick().await;
                loop {
                    tokio::select! {
                        biased;
                        () = cancel.cancelled() => break,
                        _ = ticker.tick() => {
                            for resolver in &resolvers {
                                resolver.evict_expired();
                            }
                        }
                    }
                }
            });
        }
        Ok(())
    }

    async fn close(&self) -> V2Result<()> {
        self.cancel.cancel();
        Ok(())
    }
}

#[async_trait]
impl DnsClient for DnsEngine {
    async fn lookup_ip(&self, raw_domain: &str, opt: IpOption) -> V2Result<Vec<IpAddr>> {
        let mut domain = raw_domain.trim().trim_end_matches('.').to_owned();
        if domain.is_empty() {
            return Err(V2Error::config("DNS lookup domain must not be empty"));
        }

        // Fast literal IP bypass
        if let Ok(ip) = domain.parse::<IpAddr>() {
            if (ip.is_ipv4() && opt.ipv4_enable) || (ip.is_ipv6() && opt.ipv6_enable) {
                return Ok(vec![ip]);
            }
            return Err(V2Error::NotFound("IP family disabled by IpOption".into()));
        }

        // Stage 1: StaticHosts lookup (with 5-level alias unwrapping & CNAME domain rewrite).
        match self.core.hosts.lookup(&domain, opt) {
            StaticLookupResult::Ips(ips) => return Ok(ips),
            StaticLookupResult::EmptyFiltered => {
                return Err(V2Error::NotFound(format!(
                    "static_hosts matched `{domain}` with empty IP family"
                )));
            }
            StaticLookupResult::ProxiedDomain(alias) => {
                domain = alias;
            }
            StaticLookupResult::NotFound => {}
        }

        // Stage 2: Ordered upstream NameServers with `expectIPs` & authoritative RCode termination.
        let ordered = self.core.sort_client_indices(&domain, opt);
        let mut last_err: Option<V2Error> = None;

        for idx in ordered {
            match self.core.clients[idx].query_ip(&domain, opt).await {
                Ok(ips) if !ips.is_empty() => return Ok(ips),
                Ok(_) => {
                    // Empty answer (e.g. AAAA on IPv4-only domain) -> authoritative empty, stop fallback!
                    return Err(V2Error::NotFound(format!(
                        "empty DNS response for `{domain}`"
                    )));
                }
                Err(QueryError::Fallback(err)) => {
                    last_err = Some(err);
                    continue;
                }
                Err(QueryError::Authoritative(err)) => {
                    return Err(err);
                }
            }
        }

        Err(last_err.unwrap_or_else(|| {
            V2Error::NotFound(format!("no DNS servers returned records for `{domain}`"))
        }))
    }

    fn is_own_link(&self, ctx: &SessionContext) -> bool {
        ctx.inbound_tag()
            .is_some_and(|tag| self.core.client_tags.contains(tag))
    }

    fn as_fake_dns(&self) -> Option<Arc<dyn FakeDnsEngine>> {
        self.fake_dns_engine.clone()
    }
}

// ============================================================================
// V5 `SimplifiedConfig` -> Canonical `v2ray.core.app.dns.Config` Converter
// ============================================================================

fn parse_ip_str_bytes(s: &str) -> V2Result<Vec<u8>> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    match trimmed
        .parse::<IpAddr>()
        .map_err(|_| V2Error::config(format!("invalid IP `{trimmed}` in simplified DNS config")))?
    {
        IpAddr::V4(v4) => Ok(v4.octets().to_vec()),
        IpAddr::V6(v6) => Ok(v6.octets().to_vec()),
    }
}

pub fn convert_simplified_dns_config(simp: SimplifiedDnsConfig) -> V2Result<DnsConfig> {
    convert_simplified_dns_config_with_fs(simp, None)
}

#[allow(deprecated)]
pub fn convert_simplified_dns_config_with_fs(
    simp: SimplifiedDnsConfig,
    fs: Option<&dyn FileSystemCapability>,
) -> V2Result<DnsConfig> {
    let client_ip = parse_ip_str_bytes(&simp.client_ip)?;
    let mut static_hosts = Vec::with_capacity(simp.static_hosts.len());
    for sh in simp.static_hosts {
        let mut ips = Vec::with_capacity(sh.ip.len());
        for ip_s in &sh.ip {
            ips.push(parse_ip_str_bytes(ip_s)?);
        }
        static_hosts.push(HostMapping {
            r#type: sh.r#type,
            domain: sh.domain,
            ip: ips,
            proxied_domain: sh.proxied_domain,
        });
    }

    let mut name_server = Vec::with_capacity(simp.name_server.len());
    for sns in simp.name_server {
        let ns_cip = parse_ip_str_bytes(&sns.client_ip)?;
        let mut prioritized: Vec<PriorityDomain> = sns
            .prioritized_domain
            .into_iter()
            .map(|p| PriorityDomain {
                r#type: p.r#type,
                domain: p.domain,
            })
            .collect();

        // Map `geo_domain` entries into `PriorityDomain` (`dns.go:matcherTypeMap`):
        // - If already expanded (`!gs.domain.is_empty()`), map directly.
        // - If `fs` is provided, hydrate immediately from `geosite.dat` / `gs.file_path`.
        // - If `fs` is `None` (converter phase), preserve unexpanded `geosite:` / `ext:` marker
        //   so `DnsEngine::build_with_fs` hydrates it with `AppEnv::fs()`!
        for gs in sns.geo_domain {
            if !gs.domain.is_empty() {
                for d in gs.domain {
                    prioritized.push(router_domain_to_priority_domain(d));
                }
            } else if fs.is_some() {
                for d in hydrate_geosite(&gs, fs)? {
                    prioritized.push(router_domain_to_priority_domain(d));
                }
            } else {
                let raw_code = if !gs.code.trim().is_empty() {
                    gs.code.trim()
                } else {
                    gs.country_code.trim()
                };
                if !raw_code.is_empty() {
                    let marker = if gs.file_path.trim().is_empty() {
                        format!("geosite:{raw_code}")
                    } else {
                        format!("ext:{}:{raw_code}", gs.file_path.trim())
                    };
                    prioritized.push(PriorityDomain {
                        r#type: DomainMatchingType::Subdomain as i32,
                        domain: marker,
                    });
                }
            }
        }

        let mut geoips = Vec::with_capacity(sns.geoip.len());
        for g in sns.geoip {
            if fs.is_some() {
                geoips.push(hydrate_geoip(&g, fs)?);
            } else {
                geoips.push(g);
            }
        }

        let orig_rules = sns
            .original_rules
            .into_iter()
            .map(|r| v2ray_proto::v2ray::core::app::dns::name_server::OriginalRule {
                rule: r.rule,
                size: r.size,
            })
            .collect();

        name_server.push(ProtoNameServer {
            address: sns.address,
            client_ip: ns_cip,
            tag: sns.tag,
            prioritized_domain: prioritized,
            geoip: geoips,
            original_rules: orig_rules,
            fake_dns: sns.fake_dns,
            skip_fallback: sns.skip_fallback,
            query_strategy: sns.query_strategy,
            cache_strategy: sns.cache_strategy,
            fallback_strategy: sns.fallback_strategy,
        });
    }

    Ok(DnsConfig {
        name_servers: Vec::new(),
        name_server,
        hosts: HashMap::new(),
        client_ip,
        static_hosts,
        fake_dns: simp.fake_dns,
        tag: simp.tag,
        domain_matcher: simp.domain_matcher,
        disable_cache: simp.disable_cache,
        disable_fallback: simp.disable_fallback,
        disable_fallback_if_match: simp.disable_fallback_if_match,
        query_strategy: simp.query_strategy,
        cache_strategy: simp.cache_strategy,
        fallback_strategy: simp.fallback_strategy,
    })
}

pub fn register(reg: &mut ComponentRegistry) {
    reg.register_simplified_converter(SimplifiedDnsConfig::full_name(), |any| {
        let simp: SimplifiedDnsConfig = unpack_any(any)?;
        let canonical = convert_simplified_dns_config(simp)?;
        Ok(pack_any(&canonical))
    });

    reg.register_app(ProtoFakeDnsPool::full_name(), |any, _env, handle| {
        let cfg: ProtoFakeDnsPool = unpack_any(any)?;
        let holder = Arc::new(FakeDnsHolder::from_proto(&cfg)?);
        handle.add_feature::<dyn FakeDnsEngine>(Arc::clone(&holder) as _, holder)
    });

    reg.register_app(ProtoFakeDnsPoolMulti::full_name(), |any, _env, handle| {
        let cfg: ProtoFakeDnsPoolMulti = unpack_any(any)?;
        let multi = Arc::new(MultiFakeDnsPool::from_proto(&cfg)?);
        handle.add_feature::<dyn FakeDnsEngine>(Arc::clone(&multi) as _, multi)
    });

    reg.register_app(DnsConfig::full_name(), |any, env, handle| {
        let cfg: DnsConfig = unpack_any(any)?;
        let engine = Arc::new(DnsEngine::build_with_fs(
            &cfg,
            Some(handle.clone()),
            Some(env.fs().as_ref()),
        )?);
        handle.add_feature::<dyn DnsClient>(Arc::clone(&engine) as _, Arc::clone(&engine) as _)?;

        // Re-entrantly register `FakeDnsEngine` inside `require_features` if not already present
        // (mirrors Go `app/dns/dns.go:215-224` and exercises `InstanceKernel` lock-free fixpoint draining!).
        if engine.as_fake_dns().is_some() {
            let h2 = handle.clone();
            handle.require_features::<Arc<dyn DnsClient>, _>(move |dns_client| {
                if h2.get_feature::<dyn FakeDnsEngine>().is_none() {
                    if let Some(fk) = dns_client.as_fake_dns() {
                        h2.add_feature::<dyn FakeDnsEngine>(Arc::clone(&fk), fk)?;
                    }
                }
                Ok(())
            })?;
        }
        Ok(())
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::{Header, Message, ResponseCode};
    use hickory_proto::rr::rdata::A;
    use hickory_proto::rr::{RData, Record};
    use hickory_proto::serialize::binary::BinDecodable;
    use std::net::SocketAddr;
    use std::path::Path;
    use v2ray_core::Instance;
    use v2ray_proto::v2ray::core::app::dns::SimplifiedNameServer;
    use v2ray_proto::v2ray::core::Config as MasterConfig;

    async fn spawn_udp_dns_mock(answer_ip: Option<Ipv4Addr>, rcode: ResponseCode) -> SocketAddr {
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let local = sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
                let req = Message::from_bytes(&buf[..n]).unwrap();
                let mut resp = Message::new();
                let mut hdr = Header::response_from_request(req.header());
                hdr.set_response_code(rcode);
                resp.set_header(hdr);
                for q in req.queries() {
                    resp.add_query(q.clone());
                    if let Some(ip) = answer_ip {
                        resp.add_answer(Record::from_rdata(
                            q.name().clone(),
                            300,
                            RData::A(A(ip)),
                        ));
                    }
                }
                let _ = sock.send_to(&resp.to_vec().unwrap(), peer).await;
            }
        });
        local
    }

    struct InMemoryAssetsFs {
        assets: HashMap<String, Vec<u8>>,
    }

    impl FileSystemCapability for InMemoryAssetsFs {
        fn base_dir(&self) -> Option<&Path> {
            None
        }

        fn read_asset(&self, name: &str) -> V2Result<Vec<u8>> {
            self.assets
                .get(name)
                .cloned()
                .ok_or_else(|| V2Error::NotFound(format!("asset `{name}` not found")))
        }

        fn read_file(&self, path: &Path) -> V2Result<Vec<u8>> {
            Err(V2Error::NotFound(format!("file `{}` not found", path.display())))
        }
    }

    #[tokio::test]
    async fn dns_engine_expect_ips_fallback_is_own_link_and_reentrant_fakedns_registration() {
        // Server 1: prioritized for `cn.test`, but returns polluted `99.99.99.99` which FAILS `expectIPs` (`223.5.5.0/24`)!
        let srv_polluted =
            spawn_udp_dns_mock(Some(Ipv4Addr::new(99, 99, 99, 99)), ResponseCode::NoError).await;
        // Server 2: fallback server returning clean `223.5.5.5`!
        let srv_clean =
            spawn_udp_dns_mock(Some(Ipv4Addr::new(223, 5, 5, 5)), ResponseCode::NoError).await;
        // Server 3: authoritative NXDOMAIN server for `nx.test` (MUST NOT fall back to Server 2!).
        let srv_nx = spawn_udp_dns_mock(None, ResponseCode::NXDomain).await;

        let cfg = DnsConfig {
            tag: "dns-global-tag".to_owned(),
            name_server: vec![
                // FakeDNS server (skipped when `fake_enable == false`, used when `fake_enable == true`!)
                ProtoNameServer {
                    address: Some(Destination::udp(Address::parse("fakedns"), 0).to_proto()),
                    ..ProtoNameServer::default()
                },
                ProtoNameServer {
                    address: Some(
                        Destination::udp(
                            Address::parse(&format!("udp+local://{srv_polluted}")),
                            srv_polluted.port(),
                        )
                        .to_proto(),
                    ),
                    tag: "dns-cn-server".to_owned(),
                    prioritized_domain: vec![PriorityDomain {
                        r#type: DomainMatchingType::Subdomain as i32,
                        domain: "cn.test".to_owned(),
                    }],
                    geoip: vec![GeoIp {
                        cidr: vec![Cidr {
                            ip: vec![223, 5, 5, 0],
                            prefix: 24,
                            ip_addr: String::new(),
                        }],
                        ..GeoIp::default()
                    }],
                    fallback_strategy: Some(FallbackStrategy::Disabled as i32),
                    ..ProtoNameServer::default()
                },
                ProtoNameServer {
                    address: Some(
                        Destination::udp(
                            Address::parse(&format!("udp+local://{srv_nx}")),
                            srv_nx.port(),
                        )
                        .to_proto(),
                    ),
                    prioritized_domain: vec![PriorityDomain {
                        r#type: DomainMatchingType::Full as i32,
                        domain: "nx.test".to_owned(),
                    }],
                    fallback_strategy: Some(FallbackStrategy::Disabled as i32),
                    ..ProtoNameServer::default()
                },
                ProtoNameServer {
                    address: Some(
                        Destination::udp(
                            Address::parse(&format!("udp+local://{srv_clean}")),
                            srv_clean.port(),
                        )
                        .to_proto(),
                    ),
                    ..ProtoNameServer::default()
                },
            ],
            ..DnsConfig::default()
        };

        let mut reg = ComponentRegistry::new();
        register(&mut reg);
        let mut master = MasterConfig::default();
        master.app.push(pack_any(&cfg));

        let inst = Instance::new(master, Arc::new(reg)).await.unwrap();
        inst.start().await.unwrap();
        let dns = inst
            .get_feature::<dyn DnsClient>()
            .expect("DnsClient registered");
        let fake = inst
            .get_feature::<dyn FakeDnsEngine>()
            .expect("FakeDnsEngine re-entrantly registered");

        // 1. `is_own_link` recognizes per-server and global DNS tags!
        assert!(dns.is_own_link(&SessionContext::with_inbound_tag("dns-cn-server")));
        assert!(dns.is_own_link(&SessionContext::with_inbound_tag("dns-global-tag")));
        assert!(!dns.is_own_link(&SessionContext::with_inbound_tag("socks-in")));

        // 2. Normal query (`fake_enable: false`) skips `fakedns`, tries `srv_polluted`, rejects `99.99.99.99`
        // via `expectIPs`, and falls back to `srv_clean` (`223.5.5.5`)!
        let opt_v4 = IpOption {
            ipv4_enable: true,
            ipv6_enable: false,
            fake_enable: false,
        };
        let ips = dns.lookup_ip("app.cn.test", opt_v4).await.unwrap();
        assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5))]);

        // 3. Authoritative `NXDOMAIN` on `nx.test` terminates immediately without falling back to `srv_clean`!
        assert!(dns.lookup_ip("nx.test", opt_v4).await.is_err());

        // 4. `fake_enable: true` allocates from FakeDNS pool (`198.18.0.0/15`) and reverse-maps via `FakeDnsEngine`!
        let fake_ips = dns
            .lookup_ip(
                "tun-target.example.org",
                IpOption {
                    ipv4_enable: true,
                    ipv6_enable: false,
                    fake_enable: true,
                },
            )
            .await
            .unwrap();
        assert_eq!(fake_ips.len(), 1);
        assert!(fake.is_ip_in_ip_pool(fake_ips[0]));
        assert_eq!(
            fake.get_domain_from_fake_dns(fake_ips[0]).as_deref(),
            Some("tun-target.example.org")
        );

        inst.close().await.unwrap();
    }

    #[test]
    fn expected_ip_matcher_merges_intervals_and_binary_searches() {
        let geo = GeoIp {
            cidr: vec![
                // Adjacent /25 halves that MUST merge into a single 10.0.0.0..=10.0.0.255 interval!
                Cidr {
                    ip: vec![10, 0, 0, 0],
                    prefix: 25,
                    ip_addr: String::new(),
                },
                Cidr {
                    ip: vec![10, 0, 0, 128],
                    prefix: 25,
                    ip_addr: String::new(),
                },
                // Overlapping /26 inside the merged /24
                Cidr {
                    ip: vec![10, 0, 0, 64],
                    prefix: 26,
                    ip_addr: String::new(),
                },
                // Disjoint /24
                Cidr {
                    ip: vec![223, 5, 5, 0],
                    prefix: 24,
                    ip_addr: String::new(),
                },
                // Adjacent IPv6 /65 halves merging into 2001:db8::/64
                Cidr {
                    ip: "2001:db8::".parse::<Ipv6Addr>().unwrap().octets().to_vec(),
                    prefix: 65,
                    ip_addr: String::new(),
                },
                Cidr {
                    ip: "2001:db8:0:0:8000::"
                        .parse::<Ipv6Addr>()
                        .unwrap()
                        .octets()
                        .to_vec(),
                    prefix: 65,
                    ip_addr: String::new(),
                },
            ],
            inverse_match: false,
            ..GeoIp::default()
        };

        let matcher = ExpectedIpMatcher::from_proto(&geo).unwrap();
        assert_eq!(matcher.v4.len(), 2, "adjacent & overlapping v4 CIDRs must merge");
        assert_eq!(matcher.v6.len(), 1, "adjacent v6 CIDRs must merge");

        assert!(matcher.matches("10.0.0.1".parse().unwrap()));
        assert!(matcher.matches("10.0.0.255".parse().unwrap()));
        assert!(!matcher.matches("10.0.1.0".parse().unwrap()));
        assert!(matcher.matches("223.5.5.5".parse().unwrap()));
        // IPv4-mapped IPv6 unwraps cleanly
        assert!(matcher.matches("::ffff:223.5.5.5".parse().unwrap()));
        assert!(matcher.matches("2001:db8::abcd:1234".parse().unwrap()));
        assert!(!matcher.matches("2001:db9::1".parse().unwrap()));

        let mut inv_geo = geo;
        inv_geo.inverse_match = true;
        let inv = ExpectedIpMatcher::from_proto(&inv_geo).unwrap();
        assert!(!inv.matches("10.0.0.5".parse().unwrap()));
        assert!(inv.matches("8.8.8.8".parse().unwrap()));
    }

    #[tokio::test]
    async fn rev_p0_14_simplified_dns_hydrates_geoip_and_geosite_from_app_env_fs() {
        let srv_cn =
            spawn_udp_dns_mock(Some(Ipv4Addr::new(114, 114, 114, 114)), ResponseCode::NoError)
                .await;
        let srv_fallback =
            spawn_udp_dns_mock(Some(Ipv4Addr::new(8, 8, 8, 8)), ResponseCode::NoError).await;

        let geoip_dat = GeoIpList {
            entry: vec![GeoIp {
                country_code: "CN".to_owned(),
                cidr: vec![Cidr {
                    ip: vec![114, 114, 114, 0],
                    prefix: 24,
                    ip_addr: String::new(),
                }],
                ..GeoIp::default()
            }],
        }
        .encode_to_vec();

        let geosite_dat = GeoSiteList {
            entry: vec![GeoSite {
                country_code: "CN".to_owned(),
                domain: vec![
                    Domain {
                        r#type: domain::Type::RootDomain as i32,
                        value: "cn-clean.example".to_owned(),
                        attribute: Vec::new(),
                    },
                    Domain {
                        r#type: domain::Type::RootDomain as i32,
                        value: "cn-ad.example".to_owned(),
                        attribute: vec![domain::Attribute {
                            key: "ads".to_owned(),
                            typed_value: Some(domain::attribute::TypedValue::BoolValue(true)),
                        }],
                    },
                ],
                ..GeoSite::default()
            }],
        }
        .encode_to_vec();

        let mut assets = HashMap::new();
        assets.insert("geoip.dat".to_owned(), geoip_dat);
        assets.insert("geosite.dat".to_owned(), geosite_dat);
        let fs: Arc<dyn FileSystemCapability> = Arc::new(InMemoryAssetsFs { assets });

        let simp = SimplifiedDnsConfig {
            name_server: vec![
                SimplifiedNameServer {
                    address: Some(
                        Destination::udp(
                            Address::parse(&format!("udp+local://{srv_cn}")),
                            srv_cn.port(),
                        )
                        .to_proto(),
                    ),
                    // Unexpanded V5 `geo_domain` with `@!ads` attribute filter & unexpanded `geoip:cn`!
                    geo_domain: vec![GeoSite {
                        code: "cn@!ads".to_owned(),
                        ..GeoSite::default()
                    }],
                    geoip: vec![GeoIp {
                        code: "cn".to_owned(),
                        ..GeoIp::default()
                    }],
                    fallback_strategy: Some(FallbackStrategy::Disabled as i32),
                    ..SimplifiedNameServer::default()
                },
                SimplifiedNameServer {
                    address: Some(
                        Destination::udp(
                            Address::parse(&format!("udp+local://{srv_fallback}")),
                            srv_fallback.port(),
                        )
                        .to_proto(),
                    ),
                    ..SimplifiedNameServer::default()
                },
            ],
            ..SimplifiedDnsConfig::default()
        };

        let mut reg = ComponentRegistry::new();
        register(&mut reg);
        let mut master = MasterConfig::default();
        master.app.push(pack_any(&simp));

        let inst = Instance::new_with_fs(master, Arc::new(reg), fs)
            .await
            .unwrap();
        let dns = inst.get_feature::<dyn DnsClient>().unwrap();
        let opt = IpOption {
            ipv4_enable: true,
            ipv6_enable: false,
            fake_enable: false,
        };

        // `sub.cn-clean.example` matches hydrated `geosite:cn@!ads` and passes hydrated `geoip:cn` (`114.114.114.0/24`)!
        assert_eq!(
            dns.lookup_ip("sub.cn-clean.example", opt).await.unwrap(),
            vec![IpAddr::V4(Ipv4Addr::new(114, 114, 114, 114))]
        );
        // `cn-ad.example` was filtered out by `@!ads` -> goes straight to fallback `8.8.8.8`!
        assert_eq!(
            dns.lookup_ip("cn-ad.example", opt).await.unwrap(),
            vec![IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))]
        );
    }

    #[test]
    fn rev_p0_17_dns_engine_rejects_non_local_quic_scheme() {
        let cfg = DnsConfig {
            name_server: vec![ProtoNameServer {
                address: Some(
                    Destination::udp(Address::parse("quic://dns.adguard.com:853"), 853).to_proto(),
                ),
                ..ProtoNameServer::default()
            }],
            ..DnsConfig::default()
        };
        assert!(
            DnsEngine::build(&cfg, None).is_err(),
            "REV-P0-17: DnsEngine must reject non-local quic:// URLs"
        );
    }

    #[tokio::test]
    async fn rev_p0_18_dns_reuses_standalone_fakedns_in_either_app_order() {
        let standalone_pool = ProtoFakeDnsPool {
            ip_pool: "198.19.0.0/16".to_owned(),
            lru_size: 1024,
        };
        let dns_cfg = DnsConfig {
            name_server: vec![ProtoNameServer {
                address: Some(Destination::udp(Address::parse("fakedns"), 0).to_proto()),
                ..ProtoNameServer::default()
            }],
            ..DnsConfig::default()
        };

        for standalone_first in [true, false] {
            let mut reg = ComponentRegistry::new();
            register(&mut reg);
            let mut master = MasterConfig::default();
            if standalone_first {
                master.app.push(pack_any(&standalone_pool));
                master.app.push(pack_any(&dns_cfg));
            } else {
                master.app.push(pack_any(&dns_cfg));
                master.app.push(pack_any(&standalone_pool));
            }

            let inst = Instance::new(master, Arc::new(reg)).await.unwrap();
            let dns = inst.get_feature::<dyn DnsClient>().unwrap();
            let fake = inst.get_feature::<dyn FakeDnsEngine>().unwrap();

            let ips = dns
                .lookup_ip(
                    "shared-pool.example",
                    IpOption {
                        ipv4_enable: true,
                        ipv6_enable: false,
                        fake_enable: true,
                    },
                )
                .await
                .unwrap();
            assert_eq!(ips.len(), 1);
            // MUST come from standalone `198.19.0.0/16`, NOT a split-brain `198.18.0.0/15` pool!
            match ips[0] {
                IpAddr::V4(v4) => assert_eq!(
                    &v4.octets()[..2],
                    &[198, 19],
                    "expected IP from standalone 198.19.0.0/16 (standalone_first={standalone_first}), got {v4}"
                ),
                other => panic!("expected IPv4, got {other}"),
            }
            assert!(fake.is_ip_in_ip_pool(ips[0]));
            assert_eq!(
                fake.get_domain_from_fake_dns(ips[0]).as_deref(),
                Some("shared-pool.example"),
                "standalone FakeDnsEngine must reverse-resolve IP allocated via DnsClient (standalone_first={standalone_first})"
            );
        }
    }

    #[test]
    fn rev_p1_09_as_fake_dns_selects_pool_by_domain_priority_rules() {
        let cfg = DnsConfig {
            name_server: vec![
                ProtoNameServer {
                    address: Some(Destination::udp(Address::parse("fakedns"), 0).to_proto()),
                    prioritized_domain: vec![PriorityDomain {
                        r#type: DomainMatchingType::Subdomain as i32,
                        domain: "cn.example".to_owned(),
                    }],
                    fake_dns: Some(ProtoFakeDnsPoolMulti {
                        pools: vec![ProtoFakeDnsPool {
                            ip_pool: "198.18.10.0/24".to_owned(),
                            lru_size: 64,
                        }],
                    }),
                    fallback_strategy: Some(FallbackStrategy::Disabled as i32),
                    ..ProtoNameServer::default()
                },
                ProtoNameServer {
                    address: Some(Destination::udp(Address::parse("fakedns"), 0).to_proto()),
                    fake_dns: Some(ProtoFakeDnsPoolMulti {
                        pools: vec![ProtoFakeDnsPool {
                            ip_pool: "198.18.20.0/24".to_owned(),
                            lru_size: 64,
                        }],
                    }),
                    ..ProtoNameServer::default()
                },
            ],
            ..DnsConfig::default()
        };

        let engine = DnsEngine::build(&cfg, None).unwrap();
        let fk = engine.as_fake_dns().unwrap();

        let cn_ips = fk.get_fake_ip_for_domain3("api.cn.example", true, false);
        assert_eq!(cn_ips.len(), 1);
        assert!(cn_ips[0].to_string().starts_with("198.18.10."));
        assert_eq!(
            fk.get_domain_from_fake_dns(cn_ips[0]).as_deref(),
            Some("api.cn.example")
        );

        let global_ips = fk.get_fake_ip_for_domain3("other.org", true, false);
        assert_eq!(global_ips.len(), 1);
        assert!(global_ips[0].to_string().starts_with("198.18.20."));
        assert_eq!(
            fk.get_domain_from_fake_dns(global_ips[0]).as_deref(),
            Some("other.org")
        );
    }

    #[tokio::test]
    async fn rev_p0_16_local_tcp_dns_with_hostname_never_deadlocks_recursing_into_self() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut lbuf = [0u8; 2];
                    if stream.read_exact(&mut lbuf).await.is_err() {
                        return;
                    }
                    let qlen = u16::from_be_bytes(lbuf) as usize;
                    let mut qwire = vec![0u8; qlen];
                    if stream.read_exact(&mut qwire).await.is_err() {
                        return;
                    }
                    let req = Message::from_bytes(&qwire).unwrap();
                    let mut resp = Message::new();
                    let mut hdr = Header::response_from_request(req.header());
                    hdr.set_response_code(ResponseCode::NoError);
                    resp.set_header(hdr);
                    for q in req.queries() {
                        resp.add_query(q.clone());
                        resp.add_answer(Record::from_rdata(
                            q.name().clone(),
                            60,
                            RData::A(A(Ipv4Addr::new(10, 20, 30, 40))),
                        ));
                    }
                    let ans = resp.to_vec().unwrap();
                    let framed = TcpDnsTransport::encode_tcp_dns_frame(&ans).unwrap();
                    let _ = stream.write_all(&framed).await;
                });
            }
        });

        // Register a `DnsEngine` whose ONLY upstream is `tcp+local://localhost:{tcp_port}`
        // AND uses unexpanded `geoip:private` (hydrated via builtin fallback without `geoip.dat`).
        let cfg = DnsConfig {
            name_server: vec![ProtoNameServer {
                address: Some(
                    Destination::tcp(
                        Address::parse(&format!("tcp+local://localhost:{tcp_port}")),
                        tcp_port,
                    )
                    .to_proto(),
                ),
                geoip: vec![GeoIp {
                    code: "private".to_owned(),
                    ..GeoIp::default()
                }],
                ..ProtoNameServer::default()
            }],
            ..DnsConfig::default()
        };

        let mut reg = ComponentRegistry::new();
        register(&mut reg);
        let mut master = MasterConfig::default();
        master.app.push(pack_any(&cfg));

        let empty_fs: Arc<dyn FileSystemCapability> = Arc::new(InMemoryAssetsFs {
            assets: HashMap::new(),
        });
        let inst = Instance::new_with_fs(master, Arc::new(reg), empty_fs)
            .await
            .unwrap();
        let dns = inst.get_feature::<dyn DnsClient>().unwrap();

        let ips = tokio::time::timeout(
            Duration::from_secs(3),
            dns.lookup_ip(
                "no-deadlock.example",
                IpOption {
                    ipv4_enable: true,
                    ipv6_enable: false,
                    fake_enable: false,
                },
            ),
        )
        .await
        .expect("REV-P0-16: local TCP DNS hostname lookup must not deadlock calling DnsClient")
        .unwrap();
        assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(10, 20, 30, 40))]);
    }
}
