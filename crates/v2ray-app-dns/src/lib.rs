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
use prost::Name;
use rand::Rng;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use url::Url;
use v2ray_common::strmatcher::MphIndexMatcher;
use v2ray_common::{Address, Destination, Network, SessionContext, V2Error, V2Result};
use v2ray_core::{
    ComponentRegistry, DnsClient, FakeDnsEngine, Feature, InstanceHandle, IpOption,
};
use v2ray_proto::{pack_any, unpack_any};
use v2ray_proto::v2ray::core::app::dns::fakedns::{
    FakeDnsPool as ProtoFakeDnsPool, FakeDnsPoolMulti as ProtoFakeDnsPoolMulti,
};
use v2ray_proto::v2ray::core::app::dns::{
    name_server::PriorityDomain, CacheStrategy, Config as DnsConfig, DomainMatchingType,
    FallbackStrategy, HostMapping, NameServer as ProtoNameServer, QueryStrategy,
    SimplifiedConfig as SimplifiedDnsConfig,
};
use v2ray_proto::v2ray::core::app::router::routercommon::{Cidr, GeoIp};

// ============================================================================
// Lightweight Self-Contained `ExpectedIpMatcher` (`expect_ips` GeoIP Fence)
// ============================================================================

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
        v4.sort_unstable();
        v6.sort_unstable();
        Ok(Self {
            v4: v4.into_boxed_slice(),
            v6: v6.into_boxed_slice(),
            inverse: geo.inverse_match,
        })
    }

    fn push_cidr(
        cidr: &Cidr,
        v4: &mut Vec<(u32, u32)>,
        v6: &mut Vec<(u128, u128)>,
    ) -> V2Result<()> {
        match cidr.ip.len() {
            4 => {
                if cidr.prefix > 32 {
                    return Err(V2Error::config("DNS expectIPs IPv4 prefix > 32"));
                }
                let bits = Ipv4Addr::new(cidr.ip[0], cidr.ip[1], cidr.ip[2], cidr.ip[3]).to_bits();
                let (lo, hi) = if cidr.prefix == 0 {
                    (0, u32::MAX)
                } else if cidr.prefix == 32 {
                    (bits, bits)
                } else {
                    let mask = !0u32 << (32 - cidr.prefix);
                    let lo = bits & mask;
                    (lo, lo | !mask)
                };
                v4.push((lo, hi));
                Ok(())
            }
            16 => {
                if cidr.prefix > 128 {
                    return Err(V2Error::config("DNS expectIPs IPv6 prefix > 128"));
                }
                let mut oct = [0u8; 16];
                oct.copy_from_slice(&cidr.ip);
                let ip6 = Ipv6Addr::from(oct);
                if let (Some(mapped), true) = (ip6.to_ipv4_mapped(), cidr.prefix >= 96) {
                    let bits = mapped.to_bits();
                    let p = cidr.prefix - 96;
                    let (lo, hi) = if p == 0 {
                        (0, u32::MAX)
                    } else if p == 32 {
                        (bits, bits)
                    } else {
                        let mask = !0u32 << (32 - p);
                        let lo = bits & mask;
                        (lo, lo | !mask)
                    };
                    v4.push((lo, hi));
                } else {
                    let bits = ip6.to_bits();
                    let (lo, hi) = if cidr.prefix == 0 {
                        (0, u128::MAX)
                    } else if cidr.prefix == 128 {
                        (bits, bits)
                    } else {
                        let mask = !0u128 << (128 - cidr.prefix);
                        let lo = bits & mask;
                        (lo, lo | !mask)
                    };
                    v6.push((lo, hi));
                }
                Ok(())
            }
            n => Err(V2Error::config(format!(
                "invalid IP byte length `{n}` in DNS expectIPs"
            ))),
        }
    }

    fn matches(&self, ip: IpAddr) -> bool {
        let hit = match ip {
            IpAddr::V4(ip4) => {
                let x = ip4.to_bits();
                self.v4.iter().any(|&(lo, hi)| x >= lo && x <= hi)
            }
            IpAddr::V6(ip6) => {
                if let Some(mapped) = ip6.to_ipv4_mapped() {
                    let x = mapped.to_bits();
                    self.v4.iter().any(|&(lo, hi)| x >= lo && x <= hi)
                } else {
                    let x = ip6.to_bits();
                    self.v6.iter().any(|&(lo, hi)| x >= lo && x <= hi)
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
// Upstream `NameServerClient` & Multi-Server `DnsEngine`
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
                "quic+local" | "quic" => {
                    let doq = DoqDnsTransport::from_url(trimmed)?;
                    return Ok(UpstreamBackend::CachedWire(Arc::new(
                        CachedTransportResolver::new(Arc::new(doq)),
                    )));
                }
                "tcp" | "tcp+local" => {
                    let local_mode = scheme.ends_with("+local");
                    let port = parsed.port().unwrap_or(if dest.port != 0 { dest.port } else { 53 });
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
                    let port = parsed.port().unwrap_or(if dest.port != 0 { dest.port } else { 53 });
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
            let tcp =
                TcpDnsTransport::new(Destination::tcp(dest.address, port), false, instance);
            Ok(UpstreamBackend::CachedWire(Arc::new(
                CachedTransportResolver::new(Arc::new(tcp)),
            )))
        }
        Network::Udp | Network::Unix => {
            let udp =
                UdpDnsTransport::new(Destination::udp(dest.address, port), false, instance);
            Ok(UpstreamBackend::CachedWire(Arc::new(
                CachedTransportResolver::new(Arc::new(udp)),
            )))
        }
    }
}

/// Complete V2Ray multi-upstream DNS router & FakeDNS coordinator (`v2ray-app-dns`).
pub struct DnsEngine {
    hosts: StaticHosts,
    clients: Vec<NameServerClient>,
    client_tags: AHashSet<Arc<str>>,
    domain_matcher: MphIndexMatcher,
    /// Maps 1-based `MphIndexMatcher` rule index -> index into `self.clients`.
    rule_to_client: Vec<usize>,
    fake_dns_engine: Option<Arc<dyn FakeDnsEngine>>,
}

impl DnsEngine {
    #[allow(deprecated)]
    pub fn build(cfg: &DnsConfig, instance: Option<InstanceHandle>) -> V2Result<Self> {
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

        // Aggregate all FakeDNS pools across global `cfg.fake_dns` and per-server `ns.fake_dns`.
        let mut master_fake_holders = MultiFakeDnsPool::new();
        if let Some(global_fk) = &cfg.fake_dns {
            if !global_fk.pools.is_empty() {
                let _ = master_fake_holders.add_pool_multi(global_fk)?;
            }
        }

        let mut clients = Vec::with_capacity(normalized_servers.len());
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
            let server_fake_pool: Option<Arc<dyn FakeDnsEngine>> =
                if is_fakedns_addr || ns.fake_dns.is_some() {
                    let pool_proto = match ns.fake_dns.take() {
                        Some(p) if !p.pools.is_empty() => p,
                        _ => match &cfg.fake_dns {
                            Some(g) if !g.pools.is_empty() => g.clone(),
                            _ => {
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
                                synth
                            }
                        },
                    };
                    let sub_multi = master_fake_holders.add_pool_multi(&pool_proto)?;
                    query_opt.fake_enable = true;
                    Some(Arc::new(sub_multi) as Arc<dyn FakeDnsEngine>)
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

            let mut expect_ips = Vec::with_capacity(ns.geoip.len());
            for g in &ns.geoip {
                expect_ips.push(ExpectedIpMatcher::from_proto(g)?);
            }

            let backend =
                build_upstream_backend(dest, server_fake_pool.clone(), instance.clone())?;
            let fake_override = if backend.is_pure_fakedns() {
                None
            } else {
                server_fake_pool
            };

            let client_idx = clients.len();
            for pd in &ns.prioritized_domain {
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

        let fake_dns_engine = if master_fake_holders.is_empty() {
            None
        } else {
            Some(Arc::new(master_fake_holders) as Arc<dyn FakeDnsEngine>)
        };

        Ok(Self {
            hosts,
            clients,
            client_tags,
            domain_matcher,
            rule_to_client,
            fake_dns_engine,
        })
    }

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

impl Feature for DnsEngine {
    fn name(&self) -> &'static str {
        "v2ray-app-dns"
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
        match self.hosts.lookup(&domain, opt) {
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
        let ordered = self.sort_client_indices(&domain, opt);
        let mut last_err: Option<V2Error> = None;

        for idx in ordered {
            match self.clients[idx].query_ip(&domain, opt).await {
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
            .is_some_and(|tag| self.client_tags.contains(tag))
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

#[allow(deprecated)]
pub fn convert_simplified_dns_config(simp: SimplifiedDnsConfig) -> V2Result<DnsConfig> {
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

        // Map any pre-expanded `geo_domain` entries into `PriorityDomain` (`dns.go:matcherTypeMap`).
        for gs in sns.geo_domain {
            for d in gs.domain {
                let dtype = match v2ray_proto::v2ray::core::app::router::routercommon::domain::Type::try_from(d.r#type) {
                    Ok(v2ray_proto::v2ray::core::app::router::routercommon::domain::Type::Plain) => DomainMatchingType::Keyword as i32,
                    Ok(v2ray_proto::v2ray::core::app::router::routercommon::domain::Type::Regex) => DomainMatchingType::Regex as i32,
                    Ok(v2ray_proto::v2ray::core::app::router::routercommon::domain::Type::RootDomain) => DomainMatchingType::Subdomain as i32,
                    Ok(v2ray_proto::v2ray::core::app::router::routercommon::domain::Type::Full) => DomainMatchingType::Full as i32,
                    Err(_) => DomainMatchingType::Subdomain as i32,
                };
                prioritized.push(PriorityDomain {
                    r#type: dtype,
                    domain: d.value,
                });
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
            geoip: sns.geoip,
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

    reg.register_app(DnsConfig::full_name(), |any, _env, handle| {
        let cfg: DnsConfig = unpack_any(any)?;
        let engine = Arc::new(DnsEngine::build(&cfg, Some(handle.clone()))?);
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
    use v2ray_core::Instance;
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

    #[tokio::test]
    async fn dns_engine_expect_ips_fallback_is_own_link_and_reentrant_fakedns_registration() {
        // Server 1: prioritized for `cn.test`, but returns polluted `99.99.99.99` which FAILS `expectIPs` (`223.5.5.0/24`)!
        let srv_polluted = spawn_udp_dns_mock(Some(Ipv4Addr::new(99, 99, 99, 99)), ResponseCode::NoError).await;
        // Server 2: fallback server returning clean `223.5.5.5`!
        let srv_clean = spawn_udp_dns_mock(Some(Ipv4Addr::new(223, 5, 5, 5)), ResponseCode::NoError).await;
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
        let dns = inst.get_feature::<dyn DnsClient>().expect("DnsClient registered");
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
    }
}
