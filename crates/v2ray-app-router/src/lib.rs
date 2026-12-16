#![forbid(unsafe_code)]

pub mod balancer;
pub mod condition;
pub mod geoip;
pub mod starlark_attr;

pub use balancer::{
    Balancer, BalancingStrategy, LeastLoadNode, LeastLoadStrategy, LeastPingStrategy,
    ObservatorySource, OutboundSelectorSource, RandomStrategy, WeightManager,
};
pub use condition::{
    build_rule_conditions, parse_port_list_str, CompiledCondition, CompiledDomainMatcher,
};
pub use geoip::{get_or_build_geoip_set, GeoIpMatcher, IpRangeSet};
pub use starlark_attr::StarlarkAttrMatcher;

use ahash::AHashMap;
use async_trait::async_trait;
use prost::Name;
use smallvec::SmallVec;
use std::net::IpAddr;
use std::sync::Arc;
use v2ray_common::{V2Error, V2Result};
use v2ray_core::{
    ComponentRegistry, DnsClient, Feature, InstanceHandle, IpOption, LocalDnsClient, PickedRoute,
    Router, RoutingContext,
};
use v2ray_proto::{pack_any, unpack_any};
use v2ray_proto::v2ray::core::app::router::{
    routing_rule, simplified_routing_rule, Config as RouterConfig, DomainStrategy, RoutingRule,
    SimplifiedConfig as SimplifiedRouterConfig,
};

/// Tri-state lazy DNS cache for a single `Router::pick_route` evaluation.
///
/// Crucially caches `NXDOMAIN` / timeout empty lookups as `Resolved(Arc::from([]))`
/// so subsequent `TargetGeoIp` rules never issue redundant upstream DNS queries!
#[derive(Debug, Clone)]
pub enum TargetIpCache {
    Static(SmallVec<[IpAddr; 2]>),
    UnresolvedDomain,
    Resolved(Arc<[IpAddr]>),
}

impl TargetIpCache {
    pub fn from_context(ctx: &RoutingContext) -> Self {
        if !ctx.target_ips.is_empty() {
            Self::Static(SmallVec::from_slice(&ctx.target_ips))
        } else if ctx.target_domain.as_ref().is_some_and(|d| !d.is_empty()) {
            Self::UnresolvedDomain
        } else {
            Self::Static(SmallVec::new())
        }
    }

    #[inline]
    pub fn as_slice(&self) -> &[IpAddr] {
        match self {
            Self::Static(v) => v.as_slice(),
            Self::UnresolvedDomain => &[],
            Self::Resolved(v) => v.as_ref(),
        }
    }

    pub async fn ensure_resolved(&mut self, ctx: &mut RoutingContext, dns: &dyn DnsClient) {
        if !matches!(self, Self::UnresolvedDomain) {
            return;
        }
        let Some(domain) = ctx.target_domain.as_deref().filter(|d| !d.is_empty()) else {
            *self = Self::Resolved(Arc::from([]));
            return;
        };

        match dns.lookup_ip(domain, IpOption::default()).await {
            Ok(ips) if !ips.is_empty() => {
                ctx.target_ips.clone_from(&ips);
                *self = Self::Resolved(ips.into());
            }
            Ok(_) | Err(_) => {
                // Negative cache: solidify empty / NXDOMAIN / timeout as `Resolved(&[])`!
                *self = Self::Resolved(Arc::from([]));
            }
        }
    }
}

enum CompiledTarget {
    OutboundTag(Arc<str>),
    Balancer(Arc<Balancer>),
}

struct CompiledRule {
    conditions: Vec<CompiledCondition>,
    has_target_geoip: bool,
    target: CompiledTarget,
    balancing_tag: Option<Arc<str>>,
    set_attributes: Vec<(String, String)>,
}

impl CompiledRule {
    #[inline]
    fn matches_sync(&self, ctx: &RoutingContext, target_ips: &[IpAddr]) -> bool {
        self.conditions
            .iter()
            .all(|c| c.apply_sync(ctx, target_ips))
    }

    /// Hybrid evaluation for `DomainStrategy::IpOnDemand`:
    /// Preceding `Domain` / `User` / `InboundTag` / `Port` / `Network` conditions short-circuit
    /// with 0 async overhead; DNS is queried at most once ONLY upon reaching `TargetGeoIp`!
    async fn matches_on_demand(
        &self,
        ctx: &mut RoutingContext,
        ip_cache: &mut TargetIpCache,
        dns: &dyn DnsClient,
    ) -> bool {
        for cond in &self.conditions {
            if cond.is_target_geoip() && matches!(ip_cache, TargetIpCache::UnresolvedDomain) {
                ip_cache.ensure_resolved(ctx, dns).await;
            }
            if !cond.apply_sync(ctx, ip_cache.as_slice()) {
                return false;
            }
        }
        true
    }
}

#[derive(Clone)]
enum DnsSource {
    Kernel(InstanceHandle),
    Direct(Arc<dyn DnsClient>),
}

impl DnsSource {
    fn get(&self) -> Arc<dyn DnsClient> {
        match self {
            Self::Kernel(h) => h
                .get_feature::<dyn DnsClient>()
                .unwrap_or_else(|| Arc::new(LocalDnsClient)),
            Self::Direct(d) => Arc::clone(d),
        }
    }
}

/// High-performance zero-vtable sync/async hybrid `Router` engine (`v2ray-app-router`).
pub struct DefaultRouter {
    domain_strategy: DomainStrategy,
    rules: Vec<CompiledRule>,
    has_any_target_geoip_rule: bool,
    balancers: AHashMap<Arc<str>, Arc<Balancer>>,
    dns: DnsSource,
}

impl DefaultRouter {
    pub fn from_instance(cfg: &RouterConfig, instance: InstanceHandle) -> V2Result<Self> {
        Self::from_instance_with_fs(cfg, instance, None)
    }

    pub fn from_instance_with_fs(
        cfg: &RouterConfig,
        instance: InstanceHandle,
        fs: Option<&dyn v2ray_core::FileSystemCapability>,
    ) -> V2Result<Self> {
        Self::build_internal(
            cfg,
            DnsSource::Kernel(instance.clone()),
            OutboundSelectorSource::Kernel(instance.clone()),
            ObservatorySource::Kernel(instance),
            fs,
        )
    }

    pub fn with_components(
        cfg: &RouterConfig,
        dns: Arc<dyn DnsClient>,
        outbound_manager: Arc<dyn v2ray_core::OutboundManager>,
        observatory: Option<Arc<dyn v2ray_core::Observatory>>,
    ) -> V2Result<Self> {
        Self::build_internal(
            cfg,
            DnsSource::Direct(dns),
            OutboundSelectorSource::Direct(outbound_manager),
            ObservatorySource::Direct(observatory),
            None,
        )
    }

    fn build_internal(
        cfg: &RouterConfig,
        dns: DnsSource,
        selector_source: OutboundSelectorSource,
        observatory: ObservatorySource,
        fs: Option<&dyn v2ray_core::FileSystemCapability>,
    ) -> V2Result<Self> {
        let domain_strategy =
            DomainStrategy::try_from(cfg.domain_strategy).unwrap_or(DomainStrategy::AsIs);

        if domain_strategy == DomainStrategy::UseIp {
            tracing::warn!(
                "router.domainStrategy = `UseIP` behaves identically to `AsIs` during rule matching (matching Go v2ray-core router.go); prefer `IPOnDemand` or `IPIfNonMatch`"
            );
        }

        let mut balancers: AHashMap<Arc<str>, Arc<Balancer>> =
            AHashMap::with_capacity(cfg.balancing_rule.len());
        for brule in &cfg.balancing_rule {
            let bal = Arc::new(Balancer::from_proto(
                brule,
                selector_source.clone(),
                observatory.clone(),
            )?);
            balancers.insert(Arc::clone(bal.tag()), bal);
        }

        let mut rules = Vec::with_capacity(cfg.rule.len());
        let mut has_any_target_geoip_rule = false;

        for r in &cfg.rule {
            let (conditions, has_target_geoip) =
                condition::build_rule_conditions_with_fs(r, fs)?;
            if has_target_geoip {
                has_any_target_geoip_rule = true;
            }

            let (target, balancing_tag) = match &r.target_tag {
                Some(routing_rule::TargetTag::Tag(t)) => {
                    (CompiledTarget::OutboundTag(Arc::from(t.as_str())), None)
                }
                Some(routing_rule::TargetTag::BalancingTag(bt)) if !bt.is_empty() => {
                    let bal = balancers.get(bt.as_str()).ok_or_else(|| {
                        V2Error::config(format!("routing rule references unknown balancer `{bt}`"))
                    })?;
                    (
                        CompiledTarget::Balancer(Arc::clone(bal)),
                        Some(Arc::from(bt.as_str())),
                    )
                }
                _ => (CompiledTarget::OutboundTag(Arc::from("")), None),
            };

            let set_attributes: Vec<(String, String)> = r
                .set_attribute
                .iter()
                .filter(|sa| !sa.key.is_empty())
                .map(|sa| (sa.key.clone(), sa.value.clone()))
                .collect();

            rules.push(CompiledRule {
                conditions,
                has_target_geoip,
                target,
                balancing_tag,
                set_attributes,
            });
        }

        Ok(Self {
            domain_strategy,
            rules,
            has_any_target_geoip_rule,
            balancers,
            dns,
        })
    }

    pub fn get_balancer(&self, tag: &str) -> Option<&Arc<Balancer>> {
        self.balancers.get(tag)
    }

    pub fn set_override_target(&self, balancer_tag: &str, target: Option<&str>) -> V2Result<()> {
        let bal = self.balancers.get(balancer_tag).ok_or_else(|| {
            V2Error::NotFound(format!("balancer `{balancer_tag}` not found"))
        })?;
        bal.set_override_target(target);
        Ok(())
    }

    pub fn get_override_target(&self, balancer_tag: &str) -> V2Result<Option<Arc<str>>> {
        let bal = self.balancers.get(balancer_tag).ok_or_else(|| {
            V2Error::NotFound(format!("balancer `{balancer_tag}` not found"))
        })?;
        Ok(bal.override_target())
    }

    async fn finalize_route(&self, matched: &CompiledRule) -> V2Result<PickedRoute> {
        let target_tag = match &matched.target {
            CompiledTarget::OutboundTag(tag) => Arc::clone(tag),
            CompiledTarget::Balancer(bal) => bal.pick_outbound().await?,
        };
        Ok(PickedRoute {
            rule_tag: None,
            balancing_tag: matched.balancing_tag.clone(),
            target_tag,
            set_attributes: matched.set_attributes.clone(),
        })
    }
}

impl Feature for DefaultRouter {
    fn name(&self) -> &'static str {
        "v2ray-app-router"
    }
}

#[async_trait]
impl Router for DefaultRouter {
    async fn pick_route(&self, ctx: &mut RoutingContext) -> V2Result<PickedRoute> {
        let mut ip_cache = TargetIpCache::from_context(ctx);
        let skip_dns = ctx.skip_dns_resolve;

        // Pass 1: Hybrid lazy resolution for `IpOnDemand`, or 100% zero-alloc sync scan otherwise!
        if self.domain_strategy == DomainStrategy::IpOnDemand && !skip_dns {
            let dns = self.dns.get();
            for rule in &self.rules {
                if rule
                    .matches_on_demand(ctx, &mut ip_cache, dns.as_ref())
                    .await
                {
                    return self.finalize_route(rule).await;
                }
            }
            return Err(V2Error::NoRoute);
        }

        for rule in &self.rules {
            if rule.matches_sync(ctx, ip_cache.as_slice()) {
                return self.finalize_route(rule).await;
            }
        }

        // Pass 2: `IpIfNonMatch` fallback — resolve DNS at most ONCE and scan ONLY rules with `TargetGeoIp`!
        if self.domain_strategy == DomainStrategy::IpIfNonMatch
            && !skip_dns
            && self.has_any_target_geoip_rule
            && ctx.target_domain.as_ref().is_some_and(|d| !d.is_empty())
        {
            let dns = self.dns.get();
            ip_cache.ensure_resolved(ctx, dns.as_ref()).await;
            if !ip_cache.as_slice().is_empty() {
                for rule in &self.rules {
                    if rule.has_target_geoip && rule.matches_sync(ctx, ip_cache.as_slice()) {
                        return self.finalize_route(rule).await;
                    }
                }
            }
        }

        Err(V2Error::NoRoute)
    }

    async fn get_balancer_info(&self, tag: &str) -> V2Result<Vec<String>> {
        let bal = self
            .balancers
            .get(tag)
            .ok_or_else(|| V2Error::NotFound(format!("balancer `{tag}` not found")))?;
        if let Some(overridden) = bal.override_target() {
            return Ok(vec![overridden.to_string()]);
        }
        let targets = bal.principle_targets().await?;
        Ok(targets.into_iter().map(|t| t.to_string()).collect())
    }

    async fn override_balancer_target(&self, tag: &str, target: &str) -> V2Result<()> {
        let opt = if target.is_empty() {
            None
        } else {
            Some(target)
        };
        self.set_override_target(tag, opt)
    }
}

#[allow(deprecated)]
pub fn convert_simplified_router_config(
    simp: SimplifiedRouterConfig,
) -> V2Result<RouterConfig> {
    let mut rules = Vec::with_capacity(simp.rule.len());
    for sr in simp.rule {
        let port_list = if sr.port_list.trim().is_empty() {
            None
        } else {
            Some(parse_port_list_str(&sr.port_list)?)
        };
        let source_port_list = if sr.source_port_list.trim().is_empty() {
            None
        } else {
            Some(parse_port_list_str(&sr.source_port_list)?)
        };
        let networks = sr
            .networks
            .map(|nl| nl.network)
            .unwrap_or_default();
        let target_tag = match sr.target_tag {
            Some(simplified_routing_rule::TargetTag::Tag(t)) => {
                Some(routing_rule::TargetTag::Tag(t))
            }
            Some(simplified_routing_rule::TargetTag::BalancingTag(bt)) => {
                Some(routing_rule::TargetTag::BalancingTag(bt))
            }
            None => None,
        };

        rules.push(RoutingRule {
            target_tag,
            domain: sr.domain,
            cidr: Vec::new(),
            geoip: sr.geoip,
            port_range: None,
            port_list,
            network_list: None,
            networks,
            source_cidr: Vec::new(),
            source_geoip: sr.source_geoip,
            source_port_list,
            user_email: sr.user_email,
            inbound_tag: sr.inbound_tag,
            protocol: sr.protocol,
            attributes: sr.attributes,
            domain_matcher: sr.domain_matcher,
            set_attribute: sr.set_attribute,
            geo_domain: sr.geo_domain,
        });
    }

    Ok(RouterConfig {
        domain_strategy: simp.domain_strategy,
        rule: rules,
        balancing_rule: simp.balancing_rule,
    })
}

pub fn register(reg: &mut ComponentRegistry) {
    reg.register_simplified_converter(SimplifiedRouterConfig::full_name(), |any| {
        let simp: SimplifiedRouterConfig = unpack_any(any)?;
        let canonical = convert_simplified_router_config(simp)?;
        Ok(pack_any(&canonical))
    });

    reg.register_app(RouterConfig::full_name(), |any, env, handle| {
        let cfg: RouterConfig = unpack_any(any)?;
        let router = Arc::new(DefaultRouter::from_instance_with_fs(
            &cfg,
            handle.clone(),
            Some(env.fs().as_ref()),
        )?);
        handle.add_feature::<dyn Router>(Arc::clone(&router) as _, router)
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use v2ray_common::Network;
    use v2ray_core::{OutboundHandler, OutboundManager};
    use v2ray_proto::v2ray::core::app::router::routercommon::{domain, Cidr, Domain, GeoIp};
    use v2ray_proto::v2ray::core::app::router::SetAttribute;

    struct CountingDns {
        calls: AtomicUsize,
        result: Option<Vec<IpAddr>>,
    }

    impl Feature for CountingDns {
        fn name(&self) -> &'static str {
            "counting-dns"
        }
    }

    #[async_trait]
    impl DnsClient for CountingDns {
        async fn lookup_ip(&self, _domain: &str, _opt: IpOption) -> V2Result<Vec<IpAddr>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            match &self.result {
                Some(ips) => Ok(ips.clone()),
                None => Err(V2Error::NotFound("NXDOMAIN".into())),
            }
        }
    }

    struct EmptyOm;

    impl Feature for EmptyOm {
        fn name(&self) -> &'static str {
            "empty-om"
        }
    }

    #[async_trait]
    impl OutboundManager for EmptyOm {
        fn get_handler(&self, _tag: &str) -> Option<Arc<dyn OutboundHandler>> {
            None
        }
        fn get_default_handler(&self) -> Option<Arc<dyn OutboundHandler>> {
            None
        }
        async fn add_handler(&self, _handler: Arc<dyn OutboundHandler>) -> V2Result<()> {
            Ok(())
        }
        async fn remove_handler(&self, _tag: &str) -> V2Result<()> {
            Ok(())
        }
        fn select(&self, _selectors: &[String]) -> Vec<Arc<str>> {
            vec![]
        }
    }

    fn empty_routing_ctx(domain: &str) -> RoutingContext {
        RoutingContext {
            inbound_tag: Some(Arc::from("in-socks")),
            source_ips: vec![],
            source_port: 50000,
            target_domain: Some(Arc::from(domain)),
            target_ips: vec![],
            target_port: 443,
            network: Some(Network::Tcp),
            protocol: Some(Arc::from("tls")),
            user: None,
            attributes: HashMap::new(),
            skip_dns_resolve: false,
        }
    }

    fn geo_rule(tag: &str, ip_v4: [u8; 4], prefix: u32) -> RoutingRule {
        RoutingRule {
            target_tag: Some(routing_rule::TargetTag::Tag(tag.to_owned())),
            geoip: vec![GeoIp {
                cidr: vec![Cidr {
                    ip: ip_v4.to_vec(),
                    prefix,
                    ip_addr: String::new(),
                }],
                ..GeoIp::default()
            }],
            ..RoutingRule::default()
        }
    }

    #[tokio::test]
    async fn ip_on_demand_lazy_short_circuit_and_nxdomain_negative_caching() {
        // Build 3 consecutive GeoIP rules + 1 preceding pure-domain rule:
        // - When pure-domain rule matches, DNS calls MUST be 0!
        // - When pure-domain rule misses and DNS returns NXDOMAIN, across all 3 GeoIP rules
        //   DNS calls MUST be EXACTLY 1 (fixing Go `ResolvableContext` N-times query storm bug)!
        let cfg = RouterConfig {
            domain_strategy: DomainStrategy::IpOnDemand as i32,
            rule: vec![
                RoutingRule {
                    target_tag: Some(routing_rule::TargetTag::Tag("direct".to_owned())),
                    domain: vec![Domain {
                        r#type: domain::Type::RootDomain as i32,
                        value: "cn.example.com".to_owned(),
                        attribute: vec![],
                    }],
                    set_attribute: vec![SetAttribute {
                        key: "route_stage".to_owned(),
                        value: "domain-fast-path".to_owned(),
                    }],
                    ..RoutingRule::default()
                },
                geo_rule("geo-1", [10, 0, 0, 0], 8),
                geo_rule("geo-2", [172, 16, 0, 0], 12),
                geo_rule("geo-3", [192, 168, 0, 0], 16),
            ],
            balancing_rule: vec![],
        };

        let nx_dns = Arc::new(CountingDns {
            calls: AtomicUsize::new(0),
            result: None, // NXDOMAIN!
        });
        let router = DefaultRouter::with_components(
            &cfg,
            Arc::clone(&nx_dns) as _,
            Arc::new(EmptyOm),
            None,
        )
        .unwrap();

        // 1. Domain rule hit -> 0 DNS queries!
        let mut ctx_fast = empty_routing_ctx("sub.cn.example.com");
        let picked = router.pick_route(&mut ctx_fast).await.unwrap();
        assert_eq!(picked.target_tag.as_ref(), "direct");
        assert_eq!(
            picked.set_attributes,
            vec![("route_stage".to_owned(), "domain-fast-path".to_owned())]
        );
        assert_eq!(nx_dns.calls.load(Ordering::SeqCst), 0);

        // 2. Domain rule misses -> hits `geo-1` -> queries DNS ONCE -> NXDOMAIN cached as `Resolved(&[])`
        // -> `geo-2` and `geo-3` do NOT re-query DNS! Total calls == 1!
        let mut ctx_nx = empty_routing_ctx("nonexistent.invalid");
        assert!(matches!(
            router.pick_route(&mut ctx_nx).await,
            Err(V2Error::NoRoute)
        ));
        assert_eq!(
            nx_dns.calls.load(Ordering::SeqCst),
            1,
            "NXDOMAIN must be negatively cached across all subsequent GeoIP rules"
        );
    }

    #[tokio::test]
    async fn ip_if_non_match_two_pass_and_skip_dns_resolve_guard() {
        // Put a GeoIP rule BEFORE a domain rule:
        // Under `IpIfNonMatch`, Pass 1 runs without DNS so the later domain rule wins with 0 DNS calls!
        // Only when NO domain rule matches does Pass 2 resolve DNS once and hit the GeoIP rule!
        let cfg = RouterConfig {
            domain_strategy: DomainStrategy::IpIfNonMatch as i32,
            rule: vec![
                geo_rule("geo-cn", [223, 5, 5, 0], 24),
                RoutingRule {
                    target_tag: Some(routing_rule::TargetTag::Tag("proxy-domain".to_owned())),
                    domain: vec![Domain {
                        r#type: domain::Type::Full as i32,
                        value: "api.google.com".to_owned(),
                        attribute: vec![],
                    }],
                    ..RoutingRule::default()
                },
            ],
            balancing_rule: vec![],
        };

        let ok_dns = Arc::new(CountingDns {
            calls: AtomicUsize::new(0),
            result: Some(vec!["223.5.5.5".parse().unwrap()]),
        });
        let router = DefaultRouter::with_components(
            &cfg,
            Arc::clone(&ok_dns) as _,
            Arc::new(EmptyOm),
            None,
        )
        .unwrap();

        // Pass 1 domain hit -> 0 DNS calls even though `geo-cn` came first!
        let mut ctx1 = empty_routing_ctx("api.google.com");
        assert_eq!(
            router.pick_route(&mut ctx1).await.unwrap().target_tag.as_ref(),
            "proxy-domain"
        );
        assert_eq!(ok_dns.calls.load(Ordering::SeqCst), 0);

        // Pass 1 miss -> Pass 2 resolves `alidns.com` -> `223.5.5.5` -> hits `geo-cn` with 1 DNS call!
        let mut ctx2 = empty_routing_ctx("alidns.com");
        assert_eq!(
            router.pick_route(&mut ctx2).await.unwrap().target_tag.as_ref(),
            "geo-cn"
        );
        assert_eq!(ok_dns.calls.load(Ordering::SeqCst), 1);

        // `skip_dns_resolve == true` (set by DoH/TCP DNS transports) MUST block Pass 2 DNS recursion!
        let mut ctx_skip = empty_routing_ctx("dns.google");
        ctx_skip.skip_dns_resolve = true;
        assert!(router.pick_route(&mut ctx_skip).await.is_err());
        assert_eq!(ok_dns.calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn sr_cnip_bypass_tun_ipv4_mapped_slash_96_does_not_swallow_public_ipv4() {
        let cfg = RouterConfig {
            domain_strategy: DomainStrategy::IpIfNonMatch as i32,
            rule: vec![
                // Rule 0: [General] bypass-tun (192.168.0.0/16 + ::ffff:0:0/96) -> direct
                RoutingRule {
                    target_tag: Some(routing_rule::TargetTag::Tag("direct".to_owned())),
                    geoip: vec![GeoIp {
                        cidr: vec![
                            Cidr {
                                ip: vec![192, 168, 0, 0],
                                prefix: 16,
                                ip_addr: String::new(),
                            },
                            Cidr {
                                ip: std::net::Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0, 0)
                                    .octets()
                                    .to_vec(),
                                prefix: 96,
                                ip_addr: String::new(),
                            },
                        ],
                        ..GeoIp::default()
                    }],
                    ..RoutingRule::default()
                },
                // Rule 1: Telegram IP-CIDR -> proxy
                geo_rule("proxy", [91, 108, 56, 0], 22),
                // Rule 2: CN IP -> direct
                geo_rule("direct", [223, 5, 5, 0], 24),
            ],
            balancing_rule: vec![],
        };

        let nx_dns = Arc::new(CountingDns {
            calls: AtomicUsize::new(0),
            result: None,
        });
        let router = DefaultRouter::with_components(
            &cfg,
            Arc::clone(&nx_dns) as _,
            Arc::new(EmptyOm),
            None,
        )
        .unwrap();

        let route_ip = |ip: &str| {
            let mut ctx = empty_routing_ctx("");
            ctx.target_domain = None;
            ctx.target_ips = vec![ip.parse().unwrap()];
            ctx
        };

        // LAN IPv4 -> direct
        let mut c_lan = route_ip("192.168.1.10");
        assert_eq!(router.pick_route(&mut c_lan).await.unwrap().target_tag.as_ref(), "direct");

        // Telegram IPv4 -> proxy (MUST NOT be swallowed by `::ffff:0:0/96` in Rule 0!)
        let mut c_tg = route_ip("91.108.56.10");
        assert_eq!(router.pick_route(&mut c_tg).await.unwrap().target_tag.as_ref(), "proxy");

        // CN IPv4 -> direct
        let mut c_cn = route_ip("223.5.5.5");
        assert_eq!(router.pick_route(&mut c_cn).await.unwrap().target_tag.as_ref(), "direct");

        // Unmatched public IPv4 (e.g. 8.8.8.8) -> NoRoute (falls through to default `proxy` outbound!)
        let mut c_pub = route_ip("8.8.8.8");
        assert!(matches!(router.pick_route(&mut c_pub).await, Err(V2Error::NoRoute)));

        // Raw IPv4-mapped IPv6 `::ffff:8.8.8.8` -> matches `::ffff:0:0/96` in Rule 0 -> direct
        let mut c_v6m = route_ip("::ffff:8.8.8.8");
        assert_eq!(router.pick_route(&mut c_v6m).await.unwrap().target_tag.as_ref(), "direct");
    }
}
