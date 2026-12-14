use crate::geoip::GeoIpMatcher;
use crate::starlark_attr::StarlarkAttrMatcher;
use ahash::AHashSet;
use regex::Regex;
use smallvec::SmallVec;
use std::net::IpAddr;
use std::sync::Arc;
use v2ray_common::{Network, V2Error, V2Result};
use v2ray_core::RoutingContext;
use v2ray_proto::v2ray::core::app::router::routercommon::{domain, Cidr, Domain, GeoIp};
use v2ray_proto::v2ray::core::app::router::RoutingRule;
use v2ray_proto::v2ray::core::common::net::{PortList, PortRange};

/// Fast $O(1)$ / $O(\text{labels})$ indexed domain matcher supporting `Full`, `RootDomain`, `Plain`, and `Regex`.
#[derive(Debug, Clone)]
pub struct CompiledDomainMatcher {
    full: AHashSet<Box<str>>,
    root_domains: AHashSet<Box<str>>,
    substrings: Vec<Box<str>>,
    regexes: Vec<Regex>,
}

impl CompiledDomainMatcher {
    pub fn from_proto_domains(domains: &[Domain]) -> V2Result<Self> {
        let mut full = AHashSet::new();
        let mut root_domains = AHashSet::new();
        let mut substrings = Vec::new();
        let mut regexes = Vec::new();

        for d in domains {
            let val = d.value.trim();
            if val.is_empty() {
                continue;
            }
            let kind = domain::Type::try_from(d.r#type).map_err(|_| {
                V2Error::config(format!("unsupported router Domain.Type: {}", d.r#type))
            })?;
            match kind {
                domain::Type::Full => {
                    let norm = val.trim_end_matches('.').to_ascii_lowercase();
                    if !norm.is_empty() {
                        full.insert(norm.into_boxed_str());
                    }
                }
                domain::Type::RootDomain => {
                    let norm = val
                        .trim_start_matches('.')
                        .trim_end_matches('.')
                        .to_ascii_lowercase();
                    if !norm.is_empty() {
                        root_domains.insert(norm.into_boxed_str());
                    }
                }
                domain::Type::Plain => {
                    substrings.push(val.to_ascii_lowercase().into_boxed_str());
                }
                domain::Type::Regex => {
                    let re = Regex::new(val).map_err(|e| {
                        V2Error::config(format!("invalid domain regex `{val}`: {e}"))
                    })?;
                    regexes.push(re);
                }
            }
        }

        Ok(Self {
            full,
            root_domains,
            substrings,
            regexes,
        })
    }

    pub fn matches(&self, raw_domain: &str) -> bool {
        let trimmed = raw_domain.trim().trim_end_matches('.');
        if trimmed.is_empty() {
            return false;
        }
        let lower = trimmed.to_ascii_lowercase();

        if !self.full.is_empty() && self.full.contains(lower.as_str()) {
            return true;
        }

        if !self.root_domains.is_empty() {
            let mut cursor = lower.as_str();
            loop {
                if self.root_domains.contains(cursor) {
                    return true;
                }
                match cursor.split_once('.') {
                    Some((_, parent)) => cursor = parent,
                    None => break,
                }
            }
        }

        for sub in &self.substrings {
            if lower.contains(sub.as_ref()) {
                return true;
            }
        }

        for re in &self.regexes {
            // Evaluate regex against original trimmed domain and lowercased domain for parity.
            if re.is_match(trimmed) || (trimmed != lower && re.is_match(&lower)) {
                return true;
            }
        }

        false
    }
}

/// Zero-vtable compiled condition enum evaluated in ascending computational cost order.
#[derive(Debug, Clone)]
pub enum CompiledCondition {
    Domain(CompiledDomainMatcher),
    User(AHashSet<Arc<str>>),
    InboundTag(SmallVec<[Arc<str>; 4]>),
    Port {
        ranges: SmallVec<[(u16, u16); 4]>,
        on_source: bool,
    },
    NetworkMask(u8),
    TargetGeoIp(SmallVec<[GeoIpMatcher; 2]>),
    SourceGeoIp(SmallVec<[GeoIpMatcher; 2]>),
    ProtocolPrefix(SmallVec<[Arc<str>; 4]>),
    Attribute(StarlarkAttrMatcher),
}

impl CompiledCondition {
    #[inline]
    pub fn is_target_geoip(&self) -> bool {
        matches!(self, Self::TargetGeoIp(_))
    }

    /// 100% synchronous condition evaluation using `target_ips_override` for `TargetGeoIp`.
    #[inline]
    pub fn apply_sync(&self, ctx: &RoutingContext, target_ips: &[IpAddr]) -> bool {
        match self {
            Self::Domain(m) => ctx
                .target_domain
                .as_deref()
                .is_some_and(|d| !d.is_empty() && m.matches(d)),
            Self::User(users) => ctx
                .user
                .as_deref()
                .is_some_and(|u| !u.is_empty() && users.contains(u)),
            Self::InboundTag(tags) => ctx
                .inbound_tag
                .as_deref()
                .is_some_and(|t| !t.is_empty() && tags.iter().any(|cand| cand.as_ref() == t)),
            Self::Port { ranges, on_source } => {
                let port = if *on_source {
                    ctx.source_port
                } else {
                    ctx.target_port
                };
                ranges.iter().any(|&(lo, hi)| port >= lo && port <= hi)
            }
            Self::NetworkMask(mask) => match ctx.network {
                Some(net) => (*mask & (1u8 << (net as u8))) != 0,
                None => false,
            },
            Self::TargetGeoIp(matchers) => target_ips
                .iter()
                .any(|&ip| matchers.iter().any(|m| m.matches(ip))),
            Self::SourceGeoIp(matchers) => ctx
                .source_ips
                .iter()
                .any(|&ip| matchers.iter().any(|m| m.matches(ip))),
            Self::ProtocolPrefix(prefixes) => ctx
                .protocol
                .as_deref()
                .is_some_and(|p| !p.is_empty() && prefixes.iter().any(|pre| p.starts_with(pre.as_ref()))),
            Self::Attribute(star) => star.eval(&ctx.attributes),
        }
    }
}

fn compile_port_list(list: &PortList) -> V2Result<SmallVec<[(u16, u16); 4]>> {
    let mut out = SmallVec::new();
    for r in &list.range {
        let lo = u16::try_from(r.from).map_err(|_| V2Error::config("port range `from` > 65535"))?;
        let hi = u16::try_from(r.to).map_err(|_| V2Error::config("port range `to` > 65535"))?;
        if lo <= hi {
            out.push((lo, hi));
        } else {
            out.push((hi, lo));
        }
    }
    Ok(out)
}

pub fn parse_port_list_str(spec: &str) -> V2Result<PortList> {
    let mut ranges = Vec::new();
    for token in spec.split(',') {
        let t = token.trim();
        if t.is_empty() {
            continue;
        }
        if let Some((a, b)) = t.split_once('-') {
            let from: u32 = a
                .trim()
                .parse()
                .map_err(|_| V2Error::config(format!("invalid port `{a}` in `{spec}`")))?;
            let to: u32 = b
                .trim()
                .parse()
                .map_err(|_| V2Error::config(format!("invalid port `{b}` in `{spec}`")))?;
            ranges.push(PortRange { from, to });
        } else {
            let p: u32 = t
                .parse()
                .map_err(|_| V2Error::config(format!("invalid port `{t}` in `{spec}`")))?;
            ranges.push(PortRange { from: p, to: p });
        }
    }
    Ok(PortList { range: ranges })
}

fn compile_geoip_list(
    geos: &[GeoIp],
    legacy_cidrs: &[Cidr],
) -> V2Result<Option<SmallVec<[GeoIpMatcher; 2]>>> {
    if !geos.is_empty() {
        let mut matchers = SmallVec::with_capacity(geos.len());
        for g in geos {
            matchers.push(GeoIpMatcher::from_proto(g)?);
        }
        return Ok(Some(matchers));
    }
    if !legacy_cidrs.is_empty() {
        let synth = GeoIp {
            cidr: legacy_cidrs.to_vec(),
            ..GeoIp::default()
        };
        let mut matchers = SmallVec::new();
        matchers.push(GeoIpMatcher::from_proto(&synth)?);
        return Ok(Some(matchers));
    }
    Ok(None)
}

/// Build the ordered AND-chain of `CompiledCondition`s from a `RoutingRule`,
/// strictly preserving Go `app/router/config.go:BuildCondition` short-circuit ordering.
#[allow(deprecated)]
pub fn build_rule_conditions(rule: &RoutingRule) -> V2Result<(Vec<CompiledCondition>, bool)> {
    let mut conds = Vec::with_capacity(6);
    let mut has_target_geoip = false;

    // 1. Domain & GeoDomain (kept as separate AND conditions if both are specified, matching Go `config.go:42-60`).
    if !rule.domain.is_empty() {
        conds.push(CompiledCondition::Domain(
            CompiledDomainMatcher::from_proto_domains(&rule.domain)?,
        ));
    }
    let geo_domains: Vec<Domain> = rule
        .geo_domain
        .iter()
        .flat_map(|gs| gs.domain.iter().cloned())
        .collect();
    if !geo_domains.is_empty() {
        conds.push(CompiledCondition::Domain(
            CompiledDomainMatcher::from_proto_domains(&geo_domains)?,
        ));
    }

    // 2. User Email
    let users: AHashSet<Arc<str>> = rule
        .user_email
        .iter()
        .filter(|u| !u.is_empty())
        .map(|u| Arc::from(u.as_str()))
        .collect();
    if !users.is_empty() {
        conds.push(CompiledCondition::User(users));
    }

    // 3. Inbound Tag
    let in_tags: SmallVec<[Arc<str>; 4]> = rule
        .inbound_tag
        .iter()
        .filter(|t| !t.is_empty())
        .map(|t| Arc::from(t.as_str()))
        .collect();
    if !in_tags.is_empty() {
        conds.push(CompiledCondition::InboundTag(in_tags));
    }

    // 4. Target Port & Source Port
    if let Some(pl) = &rule.port_list {
        let ranges = compile_port_list(pl)?;
        if !ranges.is_empty() {
            conds.push(CompiledCondition::Port {
                ranges,
                on_source: false,
            });
        }
    } else if let Some(pr) = &rule.port_range {
        let ranges = compile_port_list(&PortList {
            range: vec![*pr],
        })?;
        if !ranges.is_empty() {
            conds.push(CompiledCondition::Port {
                ranges,
                on_source: false,
            });
        }
    }

    if let Some(spl) = &rule.source_port_list {
        let ranges = compile_port_list(spl)?;
        if !ranges.is_empty() {
            conds.push(CompiledCondition::Port {
                ranges,
                on_source: true,
            });
        }
    }

    // 5. Network Bitmask
    let raw_nets: &[i32] = if !rule.networks.is_empty() {
        &rule.networks
    } else if let Some(nl) = &rule.network_list {
        &nl.network
    } else {
        &[]
    };
    if !raw_nets.is_empty() {
        let mut mask = 0u8;
        for &n in raw_nets {
            if let Some(net) = Network::from_proto(n) {
                mask |= 1u8 << (net as u8);
            }
        }
        conds.push(CompiledCondition::NetworkMask(mask));
    }

    // 6. Target GeoIP & Source GeoIP
    if let Some(target_geos) = compile_geoip_list(&rule.geoip, &rule.cidr)? {
        has_target_geoip = true;
        conds.push(CompiledCondition::TargetGeoIp(target_geos));
    }
    if let Some(src_geos) = compile_geoip_list(&rule.source_geoip, &rule.source_cidr)? {
        conds.push(CompiledCondition::SourceGeoIp(src_geos));
    }

    // 7. Sniffed Application Protocol Prefix (`"http"` matches `"http1"`, `"tls"`, `"quic"`, `"bittorrent"`)
    let protos: SmallVec<[Arc<str>; 4]> = rule
        .protocol
        .iter()
        .filter(|p| !p.is_empty())
        .map(|p| Arc::from(p.as_str()))
        .collect();
    if !protos.is_empty() {
        conds.push(CompiledCondition::ProtocolPrefix(protos));
    }

    // 8. Starlark L7 Attribute Expression
    if !rule.attributes.trim().is_empty() {
        conds.push(CompiledCondition::Attribute(StarlarkAttrMatcher::compile(
            &rule.attributes,
        )?));
    }

    if conds.is_empty() {
        return Err(V2Error::config("routing rule has no effective matching conditions"));
    }

    Ok((conds, has_target_geoip))
}
