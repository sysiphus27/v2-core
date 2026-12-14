use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use v2ray_common::strmatcher::{MatchType, Matcher};
use v2ray_common::{Address, V2Error, V2Result};
use v2ray_core::IpOption;
use v2ray_proto::v2ray::core::app::dns::{DomainMatchingType, HostMapping};
use v2ray_proto::v2ray::core::common::net::IpOrDomain;

pub const MAX_ALIAS_DEPTH: usize = 5;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StaticLookupResult {
    /// Domain is not present in `StaticHosts`.
    NotFound,
    /// Domain matched static IP records, but all matched IPs were filtered out by `IpOption`
    /// (e.g. IPv4-only entry queried with `ipv4_enable: false, ipv6_enable: true`).
    EmptyFiltered,
    /// Domain mapped to a CNAME-style `proxied_domain` alias that should be resolved upstream.
    ProxiedDomain(String),
    /// Domain resolved directly to static IP addresses.
    Ips(Vec<IpAddr>),
}

#[derive(Debug, Clone)]
enum HostTarget {
    Ips(Vec<IpAddr>),
    Alias(String),
}

/// Static domain-to-IP & recursive domain-alias resolver mirroring Go `app/dns/hosts.go`.
///
/// Evaluates rules in strict V2Ray `LinearIndexMatcher` priority order:
/// `Full` -> `Domain` (`Subdomain`) -> `Substr` (`Keyword`) -> `Regex`.
#[derive(Debug, Clone, Default)]
pub struct StaticHosts {
    full_rules: Vec<(Matcher, HostTarget)>,
    domain_rules: Vec<(Matcher, HostTarget)>,
    substr_rules: Vec<(Matcher, HostTarget)>,
    regex_rules: Vec<(Matcher, HostTarget)>,
}

pub fn domain_matching_type_to_match_type(raw: i32) -> V2Result<MatchType> {
    match DomainMatchingType::try_from(raw)
        .map_err(|_| V2Error::config(format!("unknown DNS DomainMatchingType: {raw}")))?
    {
        DomainMatchingType::Full => Ok(MatchType::Full),
        DomainMatchingType::Subdomain => Ok(MatchType::Domain),
        DomainMatchingType::Keyword => Ok(MatchType::Substr),
        DomainMatchingType::Regex => Ok(MatchType::Regex),
    }
}

pub fn build_dns_matcher(raw_type: i32, pattern: &str) -> V2Result<Matcher> {
    let mt = domain_matching_type_to_match_type(raw_type)?;
    let trimmed = pattern.trim().trim_end_matches('.');
    match mt {
        MatchType::Full => Ok(Matcher::full(trimmed.to_ascii_lowercase())),
        MatchType::Substr => Ok(Matcher::substr(trimmed.to_ascii_lowercase())),
        MatchType::Domain => {
            // Use `Matcher::domain` (with Punycode IDN conversion), falling back for underscore SRV names.
            let stripped = trimmed.trim_start_matches('.');
            match Matcher::domain(stripped) {
                Ok(m) => Ok(m),
                Err(_) if !stripped.is_empty() => {
                    Ok(Matcher::Domain(stripped.to_ascii_lowercase()))
                }
                Err(e) => Err(e),
            }
        }
        MatchType::Regex => Matcher::regex(pattern),
    }
}

fn parse_raw_ip_bytes(bytes: &[u8]) -> V2Result<IpAddr> {
    match bytes.len() {
        4 => Ok(IpAddr::V4(Ipv4Addr::new(
            bytes[0], bytes[1], bytes[2], bytes[3],
        ))),
        16 => {
            let mut oct = [0u8; 16];
            oct.copy_from_slice(bytes);
            Ok(IpAddr::V6(Ipv6Addr::from(oct)))
        }
        n => Err(V2Error::config(format!(
            "invalid IP byte length `{n}` in DNS static_hosts"
        ))),
    }
}

impl StaticHosts {
    pub fn from_proto(
        mappings: &[HostMapping],
        legacy_hosts: &HashMap<String, IpOrDomain>,
    ) -> V2Result<Self> {
        let mut sh = Self::default();

        // Deterministic iteration over deprecated `Hosts` map (`Full` IP-only mapping).
        let mut legacy_keys: Vec<&String> = legacy_hosts.keys().collect();
        legacy_keys.sort();
        for key in legacy_keys {
            let pb = &legacy_hosts[key];
            let addr = Address::from_proto(pb)?;
            let Some(ip) = addr.as_ip() else {
                return Err(V2Error::config(format!(
                    "legacy DNS Hosts map entry `{key}` must be an IP address, got `{addr}`"
                )));
            };
            let norm = key.trim().trim_end_matches('.').to_ascii_lowercase();
            sh.push_rule(Matcher::full(norm), HostTarget::Ips(vec![ip]));
        }

        for m in mappings {
            let matcher = build_dns_matcher(m.r#type, &m.domain)?;
            let target = if !m.proxied_domain.trim().is_empty() {
                HostTarget::Alias(
                    m.proxied_domain
                        .trim()
                        .trim_end_matches('.')
                        .to_owned(),
                )
            } else if !m.ip.is_empty() {
                let mut ips = Vec::with_capacity(m.ip.len());
                for raw in &m.ip {
                    ips.push(parse_raw_ip_bytes(raw)?);
                }
                HostTarget::Ips(ips)
            } else {
                return Err(V2Error::config(format!(
                    "DNS static_hosts entry for `{}` specifies neither `ip` nor `proxied_domain`",
                    m.domain
                )));
            };
            sh.push_rule(matcher, target);
        }

        Ok(sh)
    }

    fn push_rule(&mut self, matcher: Matcher, target: HostTarget) {
        match matcher.match_type() {
            MatchType::Full => self.full_rules.push((matcher, target)),
            MatchType::Domain => self.domain_rules.push((matcher, target)),
            MatchType::Substr => self.substr_rules.push((matcher, target)),
            MatchType::Regex => self.regex_rules.push((matcher, target)),
        }
    }

    fn lookup_once(&self, domain: &str) -> Vec<Address> {
        let norm = domain.trim().trim_end_matches('.');
        let lower = norm.to_ascii_lowercase();
        let mut out = Vec::new();

        for bucket in [
            &self.full_rules,
            &self.domain_rules,
            &self.substr_rules,
            &self.regex_rules,
        ] {
            for (matcher, target) in bucket {
                let hit = match matcher {
                    Matcher::Regex(_) => matcher.matches(norm) || (norm != lower && matcher.matches(&lower)),
                    _ => matcher.matches(&lower),
                };
                if hit {
                    match target {
                        HostTarget::Ips(ips) => {
                            out.extend(ips.iter().copied().map(Address::Ip));
                        }
                        HostTarget::Alias(alias) => {
                            out.push(Address::Domain(alias.as_str().into()));
                        }
                    }
                }
            }
        }
        out
    }

    fn lookup_recursive(&self, domain: &str, opt: IpOption, remaining_depth: usize) -> Option<Vec<Address>> {
        let addrs = self.lookup_once(domain);
        if addrs.is_empty() {
            return None;
        }
        if addrs.len() == 1 {
            if let Some(next_domain) = addrs[0].as_domain() {
                if remaining_depth > 0 {
                    if let Some(unwrapped) =
                        self.lookup_recursive(next_domain, opt, remaining_depth - 1)
                    {
                        return Some(unwrapped);
                    }
                }
                return Some(addrs);
            }
        }

        let filtered: Vec<Address> = addrs
            .into_iter()
            .filter(|a| match a.as_ip() {
                Some(IpAddr::V4(_)) => opt.ipv4_enable,
                Some(IpAddr::V6(_)) => opt.ipv6_enable,
                None => false,
            })
            .collect();
        Some(filtered)
    }

    pub fn lookup(&self, domain: &str, opt: IpOption) -> StaticLookupResult {
        match self.lookup_recursive(domain, opt, MAX_ALIAS_DEPTH) {
            None => StaticLookupResult::NotFound,
            Some(addrs) if addrs.is_empty() => StaticLookupResult::EmptyFiltered,
            Some(addrs) if addrs.len() == 1 && addrs[0].as_domain().is_some() => {
                StaticLookupResult::ProxiedDomain(addrs[0].as_domain().unwrap().to_owned())
            }
            Some(addrs) => {
                let ips = addrs.into_iter().filter_map(|a| a.as_ip()).collect();
                StaticLookupResult::Ips(ips)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn static_hosts_alias_chains_match_types_and_family_filtering() {
        let mappings = vec![
            // Chain: a.alias.test -> b.alias.test -> c.final.test -> 1.2.3.4
            HostMapping {
                r#type: DomainMatchingType::Full as i32,
                domain: "a.alias.test".to_owned(),
                ip: vec![],
                proxied_domain: "b.alias.test".to_owned(),
            },
            HostMapping {
                r#type: DomainMatchingType::Full as i32,
                domain: "b.alias.test".to_owned(),
                ip: vec![],
                proxied_domain: "c.final.test".to_owned(),
            },
            HostMapping {
                r#type: DomainMatchingType::Subdomain as i32,
                domain: "final.test".to_owned(),
                ip: vec![vec![1, 2, 3, 4]],
                proxied_domain: String::new(),
            },
            // Unresolved terminal alias -> returns ProxiedDomain for upstream DNS!
            HostMapping {
                r#type: DomainMatchingType::Keyword as i32,
                domain: "cname-cdn".to_owned(),
                ip: vec![],
                proxied_domain: "real-cdn.upstream.net".to_owned(),
            },
            // Regex rule
            HostMapping {
                r#type: DomainMatchingType::Regex as i32,
                domain: r"^node-\d+\.internal$".to_owned(),
                ip: vec![vec![10, 0, 0, 9]],
                proxied_domain: String::new(),
            },
        ];

        let hosts = StaticHosts::from_proto(&mappings, &HashMap::new()).unwrap();

        // 1. Multi-hop alias chain unwraps to static IP `1.2.3.4`.
        assert_eq!(
            hosts.lookup("a.alias.test", IpOption::default()),
            StaticLookupResult::Ips(vec!["1.2.3.4".parse().unwrap()])
        );

        // 2. IPv6-only query on IPv4-only static entry returns `EmptyFiltered` (stops upstream leak!).
        assert_eq!(
            hosts.lookup(
                "a.alias.test",
                IpOption {
                    ipv4_enable: false,
                    ipv6_enable: true,
                    fake_enable: false,
                }
            ),
            StaticLookupResult::EmptyFiltered
        );

        // 3. Terminal alias returns `ProxiedDomain` so upstream queries `real-cdn.upstream.net`.
        assert_eq!(
            hosts.lookup("img.cname-cdn.org", IpOption::default()),
            StaticLookupResult::ProxiedDomain("real-cdn.upstream.net".to_owned())
        );

        // 4. Regex rule match & non-match.
        assert_eq!(
            hosts.lookup("node-42.internal", IpOption::default()),
            StaticLookupResult::Ips(vec!["10.0.0.9".parse().unwrap()])
        );
        assert_eq!(
            hosts.lookup("unknown.org", IpOption::default()),
            StaticLookupResult::NotFound
        );
    }
}
