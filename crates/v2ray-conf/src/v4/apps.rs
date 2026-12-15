use crate::geodata::GeoDataLoader;
use crate::v4::common::{
    build_network_list, parse_cidr_ip, parse_domain_rule, to_cidr_list, CommaStringList,
    GoDuration, NetworkListDto, PortListDto,
};
use crate::v5::json_opt_to_bytes;
use prost::Message;
use prost_reflect::DynamicMessage;
use prost_types::Any as ProtoAny;
use serde::{Deserialize, Deserializer};
use serde_json::Value as JsonValue;
use std::collections::HashMap;
use v2ray_common::{Address, V2Error, V2Result};
use v2ray_core::FileSystemCapability;
use v2ray_proto::v2ray::core::{
    app::{
        browserforwarder::Config as BrowserForwarderProtoConfig,
        commander::{Config as CommanderProtoConfig, ReflectionConfig},
        dns::{
            fakedns::{FakeDnsPool, FakeDnsPoolMulti},
            name_server::{OriginalRule, PriorityDomain},
            CacheStrategy as DnsCacheStrategy, Config as DnsProtoConfig, DomainMatchingType,
            FallbackStrategy as DnsFallbackStrategy, HostMapping, NameServer as ProtoNameServer,
            QueryStrategy as DnsQueryStrategy,
        },
        instman::command::Config as InstmanCommandConfig,
        log::{
            command::Config as LoggerCommandConfig, Config as LogProtoConfig, LogSpecification,
            LogType,
        },
        observatory::{
            burst::{Config as BurstObservatoryProtoConfig, HealthPingConfig},
            command::Config as ObservatoryCommandConfig,
            multiobservatory::Config as MultiObservatoryProtoConfig,
            Config as ObservatoryProtoConfig,
        },
        policy::{
            policy::{Buffer as PolicyBuffer, Stats as PolicyStats, Timeout as PolicyTimeout},
            system_policy::Stats as SystemPolicyStats,
            Config as PolicyProtoConfig, Policy as ProtoPolicy, Second as ProtoSecond,
            SystemPolicy as ProtoSystemPolicy,
        },
        proxyman::command::Config as HandlerCommandConfig,
        reverse::{
            BridgeConfig as ProtoBridgeConfig, Config as ReverseProtoConfig,
            PortalConfig as ProtoPortalConfig,
        },
        router::{
            command::Config as RoutingCommandConfig,
            routercommon::domain::Type as RouterDomainType,
            routing_rule::TargetTag,
            BalancingRule as ProtoBalancingRule, Config as RouterProtoConfig,
            DomainStrategy as RouterDomainStrategy, RoutingRule as ProtoRoutingRule,
            StrategyLeastLoadConfig, StrategyLeastPingConfig, StrategyRandomConfig, StrategyWeight,
        },
        stats::command::Config as StatsCommandConfig,
        subscription::subscriptionmanager::command::Config as SubscriptionCommandConfig,
    },
    common::{
        log::Severity as LogSeverity,
        net::{Endpoint as ProtoEndpoint, Network as ProtoNetwork},
        taggedfeatures::Config as TaggedFeaturesConfig,
    },
};
use v2ray_proto::{global_descriptor_pool, pack_any, pack_raw_any};

// ============================================================================
// 1. Log (`synthetic/log/log.go`)
// ============================================================================

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct V4LogConfig {
    #[serde(default)]
    pub access: String,
    #[serde(default)]
    pub error: String,
    #[serde(default)]
    pub loglevel: String,
}

impl V4LogConfig {
    pub fn build(&self) -> LogProtoConfig {
        let mut access = LogSpecification {
            r#type: LogType::Console as i32,
            level: LogSeverity::Unknown as i32,
            path: String::new(),
        };
        let mut error = LogSpecification {
            r#type: LogType::Console as i32,
            level: LogSeverity::Warning as i32,
            path: String::new(),
        };

        if self.access == "none" {
            access.r#type = LogType::None as i32;
        } else if !self.access.is_empty() {
            access.path = self.access.clone();
            access.r#type = LogType::File as i32;
        }

        if self.error == "none" {
            error.r#type = LogType::None as i32;
        } else if !self.error.is_empty() {
            error.path = self.error.clone();
            error.r#type = LogType::File as i32;
        }

        match self.loglevel.to_ascii_lowercase().as_str() {
            "debug" => error.level = LogSeverity::Debug as i32,
            "info" => error.level = LogSeverity::Info as i32,
            "error" => error.level = LogSeverity::Error as i32,
            "none" => {
                error.r#type = LogType::None as i32;
                access.r#type = LogType::None as i32;
            }
            _ => error.level = LogSeverity::Warning as i32,
        }

        LogProtoConfig {
            error: Some(error),
            access: Some(access),
        }
    }

    pub fn build_checked(&self, restricted: bool) -> V2Result<LogProtoConfig> {
        if restricted {
            if !self.access.is_empty() && self.access != "none" {
                return Err(V2Error::RestrictedMode(format!(
                    "access log file path `{}` is prohibited in restricted mode",
                    self.access
                )));
            }
            if !self.error.is_empty() && self.error != "none" {
                return Err(V2Error::RestrictedMode(format!(
                    "error log file path `{}` is prohibited in restricted mode",
                    self.error
                )));
            }
        }
        Ok(self.build())
    }
}

// ============================================================================
// 2. API / Commander (`v4/api.go`)
// ============================================================================

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct V4ApiConfig {
    #[serde(default)]
    pub tag: String,
    #[serde(default)]
    pub services: Vec<String>,
}

impl V4ApiConfig {
    pub fn build(&self) -> V2Result<CommanderProtoConfig> {
        if self.tag.is_empty() {
            return Err(V2Error::config("API tag cannot be empty"));
        }
        let mut service = Vec::with_capacity(self.services.len());
        for s in &self.services {
            match s.trim().to_ascii_lowercase().as_str() {
                "reflectionservice" => service.push(pack_any(&ReflectionConfig {})),
                "handlerservice" => service.push(pack_any(&HandlerCommandConfig {})),
                "loggerservice" => service.push(pack_any(&LoggerCommandConfig {})),
                "statsservice" => service.push(pack_any(&StatsCommandConfig {})),
                "observatoryservice" => service.push(pack_any(&ObservatoryCommandConfig::default())),
                "routingservice" => service.push(pack_any(&RoutingCommandConfig {})),
                "instancemanagementservice" | "instmanservice" => {
                    service.push(pack_any(&InstmanCommandConfig {}))
                }
                "subscriptionservice" | "subscriptionmanagerservice" => {
                    service.push(pack_any(&SubscriptionCommandConfig {}))
                }
                _ => {
                    if let Some(full_name) = s.strip_prefix('#') {
                        let desc = global_descriptor_pool()
                            .get_message_by_name(full_name)
                            .ok_or_else(|| {
                                V2Error::NotFound(format!("unknown API service proto `{full_name}`"))
                            })?;
                        let empty_dyn = DynamicMessage::new(desc);
                        service.push(pack_raw_any(full_name, empty_dyn.encode_to_vec()));
                    }
                }
            }
        }
        Ok(CommanderProtoConfig {
            tag: self.tag.clone(),
            service,
        })
    }
}

// ============================================================================
// 3. Policy (`v4/policy.go`)
// ============================================================================

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct V4LevelPolicy {
    pub handshake: Option<u32>,
    #[serde(rename = "connIdle")]
    pub conn_idle: Option<u32>,
    #[serde(rename = "uplinkOnly")]
    pub uplink_only: Option<u32>,
    #[serde(rename = "downlinkOnly")]
    pub downlink_only: Option<u32>,
    #[serde(rename = "statsUserUplink", default)]
    pub stats_user_uplink: bool,
    #[serde(rename = "statsUserDownlink", default)]
    pub stats_user_downlink: bool,
    #[serde(rename = "bufferSize")]
    pub buffer_size: Option<i32>,
}

impl V4LevelPolicy {
    pub fn build(&self) -> ProtoPolicy {
        let timeout = PolicyTimeout {
            handshake: self.handshake.map(|value| ProtoSecond { value }),
            connection_idle: self.conn_idle.map(|value| ProtoSecond { value }),
            uplink_only: self.uplink_only.map(|value| ProtoSecond { value }),
            downlink_only: self.downlink_only.map(|value| ProtoSecond { value }),
        };
        let buffer = self.buffer_size.map(|kb| PolicyBuffer {
            connection: if kb >= 0 {
                kb.saturating_mul(1024)
            } else {
                -1
            },
        });
        ProtoPolicy {
            timeout: Some(timeout),
            stats: Some(PolicyStats {
                user_uplink: self.stats_user_uplink,
                user_downlink: self.stats_user_downlink,
            }),
            buffer,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct V4SystemPolicy {
    #[serde(rename = "statsInboundUplink", default)]
    pub stats_inbound_uplink: bool,
    #[serde(rename = "statsInboundDownlink", default)]
    pub stats_inbound_downlink: bool,
    #[serde(rename = "statsOutboundUplink", default)]
    pub stats_outbound_uplink: bool,
    #[serde(rename = "statsOutboundDownlink", default)]
    pub stats_outbound_downlink: bool,
    #[serde(rename = "overrideAccessLogDest", default)]
    pub override_access_log_dest: bool,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct V4PolicyConfig {
    #[serde(default)]
    pub levels: HashMap<String, V4LevelPolicy>,
    pub system: Option<V4SystemPolicy>,
}

impl V4PolicyConfig {
    pub fn build(&self) -> V2Result<PolicyProtoConfig> {
        let mut level = HashMap::with_capacity(self.levels.len());
        for (k, v) in &self.levels {
            let lvl: u32 = k
                .parse()
                .map_err(|_| V2Error::config(format!("invalid policy level key `{k}`")))?;
            level.insert(lvl, v.build());
        }
        let system = self.system.as_ref().map(|s| ProtoSystemPolicy {
            stats: Some(SystemPolicyStats {
                inbound_uplink: s.stats_inbound_uplink,
                inbound_downlink: s.stats_inbound_downlink,
                outbound_uplink: s.stats_outbound_uplink,
                outbound_downlink: s.stats_outbound_downlink,
            }),
            override_access_log_dest: s.override_access_log_dest,
        });
        Ok(PolicyProtoConfig { level, system })
    }
}

// ============================================================================
// 4. FakeDNS & DNS (`synthetic/dns/{dns,fakedns}.go`)
// ============================================================================

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FakeDnsPoolElemDto {
    #[serde(rename = "ipPool")]
    pub ip_pool: String,
    #[serde(rename = "poolSize", default = "default_fakedns_lru_size")]
    pub pool_size: i64,
}

fn default_fakedns_lru_size() -> i64 {
    65535
}

#[derive(Debug, Clone)]
pub struct V4FakeDnsConfig(pub Vec<FakeDnsPoolElemDto>);

impl<'de> Deserialize<'de> for V4FakeDnsConfig {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Raw {
            Bool(bool),
            One(FakeDnsPoolElemDto),
            Many(Vec<FakeDnsPoolElemDto>),
            Cidrs(Vec<String>),
        }
        match Raw::deserialize(deserializer)? {
            Raw::Bool(true) => Ok(Self(Vec::new())),
            Raw::Bool(false) => Ok(Self(Vec::new())),
            Raw::One(p) => Ok(Self(vec![p])),
            Raw::Many(v) => Ok(Self(v)),
            Raw::Cidrs(cidrs) => {
                let mut pools = Vec::with_capacity(cidrs.len());
                for c in cidrs {
                    let parsed = parse_cidr_ip(&c).map_err(serde::de::Error::custom)?;
                    let total_bits = if parsed.ip.len() == 4 { 32u32 } else { 128u32 };
                    let host_bits = total_bits.saturating_sub(parsed.prefix).min(16);
                    let lru_size = (1i64 << host_bits) - 1;
                    pools.push(FakeDnsPoolElemDto {
                        ip_pool: c,
                        pool_size: lru_size,
                    });
                }
                Ok(Self(pools))
            }
        }
    }
}

impl V4FakeDnsConfig {
    pub fn build(&self) -> FakeDnsPoolMulti {
        FakeDnsPoolMulti {
            pools: self
                .0
                .iter()
                .map(|p| FakeDnsPool {
                    ip_pool: p.ip_pool.clone(),
                    lru_size: p.pool_size,
                })
                .collect(),
        }
    }
}

#[derive(Debug, Clone)]
pub enum V4NameServerDto {
    Simple(String),
    Advanced {
        address: String,
        client_ip: Option<String>,
        port: u16,
        tag: String,
        query_strategy: String,
        cache_strategy: String,
        fallback_strategy: String,
        skip_fallback: bool,
        domains: Vec<String>,
        expect_ips: CommaStringList,
        fakedns: Option<serde_json::Value>,
    },
}

impl<'de> Deserialize<'de> for V4NameServerDto {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Adv {
            address: String,
            #[serde(rename = "clientIp")]
            client_ip: Option<String>,
            #[serde(default)]
            port: u16,
            #[serde(default)]
            tag: String,
            #[serde(rename = "queryStrategy", default)]
            query_strategy: String,
            #[serde(rename = "cacheStrategy", default)]
            cache_strategy: String,
            #[serde(rename = "fallbackStrategy", default)]
            fallback_strategy: String,
            #[serde(rename = "skipFallback", default)]
            skip_fallback: bool,
            #[serde(default)]
            domains: Vec<String>,
            #[serde(rename = "expectIps", default)]
            expect_ips: CommaStringList,
            fakedns: Option<serde_json::Value>,
        }

        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Raw {
            Str(String),
            Obj(Adv),
        }

        match Raw::deserialize(deserializer)? {
            Raw::Str(s) => Ok(Self::Simple(s)),
            Raw::Obj(a) => Ok(Self::Advanced {
                address: a.address,
                client_ip: a.client_ip,
                port: a.port,
                tag: a.tag,
                query_strategy: a.query_strategy,
                cache_strategy: a.cache_strategy,
                fallback_strategy: a.fallback_strategy,
                skip_fallback: a.skip_fallback,
                domains: a.domains,
                expect_ips: a.expect_ips,
                fakedns: a.fakedns,
            }),
        }
    }
}

fn router_to_dns_domain_type(t: i32) -> i32 {
    match RouterDomainType::try_from(t).unwrap_or(RouterDomainType::Plain) {
        RouterDomainType::RootDomain => DomainMatchingType::Subdomain as i32,
        RouterDomainType::Full => DomainMatchingType::Full as i32,
        RouterDomainType::Plain => DomainMatchingType::Keyword as i32,
        RouterDomainType::Regex => DomainMatchingType::Regex as i32,
    }
}

fn parse_dns_query_strategy(s: &str) -> Option<i32> {
    match s.to_ascii_lowercase().as_str() {
        "useip" | "use_ip" | "use-ip" => Some(DnsQueryStrategy::UseIp as i32),
        "useip4" | "useipv4" | "use_ip4" | "use_ipv4" | "use_ip_v4" | "use-ip4" | "use-ipv4"
        | "use-ip-v4" => Some(DnsQueryStrategy::UseIp4 as i32),
        "useip6" | "useipv6" | "use_ip6" | "use_ipv6" | "use_ip_v6" | "use-ip6" | "use-ipv6"
        | "use-ip-v6" => Some(DnsQueryStrategy::UseIp6 as i32),
        _ => None,
    }
}

fn parse_dns_cache_strategy(s: &str) -> Option<i32> {
    match s.to_ascii_lowercase().as_str() {
        "enabled" => Some(DnsCacheStrategy::CacheEnabled as i32),
        "disabled" => Some(DnsCacheStrategy::CacheDisabled as i32),
        _ => None,
    }
}

fn parse_dns_fallback_strategy(s: &str) -> Option<i32> {
    match s.to_ascii_lowercase().as_str() {
        "enabled" => Some(DnsFallbackStrategy::Enabled as i32),
        "disabled" => Some(DnsFallbackStrategy::Disabled as i32),
        "disabledifanymatch" | "disabled_if_any_match" | "disabled-if-any-match" => {
            Some(DnsFallbackStrategy::DisabledIfAnyMatch as i32)
        }
        _ => None,
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum V4HostAddress {
    One(String),
    Many(Vec<String>),
}

impl V4HostAddress {
    fn to_host_mapping_base(&self) -> HostMapping {
        match self {
            Self::One(s) => match Address::parse(s) {
                Address::Ip(std::net::IpAddr::V4(v4)) => HostMapping {
                    ip: vec![v4.octets().to_vec()],
                    ..Default::default()
                },
                Address::Ip(std::net::IpAddr::V6(v6)) => HostMapping {
                    ip: vec![v6.octets().to_vec()],
                    ..Default::default()
                },
                Address::Domain(d) => HostMapping {
                    proxied_domain: d.to_string(),
                    ..Default::default()
                },
            },
            Self::Many(list) => {
                let mut ips = Vec::with_capacity(list.len());
                for item in list {
                    match Address::parse(item) {
                        Address::Ip(std::net::IpAddr::V4(v4)) => ips.push(v4.octets().to_vec()),
                        Address::Ip(std::net::IpAddr::V6(v6)) => ips.push(v6.octets().to_vec()),
                        Address::Domain(d) => {
                            return HostMapping {
                                proxied_domain: d.to_string(),
                                ..Default::default()
                            }
                        }
                    }
                }
                HostMapping {
                    ip: ips,
                    ..Default::default()
                }
            }
        }
    }
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct V4DnsConfig {
    #[serde(default)]
    pub servers: Vec<V4NameServerDto>,
    #[serde(default)]
    pub hosts: HashMap<String, V4HostAddress>,
    pub fakedns: Option<V4FakeDnsConfig>,
    #[serde(rename = "domainMatcher", default)]
    pub domain_matcher: String,
    #[serde(rename = "clientIp")]
    pub client_ip: Option<String>,
    #[serde(default)]
    pub tag: String,
    #[serde(rename = "queryStrategy", default)]
    pub query_strategy: String,
    #[serde(rename = "cacheStrategy", default)]
    pub cache_strategy: String,
    #[serde(rename = "fallbackStrategy", default)]
    pub fallback_strategy: String,
    #[serde(rename = "disableCache", default)]
    pub disable_cache: bool,
    #[serde(rename = "disableFallback", default)]
    pub disable_fallback: bool,
    #[serde(rename = "disableFallbackIfMatch", default)]
    pub disable_fallback_if_match: bool,
}

impl V4DnsConfig {
    pub fn build(
        &self,
        fs: Option<&dyn FileSystemCapability>,
        geo_loader: &dyn GeoDataLoader,
    ) -> V2Result<DnsProtoConfig> {
        let client_ip = match &self.client_ip {
            Some(s) => ip_only_bytes(s)?,
            None => Vec::new(),
        };

        let mut name_server = Vec::with_capacity(self.servers.len());
        for srv in &self.servers {
            match srv {
                V4NameServerDto::Simple(addr) => {
                    name_server.push(ProtoNameServer {
                        address: Some(ProtoEndpoint {
                            network: ProtoNetwork::Udp as i32,
                            address: Some(Address::parse(addr).to_proto()),
                            port: 0,
                        }),
                        ..Default::default()
                    });
                }
                V4NameServerDto::Advanced {
                    address,
                    client_ip: ns_cip,
                    port,
                    tag,
                    query_strategy,
                    cache_strategy,
                    fallback_strategy,
                    skip_fallback,
                    domains,
                    expect_ips,
                    fakedns,
                } => {
                    let mut prioritized_domain = Vec::new();
                    let mut original_rules = Vec::new();
                    for rule in domains {
                        let parsed = parse_domain_rule(fs, geo_loader, rule)?;
                        for pd in &parsed {
                            prioritized_domain.push(PriorityDomain {
                                r#type: router_to_dns_domain_type(pd.r#type),
                                domain: pd.value.clone(),
                            });
                        }
                        original_rules.push(OriginalRule {
                            rule: rule.clone(),
                            size: parsed.len() as u32,
                        });
                    }
                    let geoip = to_cidr_list(fs, geo_loader, &expect_ips.0)?;
                    let fake_dns = match fakedns {
                        None | Some(serde_json::Value::Bool(false)) => None,
                        Some(serde_json::Value::Bool(true)) => {
                            Some(FakeDnsPoolMulti { pools: Vec::new() })
                        }
                        Some(other) => {
                            let parsed: V4FakeDnsConfig = serde_json::from_value(other.clone())
                                .map_err(|e| V2Error::config(format!("invalid nameserver fakedns: {e}")))?;
                            Some(parsed.build())
                        }
                    };
                    let ns_client_ip = match ns_cip {
                        Some(s) => ip_only_bytes(s)?,
                        None => Vec::new(),
                    };
                    #[allow(deprecated)]
                    name_server.push(ProtoNameServer {
                        address: Some(ProtoEndpoint {
                            network: ProtoNetwork::Udp as i32,
                            address: Some(Address::parse(address).to_proto()),
                            port: u32::from(*port),
                        }),
                        client_ip: ns_client_ip,
                        tag: tag.clone(),
                        prioritized_domain,
                        geoip,
                        original_rules,
                        fake_dns,
                        skip_fallback: *skip_fallback,
                        query_strategy: parse_dns_query_strategy(query_strategy),
                        cache_strategy: parse_dns_cache_strategy(cache_strategy),
                        fallback_strategy: parse_dns_fallback_strategy(fallback_strategy),
                    });
                }
            }
        }

        let mut static_hosts = Vec::new();
        let mut host_keys: Vec<&String> = self.hosts.keys().collect();
        host_keys.sort();
        for key in host_keys {
            let ha = &self.hosts[key];
            if key.starts_with("geosite:")
                || key.starts_with("ext:")
                || key.starts_with("ext-domain:")
                || key.starts_with("domain:")
                || key.starts_with("full:")
                || key.starts_with("keyword:")
                || key.starts_with("regexp:")
                || key.starts_with("dotless:")
            {
                let parsed = parse_domain_rule(fs, geo_loader, key)?;
                for d in parsed {
                    let mut m = ha.to_host_mapping_base();
                    m.r#type = router_to_dns_domain_type(d.r#type);
                    m.domain = d.value;
                    static_hosts.push(m);
                }
            } else {
                // Any bare or unknown-prefix host key in `dns.hosts` (even containing `:`)
                // defaults to `Full` match (`dns.go:442-447`).
                let mut m = ha.to_host_mapping_base();
                m.r#type = DomainMatchingType::Full as i32;
                m.domain = key.clone();
                static_hosts.push(m);
            }
        }

        #[allow(deprecated)]
        Ok(DnsProtoConfig {
            name_servers: Vec::new(),
            name_server,
            hosts: HashMap::new(),
            client_ip,
            static_hosts,
            fake_dns: self.fakedns.as_ref().map(V4FakeDnsConfig::build),
            tag: self.tag.clone(),
            domain_matcher: self.domain_matcher.clone(),
            disable_cache: self.disable_cache,
            disable_fallback: self.disable_fallback,
            disable_fallback_if_match: self.disable_fallback_if_match,
            query_strategy: parse_dns_query_strategy(&self.query_strategy)
                .unwrap_or(DnsQueryStrategy::UseIp as i32),
            cache_strategy: parse_dns_cache_strategy(&self.cache_strategy)
                .unwrap_or(DnsCacheStrategy::CacheEnabled as i32),
            fallback_strategy: parse_dns_fallback_strategy(&self.fallback_strategy)
                .unwrap_or(DnsFallbackStrategy::Enabled as i32),
        })
    }
}

fn ip_only_bytes(s: &str) -> V2Result<Vec<u8>> {
    match Address::parse(s) {
        Address::Ip(std::net::IpAddr::V4(v4)) => Ok(v4.octets().to_vec()),
        Address::Ip(std::net::IpAddr::V6(v6)) => Ok(v6.octets().to_vec()),
        Address::Domain(_) => Err(V2Error::config(format!("expected IP address, got `{s}`"))),
    }
}

// ============================================================================
// 5. Router & Balancers (`synthetic/router/{router,router_strategy}.go` + `rule/rule.go`)
// ============================================================================

#[derive(Debug, Clone, Deserialize, Default)]
pub struct V4StrategyWeightDto {
    #[serde(default)]
    pub regexp: bool,
    #[serde(default)]
    pub r#match: String,
    #[serde(default)]
    pub value: f32,
}

#[derive(Debug, Clone, Deserialize, Default)]
struct LeastLoadSettingsDto {
    #[serde(default)]
    costs: Vec<V4StrategyWeightDto>,
    #[serde(default)]
    baselines: Vec<GoDuration>,
    #[serde(default)]
    expected: i32,
    #[serde(rename = "maxRTT", default)]
    max_rtt: GoDuration,
    #[serde(default)]
    tolerance: f64,
    #[serde(rename = "observerTag", default)]
    observer_tag: String,
}

#[derive(Debug, Clone, Deserialize, Default)]
struct LeastPingSettingsDto {
    #[serde(rename = "observerTag", default)]
    observer_tag: String,
    #[serde(rename = "stickyChoice", default)]
    sticky_choice: bool,
}

#[derive(Debug, Clone, Deserialize, Default)]
struct RandomSettingsDto {
    #[serde(rename = "aliveOnly", default)]
    alive_only: bool,
    #[serde(rename = "observerTag", default)]
    observer_tag: String,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct V4BalancerStrategyDto {
    #[serde(default)]
    pub r#type: String,
    pub settings: Option<JsonValue>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct V4BalancingRuleDto {
    #[serde(default)]
    pub tag: String,
    #[serde(default)]
    pub selector: CommaStringList,
    #[serde(default)]
    pub strategy: V4BalancerStrategyDto,
    #[serde(rename = "fallbackTag", default)]
    pub fallback_tag: String,
}

impl V4BalancingRuleDto {
    pub fn build(&self) -> V2Result<ProtoBalancingRule> {
        if self.tag.is_empty() {
            return Err(V2Error::config("empty balancer tag"));
        }
        if self.selector.0.is_empty() {
            return Err(V2Error::config("empty balancer selector list"));
        }

        let raw_settings_vec = json_opt_to_bytes(self.strategy.settings.as_ref())?;
        let raw_settings = raw_settings_vec.as_slice();

        let (strategy_name, strategy_any): (&str, ProtoAny) =
            match self.strategy.r#type.to_ascii_lowercase().as_str() {
                "" | "random" => {
                    let s: RandomSettingsDto = serde_json::from_slice(raw_settings).map_err(|e| {
                        V2Error::config(format!("invalid random balancer strategy settings: {e}"))
                    })?;
                    (
                        "random",
                        pack_any(&StrategyRandomConfig {
                            observer_tag: s.observer_tag,
                            alive_only: s.alive_only,
                        }),
                    )
                }
                "leastping" => {
                    let s: LeastPingSettingsDto =
                        serde_json::from_slice(raw_settings).map_err(|e| {
                            V2Error::config(format!(
                                "invalid leastPing balancer strategy settings: {e}"
                            ))
                        })?;
                    (
                        "leastping",
                        pack_any(&StrategyLeastPingConfig {
                            observer_tag: s.observer_tag,
                            sticky_choice: s.sticky_choice,
                        }),
                    )
                }
                "leastload" => {
                    let s: LeastLoadSettingsDto =
                        serde_json::from_slice(raw_settings).map_err(|e| {
                            V2Error::config(format!(
                                "invalid leastLoad balancer strategy settings: {e}"
                            ))
                        })?;
                    (
                        "leastload",
                        pack_any(&StrategyLeastLoadConfig {
                            costs: s
                                .costs
                                .into_iter()
                                .map(|c| StrategyWeight {
                                    regexp: c.regexp,
                                    r#match: c.r#match,
                                    value: c.value,
                                })
                                .collect(),
                            baselines: s
                                .baselines
                                .into_iter()
                                .filter_map(|b| (b.0 > 0).then_some(b.0))
                                .collect(),
                            expected: s.expected.max(0),
                            max_rtt: s.max_rtt.0.max(0),
                            tolerance: (s.tolerance as f32).clamp(0.0, 1.0),
                            observer_tag: s.observer_tag,
                        }),
                    )
                }
                other => {
                    return Err(V2Error::config(format!(
                        "unknown balancing strategy `{other}`"
                    )))
                }
            };

        Ok(ProtoBalancingRule {
            tag: self.tag.clone(),
            outbound_selector: self.selector.0.clone(),
            strategy: strategy_name.to_owned(),
            strategy_settings: Some(strategy_any),
            fallback_tag: self.fallback_tag.clone(),
        })
    }
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct V4FieldRuleDto {
    #[serde(default = "default_rule_type_field")]
    r#type: String,
    #[serde(rename = "outboundTag", default)]
    outbound_tag: String,
    #[serde(rename = "balancerTag", default)]
    balancer_tag: String,
    #[serde(rename = "domainMatcher", default)]
    domain_matcher: String,
    domain: Option<CommaStringList>,
    domains: Option<CommaStringList>,
    ip: Option<CommaStringList>,
    port: Option<PortListDto>,
    network: Option<NetworkListDto>,
    source: Option<CommaStringList>,
    #[serde(rename = "sourcePort")]
    source_port: Option<PortListDto>,
    user: Option<CommaStringList>,
    #[serde(rename = "inboundTag")]
    inbound_tag: Option<CommaStringList>,
    protocol: Option<CommaStringList>,
    #[serde(default)]
    attrs: String,
}

fn default_rule_type_field() -> String {
    "field".to_owned()
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct V4DeprecatedRouterSettings {
    #[serde(default)]
    pub rules: Vec<JsonValue>,
    #[serde(rename = "domainStrategy", default)]
    pub domain_strategy: String,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct V4RouterConfig {
    pub settings: Option<V4DeprecatedRouterSettings>,
    #[serde(default)]
    pub rules: Vec<JsonValue>,
    #[serde(rename = "domainStrategy")]
    pub domain_strategy: Option<String>,
    #[serde(default)]
    pub balancers: Vec<V4BalancingRuleDto>,
    #[serde(rename = "domainMatcher", default)]
    pub domain_matcher: String,
}

impl V4RouterConfig {
    pub fn build(
        &self,
        fs: Option<&dyn FileSystemCapability>,
        geo_loader: &dyn GeoDataLoader,
    ) -> V2Result<RouterProtoConfig> {
        let ds_str = self
            .domain_strategy
            .as_deref()
            .or_else(|| self.settings.as_ref().map(|s| s.domain_strategy.as_str()))
            .unwrap_or("");
        let domain_strategy = match ds_str.to_ascii_lowercase().as_str() {
            "alwaysip" | "always_ip" | "always-ip" => RouterDomainStrategy::UseIp as i32,
            "ipifnonmatch" | "ip_if_non_match" | "ip-if-non-match" => {
                RouterDomainStrategy::IpIfNonMatch as i32
            }
            "ipondemand" | "ip_on_demand" | "ip-on-demand" => {
                RouterDomainStrategy::IpOnDemand as i32
            }
            _ => RouterDomainStrategy::AsIs as i32,
        };

        let mut raw_rules: Vec<&JsonValue> = self.rules.iter().collect();
        if let Some(legacy) = &self.settings {
            raw_rules.extend(legacy.rules.iter());
        }

        let mut rules_pb = Vec::with_capacity(raw_rules.len());
        for raw_rule in raw_rules {
            let dto: V4FieldRuleDto = serde_json::from_value(raw_rule.clone())
                .map_err(|e| V2Error::config(format!("invalid routing rule JSON: {e}")))?;
            if !dto.r#type.is_empty() && !dto.r#type.eq_ignore_ascii_case("field") {
                return Err(V2Error::config(format!(
                    "unknown router rule type `{}`",
                    dto.r#type
                )));
            }
            let target_tag = if !dto.outbound_tag.is_empty() {
                Some(TargetTag::Tag(dto.outbound_tag))
            } else if !dto.balancer_tag.is_empty() {
                Some(TargetTag::BalancingTag(dto.balancer_tag))
            } else {
                return Err(V2Error::config(
                    "neither `outboundTag` nor `balancerTag` is specified in routing rule",
                ));
            };

            let mut domains = Vec::new();
            if let Some(list) = &dto.domain {
                for d in &list.0 {
                    domains.extend(parse_domain_rule(fs, geo_loader, d)?);
                }
            }
            if let Some(list) = &dto.domains {
                for d in &list.0 {
                    domains.extend(parse_domain_rule(fs, geo_loader, d)?);
                }
            }

            let geoip = match &dto.ip {
                Some(ips) => to_cidr_list(fs, geo_loader, &ips.0)?,
                None => Vec::new(),
            };
            let source_geoip = match &dto.source {
                Some(ips) => to_cidr_list(fs, geo_loader, &ips.0)?,
                None => Vec::new(),
            };

            let networks = match &dto.network {
                Some(nl) => build_network_list(Some(nl)),
                None => Vec::new(),
            };

            let matcher = if dto.domain_matcher.is_empty() {
                self.domain_matcher.clone()
            } else {
                dto.domain_matcher
            };

            #[allow(deprecated)]
            rules_pb.push(ProtoRoutingRule {
                domain: domains,
                cidr: Vec::new(),
                geoip,
                port_range: None,
                port_list: dto.port.as_ref().map(PortListDto::build),
                network_list: None,
                networks,
                source_cidr: Vec::new(),
                source_geoip,
                source_port_list: dto.source_port.as_ref().map(PortListDto::build),
                user_email: dto.user.map_or_else(Vec::new, |u| u.0),
                inbound_tag: dto.inbound_tag.map_or_else(Vec::new, |t| t.0),
                protocol: dto.protocol.map_or_else(Vec::new, |p| p.0),
                attributes: dto.attrs,
                domain_matcher: matcher,
                set_attribute: Vec::new(),
                geo_domain: Vec::new(),
                target_tag,
            });
        }

        let mut balancing_rule = Vec::with_capacity(self.balancers.len());
        for b in &self.balancers {
            balancing_rule.push(b.build()?);
        }

        Ok(RouterProtoConfig {
            domain_strategy,
            rule: rules_pb,
            balancing_rule,
        })
    }
}

// ============================================================================
// 6. Reverse, BrowserForwarder, Observatory, BurstObservatory, MultiObservatory
// ============================================================================

#[derive(Debug, Clone, Deserialize, Default)]
pub struct V4BridgePortalDto {
    #[serde(default)]
    pub tag: String,
    #[serde(default)]
    pub domain: String,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct V4ReverseConfig {
    #[serde(default)]
    pub bridges: Vec<V4BridgePortalDto>,
    #[serde(default)]
    pub portals: Vec<V4BridgePortalDto>,
}

impl V4ReverseConfig {
    pub fn build(&self) -> ReverseProtoConfig {
        ReverseProtoConfig {
            bridge_config: self
                .bridges
                .iter()
                .map(|b| ProtoBridgeConfig {
                    tag: b.tag.clone(),
                    domain: b.domain.clone(),
                })
                .collect(),
            portal_config: self
                .portals
                .iter()
                .map(|p| ProtoPortalConfig {
                    tag: p.tag.clone(),
                    domain: p.domain.clone(),
                })
                .collect(),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct V4BrowserForwarderConfig {
    #[serde(rename = "listenAddr", default)]
    pub listen_addr: String,
    #[serde(rename = "listenPort", default)]
    pub listen_port: i32,
}

impl V4BrowserForwarderConfig {
    pub fn build(&self) -> BrowserForwarderProtoConfig {
        let addr = self.listen_addr.trim().to_owned();
        let port = if !addr.is_empty() && self.listen_port == 0 {
            54321
        } else {
            self.listen_port
        };
        BrowserForwarderProtoConfig {
            listen_addr: addr,
            listen_port: port,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct V4ObservatoryConfig {
    #[serde(rename = "subjectSelector", default)]
    pub subject_selector: Vec<String>,
    #[serde(rename = "probeURL", alias = "probeUrl", default)]
    pub probe_url: String,
    #[serde(rename = "probeInterval", default)]
    pub probe_interval: GoDuration,
    #[serde(rename = "enableConcurrency", default)]
    pub _enable_concurrency: bool,
    #[serde(rename = "persistentProbeResult", default)]
    pub persistent_probe_result: bool,
}

impl V4ObservatoryConfig {
    pub fn build(&self) -> ObservatoryProtoConfig {
        ObservatoryProtoConfig {
            subject_selector: self.subject_selector.clone(),
            probe_url: self.probe_url.clone(),
            probe_interval: self.probe_interval.0,
            persistent_probe_result: self.persistent_probe_result,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct V4HealthCheckSettings {
    #[serde(default)]
    pub destination: String,
    #[serde(default)]
    pub connectivity: String,
    #[serde(default)]
    pub interval: GoDuration,
    #[serde(default)]
    pub sampling: i32,
    #[serde(default)]
    pub timeout: GoDuration,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct V4BurstObservatoryConfig {
    #[serde(rename = "subjectSelector", default)]
    pub subject_selector: Vec<String>,
    #[serde(rename = "pingConfig", default)]
    pub ping_config: V4HealthCheckSettings,
}

impl V4BurstObservatoryConfig {
    pub fn build(&self) -> BurstObservatoryProtoConfig {
        BurstObservatoryProtoConfig {
            subject_selector: self.subject_selector.clone(),
            ping_config: Some(HealthPingConfig {
                destination: self.ping_config.destination.clone(),
                connectivity: self.ping_config.connectivity.clone(),
                interval: self.ping_config.interval.0,
                sampling_count: self.ping_config.sampling,
                timeout: self.ping_config.timeout.0,
            }),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct V4MultiObservatoryItem {
    #[serde(default)]
    pub r#type: String,
    #[serde(default)]
    pub tag: String,
    pub settings: Option<JsonValue>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct V4MultiObservatoryConfig {
    #[serde(default)]
    pub observers: Vec<V4MultiObservatoryItem>,
}

impl V4MultiObservatoryConfig {
    pub fn build(&self) -> V2Result<MultiObservatoryProtoConfig> {
        let mut features = HashMap::with_capacity(self.observers.len());
        for item in &self.observers {
            let raw = json_opt_to_bytes(item.settings.as_ref())?;
            let any = if item.r#type == "burst" {
                let b: V4BurstObservatoryConfig = serde_json::from_slice(&raw).map_err(|e| {
                    V2Error::config(format!("invalid multiObservatory burst item: {e}"))
                })?;
                pack_any(&b.build())
            } else {
                let o: V4ObservatoryConfig = serde_json::from_slice(&raw).map_err(|e| {
                    V2Error::config(format!("invalid multiObservatory default item: {e}"))
                })?;
                pack_any(&o.build())
            };
            features.insert(item.tag.clone(), any);
        }
        Ok(MultiObservatoryProtoConfig {
            holders: Some(TaggedFeaturesConfig { features }),
        })
    }
}
