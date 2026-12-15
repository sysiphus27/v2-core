pub mod apps;
pub mod common;
pub mod proxies;
pub mod stream;

use crate::geodata::{default_geo_loader_from_env, GeoDataLoader};
use crate::merge::{merge_values, parse_jsonc_to_value};
use crate::v4::{
    apps::{
        V4ApiConfig, V4BrowserForwarderConfig, V4BurstObservatoryConfig, V4DnsConfig,
        V4FakeDnsConfig, V4LogConfig, V4MultiObservatoryConfig, V4ObservatoryConfig,
        V4PolicyConfig, V4ReverseConfig, V4RouterConfig,
    },
    common::CommaStringList,
    proxies::{build_v4_inbound_proxy, build_v4_outbound_proxy},
    stream::{V4GlobalTransportConfig, V4StreamConfig},
};
use crate::v5::{
    build_listen_and_ports, default_log_proto_config, json_opt_to_bytes, json_val_to_bytes, MuxDto,
    PortRangeDto, ProxySettingsDto, SniffingDto, V5CompileContext, V5ConfigCompiler,
};
use serde::Deserialize;
use serde_json::Value;
use std::collections::HashMap;
use v2ray_common::{Address, V2Error, V2Result};
use v2ray_core::FileSystemCapability;
use v2ray_proto::pack_any;
use v2ray_proto::v2ray::core::{
    app::{
        dispatcher::Config as DispatcherConfig,
        proxyman::{
            allocation_strategy::{
                AllocationStrategyConcurrency, AllocationStrategyRefresh,
                Type as AllocationStrategyType,
            },
            sender_config::DomainStrategy as SenderDomainStrategy, AllocationStrategy,
            InboundConfig as ProxymanInboundConfig, KnownProtocols,
            OutboundConfig as ProxymanOutboundConfig, ReceiverConfig, SenderConfig,
        },
        stats::Config as StatsProtoConfig,
    },
    Config as MasterConfig, InboundHandlerConfig, OutboundHandlerConfig,
};

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct V4AllocationConfig {
    #[serde(default)]
    pub strategy: String,
    pub concurrency: Option<u32>,
    pub refresh: Option<u32>,
}

impl V4AllocationConfig {
    pub fn build(&self, port_range: Option<PortRangeDto>) -> V2Result<AllocationStrategy> {
        if let (Some(conc), Some(pr)) = (self.concurrency, port_range) {
            if self.strategy.eq_ignore_ascii_case("random") {
                let total_ports = pr.to.saturating_sub(pr.from) + 1;
                if conc >= total_ports {
                    return Err(V2Error::config(format!(
                        "not enough ports for random allocation: concurrency={conc}, ports={}-{}",
                        pr.from, pr.to
                    )));
                }
            }
        }
        let r#type = match self.strategy.to_ascii_lowercase().as_str() {
            "" | "always" => AllocationStrategyType::Always as i32,
            "random" => AllocationStrategyType::Random as i32,
            "external" => AllocationStrategyType::External as i32,
            other => {
                return Err(V2Error::config(format!(
                    "unknown inbound allocation strategy `{other}`"
                )))
            }
        };
        Ok(AllocationStrategy {
            r#type,
            concurrency: self
                .concurrency
                .map(|value| AllocationStrategyConcurrency { value }),
            refresh: self.refresh.map(|value| AllocationStrategyRefresh { value }),
        })
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct V4InboundDetourConfig {
    pub protocol: String,
    pub port: Option<PortRangeDto>,
    pub listen: Option<String>,
    pub settings: Option<Value>,
    #[serde(default)]
    pub tag: String,
    pub allocate: Option<V4AllocationConfig>,
    #[serde(rename = "streamSettings")]
    pub stream_settings: Option<V4StreamConfig>,
    #[serde(rename = "domainOverride")]
    pub domain_override: Option<CommaStringList>,
    pub sniffing: Option<SniffingDto>,
}

impl V4InboundDetourConfig {
    pub fn build(
        &self,
        v5_ctx: &V5CompileContext<'_>,
        global_transport: Option<&V4GlobalTransportConfig>,
    ) -> V2Result<InboundHandlerConfig> {
        let (listen, port_range_pb) = build_listen_and_ports(self.listen.as_deref(), self.port)?;
        let allocation_strategy = match &self.allocate {
            Some(alloc) => Some(alloc.build(self.port)?),
            None => None,
        };

        let mut stream_cfg_dto = self.stream_settings.clone();
        if let Some(gt) = global_transport {
            let s = stream_cfg_dto.get_or_insert_with(V4StreamConfig::default);
            s.apply_global_transport(gt);
        }
        let stream_settings = match &stream_cfg_dto {
            Some(s) => Some(s.build(v5_ctx.fs, v5_ctx.restricted)?),
            None => None,
        };

        let sniffing_settings = match &self.sniffing {
            Some(sn) => Some(sn.build()?),
            None => None,
        };

        let mut domain_override = Vec::new();
        if let Some(list) = &self.domain_override {
            for p in &list.0 {
                match p.to_ascii_lowercase().as_str() {
                    "http" => domain_override.push(KnownProtocols::Http as i32),
                    "https" | "tls" | "ssl" => domain_override.push(KnownProtocols::Tls as i32),
                    other => {
                        return Err(V2Error::config(format!(
                            "unknown domainOverride protocol `{other}`"
                        )))
                    }
                }
            }
        }

        let raw_settings = json_opt_to_bytes(self.settings.as_ref())?;
        let (proxy_any, receive_original_destination) =
            build_v4_inbound_proxy(v5_ctx, &self.protocol, &raw_settings)?;

        #[allow(deprecated)]
        let receiver = ReceiverConfig {
            port_range: port_range_pb,
            listen,
            allocation_strategy,
            stream_settings,
            receive_original_destination,
            domain_override,
            sniffing_settings,
        };

        Ok(InboundHandlerConfig {
            tag: self.tag.clone(),
            receiver_settings: Some(pack_any(&receiver)),
            proxy_settings: Some(proxy_any),
        })
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct V4OutboundDetourConfig {
    pub protocol: String,
    #[serde(rename = "sendThrough")]
    pub send_through: Option<String>,
    #[serde(default)]
    pub tag: String,
    pub settings: Option<Value>,
    #[serde(rename = "streamSettings")]
    pub stream_settings: Option<V4StreamConfig>,
    #[serde(rename = "proxySettings")]
    pub proxy_settings: Option<ProxySettingsDto>,
    pub mux: Option<MuxDto>,
    #[serde(rename = "domainStrategy", default)]
    pub domain_strategy: String,
}

impl V4OutboundDetourConfig {
    pub fn build(
        &self,
        v5_ctx: &V5CompileContext<'_>,
        global_transport: Option<&V4GlobalTransportConfig>,
    ) -> V2Result<OutboundHandlerConfig> {
        let via = match &self.send_through {
            Some(raw) => {
                let addr = Address::parse(raw);
                if addr.as_ip().is_none() {
                    return Err(V2Error::config(format!(
                        "unable to sendThrough domain address `{raw}`"
                    )));
                }
                Some(addr.to_proto())
            }
            None => None,
        };

        let mut stream_cfg_dto = self.stream_settings.clone();
        if let Some(gt) = global_transport {
            let s = stream_cfg_dto.get_or_insert_with(V4StreamConfig::default);
            s.apply_global_transport(gt);
        }
        let stream_settings = match &stream_cfg_dto {
            Some(s) => Some(s.build(v5_ctx.fs, v5_ctx.restricted)?),
            None => None,
        };

        let proxy_settings = match &self.proxy_settings {
            Some(ps) => Some(ps.build()?),
            None => None,
        };
        let multiplex_settings = self.mux.as_ref().and_then(MuxDto::build);

        let domain_strategy = match self.domain_strategy.to_ascii_lowercase().as_str() {
            "useip" | "use_ip" | "use-ip" => SenderDomainStrategy::UseIp as i32,
            "useip4" | "useipv4" | "use_ip4" | "use_ipv4" | "use_ip_v4" | "use-ip4"
            | "use-ipv4" | "use-ip-v4" => SenderDomainStrategy::UseIp4 as i32,
            "useip6" | "useipv6" | "use_ip6" | "use_ipv6" | "use_ip_v6" | "use-ip6"
            | "use-ipv6" | "use-ip-v6" => SenderDomainStrategy::UseIp6 as i32,
            _ => SenderDomainStrategy::AsIs as i32,
        };

        let raw_settings = json_opt_to_bytes(self.settings.as_ref())?;
        let proxy_any = build_v4_outbound_proxy(v5_ctx, &self.protocol, &raw_settings)?;

        let sender = SenderConfig {
            via,
            stream_settings,
            proxy_settings,
            multiplex_settings,
            domain_strategy,
        };

        Ok(OutboundHandlerConfig {
            tag: self.tag.clone(),
            sender_settings: Some(pack_any(&sender)),
            proxy_settings: Some(proxy_any),
            expire: 0,
            comment: String::new(),
        })
    }
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct V4StatsConfig {}

/// Complete V4 root JSON configuration structure (`infra/conf/v4/v2ray.go:291-330`).
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct V4Config {
    #[serde(default)]
    pub port: u16,
    pub inbound: Option<V4InboundDetourConfig>,
    pub outbound: Option<V4OutboundDetourConfig>,
    #[serde(rename = "inboundDetour", default)]
    pub inbound_detours: Vec<V4InboundDetourConfig>,
    #[serde(rename = "outboundDetour", default)]
    pub outbound_detours: Vec<V4OutboundDetourConfig>,

    pub log: Option<V4LogConfig>,
    pub routing: Option<V4RouterConfig>,
    pub dns: Option<V4DnsConfig>,
    #[serde(default)]
    pub inbounds: Vec<V4InboundDetourConfig>,
    #[serde(default)]
    pub outbounds: Vec<V4OutboundDetourConfig>,
    pub transport: Option<V4GlobalTransportConfig>,
    pub policy: Option<V4PolicyConfig>,
    pub api: Option<V4ApiConfig>,
    pub stats: Option<V4StatsConfig>,
    pub reverse: Option<V4ReverseConfig>,
    #[serde(rename = "fakeDns", alias = "fakedns")]
    pub fakedns: Option<V4FakeDnsConfig>,
    #[serde(rename = "browserForwarder")]
    pub browser_forwarder: Option<V4BrowserForwarderConfig>,
    pub observatory: Option<V4ObservatoryConfig>,
    #[serde(rename = "burstObservatory")]
    pub burst_observatory: Option<V4BurstObservatoryConfig>,
    #[serde(rename = "multiObservatory")]
    pub multi_observatory: Option<V4MultiObservatoryConfig>,
    #[serde(default)]
    pub services: HashMap<String, Value>,
}

impl V4Config {
    pub fn build(
        mut self,
        fs: Option<&dyn FileSystemCapability>,
        restricted: bool,
        geo_loader: &dyn GeoDataLoader,
    ) -> V2Result<MasterConfig> {
        let v5_ctx = V5CompileContext::new(restricted, fs, geo_loader);
        let v5_compiler = V5ConfigCompiler::with_global_registry()?;

        let log_any = match &self.log {
            Some(l) => pack_any(&l.build_checked(restricted)?),
            None => pack_any(&default_log_proto_config()),
        };

        // Match Go `v4/v2ray.go:378-410`: LogConfig sits at `app[0]`, followed by
        // DefaultDispatcher, InboundConfig, OutboundConfig, and configured apps.
        let mut apps = vec![
            log_any,
            pack_any(&DispatcherConfig::default()),
            pack_any(&ProxymanInboundConfig {}),
            pack_any(&ProxymanOutboundConfig {}),
        ];

        if let Some(api) = &self.api {
            apps.push(pack_any(&api.build()?));
        }

        if self.stats.is_some() {
            apps.push(pack_any(&StatsProtoConfig {}));
        }

        if let Some(router) = &self.routing {
            apps.push(pack_any(&router.build(v5_ctx.fs, geo_loader)?));
        }

        if let Some(root_fake) = self.fakedns.take() {
            match &mut self.dns {
                Some(dns_cfg) => dns_cfg.fakedns = Some(root_fake),
                None => {
                    self.dns = Some(V4DnsConfig {
                        fakedns: Some(root_fake),
                        ..Default::default()
                    });
                }
            }
        }

        if let Some(dns_cfg) = &self.dns {
            apps.push(pack_any(&dns_cfg.build(v5_ctx.fs, geo_loader)?));
        }

        if let Some(policy) = &self.policy {
            apps.push(pack_any(&policy.build()?));
        }

        if let Some(rev) = &self.reverse {
            apps.push(pack_any(&rev.build()));
        }

        if let Some(bf) = &self.browser_forwarder {
            apps.push(pack_any(&bf.build()));
        }

        if let Some(obs) = &self.observatory {
            apps.push(pack_any(&obs.build()));
        }

        if let Some(bobs) = &self.burst_observatory {
            apps.push(pack_any(&bobs.build()));
        }

        if let Some(mobs) = &self.multi_observatory {
            apps.push(pack_any(&mobs.build()?));
        }

        // Delegate heterogeneous `services` sub-objects seamlessly to `V5ConfigCompiler` (`v2ray.go:489-495`).
        let mut svc_names: Vec<&String> = self.services.keys().collect();
        svc_names.sort();
        for svc_name in svc_names {
            let raw_svc = &self.services[svc_name];
            let bytes = json_val_to_bytes(raw_svc)?;
            let svc_any = v5_compiler.load_service_any(&v5_ctx, svc_name, &bytes)?;
            apps.push(svc_any);
        }

        let mut all_inbounds = Vec::new();
        if let Some(legacy_in) = self.inbound {
            all_inbounds.push(legacy_in);
        }
        all_inbounds.extend(self.inbound_detours);
        all_inbounds.extend(self.inbounds);

        if let Some(first) = all_inbounds.first_mut() {
            if first.port.is_none() && self.port > 0 {
                let p = u32::from(self.port);
                first.port = Some(PortRangeDto { from: p, to: p });
            }
        }

        let mut built_inbounds = Vec::with_capacity(all_inbounds.len());
        for inb in &all_inbounds {
            built_inbounds.push(inb.build(&v5_ctx, self.transport.as_ref())?);
        }

        let mut all_outbounds = Vec::new();
        if let Some(legacy_out) = self.outbound {
            all_outbounds.push(legacy_out);
        }
        all_outbounds.extend(self.outbound_detours);
        all_outbounds.extend(self.outbounds);

        let mut built_outbounds = Vec::with_capacity(all_outbounds.len());
        for out in &all_outbounds {
            built_outbounds.push(out.build(&v5_ctx, self.transport.as_ref())?);
        }

        #[allow(deprecated)]
        Ok(MasterConfig {
            inbound: built_inbounds,
            outbound: built_outbounds,
            app: apps,
            transport: None,
            extension: Vec::new(),
        })
    }
}

/// Reject JSON ASTs that clearly use V5 root/streamSettings schema keys so `"auto"` detection
/// never miscompiles a V5 config as V4.
fn reject_v5_schema_keys(val: &Value) -> V2Result<()> {
    let Some(obj) = val.as_object() else {
        return Ok(());
    };
    if obj.contains_key("router") || obj.contains_key("extension") {
        return Err(V2Error::config(
            "V5 root schema key (`router` / `extension`) is not valid in V4 config",
        ));
    }
    for array_key in ["inbounds", "outbounds"] {
        if let Some(items) = obj.get(array_key).and_then(Value::as_array) {
            for item in items {
                if let Some(ss) = item.get("streamSettings").and_then(Value::as_object) {
                    for v5_key in [
                        "transport",
                        "transportSettings",
                        "securitySettings",
                        "socketSettings",
                    ] {
                        if ss.contains_key(v5_key) {
                            return Err(V2Error::config(format!(
                                "V5 streamSettings key `{v5_key}` is not valid in V4 config"
                            )));
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

/// Compile a normalized/merged `serde_json::Value` AST into `v2ray.core.Config`.
pub fn compile_v4_value(
    val: Value,
    fs: Option<&dyn FileSystemCapability>,
    restricted: bool,
) -> V2Result<MasterConfig> {
    if restricted {
        return Err(V2Error::RestrictedMode(
            "V4 config loading is prohibited in restricted mode; use V5 JSON config".into(),
        ));
    }
    let cleaned = merge_values(std::iter::once(val))?;
    reject_v5_schema_keys(&cleaned)?;
    let dto: V4Config = serde_json::from_value(cleaned)
        .map_err(|e| V2Error::config(format!("V4 config deserialization error: {e}")))?;
    let geo = default_geo_loader_from_env();
    dto.build(fs, restricted, geo.as_ref())
}

/// Compile raw V4 JSON/JSONC bytes into `v2ray.core.Config`.
pub fn compile_v4_config(
    raw_jsonc: &[u8],
    fs: Option<&dyn FileSystemCapability>,
    restricted: bool,
) -> V2Result<MasterConfig> {
    let val = parse_jsonc_to_value(raw_jsonc)?;
    compile_v4_value(val, fs, restricted)
}

#[cfg(test)]
mod tests {
    use super::*;
    use v2ray_proto::{strip_type_url, unpack_any};

    #[test]
    fn test_full_v4_config_compilation_with_v5_services_delegation() {
        let jsonc = br#"{
            // Full V4 config with comments, geoip:private fallback, balancers, streamSettings, and V5 services!
            "log": { "loglevel": "info", "access": "none" },
            "api": { "tag": "api", "services": ["HandlerService", "StatsService", "ReflectionService"] },
            "stats": {},
            "policy": {
                "levels": {
                    "0": { "handshake": 4, "connIdle": 300, "statsUserUplink": true, "bufferSize": 512 }
                },
                "system": { "statsInboundUplink": true, "statsOutboundDownlink": true }
            },
            "dns": {
                "queryStrategy": "UseIPv4",
                "hosts": { "domain:example.local": "127.0.0.1" },
                "servers": [
                    "8.8.8.8",
                    { "address": "223.5.5.5", "port": 53, "domains": ["domain:cn"], "expectIps": ["geoip:private"] }
                ]
            },
            "routing": {
                "domainStrategy": "IPIfNonMatch",
                "domainMatcher": "mph",
                "rules": [
                    {
                        "type": "field",
                        "domain": ["domain:google.com", "full:api.v2fly.org", "regexp:^.*\\.test$"],
                        "balancerTag": "bal-1"
                    },
                    {
                        "type": "field",
                        "ip": ["geoip:private", "10.0.0.0/8"],
                        "outboundTag": "direct"
                    }
                ],
                "balancers": [
                    {
                        "tag": "bal-1",
                        "selector": ["proxy-"],
                        "strategy": { "type": "leastPing" },
                        "fallbackTag": "direct"
                    }
                ]
            },
            "inbounds": [
                {
                    "tag": "socks-in",
                    "listen": "127.0.0.1",
                    "port": 1080,
                    "protocol": "socks",
                    "settings": { "auth": "noauth", "udp": true, "packetEncoding": "Packet" },
                    "sniffing": { "enabled": true, "destOverride": ["http", "tls", "quic"] }
                },
                {
                    "tag": "tproxy-in",
                    "port": "12345",
                    "protocol": "dokodemo-door",
                    "settings": { "network": "tcp,udp", "followRedirect": true },
                    "streamSettings": { "sockopt": { "tproxy": "tproxy", "mark": 255 } }
                }
            ],
            "outbounds": [
                {
                    "tag": "proxy-vmess",
                    "protocol": "vmess",
                    "settings": {
                        "vnext": [{
                            "address": "example.com",
                            "port": 443,
                            "users": [{ "id": "b831381d-6324-4d53-ad4f-8cda48b30811", "alterId": 0, "security": "auto" }]
                        }]
                    },
                    "streamSettings": {
                        "network": "ws",
                        "security": "utls",
                        "tlsSettings": { "serverName": "example.com", "alpn": ["h2", "http/1.1"] },
                        "utlsSettings": { "imitate": "chrome_auto" },
                        "wsSettings": { "path": "/ws", "headers": { "Host": "example.com" }, "maxEarlyData": 2048 }
                    },
                    "mux": { "enabled": true, "concurrency": 8 }
                },
                {
                    "tag": "proxy-ss2022",
                    "protocol": "shadowsocks2022",
                    "settings": {
                        "method": "2022-blake3-aes-128-gcm",
                        "psk": "AAAAAAAAAAAAAAAAAAAAAA==",
                        "address": "1.2.3.4",
                        "port": 8388
                    }
                },
                {
                    "tag": "direct",
                    "protocol": "freedom",
                    "settings": { "domainStrategy": "UseIP" }
                },
                {
                    "tag": "block",
                    "protocol": "blackhole",
                    "settings": { "response": { "type": "http" } }
                }
            ],
            "reverse": {
                "bridges": [{ "tag": "bridge-1", "domain": "private.v2fly.internal" }]
            },
            "observatory": {
                "subjectSelector": ["proxy-"],
                "probeURL": "https://api.v2fly.org/checkConnection.svgz",
                "probeInterval": "15s"
            },
            "services": {
                "instman": {}
            }
        }"#;

        let master = compile_v4_config(jsonc, None, false).unwrap();

        // Mandatory core apps + Log at index 0:
        assert_eq!(
            strip_type_url(&master.app[0].type_url),
            "v2ray.core.app.log.Config"
        );
        assert_eq!(
            strip_type_url(&master.app[1].type_url),
            "v2ray.core.app.dispatcher.Config"
        );
        assert_eq!(
            strip_type_url(&master.app[2].type_url),
            "v2ray.core.app.proxyman.InboundConfig"
        );
        assert_eq!(
            strip_type_url(&master.app[3].type_url),
            "v2ray.core.app.proxyman.OutboundConfig"
        );
        assert!(master
            .app
            .iter()
            .any(|a| strip_type_url(&a.type_url) == "v2ray.core.app.instman.Config"));

        assert_eq!(master.inbound.len(), 2);
        let tproxy_rc: ReceiverConfig =
            unpack_any(master.inbound[1].receiver_settings.as_ref().unwrap()).unwrap();
        assert!(tproxy_rc.receive_original_destination);

        assert_eq!(master.outbound.len(), 4);
        assert_eq!(
            strip_type_url(&master.outbound[0].proxy_settings.as_ref().unwrap().type_url),
            "v2ray.core.proxy.vmess.outbound.Config"
        );
        assert_eq!(
            strip_type_url(&master.outbound[1].proxy_settings.as_ref().unwrap().type_url),
            "v2ray.core.proxy.shadowsocks2022.ClientConfig"
        );
    }
}
