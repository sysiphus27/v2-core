#![forbid(unsafe_code)]

pub mod geodata;
pub mod jsonc;
pub mod merge;
pub mod v4;
pub mod v5;

use crate::merge::{parse_toml_to_value, parse_yaml_to_value};
use crate::v4::{compile_v4_config, compile_v4_value};
use crate::v5::compile_v5_config;
use prost::Message;
use std::sync::Arc;
use v2ray_common::{V2Error, V2Result};
use v2ray_core::{ComponentRegistry, ConfigFormatLoader, FileSystemCapability};
use v2ray_proto::v2ray::core::Config as MasterConfig;

fn as_opt_dyn(
    fs: Option<&Arc<dyn FileSystemCapability>>,
) -> Option<&dyn FileSystemCapability> {
    fs.map(Arc::as_ref)
}

/// Register `"json"` (V4), `"jsonv5"` (V5), `"yaml"`, `"toml"`, and `"protobuf"` format loaders.
pub fn register(reg: &mut ComponentRegistry) {
    // 1. Classic V4 JSON / JSONC
    reg.register_format_loader(ConfigFormatLoader {
        name: "json",
        extensions: &[".json", ".jsonc", "jsonc", "jsonv4"],
        load: Arc::new(|bytes, fs, restricted, _reg| {
            compile_v4_config(bytes, as_opt_dyn(fs), restricted)
        }),
    });

    // 2. Reflection-driven V5 JSON / JSONC
    reg.register_format_loader(ConfigFormatLoader {
        name: "jsonv5",
        extensions: &[".v5.json", ".v5.jsonc"],
        load: Arc::new(|bytes, fs, restricted, _reg| {
            compile_v5_config(bytes, as_opt_dyn(fs), restricted)
        }),
    });

    // 3. Pure-Rust YAML (`serde_yaml` -> AST normalize -> V4 compiler)
    reg.register_format_loader(ConfigFormatLoader {
        name: "yaml",
        extensions: &[".yaml", ".yml", "yml"],
        load: Arc::new(|bytes, fs, restricted, _reg| {
            let val = parse_yaml_to_value(bytes)?;
            compile_v4_value(val, as_opt_dyn(fs), restricted)
        }),
    });

    // 4. Pure-Rust TOML (`toml` -> AST normalize -> V4 compiler)
    reg.register_format_loader(ConfigFormatLoader {
        name: "toml",
        extensions: &[".toml"],
        load: Arc::new(|bytes, fs, restricted, _reg| {
            let val = parse_toml_to_value(bytes)?;
            compile_v4_value(val, as_opt_dyn(fs), restricted)
        }),
    });

    // 5. Canonical binary Protobuf (`v2ray.core.Config`)
    reg.register_format_loader(ConfigFormatLoader {
        name: "protobuf",
        extensions: &[".pb", ".protobuf", "pb"],
        load: Arc::new(|bytes, _fs, restricted, _reg| -> V2Result<MasterConfig> {
            if restricted {
                return Err(V2Error::RestrictedMode(
                    "raw binary protobuf config loading is prohibited in restricted mode".into(),
                ));
            }
            if bytes.is_empty() {
                return Err(V2Error::config("empty protobuf config payload"));
            }
            MasterConfig::decode(bytes).map_err(V2Error::from)
        }),
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use prost::Message;
    use v2ray_proto::strip_type_url;

    #[test]
    fn test_registered_loaders_json_jsonv5_yaml_toml_protobuf_and_auto() {
        let mut reg = ComponentRegistry::new();
        register(&mut reg);

        // V4 JSON via "json" & "auto"
        let v4_bytes = br#"{"outbounds":[{"tag":"direct","protocol":"freedom"}]}"#;
        let cfg_v4 = reg.load_config("json", v4_bytes, None, false).unwrap();
        assert_eq!(cfg_v4.outbound.len(), 1);
        let cfg_auto_v4 = reg.load_config("auto", v4_bytes, None, false).unwrap();
        assert_eq!(cfg_auto_v4, cfg_v4);

        // V5 JSON via "jsonv5" & "auto" (distinguished via `router` / `streamSettings.transport`)
        let v5_bytes = br#"{
            "router": { "domainStrategy": "AsIs" },
            "outbounds": [{
                "tag": "out-ws",
                "protocol": "freedom",
                "streamSettings": { "transport": "ws", "transportSettings": { "path": "/v5" } }
            }]
        }"#;
        let cfg_v5 = reg.load_config("jsonv5", v5_bytes, None, false).unwrap();
        assert!(cfg_v5
            .app
            .iter()
            .any(|a| strip_type_url(&a.type_url) == "v2ray.core.app.router.SimplifiedConfig"));
        let cfg_auto_v5 = reg.load_config("auto", v5_bytes, None, false).unwrap();
        assert_eq!(cfg_auto_v5, cfg_v5);

        // YAML via "yaml"
        let yaml_bytes = b"outbounds:\n  - tag: direct\n    protocol: freedom\n";
        let cfg_yaml = reg.load_config("yaml", yaml_bytes, None, false).unwrap();
        assert_eq!(cfg_yaml.outbound[0].tag, "direct");

        // TOML via "toml"
        let toml_bytes = b"[[outbounds]]\ntag = \"direct\"\nprotocol = \"freedom\"\n";
        let cfg_toml = reg.load_config("toml", toml_bytes, None, false).unwrap();
        assert_eq!(cfg_toml.outbound[0].tag, "direct");

        // Protobuf via "protobuf"
        let pb_bytes = cfg_v4.encode_to_vec();
        let cfg_pb = reg.load_config("protobuf", &pb_bytes, None, false).unwrap();
        assert_eq!(cfg_pb, cfg_v4);
    }

    #[test]
    fn test_rev_p0_01_ss2022_inbound_emits_server_config_type_url() {
        let json = br#"{
            "inbounds": [{
                "tag": "ss2022-in",
                "port": 8388,
                "protocol": "shadowsocks2022",
                "settings": {
                    "method": "2022-blake3-aes-128-gcm",
                    "psk": "AAAAAAAAAAAAAAAAAAAAAA=="
                }
            }]
        }"#;
        let master = compile_v4_config(json, None, false).unwrap();
        assert_eq!(master.inbound.len(), 1);
        let type_url = strip_type_url(&master.inbound[0].proxy_settings.as_ref().unwrap().type_url);
        assert_eq!(type_url, "v2ray.core.proxy.shadowsocks2022.ServerConfig");
    }

    #[test]
    fn test_rev_p0_03_restricted_mode_sandbox_closed() {
        use crate::geodata::{GeoDataLoader, MemConservativeGeoLoader, StandardGeoLoader};
        use crate::v4::proxies::build_v4_outbound_proxy;
        use crate::v5::V5CompileContext;

        // 1. GeoData must NEVER read host /etc/passwd when fs is None.
        let std_loader = StandardGeoLoader::new();
        let memc_loader = MemConservativeGeoLoader::new();
        assert!(matches!(
            std_loader.load_ip(None, "/etc/passwd", "cn"),
            Err(V2Error::RestrictedMode(_))
        ));
        assert!(matches!(
            std_loader.load_site(None, "/etc/passwd", "cn"),
            Err(V2Error::RestrictedMode(_))
        ));
        assert!(matches!(
            memc_loader.load_ip(None, "/etc/passwd", "cn"),
            Err(V2Error::RestrictedMode(_))
        ));
        assert!(matches!(
            memc_loader.load_site(None, "/etc/passwd", "cn"),
            Err(V2Error::RestrictedMode(_))
        ));

        // 2. WireGuard must propagate RestrictedMode instead of falling back to WireguardV4Dto.
        let restricted_ctx = V5CompileContext::new(true, None, &std_loader);
        let wg_err = build_v4_outbound_proxy(
            &restricted_ctx,
            "wireguard",
            br#"{"restricted": false, "wgDevice": {"mtu": 1420}}"#,
        )
        .unwrap_err();
        assert!(matches!(wg_err, V2Error::RestrictedMode(_)));

        // 3. V4 config entry point rejects restricted == true, and auto falls through to V5.
        let mut reg = ComponentRegistry::new();
        register(&mut reg);
        let v4_log_file = br#"{"log":{"access":"/tmp/escape.log"},"outbounds":[{"protocol":"freedom"}]}"#;
        assert!(matches!(
            compile_v4_config(v4_log_file, None, true),
            Err(V2Error::RestrictedMode(_))
        ));
        assert!(matches!(
            reg.load_config("json", v4_log_file, None, true),
            Err(V2Error::RestrictedMode(_))
        ));

        // Direct V4Config::build also blocks log file paths when restricted == true.
        let dto: crate::v4::V4Config = serde_json::from_slice(v4_log_file).unwrap();
        assert!(matches!(
            dto.build(None, true, &std_loader),
            Err(V2Error::RestrictedMode(_))
        ));
    }

    #[test]
    fn test_rev_p0_04_auto_detects_v5_without_silently_dropping_fields() {
        let mut reg = ComponentRegistry::new();
        register(&mut reg);

        // V5 DNS config with `nameServer` (no `router` key at root!) must fall through to V5.
        let v5_dns = br#"{
            "dns": { "nameServer": [{ "address": { "address": { "domain": "8.8.8.8" }, "port": 53 } }] }
        }"#;
        let cfg = reg.load_config("auto", v5_dns, None, false).unwrap();
        assert!(cfg
            .app
            .iter()
            .any(|a| strip_type_url(&a.type_url) == "v2ray.core.app.dns.SimplifiedConfig"));

        // V5 SOCKS outbound with `address` & `port` directly in `settings` must fall through to V5.
        let v5_socks = br#"{
            "outbounds": [{
                "tag": "s5",
                "protocol": "socks",
                "settings": { "address": { "domain": "127.0.0.1" }, "port": 1080 }
            }]
        }"#;
        let cfg_s5 = reg.load_config("auto", v5_socks, None, false).unwrap();
        assert_eq!(
            strip_type_url(&cfg_s5.outbound[0].proxy_settings.as_ref().unwrap().type_url),
            "v2ray.core.proxy.socks.simplified.ClientConfig"
        );

        // V5 VMess inbound with `users` (not V4 `clients`) must fall through to V5.
        let v5_vmess = br#"{
            "inbounds": [{
                "tag": "vm-in",
                "port": 10086,
                "protocol": "vmess",
                "settings": { "users": ["b831381d-6324-4d53-ad4f-8cda48b30811"] }
            }]
        }"#;
        let cfg_vm = reg.load_config("auto", v5_vmess, None, false).unwrap();
        assert_eq!(
            strip_type_url(&cfg_vm.inbound[0].proxy_settings.as_ref().unwrap().type_url),
            "v2ray.core.proxy.vmess.inbound.SimplifiedConfig"
        );
    }

    #[test]
    fn test_rev_p0_05_v5_hash_transport_strips_leading_hash() {
        use v2ray_proto::unpack_any;
        use v2ray_proto::v2ray::core::app::proxyman::SenderConfig;

        let v5_ws_hash = br##"{
            "outbounds": [{
                "tag": "out-ws",
                "protocol": "freedom",
                "streamSettings": {
                    "transport": "#v2ray.core.transport.internet.websocket.Config",
                    "transportSettings": { "path": "/ws" }
                }
            }]
        }"##;
        let cfg = compile_v5_config(v5_ws_hash, None, false).unwrap();
        let sender: SenderConfig =
            unpack_any(cfg.outbound[0].sender_settings.as_ref().unwrap()).unwrap();
        let stream = sender.stream_settings.unwrap();
        assert_eq!(stream.protocol_name, "websocket");
        assert_eq!(stream.transport_settings[0].protocol_name, "websocket");

        let v5_tcp_hash = br##"{
            "outbounds": [{
                "tag": "out-tcp",
                "protocol": "freedom",
                "streamSettings": {
                    "transport": "#v2ray.core.transport.internet.tcp.Config"
                }
            }]
        }"##;
        let cfg_tcp = compile_v5_config(v5_tcp_hash, None, false).unwrap();
        let sender_tcp: SenderConfig =
            unpack_any(cfg_tcp.outbound[0].sender_settings.as_ref().unwrap()).unwrap();
        let stream_tcp = sender_tcp.stream_settings.unwrap();
        assert!(!stream_tcp.protocol_name.starts_with('#'));
        assert_eq!(
            stream_tcp.protocol_name,
            "v2ray.core.transport.internet.tcp.Config"
        );
    }

    #[test]
    fn test_rev_p1_18_ss_underscore_ciphers_and_gdocsviewer_guard() {
        for method in [
            "aes_128_gcm",
            "aes_256_gcm",
            "chacha20_poly1305",
            "chacha20_ietf_poly1305",
        ] {
            let json = format!(
                r#"{{"inbounds":[{{"port":8388,"protocol":"shadowsocks","settings":{{"method":"{method}","password":"secret"}}}}]}}"#
            );
            assert!(
                compile_v4_config(json.as_bytes(), None, false).is_ok(),
                "expected Shadowsocks alias `{method}` to succeed"
            );
        }

        // Unsupported legacy ciphers error cleanly with Unsupported
        for unsupported in ["xchacha20_poly1305", "aes_128_cfb"] {
            let json = format!(
                r#"{{"inbounds":[{{"port":8388,"protocol":"shadowsocks","settings":{{"method":"{unsupported}","password":"secret"}}}}]}}"#
            );
            assert!(matches!(
                compile_v4_config(json.as_bytes(), None, false),
                Err(V2Error::Unsupported(_))
            ));
        }

        // V5 gdocsviewer transport is explicitly rejected instead of silently emitting unbacked Any
        let v5_gdocs = br#"{
            "outbounds": [{
                "tag": "gd",
                "protocol": "freedom",
                "streamSettings": { "transport": "gdocsviewer" }
            }]
        }"#;
        assert!(matches!(
            compile_v5_config(v5_gdocs, None, false),
            Err(V2Error::Unsupported(_))
        ));

        // Non-service `#` proto under `services` is rejected
        let v5_bad_svc = br##"{
            "services": {
                "#v2ray.core.common.protoext.testing.TestingMessage": {}
            }
        }"##;
        assert!(matches!(
            compile_v5_config(v5_bad_svc, None, false),
            Err(V2Error::Unsupported(_))
        ));
    }

    #[test]
    fn test_rev_p2_07_kcp_overflow_and_dns_hosts_colon_full_match() {
        use v2ray_proto::unpack_any;
        use v2ray_proto::v2ray::core::app::dns::{Config as DnsProtoConfig, DomainMatchingType};

        // 1. mKCP buffer overflow must error cleanly instead of wrapping/panicking.
        let kcp_overflow = br#"{
            "outbounds": [{
                "protocol": "freedom",
                "streamSettings": {
                    "network": "kcp",
                    "kcpSettings": { "readBufferSize": 5000 }
                }
            }]
        }"#;
        assert!(compile_v4_config(kcp_overflow, None, false).is_err());

        // 2. DNS hosts key containing `:` without a known prefix defaults to `Full`.
        let dns_hosts = br#"{
            "dns": {
                "hosts": {
                    "custom:host.local": "127.0.0.1",
                    "domain:sub.local": "127.0.0.2",
                    "keyword:kw.local": "127.0.0.3"
                }
            }
        }"#;
        let master = compile_v4_config(dns_hosts, None, false).unwrap();
        let dns_any = master
            .app
            .iter()
            .find(|a| strip_type_url(&a.type_url) == "v2ray.core.app.dns.Config")
            .unwrap();
        let dns_pb: DnsProtoConfig = unpack_any(dns_any).unwrap();
        let custom = dns_pb
            .static_hosts
            .iter()
            .find(|h| h.domain == "custom:host.local")
            .expect("custom:host.local present");
        assert_eq!(custom.r#type, DomainMatchingType::Full as i32);
    }
}
