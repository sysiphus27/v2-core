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
}
