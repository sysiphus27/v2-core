use crate::jsonc::decode_jsonc;
use serde_json::{Map, Number, Value};
use v2ray_common::{V2Error, V2Result};

const PRIORITY_KEY: &str = "_priority";
const TAG_KEY: &str = "_tag";

/// Supported input formats for multi-file configuration merging.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MergeInputFormat {
    Jsonc,
    Yaml,
    Toml,
}

impl MergeInputFormat {
    pub fn from_extension_or_name(hint: &str) -> Option<Self> {
        let lower = hint.trim().to_ascii_lowercase();
        if lower == "json"
            || lower == "jsonc"
            || lower == "jsonv4"
            || lower == "jsonv5"
            || lower.ends_with(".json")
            || lower.ends_with(".jsonc")
        {
            Some(Self::Jsonc)
        } else if lower == "yaml"
            || lower == "yml"
            || lower.ends_with(".yaml")
            || lower.ends_with(".yml")
        {
            Some(Self::Yaml)
        } else if lower == "toml" || lower.ends_with(".toml") {
            Some(Self::Toml)
        } else {
            None
        }
    }
}

/// Normalize JSON/JSONC bytes into `serde_json::Value`.
pub fn parse_jsonc_to_value(raw: &[u8]) -> V2Result<Value> {
    decode_jsonc(raw)
}

/// Normalize YAML bytes into `serde_json::Value` (stringifying non-string YAML map keys like `0:` in `policy.levels`,
/// matching Go `infra/conf/json/yaml.go`).
pub fn parse_yaml_to_value(raw: &[u8]) -> V2Result<Value> {
    let yaml_val: serde_yaml::Value =
        serde_yaml::from_slice(raw).map_err(|e| V2Error::config(format!("YAML parse error: {e}")))?;
    yaml_value_to_json(yaml_val)
}

fn yaml_key_to_string(k: serde_yaml::Value) -> V2Result<String> {
    match k {
        serde_yaml::Value::Null => Ok("null".to_owned()),
        serde_yaml::Value::Bool(b) => Ok(b.to_string()),
        serde_yaml::Value::Number(n) => Ok(n.to_string()),
        serde_yaml::Value::String(s) => Ok(s),
        serde_yaml::Value::Tagged(t) => yaml_key_to_string(t.value),
        other => Err(V2Error::config(format!(
            "unsupported non-scalar YAML mapping key: {other:?}"
        ))),
    }
}

fn yaml_value_to_json(v: serde_yaml::Value) -> V2Result<Value> {
    match v {
        serde_yaml::Value::Null => Ok(Value::Null),
        serde_yaml::Value::Bool(b) => Ok(Value::Bool(b)),
        serde_yaml::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Ok(Value::Number(Number::from(i)))
            } else if let Some(u) = n.as_u64() {
                Ok(Value::Number(Number::from(u)))
            } else if let Some(f) = n.as_f64() {
                Number::from_f64(f)
                    .map(Value::Number)
                    .ok_or_else(|| V2Error::config(format!("non-finite YAML float: {f}")))
            } else {
                Err(V2Error::config(format!("unrepresentable YAML number: {n}")))
            }
        }
        serde_yaml::Value::String(s) => Ok(Value::String(s)),
        serde_yaml::Value::Sequence(seq) => {
            let mut out = Vec::with_capacity(seq.len());
            for item in seq {
                out.push(yaml_value_to_json(item)?);
            }
            Ok(Value::Array(out))
        }
        serde_yaml::Value::Mapping(map) => {
            let mut out = Map::with_capacity(map.len());
            for (k, val) in map {
                let key = yaml_key_to_string(k)?;
                out.insert(key, yaml_value_to_json(val)?);
            }
            Ok(Value::Object(out))
        }
        serde_yaml::Value::Tagged(tagged) => yaml_value_to_json(tagged.value),
    }
}

/// Normalize TOML bytes into `serde_json::Value` (matching Go `infra/conf/json/toml.go`).
pub fn parse_toml_to_value(raw: &[u8]) -> V2Result<Value> {
    let text = std::str::from_utf8(raw)
        .map_err(|e| V2Error::config(format!("TOML config is not valid UTF-8: {e}")))?;
    let toml_val: toml::Value =
        toml::from_str(text).map_err(|e| V2Error::config(format!("TOML parse error: {e}")))?;
    serde_json::to_value(toml_val)
        .map_err(|e| V2Error::config(format!("TOML to JSON conversion error: {e}")))
}

/// Parse bytes in the given format into a top-level JSON object `Value`.
pub fn parse_to_value(format: MergeInputFormat, raw: &[u8]) -> V2Result<Value> {
    match format {
        MergeInputFormat::Jsonc => parse_jsonc_to_value(raw),
        MergeInputFormat::Yaml => parse_yaml_to_value(raw),
        MergeInputFormat::Toml => parse_toml_to_value(raw),
    }
}

/// Merge multiple heterogeneously formatted config documents (JSONC / YAML / TOML) using V2Ray's
/// 3-phase AST merging contract (`mergeMaps` -> `ApplyRules` -> `removeHelperFields`).
pub fn merge_documents(docs: &[(MergeInputFormat, &[u8])]) -> V2Result<Value> {
    let mut values = Vec::with_capacity(docs.len());
    for &(fmt, bytes) in docs {
        values.push(parse_to_value(fmt, bytes)?);
    }
    merge_values(values)
}

/// Convenience helper merging multiple JSON/JSONC byte slices (`merge.JSONs` equivalent).
pub fn merge_jsons(jsons: &[&[u8]]) -> V2Result<Value> {
    let mut values = Vec::with_capacity(jsons.len());
    for raw in jsons {
        values.push(parse_jsonc_to_value(raw)?);
    }
    merge_values(values)
}

/// Execute the 3-phase V2Ray AST merge across normalized `serde_json::Value` objects.
pub fn merge_values(values: impl IntoIterator<Item = Value>) -> V2Result<Value> {
    let mut target = Map::new();
    for val in values {
        let obj = match val {
            Value::Object(m) => m,
            Value::Null => continue,
            other => {
                return Err(V2Error::config(format!(
                    "top-level configuration must be an object, got {}",
                    value_kind_name(&other)
                )))
            }
        };
        merge_maps(&mut target, obj)?;
    }

    apply_rules(&mut target)?;
    Ok(Value::Object(target))
}

fn value_kind_name(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "bool",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

/// Phase 1: Deep map & slice merging (`infra/conf/merge/map.go`).
///
/// Key contract (`merge_test.go:124-146`):
/// - When `key` already exists in `target` with a non-null value and `source` has `null`,
///   preserve the existing `target` value!
/// - When `key` does NOT exist in `target` and `source` has `"k": null`, insert `"k": null`!
/// - When `key` exists in `target` as `null` and `source` has a non-null value, overwrite with `source`!
pub fn merge_maps(target: &mut Map<String, Value>, source: Map<String, Value>) -> V2Result<()> {
    for (key, src_val) in source {
        match target.get_mut(&key) {
            None => {
                target.insert(key, src_val);
            }
            Some(existing) => {
                if src_val.is_null() {
                    continue;
                }
                if existing.is_null() {
                    *existing = src_val;
                    continue;
                }
                match (existing, src_val) {
                    (Value::Array(t_arr), Value::Array(s_arr)) => {
                        t_arr.extend(s_arr);
                    }
                    (Value::Object(t_map), Value::Object(s_map)) => {
                        merge_maps(t_map, s_map)?;
                    }
                    (existing_slot @ Value::Bool(_), s @ Value::Bool(_))
                    | (existing_slot @ Value::Number(_), s @ Value::Number(_))
                    | (existing_slot @ Value::String(_), s @ Value::String(_)) => {
                        *existing_slot = s;
                    }
                    (t_other, s_other) => {
                        return Err(V2Error::config(format!(
                            "type mismatch on key `{key}`: expected {}, incoming {}",
                            value_kind_name(t_other),
                            value_kind_name(&s_other)
                        )));
                    }
                }
            }
        }
    }
    Ok(())
}

/// Phase 2 & 3: `_priority` stable sort, `_tag`/`tag` fusion (with `.dns.servers` `tagKeyOnly` protection),
/// and helper metadata cleanup (`infra/conf/merge/rules.go`).
pub fn apply_rules(target: &mut Map<String, Value>) -> V2Result<()> {
    sort_merge_slices(target, "")?;
    remove_helper_fields(target);
    Ok(())
}

fn get_priority(v: &Value) -> f64 {
    v.as_object()
        .and_then(|m| m.get(PRIORITY_KEY))
        .and_then(Value::as_f64)
        .unwrap_or(0.0)
}

fn sort_by_priority(slice: &mut [Value]) {
    slice.sort_by(|a, b| get_priority(a).total_cmp(&get_priority(b)));
}

fn get_tag(m: &Map<String, Value>, tag_key_only: bool) -> String {
    if !tag_key_only {
        if let Some(t) = m.get("tag").and_then(Value::as_str) {
            return t.to_owned();
        }
    }
    if let Some(t) = m.get(TAG_KEY).and_then(Value::as_str) {
        return t.to_owned();
    }
    String::new()
}

fn merge_same_tag(slice: Vec<Value>, path: &str) -> V2Result<Vec<Value>> {
    // Issue #2981: under `.dns.servers`, multiple upstream DNS servers often share the same
    // routing query `"tag"` and must NOT be fused unless explicitly sharing `"_tag"`.
    let tag_key_only = path.starts_with(".dns.servers");
    let mut slots: Vec<Option<Value>> = slice.into_iter().map(Some).collect();
    let len = slots.len();

    for i in 0..len {
        let tag1 = match &slots[i] {
            Some(Value::Object(m1)) => {
                let t = get_tag(m1, tag_key_only);
                if t.is_empty() {
                    continue;
                }
                t
            }
            _ => continue,
        };

        for j in (i + 1)..len {
            let matches = match &slots[j] {
                Some(Value::Object(m2)) => get_tag(m2, tag_key_only) == tag1,
                _ => false,
            };
            if matches {
                let Some(Value::Object(m2)) = slots[j].take() else {
                    unreachable!();
                };
                if let Some(Value::Object(m1)) = &mut slots[i] {
                    merge_maps(m1, m2)?;
                }
            }
        }
    }

    Ok(slots.into_iter().flatten().collect())
}

fn sort_merge_slices(target: &mut Map<String, Value>, path: &str) -> V2Result<()> {
    for (key, value) in target.iter_mut() {
        match value {
            Value::Array(slice) => {
                sort_by_priority(slice);
                let field_path = format!("{path}.{key}");
                let merged = merge_same_tag(std::mem::take(slice), &field_path)?;
                *slice = merged;
                let elem_path = format!("{path}.{key}[]");
                for item in slice.iter_mut() {
                    if let Value::Object(m) = item {
                        sort_merge_slices(m, &elem_path)?;
                    }
                }
            }
            Value::Object(field_map) => {
                let field_path = format!("{path}.{key}");
                sort_merge_slices(field_map, &field_path)?;
            }
            _ => {}
        }
    }
    Ok(())
}

fn remove_helper_fields(target: &mut Map<String, Value>) {
    target.remove(PRIORITY_KEY);
    target.remove(TAG_KEY);
    for value in target.values_mut() {
        remove_helper_fields_in_value(value);
    }
}

fn remove_helper_fields_in_value(v: &mut Value) {
    match v {
        Value::Object(m) => remove_helper_fields(m),
        Value::Array(arr) => {
            for elem in arr {
                remove_helper_fields_in_value(elem);
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_merge_v2_style() {
        let json1 = br#"{
            "log": {"access": "some_value", "loglevel": "debug"},
            "inbounds": [{"tag": "in-1"}],
            "outbounds": [{"_priority": 100, "tag": "out-1"}],
            "routing": {"rules": [
                {"_tag":"default_route","inboundTag":["in-1"],"outboundTag":"out-1"}
            ]}
        }"#;
        let json2 = br#"{
            "log": {"loglevel": "error"},
            "inbounds": [{"tag": "in-2"}],
            "outbounds": [{"_priority": -100, "tag": "out-2"}],
            "routing": {"rules": [
                {"inboundTag":["in-2"],"outboundTag":"out-2"},
                {"_tag":"default_route","inboundTag":["in-1.1"],"outboundTag":"out-1.1"}
            ]}
        }"#;
        let expected: Value = decode_jsonc(
            br#"{
                "log": {"access": "some_value", "loglevel": "error"},
                "inbounds": [{"tag": "in-1"},{"tag": "in-2"}],
                "outbounds": [
                    {"tag": "out-2"},
                    {"tag": "out-1"}
                ],
                "routing": {"rules": [
                    {"inboundTag":["in-1","in-1.1"],"outboundTag":"out-1.1"},
                    {"inboundTag":["in-2"],"outboundTag":"out-2"}
                ]}
            }"#,
        )
        .unwrap();

        let actual = merge_jsons(&[json1, json2]).unwrap();
        assert_eq!(actual, expected);
    }

    #[test]
    fn test_merge_tag_and_value_types_with_null_semantics() {
        // Mirrors `TestMergeTag` and `TestMergeTagValueTypes` (`merge_test.go:60-155`).
        let json1 = br#"{
            "array_1": [{
                "_tag":"1",
                "array_2": [{
                    "_tag":"2",
                    "array_3.1": ["string",true,false],
                    "array_3.2": [1,2,3],
                    "number_1": 1,
                    "number_2": 1,
                    "bool_1": true,
                    "bool_2": true
                }]
            }]
        }"#;
        let json2 = br#"{
            "array_1": [{
                "_tag":"1",
                "array_2": [{
                    "_tag":"2",
                    "array_3.1": [0,1,null],
                    "array_3.2": null,
                    "number_1": 0,
                    "number_2": 1,
                    "bool_1": true,
                    "bool_2": false,
                    "null_1": null
                }]
            }]
        }"#;
        let expected: Value = decode_jsonc(
            br#"{
                "array_1": [{
                    "array_2": [{
                        "array_3.1": ["string",true,false,0,1,null],
                        "array_3.2": [1,2,3],
                        "number_1": 0,
                        "number_2": 1,
                        "bool_1": true,
                        "bool_2": false,
                        "null_1": null
                    }]
                }]
            }"#,
        )
        .unwrap();

        let actual = merge_jsons(&[json1, json2]).unwrap();
        assert_eq!(actual, expected);
    }

    #[test]
    fn test_merge_tag_deep_priority_reordering() {
        let json1 = br#"{
            "array_1": [{
                "_tag":"1",
                "array_2": [{
                    "_tag":"2",
                    "array_3": [true,false,"string"]
                }]
            }]
        }"#;
        let json2 = br#"{
            "array_1": [{
                "_tag":"1",
                "array_2": [{
                    "_tag":"2",
                    "_priority":-100,
                    "array_3": [0,1,null]
                }]
            }]
        }"#;
        let expected: Value = decode_jsonc(
            br#"{
                "array_1": [{
                    "array_2": [{
                        "array_3": [0,1,null,true,false,"string"]
                    }]
                }]
            }"#,
        )
        .unwrap();

        let actual = merge_jsons(&[json1, json2]).unwrap();
        assert_eq!(actual, expected);
    }

    #[test]
    fn test_no_merge_dns_servers_with_same_tag() {
        let json1 = br#"{
            "dns": {
                "servers": [
                    {"address": "223.5.5.5", "port": 53, "tag": "dns-domestic"},
                    {"address": "114.114.114.114", "port": 53, "tag": "dns-domestic"},
                    {"address": "https://1.1.1.1/dns-query", "tag": "dns-international"}
                ]
            }
        }"#;
        let merged = merge_jsons(&[json1]).unwrap();
        assert_eq!(merged["dns"]["servers"].as_array().unwrap().len(), 3);
    }

    #[test]
    fn test_cross_format_jsonc_yaml_toml_merge() {
        let base_jsonc = br#"{
            // base config
            "log": { "loglevel": "warning" },
            "outbounds": [
                { "tag": "proxy", "protocol": "vmess", "_priority": 10 }
            ]
        }"#;
        let policy_yaml = br#"
policy:
  levels:
    0:
      handshake: 6
outbounds:
  - tag: direct
    protocol: freedom
    _priority: -10
"#;
        let log_toml = br#"
[log]
loglevel = "info"
"#;
        let merged = merge_documents(&[
            (MergeInputFormat::Jsonc, base_jsonc),
            (MergeInputFormat::Yaml, policy_yaml),
            (MergeInputFormat::Toml, log_toml),
        ])
        .unwrap();

        assert_eq!(merged["log"]["loglevel"], "info");
        assert_eq!(merged["policy"]["levels"]["0"]["handshake"], 6);
        let outs = merged["outbounds"].as_array().unwrap();
        assert_eq!(outs.len(), 2);
        assert_eq!(outs[0]["tag"], "direct");
        assert_eq!(outs[1]["tag"], "proxy");
    }
}
