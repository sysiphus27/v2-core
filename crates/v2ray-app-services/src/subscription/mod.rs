pub mod template;

pub use template::{AbstractNonNativeLink, GoJsonTemplateEngine};

use async_trait::async_trait;
use base64::{
    engine::general_purpose::{
        STANDARD as B64_STD, STANDARD_NO_PAD as B64_RAW_STD, URL_SAFE as B64_URL,
        URL_SAFE_NO_PAD as B64_RAW_URL,
    },
    Engine,
};
use prost::Message;
use prost_types::Any;
use serde::Deserialize;
use serde_json::Value as JsonValue;
use sha3::{Digest, Sha3_256};
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::RwLock;
use tokio_util::sync::CancellationToken;
use url::Url;
use v2ray_common::{
    link_pair, Address, Destination, LinkAsyncStream, OutboundSessionInfo, PipeOptions,
    SessionContext, V2Error, V2Result,
};
use v2ray_core::{
    AppEnv, ComponentRegistry, Feature, FeatureSlotTag, InstanceHandle, OutboundManager,
};
use v2ray_proto::{pack_any, strip_type_url, unpack_any};
use v2ray_proto::v2ray::core::{
    app::{
        proxyman::SenderConfig,
        subscription::{
            Config as SubscriptionProtoConfig, ImportSource, SubscriptionServer,
            TrackedSubscriptionStatus,
        },
    },
    common::protocol::{SecurityConfig, SecurityType, ServerEndpoint, User as ProtoUser},
    proxy::{
        shadowsocks::{
            Account as SsProtoAccount, CipherType as SsCipherType,
            ClientConfig as SsClientProtoConfig,
        },
        shadowsocks2022::ClientConfig as Ss2022ProtoConfig,
        vmess::{outbound::Config as VmessOutboundProtoConfig, Account as VmessProtoAccount},
        wireguard::outbound::Config as WireguardOutboundProtoConfig,
    },
    transport::internet::{
        grpc::encoding::Config as GunProtoConfig,
        ProxyConfig as ProtoProxyConfig, StreamConfig as ProtoStreamConfig,
        tcp::Config as TcpProtoConfig,
        tls::{utls::Config as UtlsProtoConfig, Config as TlsProtoConfig},
        TransportConfig as ProtoTransportConfig,
        websocket::Config as WsProtoConfig,
    },
    OutboundHandlerConfig,
};

/// Internal control slot allowing `Commander`'s `SubscriptionManagerService` to manage subscriptions.
#[async_trait]
pub trait SubscriptionController: Feature {
    async fn list_tracked(&self) -> Vec<String>;
    async fn add_tracked(&self, source: ImportSource, added_by_api: bool) -> V2Result<()>;
    async fn remove_tracked(&self, name: &str) -> V2Result<()>;
    async fn update_tracked(&self, name: &str) -> V2Result<SubscriptionDelta>;
    async fn get_tracked_status(&self, name: &str) -> V2Result<TrackedSubscriptionStatus>;
}

impl FeatureSlotTag for dyn SubscriptionController {
    const SLOT_NAME: &'static str = "v2ray.core.app.subscription.Controller";
}

/// Result of a SHA3-256 incremental diff between consecutive subscription refreshes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SubscriptionDelta {
    pub added: Vec<String>,
    pub modified: Vec<String>,
    pub removed: Vec<String>,
    pub unchanged: Vec<String>,
}

#[derive(Debug, Clone)]
struct MaterializedNode {
    server_id: String,
    outbound_tag: String,
    sha3_256_hex: String,
    metadata: HashMap<String, String>,
    outbound_cfg: OutboundHandlerConfig,
}

struct TrackedState {
    source: ImportSource,
    added_by_api: bool,
    document_metadata: HashMap<String, String>,
    nodes: HashMap<String, MaterializedNode>,
}

/// 5-Stage Security-Isolated Subscription Manager (`v2ray.core.app.subscription.Config`).
pub struct SubscriptionManager {
    cfg: SubscriptionProtoConfig,
    handle: InstanceHandle,
    engine: GoJsonTemplateEngine,
    tracked: RwLock<HashMap<String, TrackedState>>,
    cancel: CancellationToken,
}

impl SubscriptionManager {
    pub fn new(
        cfg: SubscriptionProtoConfig,
        env: &AppEnv,
        handle: InstanceHandle,
    ) -> V2Result<Arc<Self>> {
        let mut engine = GoJsonTemplateEngine::with_builtins()?;
        if !cfg.nonnative_converter_overlay.is_empty() {
            engine.apply_zip_overlay(&cfg.nonnative_converter_overlay)?;
        } else if !cfg.nonnative_converter_overlay_file.is_empty() {
            let zip_bytes = env
                .fs()
                .read_file(Path::new(&cfg.nonnative_converter_overlay_file))?;
            engine.apply_zip_overlay(&zip_bytes)?;
        }

        Ok(Arc::new(Self {
            cfg,
            handle,
            engine,
            tracked: RwLock::new(HashMap::new()),
            cancel: CancellationToken::new(),
        }))
    }

    #[inline]
    pub fn template_engine(&self) -> &GoJsonTemplateEngine {
        &self.engine
    }

    /// Fetch raw document bytes supporting `data:` URLs (base64 & percent-encoded) and `http://`
    /// (optionally chained via `import_using_tag` / `default_dialer_tag`).
    pub async fn fetch_document(&self, source: &ImportSource) -> V2Result<Vec<u8>> {
        let url_str = source.url.trim();
        if let Some(after_data) = url_str.strip_prefix("data:") {
            let (meta, payload) = after_data
                .split_once(',')
                .ok_or_else(|| V2Error::config("invalid `data:` URL missing `,` separator"))?;
            if meta.ends_with(";base64") {
                return decode_any_base64(payload.trim())
                    .ok_or_else(|| V2Error::config("invalid base64 payload in `data:` URL"));
            }
            return Ok(percent_decode_bytes(payload.as_bytes()));
        }

        let parsed = Url::parse(url_str)
            .map_err(|e| V2Error::config(format!("invalid subscription URL `{url_str}`: {e}")))?;
        if !parsed.scheme().eq_ignore_ascii_case("http") {
            return Err(V2Error::Unsupported(format!(
                "unsupported subscription scheme `{}` without external TLS HTTP client (use data: or http:)",
                parsed.scheme()
            )));
        }
        let host = parsed
            .host_str()
            .ok_or_else(|| V2Error::config("subscription URL missing host"))?;
        let port = parsed.port().unwrap_or(80);
        let mut path_and_q = if parsed.path().is_empty() {
            "/".to_owned()
        } else {
            parsed.path().to_owned()
        };
        if let Some(q) = parsed.query() {
            path_and_q.push('?');
            path_and_q.push_str(q);
        }

        let proxy_tag = if !source.import_using_tag.is_empty() {
            Some(source.import_using_tag.as_str())
        } else if !self.cfg.default_dialer_tag.is_empty() {
            Some(self.cfg.default_dialer_tag.as_str())
        } else {
            None
        };

        let req = format!(
            "GET {path_and_q} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: V2Ray/5.57.2\r\nConnection: close\r\n\r\n"
        );

        let raw_resp = if let Some(tag) = proxy_tag {
            let om = self
                .handle
                .get_feature::<dyn OutboundManager>()
                .ok_or_else(|| V2Error::MissingFeature("OutboundManager".into()))?;
            let handler = om.get_handler(tag).ok_or_else(|| {
                V2Error::NotFound(format!("subscription dialer outbound `{tag}` not found"))
            })?;
            let dest = Destination::tcp(Address::parse(host), port);
            let mut ctx = SessionContext::with_inbound_tag("subscription");
            ctx.outbound = Some(OutboundSessionInfo::new(dest));
            let (client_side, out_side) = link_pair(PipeOptions::default());
            tokio::spawn(async move {
                let _ = handler.dispatch(ctx, out_side).await;
            });
            let mut stream = LinkAsyncStream::new(client_side);
            stream.write_all(req.as_bytes()).await?;
            let mut buf = Vec::new();
            stream.read_to_end(&mut buf).await?;
            buf
        } else {
            let mut tcp = tokio::net::TcpStream::connect((host, port)).await?;
            tcp.write_all(req.as_bytes()).await?;
            let mut buf = Vec::new();
            tcp.read_to_end(&mut buf).await?;
            buf
        };

        extract_http_body(&raw_resp)
    }

    /// Stage 2: Unpack multi-format container (JSON array, SIP008 `{"servers":[...]}`,
    /// Base64 line list, or raw share-link lines) into individual raw entry payloads.
    pub fn unpack_container_entries(raw_doc: &[u8]) -> V2Result<Vec<Vec<u8>>> {
        let trimmed_str = std::str::from_utf8(raw_doc)
            .map_err(|e| V2Error::config(format!("subscription document is not UTF-8: {e}")))?
            .trim();
        if trimmed_str.is_empty() {
            return Ok(Vec::new());
        }

        // 1. JSON Array or SIP008 / V2Ray JSON container (`{"servers": [...]}` / `{"outbounds": [...]}`)
        if trimmed_str.starts_with('[') || trimmed_str.starts_with('{') {
            if let Ok(json_val) = serde_json::from_str::<JsonValue>(trimmed_str) {
                match json_val {
                    JsonValue::Array(arr) => {
                        let mut out = Vec::with_capacity(arr.len());
                        for item in arr {
                            out.push(
                                serde_json::to_vec(&item)
                                    .map_err(|e| V2Error::config(e.to_string()))?,
                            );
                        }
                        return Ok(out);
                    }
                    JsonValue::Object(mut obj) => {
                        if let Some(JsonValue::Array(servers)) =
                            obj.remove("servers").or_else(|| obj.remove("outbounds"))
                        {
                            let mut out = Vec::with_capacity(servers.len());
                            for item in servers {
                                out.push(
                                    serde_json::to_vec(&item)
                                        .map_err(|e| V2Error::config(e.to_string()))?,
                                );
                            }
                            return Ok(out);
                        }
                        return Ok(vec![trimmed_str.as_bytes().to_vec()]);
                    }
                    _ => {}
                }
            }
        }

        // 2. Base64-encoded multi-line subscription document
        if !trimmed_str.contains("://") {
            let compact: String = trimmed_str
                .chars()
                .filter(|c| !c.is_ascii_whitespace())
                .collect();
            if let Some(decoded) = decode_any_base64(&compact) {
                if let Ok(decoded_text) = String::from_utf8(decoded) {
                    let lines: Vec<Vec<u8>> = decoded_text
                        .lines()
                        .map(str::trim)
                        .filter(|l| !l.is_empty())
                        .map(|l| l.as_bytes().to_vec())
                        .collect();
                    if !lines.is_empty() {
                        return Ok(lines);
                    }
                }
            }
        }

        // 3. Plain line-delimited share links
        Ok(trimmed_str
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(|l| l.as_bytes().to_vec())
            .collect())
    }

    /// Stage 3 & 4: Convert raw entries via `.jsont` (or direct V5 JSON) and materialize each
    /// outbound strictly in **Restricted Mode**, computing its canonical **SHA3-256** digest.
    fn parse_and_materialize_document(
        &self,
        source: &ImportSource,
        raw_doc: &[u8],
    ) -> V2Result<Vec<MaterializedNode>> {
        let entries = Self::unpack_container_entries(raw_doc)?;
        let mut nodes = Vec::with_capacity(entries.len());

        for (idx, entry_bytes) in entries.into_iter().enumerate() {
            let rendered_json = if is_direct_v5_outbound_json(&entry_bytes) {
                entry_bytes
            } else {
                let link = AbstractNonNativeLink::from_bytes(&entry_bytes);
                self.engine.execute_all(&link)?.into_bytes()
            };

            let spec: SubscriptionEntrySkeleton = serde_json::from_slice(&rendered_json)
                .map_err(|e| V2Error::config(format!("invalid rendered subscription entry JSON: {e}")))?;

            let tag_name = spec
                .metadata
                .get("TagName")
                .filter(|s| !s.is_empty())
                .cloned()
                .unwrap_or_else(|| format!("node_{idx}"));

            let outbound_tag = if source.tag_prefix.is_empty() {
                format!("{}_{}", source.name, tag_name)
            } else {
                format!("{}{}", source.tag_prefix, tag_name)
            };

            let mut outbound_cfg = self.compile_restricted_v5_outbound(
                &outbound_tag,
                &spec,
                if !self.cfg.default_dialer_tag.is_empty() {
                    Some(self.cfg.default_dialer_tag.as_str())
                } else {
                    None
                },
            )?;

            // Canonical SHA3-256 hash over the materialized `OutboundHandlerConfig` protobuf bytes!
            outbound_cfg.tag = outbound_tag.clone();
            let sha3_256_hex = hex::encode(Sha3_256::digest(outbound_cfg.encode_to_vec()));

            nodes.push(MaterializedNode {
                server_id: tag_name,
                outbound_tag,
                sha3_256_hex,
                metadata: spec.metadata,
                outbound_cfg,
            });
        }

        Ok(nodes)
    }

    fn compile_restricted_v5_outbound(
        &self,
        outbound_tag: &str,
        spec: &SubscriptionEntrySkeleton,
        dialer_proxy_tag: Option<&str>,
    ) -> V2Result<OutboundHandlerConfig> {
        // Prefer `ComponentRegistry::load_config("jsonv5", ..., None, /*restricted=*/ true)`
        // when `v2ray-conf` is registered on the instance registry!
        if let Some(reg) = self.handle.registry() {
            let mut outbound_obj = serde_json::Map::new();
            outbound_obj.insert("tag".into(), JsonValue::String(outbound_tag.to_owned()));
            outbound_obj.insert("protocol".into(), JsonValue::String(spec.protocol.clone()));
            outbound_obj.insert("settings".into(), spec.settings.clone());
            if let Some(ss) = &spec.stream_settings {
                outbound_obj.insert("streamSettings".into(), ss.clone());
            }
            if let Some(ptag) = dialer_proxy_tag {
                outbound_obj.insert(
                    "proxySettings".into(),
                    serde_json::json!({ "tag": ptag, "transportLayer": true }),
                );
            }
            let root = serde_json::json!({
                "outbounds": [JsonValue::Object(outbound_obj)]
            });
            let root_bytes =
                serde_json::to_vec(&root).map_err(|e| V2Error::config(e.to_string()))?;

            match reg.load_config("jsonv5", &root_bytes, None, true) {
                Ok(mut master) => {
                    if let Some(first) = master.outbound.pop() {
                        return Ok(first);
                    }
                }
                Err(V2Error::NotFound(_)) => {
                    // Fall through to standalone strict Restricted-Mode builder when running unit tests
                    // without `v2ray-conf` registered in `ComponentRegistry`.
                }
                Err(security_or_parse_err) => return Err(security_or_parse_err),
            }
        }

        build_standalone_restricted_outbound(outbound_tag, spec, dialer_proxy_tag)
    }

    /// Stage 4 & 5: Compute SHA3-256 delta (`added`, `modified`, `removed`, `unchanged`) and
    /// hot-swap ONLY changed outbounds on `OutboundManager` while leaving `unchanged` nodes untouched!
    pub async fn apply_document_bytes(
        &self,
        name: &str,
        raw_doc: &[u8],
    ) -> V2Result<SubscriptionDelta> {
        let source = {
            let g = self.tracked.read().await;
            let st = g
                .get(name)
                .ok_or_else(|| V2Error::NotFound(format!("subscription `{name}` not tracked")))?;
            st.source.clone()
        };

        let incoming_nodes = self.parse_and_materialize_document(&source, raw_doc)?;

        let (delta, to_remove_tags, to_upsert) = {
            let g = self.tracked.read().await;
            let st = g
                .get(name)
                .ok_or_else(|| V2Error::NotFound(format!("subscription `{name}` not tracked")))?;

            let mut delta = SubscriptionDelta::default();
            let mut seen_ids = std::collections::HashSet::with_capacity(incoming_nodes.len());
            let mut to_remove_tags = Vec::new();
            let mut to_upsert = Vec::new();

            for node in &incoming_nodes {
                seen_ids.insert(node.server_id.clone());
                match st.nodes.get(&node.server_id) {
                    None => {
                        delta.added.push(node.server_id.clone());
                        to_upsert.push(node.clone());
                    }
                    Some(prev) => {
                        if prev.sha3_256_hex == node.sha3_256_hex
                            && prev.outbound_tag == node.outbound_tag
                        {
                            delta.unchanged.push(node.server_id.clone());
                        } else {
                            delta.modified.push(node.server_id.clone());
                            to_remove_tags.push(prev.outbound_tag.clone());
                            to_upsert.push(node.clone());
                        }
                    }
                }
            }

            for (old_id, old_node) in &st.nodes {
                if !seen_ids.contains(old_id) {
                    delta.removed.push(old_id.clone());
                    to_remove_tags.push(old_node.outbound_tag.clone());
                }
            }

            (delta, to_remove_tags, to_upsert)
        };

        if let Some(om) = self.handle.get_feature::<dyn OutboundManager>() {
            for rtag in &to_remove_tags {
                let _ = om.remove_handler(rtag).await;
                self.handle
                    .drop_proxy_environment(&format!("o{rtag}"))
                    .await;
            }
            for node in &to_upsert {
                // Use `build_and_add_handler` if wired, ignoring `Unsupported` in lightweight mock managers.
                match om.build_and_add_handler(&node.outbound_cfg).await {
                    Ok(()) | Err(V2Error::Unsupported(_)) => {}
                    Err(e) => return Err(e),
                }
            }
        }

        {
            let mut g = self.tracked.write().await;
            if let Some(st) = g.get_mut(name) {
                for rem_id in &delta.removed {
                    st.nodes.remove(rem_id);
                }
                for node in to_upsert {
                    st.nodes.insert(node.server_id.clone(), node);
                }
            }
        }

        Ok(delta)
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SubscriptionEntrySkeleton {
    protocol: String,
    #[serde(default = "empty_json_obj")]
    settings: JsonValue,
    #[serde(rename = "streamSettings")]
    stream_settings: Option<JsonValue>,
    #[serde(default)]
    metadata: HashMap<String, String>,
}

fn empty_json_obj() -> JsonValue {
    JsonValue::Object(serde_json::Map::new())
}

fn is_direct_v5_outbound_json(raw: &[u8]) -> bool {
    let Ok(JsonValue::Object(map)) = serde_json::from_slice::<JsonValue>(raw) else {
        return false;
    };
    map.contains_key("protocol")
        && map.contains_key("settings")
        && !map.contains_key("server")
        && !map.contains_key("server_port")
}

/// Standalone Restricted-Mode V5 outbound builder enforcing `allow_restricted_mode_load`,
/// `allow_restricted_mode_load_if_set` (`wireguard.restricted == true`), `forbidden`
/// (`tls.allow_insecure == true` rejected), and zero filesystem reads!
fn build_standalone_restricted_outbound(
    outbound_tag: &str,
    spec: &SubscriptionEntrySkeleton,
    dialer_proxy_tag: Option<&str>,
) -> V2Result<OutboundHandlerConfig> {
    let proxy_any: Any = match spec.protocol.as_str() {
        // `vmess` outbound has `allow_restricted_mode_load = true`
        "vmess" => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct VmessSimplified {
                address: String,
                port: u16,
                uuid: String,
            }
            let s: VmessSimplified = serde_json::from_value(spec.settings.clone())
                .map_err(|e| V2Error::config(format!("invalid vmess settings: {e}")))?;
            let account = VmessProtoAccount {
                id: s.uuid,
                alter_id: 0,
                security_settings: Some(SecurityConfig {
                    r#type: SecurityType::Auto as i32,
                }),
                tests_enabled: String::new(),
            };
            pack_any(&VmessOutboundProtoConfig {
                receiver: vec![ServerEndpoint {
                    address: Some(Address::parse(&s.address).to_proto()),
                    port: u32::from(s.port),
                    user: vec![ProtoUser {
                        level: 0,
                        email: String::new(),
                        account: Some(pack_any(&account)),
                    }],
                }],
            })
        }
        // `shadowsocks` simplified outbound has `allow_restricted_mode_load = true`
        "shadowsocks" => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct SsSimplified {
                address: String,
                port: u16,
                method: String,
                password: String,
            }
            let s: SsSimplified = serde_json::from_value(spec.settings.clone())
                .map_err(|e| V2Error::config(format!("invalid shadowsocks settings: {e}")))?;
            let cipher = match s.method.to_ascii_lowercase().as_str() {
                "aes-128-gcm" => SsCipherType::Aes128Gcm,
                "aes-256-gcm" => SsCipherType::Aes256Gcm,
                "chacha20-poly1305" | "chacha20-ietf-poly1305" => SsCipherType::Chacha20Poly1305,
                other => {
                    return Err(V2Error::config(format!(
                        "unsupported shadowsocks cipher `{other}`"
                    )))
                }
            };
            let account = SsProtoAccount {
                password: s.password,
                cipher_type: cipher as i32,
                iv_check: false,
                experiment_reduced_iv_head_entropy: false,
            };
            pack_any(&SsClientProtoConfig {
                server: vec![ServerEndpoint {
                    address: Some(Address::parse(&s.address).to_proto()),
                    port: u32::from(s.port),
                    user: vec![ProtoUser {
                        level: 0,
                        email: String::new(),
                        account: Some(pack_any(&account)),
                    }],
                }],
            })
        }
        // `shadowsocks2022` outbound has `allow_restricted_mode_load = true`
        "shadowsocks2022" => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Ss2022Simplified {
                address: String,
                port: u16,
                method: String,
                psk: String,
                #[serde(default)]
                ipsk: Vec<String>,
            }
            let s: Ss2022Simplified = serde_json::from_value(spec.settings.clone())
                .map_err(|e| V2Error::config(format!("invalid shadowsocks2022 settings: {e}")))?;
            let psk = B64_STD
                .decode(s.psk.trim())
                .map_err(|e| V2Error::config(format!("invalid ss2022 base64 psk: {e}")))?;
            let mut ipsk = Vec::with_capacity(s.ipsk.len());
            for k in &s.ipsk {
                ipsk.push(
                    B64_STD
                        .decode(k.trim())
                        .map_err(|e| V2Error::config(format!("invalid ss2022 base64 ipsk: {e}")))?,
                );
            }
            pack_any(&Ss2022ProtoConfig {
                method: s.method,
                psk,
                ipsk,
                address: Some(Address::parse(&s.address).to_proto()),
                port: u32::from(s.port),
            })
        }
        // `wireguard` has `allow_restricted_mode_load_if_set = "restricted"`
        "wireguard" => {
            let restricted_opt = spec
                .settings
                .as_object()
                .and_then(|m| m.get("restricted"))
                .and_then(JsonValue::as_bool);
            if restricted_opt != Some(true) {
                return Err(V2Error::RestrictedMode(
                    "component has not opted in for load in restricted mode".into(),
                ));
            }
            pack_any(&WireguardOutboundProtoConfig {
                restricted: true,
                ..Default::default()
            })
        }
        _ => {
            return Err(V2Error::RestrictedMode(
                "component has not opted in for load in restricted mode".into(),
            ))
        }
    };

    let stream_settings = match &spec.stream_settings {
        None => None,
        Some(ss_val) => {
            #[derive(Deserialize, Default)]
            #[serde(deny_unknown_fields)]
            struct RestrictedStream {
                #[serde(default)]
                transport: String,
                #[serde(rename = "transportSettings", default = "empty_json_obj")]
                transport_settings: JsonValue,
                #[serde(default)]
                security: String,
                #[serde(rename = "securitySettings", default = "empty_json_obj")]
                security_settings: JsonValue,
            }
            let rs: RestrictedStream = serde_json::from_value(ss_val.clone())
                .map_err(|e| V2Error::config(format!("invalid streamSettings: {e}")))?;
            let tname = if rs.transport.is_empty() {
                "tcp"
            } else {
                rs.transport.as_str()
            };
            let (proto_name, t_any): (&str, Any) = match tname {
                "tcp" => ("tcp", pack_any(&TcpProtoConfig::default())),
                "ws" => {
                    let path = rs
                        .transport_settings
                        .get("path")
                        .and_then(JsonValue::as_str)
                        .unwrap_or("")
                        .to_owned();
                    (
                        "websocket",
                        pack_any(&WsProtoConfig {
                            path,
                            ..Default::default()
                        }),
                    )
                }
                "grpc" => {
                    let svc = rs
                        .transport_settings
                        .get("serviceName")
                        .or_else(|| rs.transport_settings.get("service_name"))
                        .and_then(JsonValue::as_str)
                        .unwrap_or("")
                        .to_owned();
                    (
                        "gun",
                        pack_any(&GunProtoConfig {
                            service_name: svc,
                            ..Default::default()
                        }),
                    )
                }
                _ => {
                    return Err(V2Error::RestrictedMode(format!(
                        "transport `{tname}` is not whitelisted in restricted mode"
                    )))
                }
            };

            let sname = if rs.security.is_empty() {
                "none"
            } else {
                rs.security.as_str()
            };
            let mut sec_type = String::new();
            let mut sec_settings = Vec::new();
            if sname != "none" {
                if rs
                    .security_settings
                    .get("allow_insecure")
                    .or_else(|| rs.security_settings.get("allowInsecure"))
                    .and_then(JsonValue::as_bool)
                    == Some(true)
                {
                    return Err(V2Error::config(
                        "a forbidden value is set v2ray.core.transport.internet.tls.Config.allow_insecure",
                    ));
                }
                if let Some(certs) = rs
                    .security_settings
                    .get("certificate")
                    .and_then(JsonValue::as_array)
                {
                    for c in certs {
                        if c.get("certificate_file")
                            .or_else(|| c.get("key_file"))
                            .and_then(JsonValue::as_str)
                            .is_some_and(|f| !f.is_empty())
                        {
                            return Err(V2Error::RestrictedMode(
                                "unable to read file in restricted mode".into(),
                            ));
                        }
                    }
                }
                let sni = rs
                    .security_settings
                    .get("serverName")
                    .or_else(|| rs.security_settings.get("server_name"))
                    .and_then(JsonValue::as_str)
                    .unwrap_or("")
                    .to_owned();
                let sec_any = match sname {
                    "tls" => pack_any(&TlsProtoConfig {
                        server_name: sni,
                        ..Default::default()
                    }),
                    "utls" => pack_any(&UtlsProtoConfig {
                        tls_config: Some(TlsProtoConfig {
                            server_name: sni,
                            ..Default::default()
                        }),
                        imitate: "chrome_auto".into(),
                        ..Default::default()
                    }),
                    other => {
                        return Err(V2Error::RestrictedMode(format!(
                            "security `{other}` is not whitelisted in restricted mode"
                        )))
                    }
                };
                sec_type = strip_type_url(&sec_any.type_url).to_owned();
                sec_settings.push(sec_any);
            }

            #[allow(deprecated)]
            let sc = ProtoStreamConfig {
                protocol: 0,
                protocol_name: proto_name.to_owned(),
                transport_settings: vec![ProtoTransportConfig {
                    protocol: 0,
                    protocol_name: proto_name.to_owned(),
                    settings: Some(t_any),
                }],
                security_type: sec_type,
                security_settings: sec_settings,
                socket_settings: None,
            };
            Some(sc)
        }
    };

    let sender = SenderConfig {
        via: None,
        stream_settings,
        proxy_settings: dialer_proxy_tag.map(|t| ProtoProxyConfig {
            tag: t.to_owned(),
            transport_layer_proxy: true,
        }),
        multiplex_settings: None,
        domain_strategy: 0,
    };

    Ok(OutboundHandlerConfig {
        tag: outbound_tag.to_owned(),
        sender_settings: Some(pack_any(&sender)),
        proxy_settings: Some(proxy_any),
        expire: 0,
        comment: String::new(),
    })
}

fn decode_any_base64(s: &str) -> Option<Vec<u8>> {
    let clean = s.trim_matches('=');
    B64_STD
        .decode(s)
        .or_else(|_| B64_RAW_STD.decode(clean))
        .or_else(|_| B64_URL.decode(s))
        .or_else(|_| B64_RAW_URL.decode(clean))
        .ok()
}

fn percent_decode_bytes(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hx) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(b) = u8::from_str_radix(hx, 16) {
                    out.push(b);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    out
}

fn extract_http_body(raw_resp: &[u8]) -> V2Result<Vec<u8>> {
    let Some(pos) = raw_resp.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Err(V2Error::protocol("malformed HTTP subscription response"));
    };
    let hdr = std::str::from_utf8(&raw_resp[..pos])
        .map_err(|_| V2Error::protocol("non-UTF8 HTTP subscription headers"))?;
    let status_ok = hdr
        .lines()
        .next()
        .is_some_and(|l| l.contains(" 200 ") || l.ends_with(" 200"));
    if !status_ok {
        return Err(V2Error::protocol(format!(
            "HTTP subscription fetch returned non-200 status: {}",
            hdr.lines().next().unwrap_or("")
        )));
    }
    Ok(raw_resp[pos + 4..].to_vec())
}

#[async_trait]
impl Feature for SubscriptionManager {
    fn name(&self) -> &'static str {
        "app-subscription"
    }

    async fn start(&self) -> V2Result<()> {
        for imp in &self.cfg.imports {
            let _ = self.add_tracked(imp.clone(), false).await;
            if !imp.url.is_empty() {
                let _ = self.update_tracked(&imp.name).await;
            }
        }
        Ok(())
    }

    async fn close(&self) -> V2Result<()> {
        self.cancel.cancel();
        Ok(())
    }
}

#[async_trait]
impl SubscriptionController for SubscriptionManager {
    async fn list_tracked(&self) -> Vec<String> {
        let g = self.tracked.read().await;
        let mut names: Vec<String> = g.keys().cloned().collect();
        names.sort();
        names
    }

    async fn add_tracked(&self, source: ImportSource, added_by_api: bool) -> V2Result<()> {
        if source.name.is_empty() {
            return Err(V2Error::config("subscription ImportSource.name is empty"));
        }
        let name = source.name.clone();
        self.tracked.write().await.insert(
            name,
            TrackedState {
                source,
                added_by_api,
                document_metadata: HashMap::new(),
                nodes: HashMap::new(),
            },
        );
        Ok(())
    }

    async fn remove_tracked(&self, name: &str) -> V2Result<()> {
        let removed = self
            .tracked
            .write()
            .await
            .remove(name)
            .ok_or_else(|| V2Error::NotFound(format!("subscription `{name}` not found")))?;
        if let Some(om) = self.handle.get_feature::<dyn OutboundManager>() {
            for node in removed.nodes.values() {
                let _ = om.remove_handler(&node.outbound_tag).await;
                self.handle
                    .drop_proxy_environment(&format!("o{}", node.outbound_tag))
                    .await;
            }
        }
        Ok(())
    }

    async fn update_tracked(&self, name: &str) -> V2Result<SubscriptionDelta> {
        let source = {
            let g = self.tracked.read().await;
            let st = g
                .get(name)
                .ok_or_else(|| V2Error::NotFound(format!("subscription `{name}` not found")))?;
            st.source.clone()
        };
        let raw_bytes = self.fetch_document(&source).await?;
        self.apply_document_bytes(name, &raw_bytes).await
    }

    async fn get_tracked_status(&self, name: &str) -> V2Result<TrackedSubscriptionStatus> {
        let g = self.tracked.read().await;
        let st = g
            .get(name)
            .ok_or_else(|| V2Error::NotFound(format!("subscription `{name}` not found")))?;

        let mut servers = HashMap::with_capacity(st.nodes.len());
        for (id, node) in &st.nodes {
            servers.insert(
                id.clone(),
                SubscriptionServer {
                    server_metadata: node.metadata.clone(),
                    tag: node.outbound_tag.clone(),
                },
            );
        }

        Ok(TrackedSubscriptionStatus {
            servers,
            document_metadata: st.document_metadata.clone(),
            import_source: Some(st.source.clone()),
            added_by_api: st.added_by_api,
        })
    }
}

pub fn register(reg: &mut ComponentRegistry) {
    reg.register_app(
        "v2ray.core.app.subscription.Config",
        |any: &Any, env: AppEnv, handle: InstanceHandle| -> V2Result<()> {
            let cfg: SubscriptionProtoConfig = unpack_any(any)?;
            let mgr = SubscriptionManager::new(cfg, &env, handle.clone())?;
            handle.add_feature::<dyn SubscriptionController>(Arc::clone(&mgr) as _, mgr)
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tokio_util::sync::CancellationToken;
    use v2ray_core::{DeferredStorageController, Instance, RootEnv, SandboxedFileSystem};
    use v2ray_proto::v2ray::core::Config as MasterConfig;
    use zip::write::SimpleFileOptions;

    #[test]
    fn test_go_json_template_engine_vmess_ss_ss2022_and_zip_overlay() {
        let mut engine = GoJsonTemplateEngine::with_builtins().unwrap();

        // 1. Official `vmess://` base64 JSON share link (case-sensitive base64!)
        let vmess_payload = serde_json::json!({
            "v": "2",
            "ps": "HK-Node",
            "add": "hk.v2fly.org",
            "port": "443",
            "id": "b831381d-6324-4d53-ad4f-8cda48b30811",
            "net": "ws",
            "path": "/ray",
            "tls": "tls",
            "sni": "cdn.v2fly.org"
        });
        let vmess_uri = format!("vmess://{}", B64_STD.encode(vmess_payload.to_string()));
        let vmess_link = AbstractNonNativeLink::from_bytes(vmess_uri.as_bytes());
        let vmess_rendered: JsonValue =
            serde_json::from_str(&engine.execute_all(&vmess_link).unwrap()).unwrap();
        assert_eq!(vmess_rendered["protocol"], "vmess");
        assert_eq!(vmess_rendered["settings"]["address"], "hk.v2fly.org");
        assert_eq!(vmess_rendered["settings"]["port"], 443);
        assert_eq!(vmess_rendered["streamSettings"]["transport"], "ws");
        assert_eq!(
            vmess_rendered["streamSettings"]["transportSettings"]["path"],
            "/ray"
        );
        assert_eq!(
            vmess_rendered["streamSettings"]["securitySettings"]["serverName"],
            "cdn.v2fly.org"
        );

        // 2. Official `ss://` SIP002 link
        let ss_user = B64_RAW_STD.encode("aes-256-gcm:my-secret-pw");
        let ss_uri = format!("ss://{ss_user}@198.51.100.8:8388#Tokyo");
        let ss_link = AbstractNonNativeLink::from_bytes(ss_uri.as_bytes());
        let ss_rendered: JsonValue =
            serde_json::from_str(&engine.execute_all(&ss_link).unwrap()).unwrap();
        assert_eq!(ss_rendered["protocol"], "shadowsocks");
        assert_eq!(ss_rendered["settings"]["address"], "198.51.100.8");
        assert_eq!(ss_rendered["settings"]["port"], 8388);
        assert_eq!(ss_rendered["settings"]["method"], "aes-256-gcm");
        assert_eq!(ss_rendered["settings"]["password"], "my-secret-pw");
        assert_eq!(ss_rendered["metadata"]["DisplayName"], "Tokyo");

        // 3. Official SIP022 `shadowsocks2022` JSON with multi-user `ipsk1:ipsk2:psk`
        let ss2022_json = br#"{
            "server": "203.0.113.9",
            "server_port": 9443,
            "method": "2022-blake3-aes-128-gcm",
            "password": "AAAAAAAAAAAAAAAAAAAAAA==:BBBBBBBBBBBBBBBBBBBBBB==",
            "remarks": "SS2022-SG"
        }"#;
        let ss2022_link = AbstractNonNativeLink::from_bytes(ss2022_json);
        let ss2022_rendered: JsonValue =
            serde_json::from_str(&engine.execute_all(&ss2022_link).unwrap()).unwrap();
        assert_eq!(ss2022_rendered["protocol"], "shadowsocks2022");
        assert_eq!(
            ss2022_rendered["settings"]["psk"],
            "BBBBBBBBBBBBBBBBBBBBBB=="
        );
        assert_eq!(
            ss2022_rendered["settings"]["ipsk"],
            serde_json::json!(["AAAAAAAAAAAAAAAAAAAAAA=="])
        );

        // 4. ZIP overlay (`definitions/custom.jsont`) exercising `{{ range }}` and `{{ with }}`
        let mut zip_buf = Vec::new();
        {
            let mut zw = zip::ZipWriter::new(std::io::Cursor::new(&mut zip_buf));
            zw.start_file("definitions/custom.jsont", SimpleFileOptions::default())
                .unwrap();
            zw.write_all(
                br#"{{if assertValueIsOneOf (tryGet . "root_!link_protocol") "custom" | not}}skip{{end}}
{{ $parts := tryGet . "root_!link_path" | splitAndGetAfterNth "/" 1 }}
{{ $acc := "" }}
{{ range $i, $p := $parts }}{{ if gt $i 0 }}{{ $acc = print $acc "-" $p }}{{ else }}{{ $acc = $p }}{{ end }}{{ end }}
{{ with $acc }}{"protocol":"shadowsocks","settings":{"address":"1.1.1.1","port":443,"method":"aes-128-gcm","password":{{ . | jsonEncode }}},"metadata":{"TagName":"custom"}}{{ end }}"#,
            )
            .unwrap();
            zw.finish().unwrap();
        }
        engine.apply_zip_overlay(&zip_buf).unwrap();
        let custom_link = AbstractNonNativeLink::from_bytes(b"custom://host/alpha/beta/gamma");
        let custom_out: JsonValue =
            serde_json::from_str(&engine.execute_all(&custom_link).unwrap()).unwrap();
        assert_eq!(custom_out["settings"]["password"], "alpha-beta-gamma");
    }

    #[tokio::test]
    async fn test_subscription_sha3_256_diff_hot_swap_and_restricted_mode_rejection() {
        let reg = Arc::new(ComponentRegistry::new());
        let inst = Instance::new(MasterConfig::default(), reg).await.unwrap();

        let fs: Arc<dyn v2ray_core::FileSystemCapability> =
            Arc::new(SandboxedFileSystem::from_env_or_cwd());
        let (_ctrl, persist) = DeferredStorageController::new();
        let root_env = RootEnv::new(fs, persist, CancellationToken::new());
        let app_env = root_env.app_environment("v2ray.core.app.subscription.Config");

        let mgr = SubscriptionManager::new(
            SubscriptionProtoConfig::default(),
            &app_env,
            inst.handle(),
        )
        .unwrap();

        mgr.add_tracked(
            ImportSource {
                name: "sub1".into(),
                url: String::new(),
                tag_prefix: "sub1_".into(),
                ..Default::default()
            },
            true,
        )
        .await
        .unwrap();

        let doc_v1 = serde_json::json!({
            "servers": [
                { "id": "n1", "server": "1.1.1.1", "server_port": 8388, "method": "aes-128-gcm", "password": "pw1" },
                { "id": "n2", "server": "2.2.2.2", "server_port": 8388, "method": "aes-128-gcm", "password": "pw2" }
            ]
        });
        let d1 = mgr
            .apply_document_bytes("sub1", doc_v1.to_string().as_bytes())
            .await
            .unwrap();
        assert_eq!(d1.added.len(), 2);
        assert!(d1.unchanged.is_empty());

        // Refresh v2: `n1` unchanged, `n2` password modified, `n3` added!
        let doc_v2 = serde_json::json!({
            "servers": [
                { "id": "n1", "server": "1.1.1.1", "server_port": 8388, "method": "aes-128-gcm", "password": "pw1" },
                { "id": "n2", "server": "2.2.2.2", "server_port": 8388, "method": "aes-128-gcm", "password": "pw2-rotated" },
                { "id": "n3", "server": "3.3.3.3", "server_port": 8388, "method": "aes-256-gcm", "password": "pw3" }
            ]
        });
        let d2 = mgr
            .apply_document_bytes("sub1", doc_v2.to_string().as_bytes())
            .await
            .unwrap();
        assert_eq!(d2.unchanged.len(), 1);
        assert_eq!(d2.modified.len(), 1);
        assert_eq!(d2.added.len(), 1);
        assert!(d2.removed.is_empty());

        // Refresh v3: malicious remote subscription attempting `freedom` or `allow_insecure: true` MUST be blocked!
        let malicious_freedom = br#"[{"protocol":"freedom","settings":{}}]"#;
        assert!(matches!(
            mgr.apply_document_bytes("sub1", malicious_freedom).await,
            Err(V2Error::RestrictedMode(_))
        ));

        let malicious_insecure_tls = br#"[{
            "protocol": "vmess",
            "settings": {"address":"1.1.1.1","port":443,"uuid":"b831381d-6324-4d53-ad4f-8cda48b30811"},
            "streamSettings": {"transport":"tcp","security":"tls","securitySettings":{"allow_insecure":true}}
        }]"#;
        assert!(mgr
            .apply_document_bytes("sub1", malicious_insecure_tls)
            .await
            .is_err());
    }
}
