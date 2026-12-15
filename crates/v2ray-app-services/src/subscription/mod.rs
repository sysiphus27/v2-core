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
use http::{header, Request as HttpRequest, StatusCode};
use http_body_util::{BodyExt, Empty};
use hyper_util::rt::TokioIo;
use prost::Message;
use prost_types::Any;
use serde::Deserialize;
use serde_json::Value as JsonValue;
use sha3::{Digest, Sha3_256};
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::Path;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite};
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
        router::routercommon::Cidr,
        subscription::{
            Config as SubscriptionProtoConfig, ImportSource, SubscriptionServer,
            TrackedSubscriptionStatus,
        },
    },
    common::{
        packetswitch::gvisorstack::Config as GvisorStackConfig,
        protocol::{SecurityConfig, SecurityType, ServerEndpoint, User as ProtoUser},
    },
    proxy::{
        http::{Account as HttpProtoAccount, ClientConfig as HttpClientProtoConfig},
        shadowsocks::{
            Account as SsProtoAccount, CipherType as SsCipherType,
            ClientConfig as SsClientProtoConfig,
        },
        shadowsocks2022::ClientConfig as Ss2022ProtoConfig,
        vmess::{outbound::Config as VmessOutboundProtoConfig, Account as VmessProtoAccount},
        wireguard::{
            outbound::{
                config::DomainStrategy as WgDomainStrategy, Config as WireguardOutboundProtoConfig,
            },
            wgcommon::{DeviceConfig as WgDeviceConfig, PeerConfig as WgPeerConfig},
        },
    },
    transport::internet::{
        grpc::encoding::Config as GunProtoConfig,
        kcp::{Config as KcpProtoConfig, DownlinkCapacity, EncryptionSeed, Mtu, Tti, UplinkCapacity},
        request::httpupgrade::{
            Config as HttpUpgradeProtoConfig, Header as HttpUpgradeProtoHeader,
        },
        tcp::Config as TcpProtoConfig,
        tls::{
            utls::{Config as UtlsProtoConfig, ForcedAlpn},
            Config as TlsProtoConfig,
        },
        websocket::{Config as WsProtoConfig, Header as WsProtoHeader},
        ProxyConfig as ProtoProxyConfig, StreamConfig as ProtoStreamConfig,
        TransportConfig as ProtoTransportConfig,
    },
    OutboundHandlerConfig,
};

const MAX_HTTP_REDIRECTS: usize = 5;
const SUBSCRIPTION_REFRESH_TICK: Duration = Duration::from_secs(60);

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

/// Sanitize imported outbound tag names matching Go `app/subscription/subscriptionmanager/subdocupdater.go:116-137`.
/// Retains only ASCII alphanumeric characters, caps at 24 characters (truncating to 15 when > 24),
/// and appends `_{sha3_256(original)[..8]}` whenever any character was removed or truncated.
pub fn restrict_tag_name(tag_name: &str) -> String {
    let mut filtered = String::with_capacity(tag_name.len());
    let mut something_removed = false;
    for ch in tag_name.chars() {
        if ch.is_ascii_alphanumeric() {
            filtered.push(ch);
        } else {
            something_removed = true;
        }
    }
    if filtered.len() > 24 {
        filtered.truncate(15);
        something_removed = true;
    }
    if something_removed {
        let digest = Sha3_256::digest(tag_name.as_bytes());
        let hex_str = hex::encode(digest);
        format!("{filtered}_{}", &hex_str[..8])
    } else {
        filtered
    }
}

fn default_subscription_tls_config() -> Arc<rustls::ClientConfig> {
    static CFG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    Arc::clone(CFG.get_or_init(|| {
        let mut root_store = rustls::RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let provider = Arc::new(rustls_rustcrypto::provider());
        let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("valid default TLS versions")
            .with_root_certificates(root_store)
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        Arc::new(cfg)
    }))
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
    next_refresh_at: Option<Instant>,
}

/// 5-Stage Security-Isolated Subscription Manager (`v2ray.core.app.subscription.Config`).
pub struct SubscriptionManager {
    cfg: SubscriptionProtoConfig,
    handle: InstanceHandle,
    engine: Arc<GoJsonTemplateEngine>,
    tracked: Arc<RwLock<HashMap<String, TrackedState>>>,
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
            engine: Arc::new(engine),
            tracked: Arc::new(RwLock::new(HashMap::new())),
            cancel: CancellationToken::new(),
        }))
    }

    #[inline]
    pub fn template_engine(&self) -> &GoJsonTemplateEngine {
        &self.engine
    }

    /// Fetch raw document bytes supporting `data:` URLs (base64 & percent-encoded),
    /// `http://`, and pure-Rust `https://` (`tokio-rustls` + `rustls-rustcrypto` + `webpki-roots`),
    /// with `hyper` HTTP/1.1 framing (`Transfer-Encoding: chunked`) and up to 5 redirect hops
    /// (`301`/`302`/`303`/`307`/`308`), optionally chained via `import_using_tag`/`default_dialer_tag`.
    pub async fn fetch_document(&self, source: &ImportSource) -> V2Result<Vec<u8>> {
        self.fetch_document_with_tls(source, default_subscription_tls_config())
            .await
    }

    async fn fetch_document_with_tls(
        &self,
        source: &ImportSource,
        tls_cfg: Arc<rustls::ClientConfig>,
    ) -> V2Result<Vec<u8>> {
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

        let proxy_tag = if !source.import_using_tag.is_empty() {
            Some(source.import_using_tag.as_str())
        } else if !self.cfg.default_dialer_tag.is_empty() {
            Some(self.cfg.default_dialer_tag.as_str())
        } else {
            None
        };

        let mut current_url = Url::parse(url_str)
            .map_err(|e| V2Error::config(format!("invalid subscription URL `{url_str}`: {e}")))?;

        for hop in 0..=MAX_HTTP_REDIRECTS {
            let is_https = current_url.scheme().eq_ignore_ascii_case("https");
            if !is_https && !current_url.scheme().eq_ignore_ascii_case("http") {
                return Err(V2Error::Unsupported(format!(
                    "unsupported subscription URL scheme `{}` (expected data:, http:, or https:)",
                    current_url.scheme()
                )));
            }

            let host = current_url
                .host_str()
                .ok_or_else(|| V2Error::config("subscription URL missing host"))?
                .to_owned();
            let default_port = if is_https { 443 } else { 80 };
            let port = current_url.port().unwrap_or(default_port);
            let mut path_and_q = if current_url.path().is_empty() {
                "/".to_owned()
            } else {
                current_url.path().to_owned()
            };
            if let Some(q) = current_url.query() {
                path_and_q.push('?');
                path_and_q.push_str(q);
            }
            let host_header = if port == default_port {
                host.clone()
            } else {
                format!("{host}:{port}")
            };

            let (status, location, body) = if let Some(tag) = proxy_tag {
                let om = self
                    .handle
                    .get_feature::<dyn OutboundManager>()
                    .ok_or_else(|| V2Error::MissingFeature("OutboundManager".into()))?;
                let handler = om.get_handler(tag).ok_or_else(|| {
                    V2Error::NotFound(format!("subscription dialer outbound `{tag}` not found"))
                })?;
                let dest = Destination::tcp(Address::parse(&host), port);
                let mut ctx = SessionContext::with_inbound_tag("subscription");
                ctx.outbound = Some(OutboundSessionInfo::new(dest));
                let (client_side, out_side) = link_pair(PipeOptions::default());
                tokio::spawn(async move {
                    let _ = handler.dispatch(ctx, out_side).await;
                });
                let stream = LinkAsyncStream::new(client_side);
                if is_https {
                    let sni = rustls_pki_types::ServerName::try_from(host.clone())
                        .map_err(|e| V2Error::config(format!("invalid TLS SNI `{host}`: {e}")))?;
                    let tls_stream = tokio_rustls::TlsConnector::from(Arc::clone(&tls_cfg))
                        .connect(sni, stream)
                        .await
                        .map_err(|e| V2Error::protocol(format!("subscription TLS handshake failed: {e}")))?;
                    execute_hyper_http1_get(tls_stream, &host_header, &path_and_q).await?
                } else {
                    execute_hyper_http1_get(stream, &host_header, &path_and_q).await?
                }
            } else {
                let tcp = tokio::net::TcpStream::connect((host.as_str(), port)).await?;
                if is_https {
                    let sni = rustls_pki_types::ServerName::try_from(host.clone())
                        .map_err(|e| V2Error::config(format!("invalid TLS SNI `{host}`: {e}")))?;
                    let tls_stream = tokio_rustls::TlsConnector::from(Arc::clone(&tls_cfg))
                        .connect(sni, tcp)
                        .await
                        .map_err(|e| V2Error::protocol(format!("subscription TLS handshake failed: {e}")))?;
                    execute_hyper_http1_get(tls_stream, &host_header, &path_and_q).await?
                } else {
                    execute_hyper_http1_get(tcp, &host_header, &path_and_q).await?
                }
            };

            if matches!(
                status,
                StatusCode::MOVED_PERMANENTLY
                    | StatusCode::FOUND
                    | StatusCode::SEE_OTHER
                    | StatusCode::TEMPORARY_REDIRECT
                    | StatusCode::PERMANENT_REDIRECT
            ) {
                if hop >= MAX_HTTP_REDIRECTS {
                    return Err(V2Error::protocol(format!(
                        "subscription fetch exceeded maximum redirect hops ({MAX_HTTP_REDIRECTS})"
                    )));
                }
                let loc = location.ok_or_else(|| {
                    V2Error::protocol(format!("HTTP {status} redirect missing Location header"))
                })?;
                current_url = current_url.join(&loc).map_err(|e| {
                    V2Error::protocol(format!("invalid redirect Location `{loc}`: {e}"))
                })?;
                continue;
            }

            if !status.is_success() {
                return Err(V2Error::protocol(format!(
                    "HTTP subscription fetch returned non-2xx status: {status}"
                )));
            }
            return Ok(body);
        }

        Err(V2Error::protocol("subscription fetch redirect limit exceeded"))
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
    /// outbound strictly in **Restricted Mode**, sanitizing tag names via `restrict_tag_name`
    /// and computing each node's canonical **SHA3-256** digest.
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

            let mut spec: SubscriptionEntrySkeleton = serde_json::from_slice(&rendered_json)
                .map_err(|e| V2Error::config(format!("invalid rendered subscription entry JSON: {e}")))?;

            let raw_tag_name = spec
                .metadata
                .get("TagName")
                .filter(|s| !s.is_empty())
                .cloned()
                .unwrap_or_else(|| format!("node_{idx}"));

            let sanitized_tag = restrict_tag_name(&raw_tag_name);
            spec.metadata
                .insert("TagName".to_owned(), sanitized_tag.clone());

            let outbound_tag = if source.tag_prefix.is_empty() {
                format!("{}_{}", source.name, sanitized_tag)
            } else {
                format!("{}{}", source.tag_prefix, sanitized_tag)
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
                server_id: raw_tag_name,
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
                if st.source.default_expire_seconds > 0 {
                    st.next_refresh_at =
                        Some(Instant::now() + Duration::from_secs(st.source.default_expire_seconds));
                }
            }
        }

        Ok(delta)
    }

    async fn refresh_due_sources(&self) {
        let now = Instant::now();
        let due_names: Vec<String> = {
            let g = self.tracked.read().await;
            g.iter()
                .filter(|(_, st)| {
                    !st.source.url.trim().is_empty()
                        && st.next_refresh_at.is_some_and(|t| now >= t)
                })
                .map(|(k, _)| k.clone())
                .collect()
        };

        for name in due_names {
            if self.cancel.is_cancelled() {
                return;
            }
            if let Err(e) = self.update_tracked(&name).await {
                tracing::warn!("subscription periodic refresh failed for `{name}`: {e}");
            }
        }
    }
}

async fn execute_hyper_http1_get<S>(
    stream: S,
    host_header: &str,
    path_and_query: &str,
) -> V2Result<(StatusCode, Option<String>, Vec<u8>)>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(|e| V2Error::protocol(format!("subscription HTTP handshake failed: {e}")))?;

    tokio::spawn(async move {
        let _ = conn.await;
    });

    let req = HttpRequest::builder()
        .method("GET")
        .uri(path_and_query)
        .header(header::HOST, host_header)
        .header(header::USER_AGENT, "V2Ray/5.57.2")
        .header(header::CONNECTION, "close")
        .body(Empty::<bytes::Bytes>::new())
        .map_err(|e| V2Error::config(format!("failed to build HTTP subscription request: {e}")))?;

    let resp = sender
        .send_request(req)
        .await
        .map_err(|e| V2Error::protocol(format!("HTTP subscription request failed: {e}")))?;

    let status = resp.status();
    let location = resp
        .headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let body = resp
        .into_body()
        .collect()
        .await
        .map_err(|e| V2Error::protocol(format!("failed to read HTTP subscription body: {e}")))?
        .to_bytes()
        .to_vec();

    Ok((status, location, body))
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

fn parse_cidr_string(s: &str) -> V2Result<Cidr> {
    let trimmed = s.trim();
    let (addr_part, mask_opt) = match trimmed.split_once('/') {
        Some((a, m)) => (a.trim(), Some(m.trim())),
        None => (trimmed, None),
    };
    let ip: IpAddr = addr_part
        .trim_matches(|c| c == '[' || c == ']')
        .parse()
        .map_err(|_| V2Error::config(format!("invalid CIDR IP `{s}`")))?;
    match ip {
        IpAddr::V4(v4) => {
            let prefix = match mask_opt {
                Some(m) => m
                    .parse::<u32>()
                    .ok()
                    .filter(|&b| b <= 32)
                    .ok_or_else(|| V2Error::config(format!("invalid IPv4 prefix in `{s}`")))?,
                None => 32,
            };
            Ok(Cidr {
                ip: v4.octets().to_vec(),
                prefix,
                ip_addr: String::new(),
            })
        }
        IpAddr::V6(v6) => {
            let prefix = match mask_opt {
                Some(m) => m
                    .parse::<u32>()
                    .ok()
                    .filter(|&b| b <= 128)
                    .ok_or_else(|| V2Error::config(format!("invalid IPv6 prefix in `{s}`")))?,
                None => 128,
            };
            Ok(Cidr {
                ip: v6.octets().to_vec(),
                prefix,
                ip_addr: String::new(),
            })
        }
    }
}

fn decode_wg_key_bytes(raw: &JsonValue, field: &str) -> V2Result<Vec<u8>> {
    if let Some(s) = raw.as_str() {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            return Ok(Vec::new());
        }
        if let Some(b) = decode_any_base64(trimmed) {
            return Ok(b);
        }
        if let Ok(b) = hex::decode(trimmed) {
            return Ok(b);
        }
        return Err(V2Error::config(format!(
            "invalid WireGuard key encoding in `{field}`"
        )));
    }
    Err(V2Error::config(format!(
        "WireGuard `{field}` must be a base64 or hex string"
    )))
}

/// Standalone Restricted-Mode V5 outbound builder enforcing `allow_restricted_mode_load`,
/// `allow_restricted_mode_load_if_set` (`wireguard.restricted == true`), `forbidden`
/// (`tls.allow_insecure == true` rejected), full WireGuard & transport field population,
/// and zero filesystem reads!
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
        // `http` outbound has `allow_restricted_mode_load = true`
        "http" => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct HttpSimplified {
                address: String,
                port: u16,
                #[serde(default)]
                username: String,
                #[serde(default)]
                password: String,
            }
            let s: HttpSimplified = serde_json::from_value(spec.settings.clone())
                .map_err(|e| V2Error::config(format!("invalid http settings: {e}")))?;
            let user = if !s.username.is_empty() || !s.password.is_empty() {
                vec![ProtoUser {
                    level: 0,
                    email: String::new(),
                    account: Some(pack_any(&HttpProtoAccount {
                        username: s.username,
                        password: s.password,
                    })),
                }]
            } else {
                Vec::new()
            };
            pack_any(&HttpClientProtoConfig {
                server: vec![ServerEndpoint {
                    address: Some(Address::parse(&s.address).to_proto()),
                    port: u32::from(s.port),
                    user,
                }],
                ..Default::default()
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
                "aes-128-gcm" | "aes_128_gcm" | "aead_aes_128_gcm" => SsCipherType::Aes128Gcm,
                "aes-256-gcm" | "aes_256_gcm" | "aead_aes_256_gcm" => SsCipherType::Aes256Gcm,
                "chacha20-poly1305"
                | "chacha20_poly1305"
                | "chacha20-ietf-poly1305"
                | "chacha20_ietf_poly1305"
                | "aead_chacha20_poly1305" => SsCipherType::Chacha20Poly1305,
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
        // `wireguard` has `allow_restricted_mode_load_if_set = "restricted"` (`REV-P1-13`)
        "wireguard" => {
            let obj = spec.settings.as_object().ok_or_else(|| {
                V2Error::config("wireguard settings must be a JSON object")
            })?;
            let restricted_opt = obj.get("restricted").and_then(JsonValue::as_bool);
            if restricted_opt != Some(true) {
                return Err(V2Error::RestrictedMode(
                    "component has not opted in for load in restricted mode".into(),
                ));
            }

            let wg_dev_val = obj.get("wgDevice").or_else(|| obj.get("wg_device"));
            let wg_device = if let Some(dev_obj) = wg_dev_val.and_then(JsonValue::as_object) {
                let private_key = dev_obj
                    .get("privateKey")
                    .or_else(|| dev_obj.get("private_key"))
                    .map(|v| decode_wg_key_bytes(v, "privateKey"))
                    .transpose()?
                    .unwrap_or_default();
                let listen_port = dev_obj
                    .get("listenPort")
                    .or_else(|| dev_obj.get("listen_port"))
                    .and_then(JsonValue::as_u64)
                    .unwrap_or(0) as u32;
                let mtu = dev_obj
                    .get("mtu")
                    .and_then(JsonValue::as_u64)
                    .unwrap_or(1420) as u32;
                let mut peers = Vec::new();
                if let Some(peer_arr) = dev_obj.get("peers").and_then(JsonValue::as_array) {
                    for p_val in peer_arr {
                        if let Some(p_obj) = p_val.as_object() {
                            let public_key = p_obj
                                .get("publicKey")
                                .or_else(|| p_obj.get("public_key"))
                                .map(|v| decode_wg_key_bytes(v, "publicKey"))
                                .transpose()?
                                .unwrap_or_default();
                            let preshared_key = p_obj
                                .get("presharedKey")
                                .or_else(|| p_obj.get("preshared_key"))
                                .or_else(|| p_obj.get("preSharedKey"))
                                .map(|v| decode_wg_key_bytes(v, "presharedKey"))
                                .transpose()?
                                .unwrap_or_default();
                            let allowed_ips = p_obj
                                .get("allowedIps")
                                .or_else(|| p_obj.get("allowedIPs"))
                                .or_else(|| p_obj.get("allowed_ips"))
                                .and_then(JsonValue::as_array)
                                .map(|arr| {
                                    arr.iter()
                                        .filter_map(JsonValue::as_str)
                                        .map(str::to_owned)
                                        .collect()
                                })
                                .unwrap_or_default();
                            let endpoint = p_obj
                                .get("endpoint")
                                .and_then(JsonValue::as_str)
                                .unwrap_or("")
                                .to_owned();
                            let persistent_keepalive_interval = p_obj
                                .get("persistentKeepaliveInterval")
                                .or_else(|| p_obj.get("persistent_keepalive_interval"))
                                .or_else(|| p_obj.get("keepAlive"))
                                .and_then(JsonValue::as_i64)
                                .unwrap_or(0);
                            peers.push(WgPeerConfig {
                                public_key,
                                preshared_key,
                                allowed_ips,
                                endpoint,
                                persistent_keepalive_interval,
                            });
                        }
                    }
                }
                Some(WgDeviceConfig {
                    private_key,
                    listen_port,
                    peers,
                    mtu,
                })
            } else {
                None
            };

            let stack = if let Some(st_obj) = obj.get("stack").and_then(JsonValue::as_object) {
                let mtu = st_obj
                    .get("mtu")
                    .and_then(JsonValue::as_u64)
                    .unwrap_or(1420) as u32;
                let mut ips = Vec::new();
                if let Some(ip_arr) = st_obj.get("ips").and_then(JsonValue::as_array) {
                    for item in ip_arr {
                        if let Some(s) = item.as_str() {
                            ips.push(parse_cidr_string(s)?);
                        } else if let Some(c_obj) = item.as_object() {
                            if let Some(ip_addr_str) = c_obj
                                .get("ipAddr")
                                .or_else(|| c_obj.get("ip_addr"))
                                .and_then(JsonValue::as_str)
                            {
                                let prefix = c_obj
                                    .get("prefix")
                                    .and_then(JsonValue::as_u64)
                                    .unwrap_or(32) as u32;
                                let mut c = parse_cidr_string(ip_addr_str)?;
                                c.prefix = prefix;
                                ips.push(c);
                            }
                        }
                    }
                }
                Some(GvisorStackConfig {
                    mtu,
                    ips,
                    enable_promiscuous_mode: st_obj
                        .get("enablePromiscuousMode")
                        .or_else(|| st_obj.get("enable_promiscuous_mode"))
                        .and_then(JsonValue::as_bool)
                        .unwrap_or(true),
                    enable_spoofing: st_obj
                        .get("enableSpoofing")
                        .or_else(|| st_obj.get("enable_spoofing"))
                        .and_then(JsonValue::as_bool)
                        .unwrap_or(true),
                    ..Default::default()
                })
            } else {
                None
            };

            let domain_strategy = obj
                .get("domainStrategy")
                .or_else(|| obj.get("domain_strategy"))
                .and_then(JsonValue::as_str)
                .map(|s| match s.to_ascii_uppercase().as_str() {
                    "USE_IP" | "USEIP" => WgDomainStrategy::UseIp as i32,
                    "USE_IP4" | "USEIP4" | "USE_IPV4" => WgDomainStrategy::UseIp4 as i32,
                    "USE_IP6" | "USEIP6" | "USE_IPV6" => WgDomainStrategy::UseIp6 as i32,
                    _ => WgDomainStrategy::AsIs as i32,
                })
                .unwrap_or(WgDomainStrategy::AsIs as i32);

            pack_any(&WireguardOutboundProtoConfig {
                wg_device,
                stack,
                outbound_packet_encoding: 0,
                // In restricted mode, never allow binding host system network interfaces!
                listen_on_system_network: false,
                domain_strategy,
                outbound_no_receive_timeout_sec: None,
                restricted: true,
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
                "ws" | "websocket" => {
                    let path = rs
                        .transport_settings
                        .get("path")
                        .and_then(JsonValue::as_str)
                        .unwrap_or("")
                        .to_owned();
                    let max_early_data = rs
                        .transport_settings
                        .get("maxEarlyData")
                        .or_else(|| rs.transport_settings.get("max_early_data"))
                        .and_then(JsonValue::as_i64)
                        .unwrap_or(0) as i32;
                    let early_data_header_name = rs
                        .transport_settings
                        .get("earlyDataHeaderName")
                        .or_else(|| rs.transport_settings.get("early_data_header_name"))
                        .and_then(JsonValue::as_str)
                        .unwrap_or("")
                        .to_owned();
                    let header = extract_ws_headers(&rs.transport_settings);
                    (
                        "websocket",
                        pack_any(&WsProtoConfig {
                            path,
                            header,
                            max_early_data,
                            early_data_header_name,
                            ..Default::default()
                        }),
                    )
                }
                "grpc" | "gun" => {
                    let svc = rs
                        .transport_settings
                        .get("serviceName")
                        .or_else(|| rs.transport_settings.get("service_name"))
                        .and_then(JsonValue::as_str)
                        .unwrap_or("")
                        .to_owned();
                    let host = rs
                        .transport_settings
                        .get("host")
                        .and_then(JsonValue::as_str)
                        .unwrap_or("")
                        .to_owned();
                    (
                        "gun",
                        pack_any(&GunProtoConfig {
                            host,
                            service_name: svc,
                            ..Default::default()
                        }),
                    )
                }
                "httpupgrade" => {
                    let path = rs
                        .transport_settings
                        .get("path")
                        .and_then(JsonValue::as_str)
                        .unwrap_or("")
                        .to_owned();
                    let host = rs
                        .transport_settings
                        .get("host")
                        .and_then(JsonValue::as_str)
                        .unwrap_or("")
                        .to_owned();
                    let max_early_data = rs
                        .transport_settings
                        .get("maxEarlyData")
                        .or_else(|| rs.transport_settings.get("max_early_data"))
                        .and_then(JsonValue::as_i64)
                        .unwrap_or(0) as i32;
                    let early_data_header_name = rs
                        .transport_settings
                        .get("earlyDataHeaderName")
                        .or_else(|| rs.transport_settings.get("early_data_header_name"))
                        .and_then(JsonValue::as_str)
                        .unwrap_or("")
                        .to_owned();
                    let header = extract_ws_headers(&rs.transport_settings)
                        .into_iter()
                        .map(|h| HttpUpgradeProtoHeader {
                            key: h.key,
                            value: h.value,
                        })
                        .collect();
                    (
                        "httpupgrade",
                        pack_any(&HttpUpgradeProtoConfig {
                            path,
                            host,
                            max_early_data,
                            early_data_header_name,
                            header,
                            ..Default::default()
                        }),
                    )
                }
                "kcp" | "mkcp" => {
                    let mtu = rs
                        .transport_settings
                        .get("mtu")
                        .and_then(JsonValue::as_u64)
                        .map(|v| Mtu { value: v as u32 });
                    let tti = rs
                        .transport_settings
                        .get("tti")
                        .and_then(JsonValue::as_u64)
                        .map(|v| Tti { value: v as u32 });
                    let uplink_capacity = rs
                        .transport_settings
                        .get("uplinkCapacity")
                        .or_else(|| rs.transport_settings.get("uplink_capacity"))
                        .and_then(JsonValue::as_u64)
                        .map(|v| UplinkCapacity { value: v as u32 });
                    let downlink_capacity = rs
                        .transport_settings
                        .get("downlinkCapacity")
                        .or_else(|| rs.transport_settings.get("downlink_capacity"))
                        .and_then(JsonValue::as_u64)
                        .map(|v| DownlinkCapacity { value: v as u32 });
                    let congestion = rs
                        .transport_settings
                        .get("congestion")
                        .and_then(JsonValue::as_bool)
                        .unwrap_or(false);
                    let seed = rs
                        .transport_settings
                        .get("seed")
                        .and_then(JsonValue::as_str)
                        .map(|s| EncryptionSeed { seed: s.to_owned() });
                    (
                        "mkcp",
                        pack_any(&KcpProtoConfig {
                            mtu,
                            tti,
                            uplink_capacity,
                            downlink_capacity,
                            congestion,
                            seed,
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
                let tls_json = if sname == "utls" {
                    rs.security_settings
                        .get("tlsConfig")
                        .or_else(|| rs.security_settings.get("tls_config"))
                        .unwrap_or(&rs.security_settings)
                } else {
                    &rs.security_settings
                };

                if tls_json
                    .get("allow_insecure")
                    .or_else(|| tls_json.get("allowInsecure"))
                    .and_then(JsonValue::as_bool)
                    == Some(true)
                {
                    return Err(V2Error::config(
                        "a forbidden value is set v2ray.core.transport.internet.tls.Config.allow_insecure",
                    ));
                }
                if let Some(certs) = tls_json.get("certificate").and_then(JsonValue::as_array) {
                    for c in certs {
                        if c.get("certificate_file")
                            .or_else(|| c.get("certificateFile"))
                            .or_else(|| c.get("key_file"))
                            .or_else(|| c.get("keyFile"))
                            .and_then(JsonValue::as_str)
                            .is_some_and(|f| !f.is_empty())
                        {
                            return Err(V2Error::RestrictedMode(
                                "unable to read file in restricted mode".into(),
                            ));
                        }
                    }
                }
                let sni = tls_json
                    .get("serverName")
                    .or_else(|| tls_json.get("server_name"))
                    .and_then(JsonValue::as_str)
                    .unwrap_or("")
                    .to_owned();
                let next_protocol = tls_json
                    .get("nextProtocol")
                    .or_else(|| tls_json.get("next_protocol"))
                    .or_else(|| tls_json.get("alpn"))
                    .and_then(JsonValue::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(JsonValue::as_str)
                            .map(str::to_owned)
                            .collect()
                    })
                    .unwrap_or_default();
                let tls_pb = TlsProtoConfig {
                    server_name: sni,
                    next_protocol,
                    ..Default::default()
                };
                let sec_any = match sname {
                    "tls" => pack_any(&tls_pb),
                    "utls" => {
                        let imitate = rs
                            .security_settings
                            .get("imitate")
                            .and_then(JsonValue::as_str)
                            .filter(|s| !s.is_empty())
                            .unwrap_or("chrome_auto")
                            .to_owned();
                        let no_sni = rs
                            .security_settings
                            .get("noSNI")
                            .or_else(|| rs.security_settings.get("no_sni"))
                            .and_then(JsonValue::as_bool)
                            .unwrap_or(false);
                        let force_alpn = rs
                            .security_settings
                            .get("forceALPN")
                            .or_else(|| rs.security_settings.get("force_alpn"))
                            .and_then(JsonValue::as_str)
                            .map(|s| match s.to_ascii_uppercase().as_str() {
                                "NO_ALPN" => ForcedAlpn::NoAlpn as i32,
                                "UTLS_PRESET" => ForcedAlpn::UtlsPreset as i32,
                                _ => ForcedAlpn::TransportPreferenceTakePriority as i32,
                            })
                            .unwrap_or(ForcedAlpn::TransportPreferenceTakePriority as i32);
                        pack_any(&UtlsProtoConfig {
                            tls_config: Some(tls_pb),
                            imitate,
                            no_sni,
                            force_alpn,
                        })
                    }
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

fn extract_ws_headers(val: &JsonValue) -> Vec<WsProtoHeader> {
    let mut out = Vec::new();
    if let Some(arr) = val.get("header").and_then(JsonValue::as_array) {
        for item in arr {
            if let (Some(k), Some(v)) = (
                item.get("key").and_then(JsonValue::as_str),
                item.get("value").and_then(JsonValue::as_str),
            ) {
                out.push(WsProtoHeader {
                    key: k.to_owned(),
                    value: v.to_owned(),
                });
            }
        }
    } else if let Some(map) = val
        .get("headers")
        .or_else(|| val.get("header"))
        .and_then(JsonValue::as_object)
    {
        let mut keys: Vec<&String> = map.keys().collect();
        keys.sort();
        for k in keys {
            if let Some(v) = map[k].as_str() {
                out.push(WsProtoHeader {
                    key: k.clone(),
                    value: v.to_owned(),
                });
            }
        }
    }
    out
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

        // Spawn 60s periodic background refresh loop (`REV-P1-13` / `REV-CONFIRM-04 Option A`).
        let bg_mgr = SubscriptionManager {
            cfg: self.cfg.clone(),
            handle: self.handle.clone(),
            engine: Arc::clone(&self.engine),
            tracked: Arc::clone(&self.tracked),
            cancel: self.cancel.clone(),
        };
        let cancel = self.cancel.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(SUBSCRIPTION_REFRESH_TICK);
            // Skip immediate first tick since `start()` just refreshed initial imports.
            ticker.tick().await;
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    _ = ticker.tick() => {
                        bg_mgr.refresh_due_sources().await;
                    }
                }
            }
        });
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
        let next_refresh_at = if source.default_expire_seconds > 0 {
            Some(Instant::now() + Duration::from_secs(source.default_expire_seconds))
        } else {
            None
        };
        self.tracked.write().await.insert(
            name,
            TrackedState {
                source,
                added_by_api,
                document_metadata: HashMap::new(),
                nodes: HashMap::new(),
                next_refresh_at,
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
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio_util::sync::CancellationToken;
    use v2ray_core::{DeferredStorageController, Instance, RootEnv, SandboxedFileSystem};
    use v2ray_proto::v2ray::core::Config as MasterConfig;
    use zip::write::SimpleFileOptions;

    #[test]
    fn test_restrict_tag_name_matches_go_spec() {
        assert_eq!(restrict_tag_name("Alpha123"), "Alpha123");
        let sanitized = restrict_tag_name("HK Node #1 / 🚀");
        assert!(sanitized.starts_with("HKNode1_"));
        assert_eq!(sanitized.len(), "HKNode1_".len() + 8);
        let long_tag = restrict_tag_name("ABCDEFGHIJKLMNOPQRSTUVWXYZ1234");
        assert!(long_tag.starts_with("ABCDEFGHIJKLMNO_"));
        assert_eq!(long_tag.len(), 15 + 1 + 8);
    }

    #[test]
    fn test_go_json_template_engine_vmess_ss_ss2022_and_zip_overlay() {
        let mut engine = GoJsonTemplateEngine::with_builtins().unwrap();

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
    async fn test_subscription_http_redirect_chunked_and_wireguard_restricted_fields() {
        // Spin up local HTTP server serving 302 redirect -> chunked response!
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            for _ in 0..2 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut req_buf = [0u8; 1024];
                let n = sock.read(&mut req_buf).await.unwrap_or(0);
                let req_str = String::from_utf8_lossy(&req_buf[..n]);
                if req_str.starts_with("GET /redirect ") {
                    let resp = "HTTP/1.1 302 Found\r\nLocation: /final\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = sock.write_all(resp.as_bytes()).await;
                } else {
                    let priv_b64 = B64_STD.encode([0x11u8; 32]);
                    let pub_b64 = B64_STD.encode([0x22u8; 32]);
                    let body = format!(
                        r#"[{{"protocol":"wireguard","settings":{{"restricted":true,"domainStrategy":"USE_IP4","wgDevice":{{"mtu":1412,"privateKey":"{priv_b64}","peers":[{{"publicKey":"{pub_b64}","endpoint":"1.2.3.4:51820","allowedIPs":["0.0.0.0/0"]}}]}}}},"metadata":{{"TagName":"WG Node!"}}}}]"#
                    );
                    let body = body.as_bytes();
                    let mid = body.len() / 2;
                    let chunk1 = format!("{:x}\r\n", mid);
                    let chunk2 = format!("{:x}\r\n", body.len() - mid);
                    let mut resp = Vec::new();
                    resp.extend_from_slice(
                        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
                    );
                    resp.extend_from_slice(chunk1.as_bytes());
                    resp.extend_from_slice(&body[..mid]);
                    resp.extend_from_slice(b"\r\n");
                    resp.extend_from_slice(chunk2.as_bytes());
                    resp.extend_from_slice(&body[mid..]);
                    resp.extend_from_slice(b"\r\n0\r\n\r\n");
                    let _ = sock.write_all(&resp).await;
                }
            }
        });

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

        let src = ImportSource {
            name: "wgsub".into(),
            url: format!("http://{addr}/redirect"),
            tag_prefix: "wg_".into(),
            default_expire_seconds: 60,
            ..Default::default()
        };
        mgr.add_tracked(src, true).await.unwrap();
        let delta = mgr.update_tracked("wgsub").await.unwrap();
        assert_eq!(delta.added.len(), 1);

        let status = mgr.get_tracked_status("wgsub").await.unwrap();
        let srv = status.servers.values().next().unwrap();
        // Sanitized tag name via `restrict_tag_name("WG Node!")`
        assert!(srv.tag.starts_with("wg_WGNode_"));

        // Verify WireGuard fields populated in Restricted Mode
        let g = mgr.tracked.read().await;
        let node = g["wgsub"].nodes.values().next().unwrap();
        let wg_cfg: WireguardOutboundProtoConfig =
            unpack_any(node.outbound_cfg.proxy_settings.as_ref().unwrap()).unwrap();
        assert!(wg_cfg.restricted);
        assert_eq!(wg_cfg.domain_strategy, WgDomainStrategy::UseIp4 as i32);
        let dev = wg_cfg.wg_device.unwrap();
        assert_eq!(dev.mtu, 1412);
        assert_eq!(dev.private_key.len(), 32);
        assert_eq!(dev.peers.len(), 1);
        assert_eq!(dev.peers[0].endpoint, "1.2.3.4:51820");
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
