use crate::env::{AppEnv, FileSystemCapability, ProxyEnv};
use crate::kernel::InstanceHandle;
use crate::proxy::{InboundProxy, OutboundProxy};
use crate::transport::{SecurityEngine, TransportPlugin};
use prost_reflect::DescriptorPool;
use prost_types::Any;
use std::collections::HashMap;
use std::sync::Arc;
use v2ray_common::{V2Error, V2Result};
use v2ray_proto::strip_type_url;
use v2ray_proto::v2ray::core::Config as MasterConfig;

/// Registers one or more Feature slots onto `InstanceHandle` from an `app` Protobuf config `Any`.
pub type AppFeatureBuilder =
    Arc<dyn Fn(&Any, AppEnv, InstanceHandle) -> V2Result<()> + Send + Sync + 'static>;

/// Constructs an `InboundProxy` from its `proxy_settings` Protobuf `Any`.
pub type InboundProxyBuilder = Arc<
    dyn Fn(&Any, ProxyEnv, InstanceHandle) -> V2Result<Arc<dyn InboundProxy>>
        + Send
        + Sync
        + 'static,
>;

/// Constructs an `OutboundProxy` from its `proxy_settings` Protobuf `Any`.
pub type OutboundProxyBuilder = Arc<
    dyn Fn(&Any, ProxyEnv, InstanceHandle) -> V2Result<Arc<dyn OutboundProxy>>
        + Send
        + Sync
        + 'static,
>;

/// Converts V5 simplified proxy configs (e.g. `v2ray.core.proxy.socks.simplified.ClientConfig`) into canonical proxy `Any`.
pub type SimplifiedConfigConverter = Arc<dyn Fn(&Any) -> V2Result<Any> + Send + Sync + 'static>;

/// Compiles raw config bytes (JSON v4, JSON v5, YAML, TOML, Protobuf) into canonical `v2ray.core.Config`.
pub struct ConfigFormatLoader {
    pub name: &'static str,
    pub extensions: &'static [&'static str],
    pub load: Arc<
        dyn Fn(&[u8], Option<&Arc<dyn FileSystemCapability>>, bool, &ComponentRegistry) -> V2Result<MasterConfig>
            + Send
            + Sync
            + 'static,
    >,
}

/// Deterministic, dead-strip-proof component registry populated by `v2ray-distro`.
pub struct ComponentRegistry {
    pub descriptor_pool: DescriptorPool,
    app_builders: HashMap<String, AppFeatureBuilder>,
    inbound_builders: HashMap<String, InboundProxyBuilder>,
    outbound_builders: HashMap<String, OutboundProxyBuilder>,
    simplified_converters: HashMap<String, SimplifiedConfigConverter>,
    transports: HashMap<String, Arc<dyn TransportPlugin>>,
    securities: HashMap<String, Arc<dyn SecurityEngine>>,
    format_loaders: Vec<ConfigFormatLoader>,
}

impl Default for ComponentRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl ComponentRegistry {
    pub fn new() -> Self {
        Self::with_pool(v2ray_proto::global_descriptor_pool().clone())
    }

    pub fn with_pool(descriptor_pool: DescriptorPool) -> Self {
        Self {
            descriptor_pool,
            app_builders: HashMap::new(),
            inbound_builders: HashMap::new(),
            outbound_builders: HashMap::new(),
            simplified_converters: HashMap::new(),
            transports: HashMap::new(),
            securities: HashMap::new(),
            format_loaders: Vec::new(),
        }
    }

    pub fn register_app(
        &mut self,
        full_proto_name: impl Into<String>,
        builder: impl Fn(&Any, AppEnv, InstanceHandle) -> V2Result<()> + Send + Sync + 'static,
    ) {
        let key = strip_type_url(&full_proto_name.into()).to_owned();
        self.app_builders.insert(key, Arc::new(builder));
    }

    pub fn register_inbound_proxy(
        &mut self,
        full_proto_name: impl Into<String>,
        builder: impl Fn(&Any, ProxyEnv, InstanceHandle) -> V2Result<Arc<dyn InboundProxy>>
            + Send
            + Sync
            + 'static,
    ) {
        let key = strip_type_url(&full_proto_name.into()).to_owned();
        self.inbound_builders.insert(key, Arc::new(builder));
    }

    pub fn register_outbound_proxy(
        &mut self,
        full_proto_name: impl Into<String>,
        builder: impl Fn(&Any, ProxyEnv, InstanceHandle) -> V2Result<Arc<dyn OutboundProxy>>
            + Send
            + Sync
            + 'static,
    ) {
        let key = strip_type_url(&full_proto_name.into()).to_owned();
        self.outbound_builders.insert(key, Arc::new(builder));
    }

    pub fn register_simplified_converter(
        &mut self,
        simplified_proto_name: impl Into<String>,
        converter: impl Fn(&Any) -> V2Result<Any> + Send + Sync + 'static,
    ) {
        let key = strip_type_url(&simplified_proto_name.into()).to_owned();
        self.simplified_converters.insert(key, Arc::new(converter));
    }

    /// Registers a transport plugin under its protocol name (e.g. `"tcp"`, `"ws"`) and optional config proto full name.
    pub fn register_transport(
        &mut self,
        plugin: Arc<dyn TransportPlugin>,
        aliases: &[&str],
    ) {
        self.transports
            .insert(plugin.protocol_name().to_owned(), Arc::clone(&plugin));
        for &alias in aliases {
            self.transports
                .insert(strip_type_url(alias).to_owned(), Arc::clone(&plugin));
        }
    }

    /// Registers a security engine (`"tls"`, `"utls"`, `"tlsmirror"`) and its config proto full name.
    pub fn register_security(
        &mut self,
        engine: Arc<dyn SecurityEngine>,
        aliases: &[&str],
    ) {
        self.securities
            .insert(engine.protocol_name().to_owned(), Arc::clone(&engine));
        for &alias in aliases {
            self.securities
                .insert(strip_type_url(alias).to_owned(), Arc::clone(&engine));
        }
    }

    pub fn register_format_loader(&mut self, loader: ConfigFormatLoader) {
        self.format_loaders.push(loader);
    }

    pub fn normalize_any(&self, any: &Any) -> V2Result<Any> {
        let key = strip_type_url(&any.type_url);
        if let Some(conv) = self.simplified_converters.get(key) {
            conv(any)
        } else {
            Ok(any.clone())
        }
    }

    pub fn build_app(&self, any: &Any, env: AppEnv, handle: InstanceHandle) -> V2Result<()> {
        let normalized = self.normalize_any(any)?;
        let key = strip_type_url(&normalized.type_url);
        let builder = self.app_builders.get(key).ok_or_else(|| {
            V2Error::NotFound(format!("unregistered app config type `{key}`"))
        })?;
        builder(&normalized, env, handle)
    }

    pub fn build_inbound_proxy(
        &self,
        any: &Any,
        env: ProxyEnv,
        handle: InstanceHandle,
    ) -> V2Result<Arc<dyn InboundProxy>> {
        let normalized = self.normalize_any(any)?;
        let key = strip_type_url(&normalized.type_url);
        let builder = self.inbound_builders.get(key).ok_or_else(|| {
            V2Error::NotFound(format!("unregistered inbound proxy config type `{key}`"))
        })?;
        builder(&normalized, env, handle)
    }

    pub fn build_outbound_proxy(
        &self,
        any: &Any,
        env: ProxyEnv,
        handle: InstanceHandle,
    ) -> V2Result<Arc<dyn OutboundProxy>> {
        let normalized = self.normalize_any(any)?;
        let key = strip_type_url(&normalized.type_url);
        let builder = self.outbound_builders.get(key).ok_or_else(|| {
            V2Error::NotFound(format!("unregistered outbound proxy config type `{key}`"))
        })?;
        builder(&normalized, env, handle)
    }

    pub fn get_transport(&self, name_or_proto: &str) -> Option<Arc<dyn TransportPlugin>> {
        let key = strip_type_url(name_or_proto);
        self.transports.get(key).cloned()
    }

    pub fn get_security(&self, name_or_proto: &str) -> Option<Arc<dyn SecurityEngine>> {
        let key = strip_type_url(name_or_proto);
        self.securities.get(key).cloned()
    }

    pub fn load_config(
        &self,
        format: &str,
        bytes: &[u8],
        fs: Option<&Arc<dyn FileSystemCapability>>,
        restricted: bool,
    ) -> V2Result<MasterConfig> {
        let fmt_lower = format.to_ascii_lowercase();
        if fmt_lower == "auto" {
            let trimmed = bytes
                .iter()
                .position(|b| !b.is_ascii_whitespace())
                .map(|i| &bytes[i..])
                .unwrap_or(&[]);
            let looks_like_json = trimmed.starts_with(b"{")
                || trimmed.starts_with(b"//")
                || trimmed.starts_with(b"/*");
            let mut primary_err = None;
            let mut last_err = None;
            for loader in &self.format_loaders {
                if looks_like_json && loader.name.eq_ignore_ascii_case("protobuf") {
                    continue;
                }
                match (loader.load)(bytes, fs, restricted, self) {
                    Ok(cfg) => return Ok(cfg),
                    Err(e) => {
                        if looks_like_json
                            && primary_err.is_none()
                            && (loader.name.eq_ignore_ascii_case("json")
                                || loader.name.eq_ignore_ascii_case("jsonv5"))
                        {
                            primary_err = Some(e);
                        } else {
                            last_err = Some(e);
                        }
                    }
                }
            }
            return Err(primary_err
                .or(last_err)
                .unwrap_or_else(|| V2Error::config("no config format loaders registered")));
        }

        for loader in &self.format_loaders {
            if loader.name.eq_ignore_ascii_case(&fmt_lower)
                || loader.extensions.iter().any(|ext| ext.eq_ignore_ascii_case(&fmt_lower))
            {
                return (loader.load)(bytes, fs, restricted, self);
            }
        }
        Err(V2Error::NotFound(format!("unknown config format `{format}`")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn simplified_converter_normalizes_before_building() {
        let mut reg = ComponentRegistry::new();
        reg.register_simplified_converter("test.proxy.SimplifiedConfig", |any| {
            Ok(Any {
                type_url: "type.googleapis.com/test.proxy.CanonicalConfig".into(),
                value: any.value.clone(),
            })
        });

        let simplified = Any {
            type_url: "type.googleapis.com/test.proxy.SimplifiedConfig".into(),
            value: vec![1, 2, 3],
        };
        let norm = reg.normalize_any(&simplified).unwrap();
        assert_eq!(
            norm.type_url,
            "type.googleapis.com/test.proxy.CanonicalConfig"
        );
        assert_eq!(norm.value, vec![1, 2, 3]);
    }

    #[test]
    fn format_loader_auto_and_extension_matching() {
        let mut reg = ComponentRegistry::new();
        reg.register_format_loader(ConfigFormatLoader {
            name: "jsonv4",
            extensions: &["json"],
            load: Arc::new(|bytes, _fs, _restricted, _reg| {
                if bytes.starts_with(b"{") {
                    Ok(MasterConfig::default())
                } else {
                    Err(V2Error::config("not json"))
                }
            }),
        });

        assert!(reg.load_config("json", b"{}", None, false).is_ok());
        assert!(reg.load_config("auto", b"{}", None, false).is_ok());
        assert!(reg.load_config("auto", b"bad", None, false).is_err());
        assert!(reg.load_config("yaml", b"{}", None, false).is_err());
    }
}

