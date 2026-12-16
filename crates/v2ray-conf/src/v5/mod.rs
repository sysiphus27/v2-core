pub mod protoext_catalog;

use crate::geodata::{default_geo_loader_from_env, GeoDataLoader};
use crate::jsonc::strip_jsonc;
use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine as _;
use bytes::Bytes;
use prost::Message;
use prost_reflect::{
    DescriptorPool, DeserializeOptions, DynamicMessage, ExtensionDescriptor, FieldDescriptor, Kind,
    MessageDescriptor, ReflectMessage, Value as ReflectValue,
};
use prost_types::Any as ProtoAny;
use serde::Deserialize;
use serde_json::Value as JsonValue;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::Path;
use std::sync::OnceLock;
use v2ray_common::{Address, V2Error, V2Result};
use v2ray_core::FileSystemCapability;
use v2ray_proto::v2ray::core::{
    app::{
        dispatcher::Config as DispatcherConfig,
        log::{Config as LogProtoConfig, LogSpecification, LogType},
        proxyman::{
            sender_config::DomainStrategy as SenderDomainStrategy, InboundConfig as ProxymanInboundConfig,
            MultiplexingConfig, OutboundConfig as ProxymanOutboundConfig, ReceiverConfig,
            SenderConfig, SniffingConfig as ProtoSniffingConfig,
        },
    },
    common::{
        log::Severity as LogSeverity,
        net::{IpOrDomain, PortRange as ProtoPortRange},
        protoext::{FieldOpt, MessageOpt},
    },
    proxy::dokodemo::{Config as DokodemoProtoConfig, SimplifiedConfig as DokodemoSimplifiedConfig},
    transport::internet::{
        socket_config::{TProxyMode, TcpFastOpenState},
        MptcpState, ProxyConfig as ProtoProxyConfig, SocketConfig as ProtoSocketConfig,
        StreamConfig as ProtoStreamConfig, TransportConfig as ProtoTransportConfig,
    },
    Config as MasterConfig, InboundHandlerConfig, OutboundHandlerConfig,
};
use v2ray_proto::{global_descriptor_pool, pack_any, strip_type_url, unpack_any, V2RAY_TYPE_URL_PREFIX};

/// Compilation context threaded through V5 config loading, security gating, and field filters.
pub struct V5CompileContext<'a> {
    /// When `true` (e.g., remote subscription parsing), enforces `allow_restricted_mode_load`
    /// and physically blocks all filesystem reads regardless of whether `fs` is `Some`.
    pub restricted: bool,
    pub fs: Option<&'a dyn FileSystemCapability>,
    pub geo_loader: &'a dyn GeoDataLoader,
}

impl<'a> V5CompileContext<'a> {
    pub fn new(
        restricted: bool,
        fs: Option<&'a dyn FileSystemCapability>,
        geo_loader: &'a dyn GeoDataLoader,
    ) -> Self {
        Self {
            restricted,
            // Defense-in-depth: never expose filesystem capability in Restricted Mode.
            fs: if restricted { None } else { fs },
            geo_loader,
        }
    }
}

/// Protobuf reflection registry indexing `50000` custom options (`message_opt` & `field_opt`).
pub struct V5ImplementationRegistry {
    pool: DescriptorPool,
    msg_opt_ext: ExtensionDescriptor,
    field_opt_ext: ExtensionDescriptor,
    /// `(type_category, short_name) -> full_proto_message_name`
    aliases: HashMap<(String, String), String>,
    /// `(type_category, short_name) -> transport_original_name` (when non-empty)
    transport_original_names: HashMap<String, String>,
}

impl V5ImplementationRegistry {
    pub fn global() -> V2Result<&'static Self> {
        static REG: OnceLock<Result<V5ImplementationRegistry, String>> = OnceLock::new();
        let res = REG.get_or_init(|| {
            Self::from_pool(global_descriptor_pool().clone()).map_err(|e| e.to_string())
        });
        match res {
            Ok(r) => Ok(r),
            Err(msg) => Err(V2Error::config(msg.clone())),
        }
    }

    pub fn from_pool(pool: DescriptorPool) -> V2Result<Self> {
        let msg_opt_ext = pool
            .get_extension_by_name("v2ray.core.common.protoext.message_opt")
            .ok_or_else(|| {
                V2Error::config(
                    "missing `v2ray.core.common.protoext.message_opt` (50000) in DescriptorPool",
                )
            })?;
        let field_opt_ext = pool
            .get_extension_by_name("v2ray.core.common.protoext.field_opt")
            .ok_or_else(|| {
                V2Error::config(
                    "missing `v2ray.core.common.protoext.field_opt` (50000) in DescriptorPool",
                )
            })?;

        let mut aliases = HashMap::new();
        let mut transport_original_names = HashMap::new();

        for desc in pool.all_messages() {
            if let Some(opt) = Self::extract_message_opt(&desc, &msg_opt_ext)? {
                let full_name = desc.full_name().to_owned();
                if !opt.transport_original_name.is_empty() {
                    transport_original_names
                        .insert(full_name.clone(), opt.transport_original_name.clone());
                    for short in &opt.short_name {
                        transport_original_names
                            .insert(short.clone(), opt.transport_original_name.clone());
                    }
                }
                for kind in &opt.r#type {
                    for short in &opt.short_name {
                        aliases.insert((kind.clone(), short.clone()), full_name.clone());
                    }
                }
            }
        }

        Ok(Self {
            pool,
            msg_opt_ext,
            field_opt_ext,
            aliases,
            transport_original_names,
        })
    }

    #[inline]
    pub fn pool(&self) -> &DescriptorPool {
        &self.pool
    }

    fn extract_message_opt(
        desc: &MessageDescriptor,
        ext: &ExtensionDescriptor,
    ) -> V2Result<Option<MessageOpt>> {
        let opts = desc.options();
        if !opts.has_extension(ext) {
            return Ok(protoext_catalog::lookup_builtin_message_opt(desc.full_name()));
        }
        let val = opts.get_extension(ext);
        let dyn_msg = val
            .as_message()
            .ok_or_else(|| V2Error::config("message_opt extension is not a message"))?;
        let typed = dyn_msg
            .transcode_to::<MessageOpt>()
            .map_err(|e| V2Error::config(format!("failed to decode MessageOpt: {e}")))?;
        Ok(Some(typed))
    }

    fn extract_field_opt(
        fd: &FieldDescriptor,
        ext: &ExtensionDescriptor,
    ) -> V2Result<Option<FieldOpt>> {
        let opts = fd.options();
        if !opts.has_extension(ext) {
            return Ok(protoext_catalog::lookup_builtin_field_opt(fd.full_name()));
        }
        let val = opts.get_extension(ext);
        let dyn_msg = val
            .as_message()
            .ok_or_else(|| V2Error::config("field_opt extension is not a message"))?;
        let typed = dyn_msg
            .transcode_to::<FieldOpt>()
            .map_err(|e| V2Error::config(format!("failed to decode FieldOpt: {e}")))?;
        Ok(Some(typed))
    }

    pub fn get_message_opt(&self, desc: &MessageDescriptor) -> V2Result<Option<MessageOpt>> {
        Self::extract_message_opt(desc, &self.msg_opt_ext)
    }

    pub fn get_field_opt(&self, fd: &FieldDescriptor) -> V2Result<Option<FieldOpt>> {
        Self::extract_field_opt(fd, &self.field_opt_ext)
    }

    pub fn transport_original_name(&self, short_or_full: &str) -> Option<&str> {
        let cleaned = strip_type_url(short_or_full.strip_prefix('#').unwrap_or(short_or_full));
        self.transport_original_names
            .get(cleaned)
            .map(String::as_str)
    }

    /// Resolve `(category, alias)` or `#FullMessageName` escape syntax into a bare Protobuf full name.
    pub fn resolve_full_name<'s>(&'s self, category: &str, alias: &'s str) -> V2Result<&'s str> {
        if let Some(exact) = alias.strip_prefix('#') {
            if exact.is_empty() {
                return Err(V2Error::config("empty `#` proto message escape name"));
            }
            return Ok(exact);
        }
        self.aliases
            .get(&(category.to_owned(), alias.to_owned()))
            .map(String::as_str)
            .ok_or_else(|| {
                V2Error::NotFound(format!(
                    "unable to find V5 `{category}` implementation for alias `{alias}`"
                ))
            })
    }

    /// Mirrors `registry.LoadImplementationByAlias` (`common/registry/registry.go:47-87`):
    /// resolves `(category, alias)` or `#FullMessageName`, strictly deserializes JSON
    /// (`deny_unknown_fields(true)`), enforces Restricted Mode if active, runs `filter_proto_config`,
    /// and packs into `types.v2fly.org/<full_name>` `google.protobuf.Any`.
    pub fn load_by_alias(
        &self,
        ctx: &V5CompileContext<'_>,
        category: &str,
        alias: &str,
        raw_json: &[u8],
    ) -> V2Result<ProtoAny> {
        let full_name = self.resolve_full_name(category, alias)?.to_owned();
        if alias.eq_ignore_ascii_case("gdocsviewer") || full_name.contains(".gdocsviewer.") {
            return Err(V2Error::Unsupported(format!(
                "gdocsviewer transport/roundtripper (`{full_name}`) is not supported"
            )));
        }
        let desc = self.pool.get_message_by_name(&full_name).ok_or_else(|| {
            V2Error::NotFound(format!(
                "unknown protobuf message `{full_name}` in DescriptorPool"
            ))
        })?;

        let stripped = strip_jsonc(raw_json)?;
        let body = if stripped.iter().all(u8::is_ascii_whitespace) {
            b"{}".as_slice()
        } else {
            stripped.as_slice()
        };

        let normalized_bytes = if let Ok(mut json_val) = serde_json::from_slice::<JsonValue>(body) {
            normalize_v5_json_for_descriptor(&self.pool, &desc, &mut json_val);
            serde_json::to_vec(&json_val).unwrap_or_else(|_| body.to_vec())
        } else {
            body.to_vec()
        };

        let mut de = serde_json::Deserializer::from_slice(&normalized_bytes);
        let opts = DeserializeOptions::new().deny_unknown_fields(true);
        let mut msg = DynamicMessage::deserialize_with_options(desc, &mut de, &opts).map_err(|e| {
            V2Error::config(format!(
                "failed to parse V5 JSON for `{full_name}` (category `{category}`, alias `{alias}`): {e}"
            ))
        })?;

        if ctx.restricted {
            self.enforce_restriction(&msg)?;
        }
        self.filter_proto_config(ctx, &mut msg)?;

        Ok(ProtoAny {
            type_url: format!("{V2RAY_TYPE_URL_PREFIX}{full_name}"),
            value: msg.encode_to_vec(),
        })
    }

    /// Enforce Restricted Mode opt-in on `msg` and any nested `google.protobuf.Any` payloads
    /// (`common/registry/restrict.go:26-59`).
    pub fn enforce_restriction(&self, msg: &DynamicMessage) -> V2Result<()> {
        let desc = msg.descriptor();
        let opt = self.get_message_opt(&desc)?.ok_or_else(|| {
            V2Error::RestrictedMode(
                "component has not opted in for load in restricted mode".to_owned(),
            )
        })?;
        enforce_restriction_with_options(
            msg,
            opt.allow_restricted_mode_load,
            &opt.allow_restricted_mode_load_if_set,
        )?;

        // Also inspect any nested `google.protobuf.Any` sub-messages to prevent smuggling
        // non-whitelisted components inside Any containers.
        self.enforce_restriction_nested(msg)
    }

    fn enforce_restriction_nested(&self, msg: &DynamicMessage) -> V2Result<()> {
        for (fd, val) in msg.fields() {
            if !matches!(fd.kind(), Kind::Message(_)) {
                continue;
            }
            match val {
                ReflectValue::Message(sub) => self.check_sub_message_restriction(sub)?,
                ReflectValue::List(list) => {
                    for item in list {
                        if let ReflectValue::Message(sub) = item {
                            self.check_sub_message_restriction(sub)?;
                        }
                    }
                }
                ReflectValue::Map(map) => {
                    for v in map.values() {
                        if let ReflectValue::Message(sub) = v {
                            self.check_sub_message_restriction(sub)?;
                        }
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn check_sub_message_restriction(&self, sub: &DynamicMessage) -> V2Result<()> {
        if sub.descriptor().full_name() == "google.protobuf.Any" {
            let any_pb = sub
                .transcode_to::<ProtoAny>()
                .map_err(|e| V2Error::config(format!("invalid google.protobuf.Any: {e}")))?;
            let inner_name = strip_type_url(&any_pb.type_url);
            if !inner_name.is_empty() {
                let inner_desc = self.pool.get_message_by_name(inner_name).ok_or_else(|| {
                    V2Error::RestrictedMode(format!(
                        "unknown nested Any type `{inner_name}` in restricted mode"
                    ))
                })?;
                let inner_msg = DynamicMessage::decode(inner_desc, any_pb.value.as_slice())?;
                self.enforce_restriction(&inner_msg)?;
            }
            return Ok(());
        }
        self.enforce_restriction_nested(sub)
    }

    /// Recursively execute `field_opt` rules (`common/protofilter/filter.go`):
    /// 1. `forbidden = true` -> reject if bool field is `true`.
    /// 2. `convert_time_read_file_into` -> read file into target `bytes` field (physically blocked
    ///    if `ctx.restricted || ctx.fs.is_none()`!).
    /// 3. `convert_time_resource_loading` -> read file & store SHA-256 resource hash into target
    ///    `bytes` field (physically blocked if `ctx.restricted || ctx.fs.is_none()`!).
    /// 4. `convert_time_parse_ip` -> parse IPv4 / IPv4-mapped-IPv6 (4B) or IPv6 (16B) string into
    ///    target `bytes` field.
    pub fn filter_proto_config(
        &self,
        ctx: &V5CompileContext<'_>,
        msg: &mut DynamicMessage,
    ) -> V2Result<()> {
        if msg.descriptor().full_name() == "google.protobuf.Any" {
            let any_pb = msg
                .transcode_to::<ProtoAny>()
                .map_err(|e| V2Error::config(format!("invalid google.protobuf.Any: {e}")))?;
            let inner_name = strip_type_url(&any_pb.type_url);
            if !inner_name.is_empty() {
                if let Some(inner_desc) = self.pool.get_message_by_name(inner_name) {
                    let mut inner_msg =
                        DynamicMessage::decode(inner_desc, any_pb.value.as_slice())?;
                    if ctx.restricted {
                        self.enforce_restriction(&inner_msg)?;
                    }
                    self.filter_proto_config(ctx, &mut inner_msg)?;
                    let updated_any = ProtoAny {
                        type_url: format!("{V2RAY_TYPE_URL_PREFIX}{inner_name}"),
                        value: inner_msg.encode_to_vec(),
                    };
                    *msg = DynamicMessage::decode(msg.descriptor(), updated_any.encode_to_vec().as_slice())?;
                }
            }
            return Ok(());
        }

        let desc = msg.descriptor();
        let mut file_reads: Vec<(String, String)> = Vec::new();
        let mut resource_loads: Vec<(String, String)> = Vec::new();
        let mut ip_writes: Vec<(String, Bytes)> = Vec::new();

        for (fd, val) in msg.fields() {
            if let Some(fopt) = self.get_field_opt(&fd)? {
                if fopt.forbidden && val.as_bool() == Some(true) {
                    return Err(V2Error::config(format!(
                        "a forbidden value is set {}",
                        fd.full_name()
                    )));
                }

                if !fopt.convert_time_read_file_into.is_empty() {
                    if let Some(filename) = val.as_str() {
                        file_reads.push((
                            filename.to_owned(),
                            fopt.convert_time_read_file_into.clone(),
                        ));
                    }
                }

                if !fopt.convert_time_resource_loading.is_empty() {
                    if let Some(filename) = val.as_str() {
                        resource_loads.push((
                            filename.to_owned(),
                            fopt.convert_time_resource_loading.clone(),
                        ));
                    }
                }

                if !fopt.convert_time_parse_ip.is_empty() {
                    if let Some(ip_str) = val.as_str() {
                        let parsed =
                            if desc.full_name() == "v2ray.core.app.router.routercommon.CIDR" {
                                let cidr_prefix = desc
                                    .get_field_by_name("prefix")
                                    .and_then(|pfd| msg.get_field(&pfd).as_u32())
                                    .unwrap_or(0);
                                parse_cidr_ip_bytes(ip_str, cidr_prefix)
                            } else {
                                parse_ip_bytes_go_compat(ip_str)
                            };
                        ip_writes.push((fopt.convert_time_parse_ip.clone(), parsed));
                    }
                }
            }
        }

        // Recurse into nested messages, lists of messages, and maps of messages.
        let message_fields: Vec<FieldDescriptor> = msg
            .fields()
            .filter_map(|(fd, _)| matches!(fd.kind(), Kind::Message(_)).then_some(fd))
            .collect();

        for fd in message_fields {
            match msg.get_field_mut(&fd) {
                ReflectValue::Message(sub) => {
                    self.filter_proto_config(ctx, sub)?;
                }
                ReflectValue::List(list) => {
                    for item in list.iter_mut() {
                        if let ReflectValue::Message(sub) = item {
                            self.filter_proto_config(ctx, sub)?;
                        }
                    }
                }
                ReflectValue::Map(map) => {
                    for v in map.values_mut() {
                        if let ReflectValue::Message(sub) = v {
                            self.filter_proto_config(ctx, sub)?;
                        }
                    }
                }
                _ => {}
            }
        }

        // Execute queued file reads (physically blocked when `ctx.restricted || ctx.fs.is_none()`).
        for (filename, target_name) in file_reads {
            if ctx.restricted {
                return Err(V2Error::RestrictedMode(
                    "unable to read file in restricted mode".to_owned(),
                ));
            }
            let fs = ctx.fs.ok_or_else(|| {
                V2Error::config("unable to read file as filesystem capability is not given")
            })?;
            if filename.is_empty() {
                continue;
            }
            let target_fd = find_target_field(&desc, &target_name)?;
            if msg
                .get_field(&target_fd)
                .as_bytes()
                .is_some_and(|b| !b.is_empty())
            {
                continue;
            }
            let content = fs.read_file(Path::new(&filename))?;
            msg.set_field(&target_fd, ReflectValue::Bytes(Bytes::from(content)));
        }

        // Execute queued resource-hash loads (physically blocked when `ctx.restricted || ctx.fs.is_none()`).
        for (filename, target_name) in resource_loads {
            if ctx.restricted {
                return Err(V2Error::RestrictedMode(
                    "unable to load external resource file in restricted mode".to_owned(),
                ));
            }
            let fs = ctx.fs.ok_or_else(|| {
                V2Error::config(
                    "unable to load resource file as filesystem capability is not given",
                )
            })?;
            if filename.is_empty() {
                continue;
            }
            let target_fd = find_target_field(&desc, &target_name)?;
            if msg
                .get_field(&target_fd)
                .as_bytes()
                .is_some_and(|b| !b.is_empty())
            {
                continue;
            }
            let content = fs
                .read_file(Path::new(&filename))
                .or_else(|_| fs.read_asset(&filename))?;
            let digest = Sha256::digest(&content);
            msg.set_field(
                &target_fd,
                ReflectValue::Bytes(Bytes::copy_from_slice(&digest)),
            );
        }

        // Execute queued IP string -> binary field writes.
        for (target_name, ip_bytes) in ip_writes {
            let target_fd = find_target_field(&desc, &target_name)?;
            msg.set_field(&target_fd, ReflectValue::Bytes(ip_bytes));
        }

        Ok(())
    }
}

fn find_target_field(desc: &MessageDescriptor, target_name: &str) -> V2Result<FieldDescriptor> {
    desc.get_field_by_name(target_name)
        .or_else(|| desc.get_field_by_json_name(target_name))
        .ok_or_else(|| {
            V2Error::config(format!(
                "field_opt target `{target_name}` does not exist on `{}`",
                desc.full_name()
            ))
        })
}

fn parse_ip_bytes_go_compat(ip_text: &str) -> Bytes {
    let trimmed = ip_text.trim();
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    match unbracketed.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => Bytes::copy_from_slice(&v4.octets()),
        Ok(IpAddr::V6(v6)) => match v6.to_ipv4_mapped() {
            Some(v4) => Bytes::copy_from_slice(&v4.octets()),
            None => Bytes::copy_from_slice(&v6.octets()),
        },
        Err(_) => Bytes::new(),
    }
}

/// Parse `CIDR.ip_addr` into 4-byte IPv4 or 16-byte IPv6 octets while preserving 16-byte form
/// for IPv4-mapped IPv6 CIDRs whose `prefix` is in IPv6 bit coordinates (e.g. `::ffff:0:0/96`,
/// `::ffff:0.0.0.0/96`, `::ffff:192.168.1.0/120`).
fn parse_cidr_ip_bytes(ip_text: &str, prefix: u32) -> Bytes {
    let trimmed = ip_text.trim();
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    match unbracketed.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => Bytes::copy_from_slice(&v4.octets()),
        Ok(IpAddr::V6(v6)) => match v6.to_ipv4_mapped() {
            Some(v4) if (1..=32).contains(&prefix) => Bytes::copy_from_slice(&v4.octets()),
            _ => Bytes::copy_from_slice(&v6.octets()),
        },
        Err(_) => Bytes::new(),
    }
}

/// Mirrors Go `common/net/address.go:IPOrDomain.UnmarshalJSONPB`, rewriting JSON strings
/// targeting `v2ray.core.common.net.IPOrDomain` (including inside nested messages, lists,
/// maps, and `google.protobuf.Any`) into canonical Proto3 JSON `{"ip": ...}` / `{"domain": ...}`.
fn normalize_v5_json_for_descriptor(
    pool: &DescriptorPool,
    desc: &MessageDescriptor,
    val: &mut JsonValue,
) {
    if desc.full_name() == "v2ray.core.common.net.IPOrDomain" {
        if let JsonValue::String(raw) = val {
            let text = raw.trim().to_owned();
            let ip_bytes = parse_ip_bytes_go_compat(&text);
            let mut obj = serde_json::Map::new();
            if !ip_bytes.is_empty() {
                obj.insert("ip".to_owned(), JsonValue::String(B64_STD.encode(&ip_bytes)));
            } else if !text.is_empty() {
                obj.insert("domain".to_owned(), JsonValue::String(text));
            }
            *val = JsonValue::Object(obj);
        }
        return;
    }

    if desc.full_name() == "google.protobuf.Any" {
        if let JsonValue::Object(map) = val {
            if let Some(type_url) = map.get("@type").and_then(|v| v.as_str()).map(str::to_owned) {
                let name = strip_type_url(&type_url);
                if let Some(sub_desc) = pool.get_message_by_name(name) {
                    for (k, v) in map.iter_mut() {
                        if k == "@type" {
                            continue;
                        }
                        if let Some(fd) = sub_desc
                            .get_field_by_json_name(k)
                            .or_else(|| sub_desc.get_field_by_name(k))
                        {
                            normalize_v5_json_field(pool, &fd, v);
                        }
                    }
                }
            }
        }
        return;
    }

    if let JsonValue::Object(map) = val {
        for (k, v) in map.iter_mut() {
            if let Some(fd) = desc
                .get_field_by_json_name(k)
                .or_else(|| desc.get_field_by_name(k))
            {
                normalize_v5_json_field(pool, &fd, v);
            }
        }
    }
}

fn normalize_v5_json_field(pool: &DescriptorPool, fd: &FieldDescriptor, val: &mut JsonValue) {
    if fd.is_map() {
        if let Kind::Message(entry_desc) = fd.kind() {
            if let Some(val_fd) = entry_desc.get_field_by_name("value") {
                if let Kind::Message(val_desc) = val_fd.kind() {
                    if let JsonValue::Object(map) = val {
                        for entry_val in map.values_mut() {
                            normalize_v5_json_for_descriptor(pool, &val_desc, entry_val);
                        }
                    }
                }
            }
        }
        return;
    }

    if let Kind::Message(sub_desc) = fd.kind() {
        if fd.is_list() {
            if let JsonValue::Array(items) = val {
                for item in items.iter_mut() {
                    normalize_v5_json_for_descriptor(pool, &sub_desc, item);
                }
            }
        } else {
            normalize_v5_json_for_descriptor(pool, &sub_desc, val);
        }
    }
}

/// Exact port of `enforceRestrictionWithOptions` (`common/registry/restrict.go:39-59`).
///
/// Security invariants (verified against all 11 scenarios of `restrict_test.go`):
/// - Only accepts exact Protobuf field names (`get_field_by_name`), rejecting JSON camelCase names.
/// - Rejects repeated (`is_list()`) or non-boolean (`kind() != Kind::Bool`) fields.
/// - Requires explicit field presence (`msg.has_field(&fd)`), rejecting unset fields even when
///   a proto2 schema specifies `[default = true]`.
pub fn enforce_restriction_with_options(
    msg: &DynamicMessage,
    allow_restricted_mode_load: bool,
    allow_restricted_mode_load_if_set: &str,
) -> V2Result<()> {
    if allow_restricted_mode_load {
        return Ok(());
    }
    if allow_restricted_mode_load_if_set.is_empty() {
        return Err(V2Error::RestrictedMode(
            "component has not opted in for load in restricted mode".to_owned(),
        ));
    }

    let desc = msg.descriptor();
    let fd = desc
        .get_field_by_name(allow_restricted_mode_load_if_set)
        .ok_or_else(|| {
            V2Error::RestrictedMode(format!(
                "allow_restricted_mode_load_if_set references unknown field: {allow_restricted_mode_load_if_set}"
            ))
        })?;

    if fd.is_list() || fd.kind() != Kind::Bool {
        return Err(V2Error::RestrictedMode(format!(
            "allow_restricted_mode_load_if_set must reference a singular bool field: {allow_restricted_mode_load_if_set}"
        )));
    }

    if !msg.has_field(&fd) || msg.get_field(&fd).as_bool() != Some(true) {
        return Err(V2Error::RestrictedMode(
            "component has not opted in for load in restricted mode".to_owned(),
        ));
    }

    Ok(())
}

// ============================================================================
// V5 Root Skeleton & Compiler (`infra/conf/v5cfg/{skeleton,root,inbound,outbound,stream}.go`)
// ============================================================================

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct V5RootSkeleton {
    pub log: Option<JsonValue>,
    pub dns: Option<JsonValue>,
    pub router: Option<JsonValue>,
    #[serde(default)]
    pub inbounds: Vec<V5InboundSkeleton>,
    #[serde(default)]
    pub outbounds: Vec<V5OutboundSkeleton>,
    #[serde(default)]
    pub services: HashMap<String, JsonValue>,
    #[serde(default)]
    pub extension: Vec<JsonValue>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct V5InboundSkeleton {
    pub protocol: String,
    pub port: Option<PortRangeDto>,
    pub listen: Option<String>,
    pub settings: Option<JsonValue>,
    #[serde(default)]
    pub tag: String,
    pub sniffing: Option<SniffingDto>,
    #[serde(rename = "streamSettings")]
    pub stream_settings: Option<V5StreamSkeleton>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct V5OutboundSkeleton {
    pub protocol: String,
    #[serde(rename = "sendThrough")]
    pub send_through: Option<String>,
    #[serde(default)]
    pub tag: String,
    pub settings: Option<JsonValue>,
    #[serde(rename = "streamSettings")]
    pub stream_settings: Option<V5StreamSkeleton>,
    #[serde(rename = "proxySettings")]
    pub proxy_settings: Option<ProxySettingsDto>,
    pub mux: Option<MuxDto>,
    #[serde(rename = "domainStrategy", default)]
    pub domain_strategy: String,
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct V5StreamSkeleton {
    #[serde(default)]
    pub transport: String,
    #[serde(rename = "transportSettings")]
    pub transport_settings: Option<JsonValue>,
    #[serde(default)]
    pub security: String,
    #[serde(rename = "securitySettings")]
    pub security_settings: Option<JsonValue>,
    #[serde(rename = "socketSettings", default)]
    pub socket_settings: SocketSettingsDto,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum StringOrVec {
    One(String),
    Many(Vec<String>),
}

impl StringOrVec {
    pub fn into_vec(self) -> Vec<String> {
        match self {
            Self::One(s) => vec![s],
            Self::Many(v) => v,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct PortRangeDto {
    pub from: u32,
    pub to: u32,
}

impl<'de> Deserialize<'de> for PortRangeDto {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum RawPort {
            Num(u32),
            Str(String),
            Obj { from: u32, to: u32 },
        }

        match RawPort::deserialize(deserializer)? {
            RawPort::Num(p) => {
                if p > 65535 {
                    return Err(serde::de::Error::custom(format!("port out of range: {p}")));
                }
                Ok(Self { from: p, to: p })
            }
            RawPort::Obj { from, to } => {
                if from > to || to > 65535 {
                    return Err(serde::de::Error::custom(format!(
                        "invalid port range: {from}-{to}"
                    )));
                }
                Ok(Self { from, to })
            }
            RawPort::Str(s) => parse_port_range_str(&s).map_err(serde::de::Error::custom),
        }
    }
}

pub fn parse_port_range_str(s: &str) -> Result<PortRangeDto, String> {
    let trimmed = s.trim();
    if let Some((l, r)) = trimmed.split_once('-') {
        let from: u32 = l
            .trim()
            .parse()
            .map_err(|_| format!("invalid port range start `{l}`"))?;
        let to: u32 = r
            .trim()
            .parse()
            .map_err(|_| format!("invalid port range end `{r}`"))?;
        if from > to || to > 65535 {
            return Err(format!("invalid port range `{from}-{to}`"));
        }
        Ok(PortRangeDto { from, to })
    } else {
        let p: u32 = trimmed
            .parse()
            .map_err(|_| format!("invalid port `{trimmed}`"))?;
        if p > 65535 {
            return Err(format!("port out of u16 range: `{p}`"));
        }
        Ok(PortRangeDto { from: p, to: p })
    }
}

impl PortRangeDto {
    #[inline]
    pub fn build(self) -> ProtoPortRange {
        ProtoPortRange {
            from: self.from,
            to: self.to,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct SniffingDto {
    #[serde(default)]
    pub enabled: bool,
    #[serde(rename = "destOverride")]
    pub dest_override: Option<StringOrVec>,
    #[serde(rename = "metadataOnly", default)]
    pub metadata_only: bool,
    #[serde(rename = "routeOnly", default)]
    pub _route_only: bool,
}

impl SniffingDto {
    pub fn build(&self) -> V2Result<ProtoSniffingConfig> {
        let mut overrides = Vec::new();
        if let Some(raw_list) = &self.dest_override {
            for item in raw_list.clone().into_vec() {
                match item.to_ascii_lowercase().as_str() {
                    "http" => overrides.push("http".to_owned()),
                    "tls" | "https" | "ssl" => overrides.push("tls".to_owned()),
                    "quic" => overrides.push("quic".to_owned()),
                    "fakedns" => overrides.push("fakedns".to_owned()),
                    "fakedns+others" => overrides.push("fakedns+others".to_owned()),
                    other => {
                        return Err(V2Error::config(format!(
                            "unknown sniffing destOverride protocol: `{other}`"
                        )))
                    }
                }
            }
        }
        Ok(ProtoSniffingConfig {
            enabled: self.enabled,
            destination_override: overrides,
            metadata_only: self.metadata_only,
        })
    }
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct ProxySettingsDto {
    #[serde(default)]
    pub tag: String,
    #[serde(rename = "transportLayer", default)]
    pub transport_layer: bool,
}

impl ProxySettingsDto {
    pub fn build(&self) -> V2Result<ProtoProxyConfig> {
        if self.tag.is_empty() {
            return Err(V2Error::config("proxySettings.tag must not be empty"));
        }
        Ok(ProtoProxyConfig {
            tag: self.tag.clone(),
            transport_layer_proxy: self.transport_layer,
        })
    }
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct MuxDto {
    #[serde(default)]
    pub enabled: bool,
    pub concurrency: Option<i16>,
}

impl MuxDto {
    pub fn build(&self) -> Option<MultiplexingConfig> {
        let raw_c = self.concurrency.unwrap_or(0);
        if raw_c < 0 {
            return None;
        }
        let concurrency = if raw_c > 0 { raw_c as u32 } else { 8 };
        Some(MultiplexingConfig {
            enabled: self.enabled,
            concurrency,
        })
    }
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct SocketSettingsDto {
    #[serde(default)]
    pub mark: u32,
    #[serde(rename = "tcpFastOpen")]
    pub tfo: Option<bool>,
    #[serde(default)]
    pub tproxy: String,
    #[serde(rename = "acceptProxyProtocol", default)]
    pub accept_proxy_protocol: bool,
    #[serde(rename = "tcpKeepAliveInterval", default)]
    pub tcp_keep_alive_interval: i32,
    #[serde(rename = "tcpKeepAliveIdle", default)]
    pub tcp_keep_alive_idle: i32,
    #[serde(rename = "tcpFastOpenQueueLength", default)]
    pub tfo_queue_length: u32,
    #[serde(rename = "bindToDevice", default)]
    pub bind_to_device: String,
    #[serde(rename = "rxBufSize", default)]
    pub rx_buf_size: u64,
    #[serde(rename = "txBufSize", default)]
    pub tx_buf_size: u64,
    #[serde(rename = "forceBufSize", default)]
    pub force_buf_size: bool,
    pub mptcp: Option<bool>,
}

impl SocketSettingsDto {
    pub fn is_all_default(&self) -> bool {
        self.mark == 0
            && self.tfo.is_none()
            && self.tproxy.is_empty()
            && !self.accept_proxy_protocol
            && self.tcp_keep_alive_interval == 0
            && self.tcp_keep_alive_idle == 0
            && self.tfo_queue_length == 0
            && self.bind_to_device.is_empty()
            && self.rx_buf_size == 0
            && self.tx_buf_size == 0
            && !self.force_buf_size
            && self.mptcp.is_none()
    }

    pub fn build(&self) -> ProtoSocketConfig {
        let tfo = match self.tfo {
            Some(true) => TcpFastOpenState::Enable as i32,
            Some(false) => TcpFastOpenState::Disable as i32,
            None => TcpFastOpenState::AsIs as i32,
        };
        let tfo_queue_length = if self.tfo_queue_length == 0 {
            4096
        } else {
            self.tfo_queue_length
        };
        let tproxy = match self.tproxy.to_ascii_lowercase().as_str() {
            "tproxy" => TProxyMode::TProxy as i32,
            "redirect" => TProxyMode::Redirect as i32,
            _ => TProxyMode::Off as i32,
        };
        let mptcp = match self.mptcp {
            Some(true) => MptcpState::Enable as i32,
            Some(false) => MptcpState::Disable as i32,
            None => MptcpState::AsIs as i32,
        };

        ProtoSocketConfig {
            mark: self.mark,
            tfo,
            tproxy,
            receive_original_dest_address: false,
            bind_address: Vec::new(),
            bind_port: 0,
            accept_proxy_protocol: self.accept_proxy_protocol,
            tcp_keep_alive_interval: self.tcp_keep_alive_interval,
            tfo_queue_length,
            tcp_keep_alive_idle: self.tcp_keep_alive_idle,
            bind_to_device: self.bind_to_device.clone(),
            rx_buf_size: self.rx_buf_size as i64,
            tx_buf_size: self.tx_buf_size as i64,
            force_buf_size: self.force_buf_size,
            mptcp,
        }
    }
}

pub fn default_log_proto_config() -> LogProtoConfig {
    LogProtoConfig {
        access: Some(LogSpecification {
            r#type: LogType::None as i32,
            level: LogSeverity::Unknown as i32,
            path: String::new(),
        }),
        error: Some(LogSpecification {
            r#type: LogType::Console as i32,
            level: LogSeverity::Warning as i32,
            path: String::new(),
        }),
    }
}

pub fn build_listen_and_ports(
    listen_str: Option<&str>,
    port_range: Option<PortRangeDto>,
) -> V2Result<(Option<IpOrDomain>, Option<ProtoPortRange>)> {
    match listen_str {
        None => {
            let pr = port_range.ok_or_else(|| {
                V2Error::config("Inbound listens on AnyIP but no `port` range was specified")
            })?;
            Ok((None, Some(pr.build())))
        }
        Some(raw) => {
            let addr = Address::parse(raw);
            let listen_pb = addr.to_proto();
            match &addr {
                Address::Ip(_) => {
                    let pr = port_range.ok_or_else(|| {
                        V2Error::config("Inbound listens on specific IP without `port`")
                    })?;
                    Ok((Some(listen_pb), Some(pr.build())))
                }
                Address::Domain(d) => {
                    if d.as_ref() == "localhost" {
                        let pr = port_range.ok_or_else(|| {
                            V2Error::config("Inbound listens on localhost without `port`")
                        })?;
                        Ok((Some(listen_pb), Some(pr.build())))
                    } else if Path::new(d.as_ref()).is_absolute() || d.starts_with('@') {
                        // Unix Domain Socket path: PortRange must be None (`v5cfg/inbound.go:38-42`).
                        Ok((Some(listen_pb), None))
                    } else {
                        Err(V2Error::config(format!(
                            "unable to listen on domain address: `{d}`"
                        )))
                    }
                }
            }
        }
    }
}

/// High-level V5 JSONC configuration compiler backed by `V5ImplementationRegistry`.
pub struct V5ConfigCompiler<'r> {
    registry: &'r V5ImplementationRegistry,
}

impl<'r> V5ConfigCompiler<'r> {
    pub fn new(registry: &'r V5ImplementationRegistry) -> Self {
        Self { registry }
    }

    pub fn with_global_registry() -> V2Result<V5ConfigCompiler<'static>> {
        Ok(V5ConfigCompiler {
            registry: V5ImplementationRegistry::global()?,
        })
    }

    #[inline]
    pub fn registry(&self) -> &'r V5ImplementationRegistry {
        self.registry
    }

    pub fn load_service_any(
        &self,
        ctx: &V5CompileContext<'_>,
        service_name: &str,
        raw_json: &[u8],
    ) -> V2Result<ProtoAny> {
        if let Some(exact) = service_name.strip_prefix('#') {
            let desc = self.registry.pool().get_message_by_name(exact).ok_or_else(|| {
                V2Error::NotFound(format!("unregistered service proto `{exact}`"))
            })?;
            let is_declared_service = self
                .registry
                .get_message_opt(&desc)?
                .is_some_and(|opt| opt.r#type.iter().any(|t| t == "service"));
            let is_known_canonical_app = matches!(
                exact,
                "v2ray.core.app.commander.Config"
                    | "v2ray.core.app.dispatcher.Config"
                    | "v2ray.core.app.dns.Config"
                    | "v2ray.core.app.proxyman.InboundConfig"
                    | "v2ray.core.app.proxyman.OutboundConfig"
                    | "v2ray.core.app.router.Config"
            );
            if !is_declared_service && !is_known_canonical_app {
                return Err(V2Error::Unsupported(format!(
                    "protobuf message `{exact}` is not a registered V2Ray service"
                )));
            }
        }
        self.registry
            .load_by_alias(ctx, "service", service_name, raw_json)
    }

    pub fn compile_stream_settings(
        &self,
        ctx: &V5CompileContext<'_>,
        s: &V5StreamSkeleton,
    ) -> V2Result<ProtoStreamConfig> {
        let transport_name = if s.transport.is_empty() {
            "tcp"
        } else {
            s.transport.as_str()
        };
        let security_name = if s.security.is_empty() {
            "none"
        } else {
            s.security.as_str()
        };

        let transport_raw = json_opt_to_bytes(s.transport_settings.as_ref())?;
        let transport_any =
            self.registry
                .load_by_alias(ctx, "transport", transport_name, &transport_raw)?;

        let mut security_type = String::new();
        let mut security_settings = Vec::new();
        if !security_name.eq_ignore_ascii_case("none") {
            let sec_raw = json_opt_to_bytes(s.security_settings.as_ref())?;
            let sec_any =
                self.registry
                    .load_by_alias(ctx, "security", security_name, &sec_raw)?;
            security_type = strip_type_url(&sec_any.type_url).to_owned();
            security_settings.push(sec_any);
        }

        let transport_proto_full = strip_type_url(&transport_any.type_url);
        let transport_stripped = transport_name.strip_prefix('#').unwrap_or(transport_name);
        let effective_proto = self
            .registry
            .transport_original_name(transport_proto_full)
            .or_else(|| self.registry.transport_original_name(transport_stripped))
            .unwrap_or(transport_stripped)
            .to_owned();

        #[allow(deprecated)]
        Ok(ProtoStreamConfig {
            protocol: 0,
            protocol_name: effective_proto.clone(),
            transport_settings: vec![ProtoTransportConfig {
                protocol: 0,
                protocol_name: effective_proto,
                settings: Some(transport_any),
            }],
            security_type,
            security_settings,
            socket_settings: Some(s.socket_settings.build()),
        })
    }

    pub fn compile_inbound(
        &self,
        ctx: &V5CompileContext<'_>,
        inb: &V5InboundSkeleton,
    ) -> V2Result<InboundHandlerConfig> {
        let (listen, port_range) = build_listen_and_ports(inb.listen.as_deref(), inb.port)?;
        let stream_settings = match &inb.stream_settings {
            Some(ss) => Some(self.compile_stream_settings(ctx, ss)?),
            None => None,
        };
        let sniffing_settings = match &inb.sniffing {
            Some(sn) => Some(sn.build()?),
            None => None,
        };

        let settings_raw = json_opt_to_bytes(inb.settings.as_ref())?;
        let proxy_any = self
            .registry
            .load_by_alias(ctx, "inbound", &inb.protocol, &settings_raw)?;

        let mut receive_original_destination = false;
        let proto_name = strip_type_url(&proxy_any.type_url);
        if proto_name == "v2ray.core.proxy.dokodemo.SimplifiedConfig" {
            if let Ok(doko) = unpack_any::<DokodemoSimplifiedConfig>(&proxy_any) {
                receive_original_destination = doko.follow_redirect;
            }
        } else if proto_name == "v2ray.core.proxy.dokodemo.Config" {
            if let Ok(doko) = unpack_any::<DokodemoProtoConfig>(&proxy_any) {
                receive_original_destination = doko.follow_redirect;
            }
        }

        #[allow(deprecated)]
        let receiver = ReceiverConfig {
            port_range,
            listen,
            allocation_strategy: None,
            stream_settings,
            receive_original_destination,
            domain_override: Vec::new(),
            sniffing_settings,
        };

        Ok(InboundHandlerConfig {
            tag: inb.tag.clone(),
            receiver_settings: Some(pack_any(&receiver)),
            proxy_settings: Some(proxy_any),
        })
    }

    pub fn compile_outbound(
        &self,
        ctx: &V5CompileContext<'_>,
        out: &V5OutboundSkeleton,
    ) -> V2Result<OutboundHandlerConfig> {
        let via = match &out.send_through {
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

        let stream_settings = match &out.stream_settings {
            Some(ss) => Some(self.compile_stream_settings(ctx, ss)?),
            None => None,
        };
        let proxy_settings = match &out.proxy_settings {
            Some(ps) => Some(ps.build()?),
            None => None,
        };
        let multiplex_settings = out.mux.as_ref().and_then(MuxDto::build);

        let domain_strategy = match out.domain_strategy.as_str() {
            "" | "AsIs" => SenderDomainStrategy::AsIs as i32,
            "UseIP" => SenderDomainStrategy::UseIp as i32,
            "UseIP4" => SenderDomainStrategy::UseIp4 as i32,
            "UseIP6" => SenderDomainStrategy::UseIp6 as i32,
            other => {
                return Err(V2Error::config(format!(
                    "unknown V5 outbound domainStrategy `{other}`"
                )))
            }
        };

        let settings_raw = json_opt_to_bytes(out.settings.as_ref())?;
        let outbound_any =
            self.registry
                .load_by_alias(ctx, "outbound", &out.protocol, &settings_raw)?;

        let sender = SenderConfig {
            via,
            stream_settings,
            proxy_settings,
            multiplex_settings,
            domain_strategy,
        };

        Ok(OutboundHandlerConfig {
            tag: out.tag.clone(),
            sender_settings: Some(pack_any(&sender)),
            proxy_settings: Some(outbound_any),
            expire: 0,
            comment: String::new(),
        })
    }

    pub fn compile_outbound_json(
        &self,
        ctx: &V5CompileContext<'_>,
        raw_outbound_json: &[u8],
    ) -> V2Result<OutboundHandlerConfig> {
        let stripped = strip_jsonc(raw_outbound_json)?;
        let skeleton: V5OutboundSkeleton = serde_json::from_slice(&stripped)
            .map_err(|e| V2Error::config(format!("invalid V5 outbound skeleton JSON: {e}")))?;
        self.compile_outbound(ctx, &skeleton)
    }

    pub fn compile_bytes(&self, ctx: &V5CompileContext<'_>, raw_jsonc: &[u8]) -> V2Result<MasterConfig> {
        let stripped = strip_jsonc(raw_jsonc)?;
        let root: V5RootSkeleton = serde_json::from_slice(&stripped)
            .map_err(|e| V2Error::config(format!("unable to decode V5 RootConfig JSON: {e}")))?;

        let log_any = match &root.log {
            Some(raw_log) => {
                let bytes = json_val_to_bytes(raw_log)?;
                self.registry
                    .load_by_alias(ctx, "service", "log", &bytes)?
            }
            None => pack_any(&default_log_proto_config()),
        };

        // Log service always occupies `app[0]`, followed by Dispatcher, InboundConfig, OutboundConfig.
        let mut apps = vec![
            log_any,
            pack_any(&DispatcherConfig::default()),
            pack_any(&ProxymanInboundConfig {}),
            pack_any(&ProxymanOutboundConfig {}),
        ];

        if let Some(raw_router) = &root.router {
            let bytes = json_val_to_bytes(raw_router)?;
            let router_any = self
                .registry
                .load_by_alias(ctx, "service", "router", &bytes)?;
            apps.push(router_any);
        }

        if let Some(raw_dns) = &root.dns {
            let bytes = json_val_to_bytes(raw_dns)?;
            let dns_any = self
                .registry
                .load_by_alias(ctx, "service", "dns", &bytes)?;
            apps.push(dns_any);
        }

        let mut inbounds = Vec::with_capacity(root.inbounds.len());
        for inb in &root.inbounds {
            inbounds.push(self.compile_inbound(ctx, inb)?);
        }

        let mut outbounds = Vec::with_capacity(root.outbounds.len());
        for out in &root.outbounds {
            outbounds.push(self.compile_outbound(ctx, out)?);
        }

        let mut service_names: Vec<&String> = root.services.keys().collect();
        service_names.sort();
        for svc_name in service_names {
            let raw_svc = &root.services[svc_name];
            let bytes = json_val_to_bytes(raw_svc)?;
            let svc_any = self.load_service_any(ctx, svc_name, &bytes)?;
            apps.push(svc_any);
        }

        #[allow(deprecated)]
        Ok(MasterConfig {
            inbound: inbounds,
            outbound: outbounds,
            app: apps,
            transport: None,
            extension: Vec::new(),
        })
    }
}

pub(crate) fn json_val_to_bytes(v: &JsonValue) -> V2Result<Vec<u8>> {
    if v.is_null() {
        return Ok(b"{}".to_vec());
    }
    serde_json::to_vec(v).map_err(|e| V2Error::config(format!("JSON serialization error: {e}")))
}

pub(crate) fn json_opt_to_bytes(opt: Option<&JsonValue>) -> V2Result<Vec<u8>> {
    match opt {
        None => Ok(b"{}".to_vec()),
        Some(v) => json_val_to_bytes(v),
    }
}

/// Top-level entry point compiling V5 JSONC bytes into `v2ray.core.Config`.
pub fn compile_v5_config(
    raw_jsonc: &[u8],
    fs: Option<&dyn FileSystemCapability>,
    restricted: bool,
) -> V2Result<MasterConfig> {
    let geo = default_geo_loader_from_env();
    let ctx = V5CompileContext::new(restricted, fs, geo.as_ref());
    let compiler = V5ConfigCompiler::with_global_registry()?;
    compiler.compile_bytes(&ctx, raw_jsonc)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::geodata::StandardGeoLoader;
    use std::collections::HashMap;
    use v2ray_proto::v2ray::core::{
        app::router::routercommon::Cidr, transport::internet::tls::Config as TlsProtoConfig,
    };

    struct MemFs(HashMap<String, Vec<u8>>);

    impl FileSystemCapability for MemFs {
        fn base_dir(&self) -> Option<&Path> {
            None
        }
        fn read_asset(&self, name: &str) -> V2Result<Vec<u8>> {
            self.0
                .get(name)
                .cloned()
                .ok_or_else(|| V2Error::NotFound(name.to_owned()))
        }
        fn read_file(&self, path: &Path) -> V2Result<Vec<u8>> {
            let k = path.to_string_lossy().into_owned();
            self.read_asset(&k)
        }
    }

    #[test]
    fn test_50000_custom_extensions_extracted() {
        let reg = V5ImplementationRegistry::global().unwrap();
        let test_desc = reg
            .pool()
            .get_message_by_name("v2ray.core.common.protoext.testing.TestingMessage")
            .unwrap();
        let mopt = reg.get_message_opt(&test_desc).unwrap().unwrap();
        assert_eq!(mopt.r#type, vec!["demo".to_owned(), "demo2".to_owned()]);

        let fd = test_desc.get_field_by_name("test_field").unwrap();
        let fopt = reg.get_field_opt(&fd).unwrap().unwrap();
        assert_eq!(
            fopt.allowed_values,
            vec!["test".to_owned(), "test2".to_owned()]
        );
    }

    #[test]
    fn test_all_11_restrict_test_go_scenarios() {
        let reg = V5ImplementationRegistry::global().unwrap();
        let file_opts_desc = reg
            .pool()
            .get_message_by_name("google.protobuf.FileOptions")
            .expect("FileOptions present in descriptor pool");
        let file_desc_proto = reg
            .pool()
            .get_message_by_name("google.protobuf.FileDescriptorProto")
            .expect("FileDescriptorProto present in descriptor pool");

        let empty_opts = DynamicMessage::new(file_opts_desc.clone());

        let mut java_multi_true = DynamicMessage::new(file_opts_desc.clone());
        java_multi_true.set_field_by_name("java_multiple_files", ReflectValue::Bool(true));

        let mut java_multi_false = DynamicMessage::new(file_opts_desc.clone());
        java_multi_false.set_field_by_name("java_multiple_files", ReflectValue::Bool(false));

        let mut cc_arenas_true = DynamicMessage::new(file_opts_desc.clone());
        cc_arenas_true.set_field_by_name("cc_enable_arenas", ReflectValue::Bool(true));

        let mut java_pkg_set = DynamicMessage::new(file_opts_desc.clone());
        java_pkg_set.set_field_by_name("java_package", ReflectValue::String("example".into()));

        let empty_fdp = DynamicMessage::new(file_desc_proto);

        // 1. unconditional option allows load
        assert!(
            enforce_restriction_with_options(&empty_opts, true, "field_that_does_not_exist")
                .is_ok()
        );
        // 2. conditional bool true allows load
        assert!(
            enforce_restriction_with_options(&java_multi_true, false, "java_multiple_files")
                .is_ok()
        );
        // 3. conditional bool false denies load
        assert!(enforce_restriction_with_options(&java_multi_false, false, "java_multiple_files")
            .unwrap_err()
            .to_string()
            .contains("component has not opted in for load in restricted mode"));
        // 4. unset conditional bool denies load
        assert!(
            enforce_restriction_with_options(&empty_opts, false, "java_multiple_files")
                .unwrap_err()
                .to_string()
                .contains("component has not opted in for load in restricted mode")
        );
        // 5. unset conditional bool with `true` proto2 schema default (`cc_enable_arenas [default=true]`) denies load!
        assert!(
            enforce_restriction_with_options(&empty_opts, false, "cc_enable_arenas")
                .unwrap_err()
                .to_string()
                .contains("component has not opted in for load in restricted mode")
        );
        // 6. explicit conditional bool matching `true` schema default allows load
        assert!(
            enforce_restriction_with_options(&cc_arenas_true, false, "cc_enable_arenas").is_ok()
        );
        // 7. no opt-in denies load
        assert!(enforce_restriction_with_options(&empty_opts, false, "")
            .unwrap_err()
            .to_string()
            .contains("component has not opted in for load in restricted mode"));
        // 8. unknown conditional field fails closed
        assert!(enforce_restriction_with_options(
            &empty_opts,
            false,
            "field_that_does_not_exist"
        )
        .unwrap_err()
        .to_string()
        .contains("allow_restricted_mode_load_if_set references unknown field: field_that_does_not_exist"));
        // 9. JSON camelCase field name is NOT accepted
        assert!(
            enforce_restriction_with_options(&java_multi_true, false, "javaMultipleFiles")
                .unwrap_err()
                .to_string()
                .contains("allow_restricted_mode_load_if_set references unknown field: javaMultipleFiles")
        );
        // 10. non-bool conditional field fails closed
        assert!(
            enforce_restriction_with_options(&java_pkg_set, false, "java_package")
                .unwrap_err()
                .to_string()
                .contains(
                    "allow_restricted_mode_load_if_set must reference a singular bool field: java_package"
                )
        );
        // 11. repeated conditional field fails closed
        assert!(
            enforce_restriction_with_options(&empty_fdp, false, "dependency")
                .unwrap_err()
                .to_string()
                .contains(
                    "allow_restricted_mode_load_if_set must reference a singular bool field: dependency"
                )
        );
    }

    #[test]
    fn test_v5_alias_hash_escape_unknown_fields_and_protofilter() {
        let reg = V5ImplementationRegistry::global().unwrap();
        let geo = StandardGeoLoader::new();

        let mut files = HashMap::new();
        files.insert("server.crt".into(), b"PEM-CERT-DATA".to_vec());
        files.insert("custom.dat".into(), b"GEO-RESOURCE-BYTES".to_vec());
        let fs = MemFs(files);
        let ctx = V5CompileContext::new(false, Some(&fs), &geo);

        // 1. Unknown field must be rejected strictly (`deny_unknown_fields(true)`).
        let bad = reg.load_by_alias(&ctx, "security", "tls", br#"{"notAValidField": 1}"#);
        assert!(bad.is_err());

        // 2. `(field_opt).forbidden = true` (`tls.Config.allow_insecure = true`) must be rejected!
        let forbidden = reg.load_by_alias(&ctx, "security", "tls", br#"{"allow_insecure": true}"#);
        assert!(forbidden
            .unwrap_err()
            .to_string()
            .contains("a forbidden value is set"));

        // 3. `(field_opt).convert_time_read_file_into` populates `Certificate` bytes from `certificate_file`!
        let tls_any = reg
            .load_by_alias(
                &ctx,
                "security",
                "tls",
                br#"{"server_name":"example.com","certificate":[{"certificate_file":"server.crt"}]}"#,
            )
            .unwrap();
        let tls_cfg: TlsProtoConfig = unpack_any(&tls_any).unwrap();
        assert_eq!(tls_cfg.server_name, "example.com");
        assert_eq!(tls_cfg.certificate[0].certificate, b"PEM-CERT-DATA");

        // 4. Restricted mode MUST physically block `certificate_file` read even on whitelisted `tls`!
        let restricted_ctx = V5CompileContext::new(true, Some(&fs), &geo);
        let blocked = reg.load_by_alias(
            &restricted_ctx,
            "security",
            "tls",
            br#"{"certificate":[{"certificate_file":"server.crt"}]}"#,
        );
        assert!(matches!(blocked, Err(V2Error::RestrictedMode(_))));

        // 5. `#FullMessageName` escape + `(field_opt).convert_time_parse_ip`!
        let cidr_any = reg
            .load_by_alias(
                &ctx,
                "any",
                "#v2ray.core.app.router.routercommon.CIDR",
                br#"{"ip_addr":"192.168.1.1","prefix":24}"#,
            )
            .unwrap();
        let cidr: Cidr = unpack_any(&cidr_any).unwrap();
        assert_eq!(cidr.ip, vec![192, 168, 1, 1]);
        assert_eq!(cidr.prefix, 24);

        // 5b. IPv4-mapped IPv6 CIDRs (`::ffff:0:0/96`, `::ffff:0.0.0.0/96`, `::ffff:192.168.1.0/120`)
        // keep 16-byte IPv6 representation so `prefix` in 96..=128 is valid!
        for raw in [
            &br#"{"ip_addr":"::ffff:0.0.0.0","prefix":96}"#[..],
            &br#"{"ip_addr":"::ffff:0:0","prefix":96}"#[..],
        ] {
            let mapped_any = reg
                .load_by_alias(&ctx, "any", "#v2ray.core.app.router.routercommon.CIDR", raw)
                .unwrap();
            let mapped_cidr: Cidr = unpack_any(&mapped_any).unwrap();
            assert_eq!(mapped_cidr.ip.len(), 16);
            assert_eq!(&mapped_cidr.ip[10..12], &[0xff, 0xff]);
            assert_eq!(mapped_cidr.prefix, 96);
        }

        // 6. `(field_opt).convert_time_resource_loading` computes SHA-256 into `resource_hash`!
        let geoip_any = reg
            .load_by_alias(
                &ctx,
                "any",
                "#v2ray.core.app.router.routercommon.GeoIP",
                br#"{"code":"CN","file_path":"custom.dat"}"#,
            )
            .unwrap();
        let geoip_msg: v2ray_proto::v2ray::core::app::router::routercommon::GeoIp =
            unpack_any(&geoip_any).unwrap();
        assert_eq!(geoip_msg.resource_hash.len(), 32);

        // 7. WireGuard `allow_restricted_mode_load_if_set = "restricted"`:
        assert!(reg
            .load_by_alias(&restricted_ctx, "outbound", "wireguard", br#"{}"#)
            .is_err());
        assert!(reg
            .load_by_alias(
                &restricted_ctx,
                "outbound",
                "wireguard",
                br#"{"restricted": true}"#
            )
            .is_ok());

        // 8. Go-compatible plain string IPOrDomain normalization (`common/net/address.go:UnmarshalJSONPB`)
        let socks_any = reg
            .load_by_alias(
                &ctx,
                "inbound",
                "socks",
                br#"{"udpEnabled":true,"address":"127.0.0.1","packetEncoding":"Packet"}"#,
            )
            .unwrap();
        let socks_cfg: v2ray_proto::v2ray::core::proxy::socks::simplified::ServerConfig =
            unpack_any(&socks_any).unwrap();
        assert_eq!(
            socks_cfg.address.unwrap().address,
            Some(v2ray_proto::v2ray::core::common::net::ip_or_domain::Address::Ip(vec![127, 0, 0, 1]))
        );

        let vlite_any = reg
            .load_by_alias(
                &ctx,
                "outbound",
                "vliteu",
                br#"{"address":"example.com","port":443,"password":"pw"}"#,
            )
            .unwrap();
        let vlite_cfg: v2ray_proto::v2ray::core::proxy::vlite::outbound::UdpProtocolConfig =
            unpack_any(&vlite_any).unwrap();
        assert_eq!(
            vlite_cfg.address.unwrap().address,
            Some(v2ray_proto::v2ray::core::common::net::ip_or_domain::Address::Domain("example.com".into()))
        );
    }
}
