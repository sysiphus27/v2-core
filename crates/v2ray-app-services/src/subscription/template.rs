use base64::{
    engine::general_purpose::{STANDARD_NO_PAD as B64_RAW_STD, URL_SAFE_NO_PAD as B64_RAW_URL},
    Engine,
};
use regex::Regex;
use serde_json::Value as JsonValue;
use std::collections::HashMap;
use std::io::{Cursor, Read};
use std::sync::OnceLock;
use v2ray_common::{V2Error, V2Result};

/// Official V2Fly `vmess.jsont` non-native link definition.
pub const BUILTIN_VMESS_JSONT: &str = r#"{{if assertExists . "root_!kind" | not}} Unknown environment {{end}}
{{ $protocol_name := tryGet . "root_!link_protocol" "root_!json_type_!unquoted"}}
{{if assertValueIsOneOf $protocol_name "vmess" | not}} This template will only handle vmess link {{end}}

{{ $server_address := tryGet . "root_!link_host_!base64_!json_add" "root_!json_server"}}
{{ $server_uuid := tryGet . "root_!link_host_!base64_!json_id" "root_!json_uuid"}}
{{ $server_port := tryGet . "root_!link_host_!base64_!json_port_!unquoted" "root_!link_host_!base64_!json_port" "root_!json_port_!unquoted" "root_!json_port"}}

{{ $transport_type := tryGet . "root_!link_host_!base64_!json_net_!unquoted" "root_!json_network_!unquoted" "<default>"}}
{{ $transport_type = $transport_type | unalias "tcp" ""}}

{{ $name_annotation := tryGet . "root_!link_host_!base64_!json_ps_!unquoted" "root_!json_name_!unquoted" "<default>"}}

{{if assertValueIsOneOf $transport_type "tcp" "kcp" "ws" "h2" "quic" "grpc"| not }}
    unknown transport type {{end}}

    {{$transport_grpc_service_name := ""}}
    {{ if $transport_type | eq "grpc"}}
        {{ $transport_grpc_service_name = tryGet . "root_!link_host_!base64_!json_path" "<default>"}}
    {{end}}

    {{$transport_ws_path := ""}}
    {{ if $transport_type | eq "ws"}}
        {{ $transport_ws_path = tryGet . "root_!link_host_!base64_!json_path" "root_!json_ws-opts_!json_path" "<default>"}}
    {{end}}

{{ $security_type := tryGet . "root_!link_host_!base64_!json_tls_!unquoted" "root_!json_tls" "<default>"}}
{{ $security_type = $security_type | unalias "none" "" "false" "0"}}

{{if assertValueIsOneOf $security_type "tls" "utls" "none"| not }}
    unknown security type {{end}}

{{ $security_tlsmmon_sni := tryGet . "root_!link_host_!base64_!json_sni" "<default>"}}
{{ $security_tlsmmon_sni = $security_tlsmmon_sni | unalias $server_address ""}}

{
 "protocol": "vmess",
 "settings":{
    "address":{{$server_address}},
    "port":{{$server_port}},
    "uuid":{{$server_uuid}}
    },
    "streamSettings":{
        "transport":{{$transport_type|jsonEncode}},
        "security":{{$security_type|jsonEncode}},
        "transportSettings":{
        {{ if $transport_type | eq "grpc"}}
            "serviceName":{{$transport_grpc_service_name}}
        {{end}}
        {{ if $transport_type | eq "ws"}}
            "path":{{$transport_ws_path}}
        {{end}}
        },

        "securitySettings":{
        {{ if $security_type | eq "tls"}}
            "serverName":{{$security_tlsmmon_sni}}
        {{end}}
        }
    },
  "metadata":{
    "TagName": {{print $name_annotation "_" $server_address | jsonEncode}},
    "DisplayName": {{print $name_annotation | jsonEncode}}
  }
}
"#;

/// Official V2Fly `shadowsocks.jsont` non-native link & SIP008 definition.
pub const BUILTIN_SHADOWSOCKS_JSONT: &str = r#"{{if assertExists . "root_!kind" | not}} Unknown environment {{end}}
{{if assertIsOneOf . "root_!kind" "json" "link" | not}} This template only works for json input. {{end}}

{{ $type := tryGet . "root_!kind"}}

{{ $methodName := tryGet . "root_!json_method_!unquoted" "root_!json_protocol_!unquoted" "root_!json_cipher_!unquoted" "root_!link_userinfo_!value_!rawContent"}}
{{ if eq $type "link" }}
    {{ $methodName = splitAndGetNth ":" 0 $methodName}}
{{end}}
{{if assertValueIsOneOf $methodName "chacha20-ietf-poly1305" "chacha20-poly1305" "aes-128-gcm" "aes-256-gcm" | not}}
    This template only works for ss. {{end}}

{{ $server_address := tryGet . "root_!json_server" "root_!json_address" "root_!json_endpoint" "root_!link_host"}}
{{ $server_port := tryGet . "root_!json_port" "root_!json_server_port" "root_!json_endpoint" "root_!link_host"}}
{{if $server_address | splitAndGetAfterNth ":" 0 | len | lt 1}}
    {{ $server_addressport_unquoted := tryGet . "root_!json_endpoint_!unquoted" "root_!link_host"}}
    {{ $server_port = $server_addressport_unquoted | splitAndGetNth ":" -1}}

    {{ $server_portWithSep := printf ":%v" $server_port}}
    {{ $server_address = $server_addressport_unquoted | stringCutSuffix $server_portWithSep | jsonEncode}}
{{end}}

{{ $name_annotation := tryGet . "root_!json_name_!unquoted" "root_!json_id_!unquoted" "root_!json_tag_!unquoted" "root_!json_remarks_!unquoted" "root_!link_fragment" "<default>"}}

{{$password := tryGet . "root_!json_password" "root_!json_psk" "root_!link_userinfo_!value_!rawContent"}}
{{ if eq $type "link" }}
    {{ $password = splitAndGetNth ":" 1 $password | jsonEncode}}
{{end}}

{
    "protocol": "shadowsocks",
    "settings": {
        "address": {{$server_address}},
        "port": {{$server_port}},
        "method": {{$methodName | jsonEncode}},
        "password": {{$password}}
        },
    "metadata":{

        "TagName": {{print $name_annotation "_" $server_address | jsonEncode}},
        "DisplayName": {{print $name_annotation | jsonEncode}}
    }
}
"#;

/// Official V2Fly `shadowsocks2022.jsont` SIP022 JSON definition.
pub const BUILTIN_SHADOWSOCKS2022_JSONT: &str = r#"{{if assertExists . "root_!kind" | not}} Unknown environment {{end}}
{{if assertIsOneOf . "root_!kind" "json" | not}} This template only works for json input. {{end}}

{{ $methodName := tryGet . "root_!json_method_!unquoted" "root_!json_protocol_!unquoted"}}
{{if assertValueIsOneOf $methodName "2022-blake3-aes-128-gcm" "2022-blake3-aes-256-gcm" | not}}
    This template only works for ss2022. {{end}}

{{ $server_address := tryGet . "root_!json_server" "root_!json_address" "root_!json_endpoint"}}
{{ $server_port := tryGet . "root_!json_port" "root_!json_server_port" "root_!json_endpoint"}}
{{if $server_address | splitAndGetAfterNth ":" 0 | len | gt 1}}
    {{ $server_addressport_unquoted := tryGet . "root_!json_endpoint_!unquoted"}}
    {{ $server_port = $server_addressport_unquoted | splitAndGetAfterNth ":" -1}}

    {{ $server_portWithSep := printf ":%v" $server_port}}
    {{ $server_address = $server_addressport_unquoted | stringCutSuffix $server_portWithSep | jsonEncode}}
{{end}}

{{ $name_annotation := tryGet . "root_!json_name_!unquoted" "root_!json_id_!unquoted" "root_!json_tag_!unquoted" "root_!json_remarks_!unquoted" "<default>"}}

{{ $psk := tryGet . "root_!json_password_!unquoted" "root_!json_psk_!unquoted"}}
{{ $ipsk_encoded := "" }}
{{if $psk | splitAndGetAfterNth ":" 0 | len | ne 1}}
    {{ $origpsk := $psk }}
    {{ $psk = $psk | splitAndGetNth ":" -1 }}
    {{ $pskWithSep := printf ":%v" $psk}}
    {{ $ipsk_encoded = $origpsk | stringCutSuffix $pskWithSep | splitAndGetAfterNth ":" 0 | jsonEncode}}
{{else}}
    {{$ipsk_encoded = tryGet . "root_!json_iPSKs" "<default>"}}
{{end}}


    {
      "protocol": "shadowsocks2022",
      "settings": {
        "address": {{$server_address}},
        "port": {{$server_port}},
        "method": {{$methodName | jsonEncode}},
        "psk": {{$psk | jsonEncode}}
        {{if $ipsk_encoded|len|ne 0}}
                ,
                "ipsk": {{$ipsk_encoded}}
        {{end}}
      },

    "metadata":{

    "TagName": {{print $name_annotation "_" $server_address | jsonEncode}},
    "DisplayName": {{print $name_annotation | jsonEncode}}
    }

    }
"#;

/// Flattened multi-layer share-link / JSON dictionary (`app/subscription/entries/nonnative/nonnative.go`).
#[derive(Debug, Clone, Default)]
pub struct AbstractNonNativeLink {
    pub values: HashMap<String, String>,
}

impl AbstractNonNativeLink {
    pub fn from_bytes(raw: &[u8]) -> Self {
        let mut out = Self::default();
        if let Ok(s) = std::str::from_utf8(raw) {
            let trimmed = s.trim_matches([' ', '\n', '\t', '\r']);
            out.extract_value(trimmed, "root", 0);
        }
        out
    }

    fn extract_value(&mut self, content: &str, prefix: &str, depth: usize) {
        if content.is_empty() || depth > 8 {
            return;
        }

        // 1. URI link check (`[a-zA-Z0-9]+:(//|\?)`) preserving exact case & padding in host/userinfo!
        static LINK_RE: OnceLock<Regex> = OnceLock::new();
        let re = LINK_RE.get_or_init(|| Regex::new(r"^[a-zA-Z0-9]+:((//)|\?)").unwrap());
        if re.is_match(content) {
            if let Some(parts) = parse_case_preserving_uri(content) {
                self.values.insert(format!("{prefix}_!kind"), "link".into());
                self.values
                    .insert(format!("{prefix}_!link"), content.to_owned());
                self.values
                    .insert(format!("{prefix}_!link_protocol"), parts.scheme);
                self.values
                    .insert(format!("{prefix}_!link_host"), parts.host.clone());
                self.extract_value(&parts.host, &format!("{prefix}_!link_host"), depth + 1);
                self.values
                    .insert(format!("{prefix}_!link_path"), parts.path);
                self.values
                    .insert(format!("{prefix}_!link_query"), parts.query);
                self.values
                    .insert(format!("{prefix}_!link_fragment"), parts.fragment);
                self.values
                    .insert(format!("{prefix}_!link_userinfo"), parts.userinfo.clone());
                self.extract_value(
                    &parts.userinfo,
                    &format!("{prefix}_!link_userinfo_!value"),
                    depth + 1,
                );
                self.values
                    .insert(format!("{prefix}_!link_opaque"), parts.opaque);
                return;
            }
        }

        // 2. Base64 (standard, then URL-safe)
        let stripped_pad = content.trim_matches('=');
        if !stripped_pad.is_empty() {
            if let Ok(decoded) = B64_RAW_STD.decode(stripped_pad) {
                if let Ok(decoded_str) = String::from_utf8(decoded) {
                    self.values
                        .insert(format!("{prefix}_!kind"), "base64".into());
                    self.values
                        .insert(format!("{prefix}_!rawContent"), decoded_str.clone());
                    self.extract_value(&decoded_str, &format!("{prefix}_!base64"), depth + 1);
                    return;
                }
            }
            if let Ok(decoded) = B64_RAW_URL.decode(stripped_pad) {
                if let Ok(decoded_str) = String::from_utf8(decoded) {
                    self.values
                        .insert(format!("{prefix}_!kind"), "base64url".into());
                    self.values
                        .insert(format!("{prefix}_!rawContent"), decoded_str.clone());
                    self.extract_value(&decoded_str, &format!("{prefix}_!base64"), depth + 1);
                    return;
                }
            }
        }

        // 3. JSON object
        if content.trim_start().starts_with('{') {
            if let Ok(serde_json::Value::Object(map)) =
                serde_json::from_str::<serde_json::Value>(content)
            {
                self.values.insert(format!("{prefix}_!kind"), "json".into());
                self.extract_json_map(&map, prefix, depth + 1);
            }
        }
    }

    fn extract_json_map(
        &mut self,
        map: &serde_json::Map<String, JsonValue>,
        prefix: &str,
        depth: usize,
    ) {
        for (k, v) in map {
            match v {
                JsonValue::Object(sub) => {
                    let sub_prefix = format!("{prefix}_!json_{k}");
                    self.values
                        .insert(format!("{sub_prefix}_!kind"), "json".into());
                    self.extract_json_map(sub, &sub_prefix, depth + 1);
                }
                JsonValue::String(s) => {
                    self.values
                        .insert(format!("{prefix}_!json_{k}_!unquoted"), s.clone());
                    if let Ok(raw) = serde_json::to_string(v) {
                        self.values.insert(format!("{prefix}_!json_{k}"), raw);
                    }
                }
                _ => {
                    if let Ok(raw) = serde_json::to_string(v) {
                        self.values.insert(format!("{prefix}_!json_{k}"), raw);
                    }
                }
            }
        }
    }
}

struct CasePreservingUri {
    scheme: String,
    userinfo: String,
    host: String,
    path: String,
    query: String,
    fragment: String,
    opaque: String,
}

fn percent_decode_str(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(b) = u8::from_str_radix(hex_str, 16) {
                    out.push(b);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| s.to_owned())
}

fn parse_case_preserving_uri(raw: &str) -> Option<CasePreservingUri> {
    let (before_frag, fragment_raw) = match raw.split_once('#') {
        Some((l, r)) => (l, percent_decode_str(r)),
        None => (raw, String::new()),
    };
    let (before_query, query) = match before_frag.split_once('?') {
        Some((l, r)) => (l, r.to_owned()),
        None => (before_frag, String::new()),
    };
    let (scheme, rest) = before_query.split_once(':')?;
    if let Some(after_slashes) = rest.strip_prefix("//") {
        let (authority, path) = match after_slashes.find('/') {
            Some(idx) => (&after_slashes[..idx], after_slashes[idx..].to_owned()),
            None => (after_slashes, String::new()),
        };
        let (userinfo, host) = match authority.rsplit_once('@') {
            Some((u, h)) => (percent_decode_str(u), h.to_owned()),
            None => (String::new(), authority.to_owned()),
        };
        Some(CasePreservingUri {
            scheme: scheme.to_ascii_lowercase(),
            userinfo,
            host,
            path,
            query,
            fragment: fragment_raw,
            opaque: String::new(),
        })
    } else {
        Some(CasePreservingUri {
            scheme: scheme.to_ascii_lowercase(),
            userinfo: String::new(),
            host: String::new(),
            path: String::new(),
            query,
            fragment: fragment_raw,
            opaque: rest.to_owned(),
        })
    }
}

// ============================================================================
// Pure-Rust `GoJsonTemplateEngine` (~280 lines: if/else/range/with, `$v = ...`, tail pipelines, 10 DefMatcher fns)
// ============================================================================

#[derive(Debug, Clone)]
enum TplVal {
    Dot,
    Str(String),
    StrList(Vec<String>),
    Int(i64),
    Bool(bool),
}

impl TplVal {
    fn is_truthy(&self) -> bool {
        match self {
            Self::Dot => true,
            Self::Str(s) => !s.is_empty(),
            Self::StrList(v) => !v.is_empty(),
            Self::Int(n) => *n != 0,
            Self::Bool(b) => *b,
        }
    }

    fn as_display_string(&self) -> String {
        match self {
            Self::Dot => "<env>".to_owned(),
            Self::Str(s) => s.clone(),
            Self::StrList(v) => format!("[{}]", v.join(" ")),
            Self::Int(n) => n.to_string(),
            Self::Bool(b) => b.to_string(),
        }
    }

    fn as_str(&self) -> Result<String, String> {
        match self {
            Self::Str(s) => Ok(s.clone()),
            Self::Int(n) => Ok(n.to_string()),
            Self::Bool(b) => Ok(b.to_string()),
            other => Err(format!("expected string value, got {other:?}")),
        }
    }

    fn as_i64(&self) -> Result<i64, String> {
        match self {
            Self::Int(n) => Ok(*n),
            Self::Str(s) => s
                .trim()
                .parse::<i64>()
                .map_err(|_| format!("expected integer, got `{s}`")),
            other => Err(format!("expected integer value, got {other:?}")),
        }
    }
}

#[derive(Debug, Clone)]
enum Node {
    Text(String),
    Action(String),
    If {
        cond: String,
        then_branch: Vec<Node>,
        else_branch: Vec<Node>,
    },
    With {
        expr: String,
        then_branch: Vec<Node>,
        else_branch: Vec<Node>,
    },
    Range {
        header: String,
        body: Vec<Node>,
        else_branch: Vec<Node>,
    },
}

#[derive(Debug, Clone)]
struct CompiledTemplate {
    name: String,
    nodes: Vec<Node>,
}

#[derive(Debug, Clone)]
enum RawToken {
    Text(String),
    Tag(String),
}

fn tokenize_template(src: &str) -> Result<Vec<RawToken>, String> {
    let mut tokens = Vec::new();
    let mut rest = src;
    let mut trim_next_leading = false;

    while let Some(open_idx) = rest.find("{{") {
        let mut text_part = &rest[..open_idx];
        if trim_next_leading {
            text_part = text_part.trim_start();
        }
        let after_open = &rest[open_idx + 2..];
        let trim_prev_trailing = after_open.starts_with("- ") || after_open.starts_with("-\t") || after_open.starts_with("-\n") || after_open.starts_with("-\r");
        let inner_start = if trim_prev_trailing {
            &after_open[1..]
        } else {
            after_open
        };
        if trim_prev_trailing {
            text_part = text_part.trim_end();
        }
        if !text_part.is_empty() {
            tokens.push(RawToken::Text(text_part.to_owned()));
        }

        let close_idx = inner_start
            .find("}}")
            .ok_or_else(|| "unclosed `{{` in template".to_owned())?;
        let mut tag_body = &inner_start[..close_idx];
        trim_next_leading = tag_body.ends_with(" -") || tag_body.ends_with("\t-") || tag_body.ends_with("\n-");
        if trim_next_leading {
            tag_body = &tag_body[..tag_body.len() - 1];
        }
        let trimmed_tag = tag_body.trim();
        if !(trimmed_tag.starts_with("/*") && trimmed_tag.ends_with("*/")) && !trimmed_tag.is_empty()
        {
            tokens.push(RawToken::Tag(trimmed_tag.to_owned()));
        }
        rest = &inner_start[close_idx + 2..];
    }

    let tail = if trim_next_leading {
        rest.trim_start()
    } else {
        rest
    };
    if !tail.is_empty() {
        tokens.push(RawToken::Text(tail.to_owned()));
    }
    Ok(tokens)
}

fn parse_nodes(tokens: &[RawToken], pos: &mut usize, stop_at_branch: bool) -> Result<(Vec<Node>, Option<String>), String> {
    let mut nodes = Vec::new();
    while *pos < tokens.len() {
        match &tokens[*pos] {
            RawToken::Text(t) => {
                nodes.push(Node::Text(t.clone()));
                *pos += 1;
            }
            RawToken::Tag(tag) => {
                if stop_at_branch
                    && (tag == "end"
                        || tag == "else"
                        || tag.starts_with("else ")
                        || tag.starts_with("else\t"))
                {
                    let stopper = tag.clone();
                    *pos += 1;
                    return Ok((nodes, Some(stopper)));
                }

                if let Some(cond) = strip_kw(tag, "if") {
                    *pos += 1;
                    let node = parse_if_chain(cond, tokens, pos)?;
                    nodes.push(node);
                } else if let Some(expr) = strip_kw(tag, "with") {
                    *pos += 1;
                    let (then_branch, stop) = parse_nodes(tokens, pos, true)?;
                    let else_branch = match stop.as_deref() {
                        Some("end") => Vec::new(),
                        Some("else") => {
                            let (eb, end_stop) = parse_nodes(tokens, pos, true)?;
                            if end_stop.as_deref() != Some("end") {
                                return Err("missing `{{end}}` after `{{with}}`".into());
                            }
                            eb
                        }
                        _ => return Err("missing `{{end}}` for `{{with}}`".into()),
                    };
                    nodes.push(Node::With {
                        expr: expr.to_owned(),
                        then_branch,
                        else_branch,
                    });
                } else if let Some(hdr) = strip_kw(tag, "range") {
                    *pos += 1;
                    let (body, stop) = parse_nodes(tokens, pos, true)?;
                    let else_branch = match stop.as_deref() {
                        Some("end") => Vec::new(),
                        Some("else") => {
                            let (eb, end_stop) = parse_nodes(tokens, pos, true)?;
                            if end_stop.as_deref() != Some("end") {
                                return Err("missing `{{end}}` after `{{range}}`".into());
                            }
                            eb
                        }
                        _ => return Err("missing `{{end}}` for `{{range}}`".into()),
                    };
                    nodes.push(Node::Range {
                        header: hdr.to_owned(),
                        body,
                        else_branch,
                    });
                } else {
                    nodes.push(Node::Action(tag.clone()));
                    *pos += 1;
                }
            }
        }
    }
    if stop_at_branch {
        return Err("unexpected EOF waiting for `{{end}}`".into());
    }
    Ok((nodes, None))
}

fn parse_if_chain(cond: &str, tokens: &[RawToken], pos: &mut usize) -> Result<Node, String> {
    let (then_branch, stop) = parse_nodes(tokens, pos, true)?;
    let else_branch = match stop.as_deref() {
        Some("end") => Vec::new(),
        Some("else") => {
            let (eb, end_stop) = parse_nodes(tokens, pos, true)?;
            if end_stop.as_deref() != Some("end") {
                return Err("missing `{{end}}` after `{{else}}`".into());
            }
            eb
        }
        Some(other) if other.starts_with("else") => {
            let after_else = other["else".len()..].trim();
            let sub_cond = strip_kw(after_else, "if")
                .ok_or_else(|| format!("invalid `else` clause `{other}`"))?;
            vec![parse_if_chain(sub_cond, tokens, pos)?]
        }
        _ => return Err("missing `{{end}}` for `{{if}}`".into()),
    };
    Ok(Node::If {
        cond: cond.to_owned(),
        then_branch,
        else_branch,
    })
}

fn strip_kw<'a>(tag: &'a str, kw: &str) -> Option<&'a str> {
    let rest = tag.strip_prefix(kw)?;
    if rest.starts_with(char::is_whitespace) {
        Some(rest.trim())
    } else {
        None
    }
}

/// Pure-Rust Go `text/template` JSON template engine for V2Ray subscription share links (`DefMatcher`).
#[derive(Clone, Default)]
pub struct GoJsonTemplateEngine {
    templates: Vec<CompiledTemplate>,
}

impl GoJsonTemplateEngine {
    pub fn with_builtins() -> V2Result<Self> {
        let mut engine = Self::default();
        engine.add_template("vmess.jsont", BUILTIN_VMESS_JSONT)?;
        engine.add_template("shadowsocks.jsont", BUILTIN_SHADOWSOCKS_JSONT)?;
        engine.add_template("shadowsocks2022.jsont", BUILTIN_SHADOWSOCKS2022_JSONT)?;
        Ok(engine)
    }

    pub fn add_template(&mut self, name: impl Into<String>, src: &str) -> V2Result<()> {
        let name = name.into();
        let tokens = tokenize_template(src).map_err(V2Error::config)?;
        let mut pos = 0usize;
        let (nodes, _) = parse_nodes(&tokens, &mut pos, false).map_err(V2Error::config)?;
        if let Some(existing) = self.templates.iter_mut().find(|t| t.name == name) {
            existing.nodes = nodes;
        } else {
            self.templates.push(CompiledTemplate { name, nodes });
        }
        Ok(())
    }

    /// Load `definitions/*.jsont` (or `*.jsont`) overlay templates from an in-memory ZIP archive
    /// (`app/subscription/config.proto:nonnative_converter_overlay`).
    pub fn apply_zip_overlay(&mut self, zip_bytes: &[u8]) -> V2Result<()> {
        if zip_bytes.is_empty() {
            return Ok(());
        }
        let mut archive = zip::ZipArchive::new(Cursor::new(zip_bytes))
            .map_err(|e| V2Error::config(format!("invalid converter overlay ZIP: {e}")))?;
        for idx in 0..archive.len() {
            let mut file = archive
                .by_index(idx)
                .map_err(|e| V2Error::config(format!("corrupt converter overlay ZIP entry: {e}")))?;
            if file.is_dir() {
                continue;
            }
            let raw_name = file.name().to_owned();
            if !raw_name.ends_with(".jsont") {
                continue;
            }
            let base_name = raw_name
                .rsplit_once('/')
                .map_or(raw_name.as_str(), |(_, b)| b)
                .to_owned();
            let mut content = String::new();
            file.read_to_string(&mut content)?;
            self.add_template(base_name, &content)?;
        }
        Ok(())
    }

    pub fn execute_named(&self, link: &AbstractNonNativeLink, name: &str) -> V2Result<String> {
        let tpl = self
            .templates
            .iter()
            .find(|t| t.name == name)
            .ok_or_else(|| V2Error::NotFound(format!("template `{name}` not found")))?;
        eval_template(&tpl.nodes, link).map_err(V2Error::config)
    }

    pub fn execute_all(&self, link: &AbstractNonNativeLink) -> V2Result<String> {
        let mut last_err = None;
        for tpl in &self.templates {
            match eval_template(&tpl.nodes, link) {
                Ok(out) if !out.trim().is_empty() => return Ok(out),
                Ok(_) => {}
                Err(e) => last_err = Some(e),
            }
        }
        Err(V2Error::config(format!(
            "no subscription `.jsont` template matched input (last error: {})",
            last_err.unwrap_or_else(|| "empty output".into())
        )))
    }
}

struct EvalScopes<'a> {
    link: &'a AbstractNonNativeLink,
    dot_stack: Vec<TplVal>,
    scopes: Vec<HashMap<String, TplVal>>,
}

impl<'a> EvalScopes<'a> {
    fn new(link: &'a AbstractNonNativeLink) -> Self {
        let mut root_scope = HashMap::new();
        root_scope.insert("$".into(), TplVal::Dot);
        Self {
            link,
            dot_stack: vec![TplVal::Dot],
            scopes: vec![root_scope],
        }
    }

    fn current_dot(&self) -> TplVal {
        self.dot_stack.last().cloned().unwrap_or(TplVal::Dot)
    }

    fn push_scope(&mut self) {
        self.scopes.push(HashMap::new());
    }

    fn pop_scope(&mut self) {
        if self.scopes.len() > 1 {
            self.scopes.pop();
        }
    }

    fn declare_var(&mut self, name: String, val: TplVal) {
        if let Some(top) = self.scopes.last_mut() {
            top.insert(name, val);
        }
    }

    /// Lexical parent-scope mutation (`{{ $x = ... }}`) walking up from innermost scope!
    fn assign_var(&mut self, name: &str, val: TplVal) -> Result<(), String> {
        for scope in self.scopes.iter_mut().rev() {
            if let Some(slot) = scope.get_mut(name) {
                *slot = val;
                return Ok(());
            }
        }
        Err(format!("undefined template variable `{name}` in assignment"))
    }

    fn get_var(&self, name: &str) -> Result<TplVal, String> {
        for scope in self.scopes.iter().rev() {
            if let Some(v) = scope.get(name) {
                return Ok(v.clone());
            }
        }
        Err(format!("undefined template variable `{name}`"))
    }
}

fn eval_template(nodes: &[Node], link: &AbstractNonNativeLink) -> Result<String, String> {
    let mut st = EvalScopes::new(link);
    let mut out = String::new();
    eval_block(nodes, &mut st, &mut out)?;
    Ok(out)
}

fn eval_block(nodes: &[Node], st: &mut EvalScopes<'_>, out: &mut String) -> Result<(), String> {
    for node in nodes {
        match node {
            Node::Text(t) => out.push_str(t),
            Node::Action(act) => {
                if let Some((lhs, rhs)) = split_var_declaration_or_assignment(act) {
                    if let Some(var_name) = lhs.strip_suffix(':') {
                        let vname = var_name.trim().to_owned();
                        let val = eval_pipeline(rhs, st)?;
                        st.declare_var(vname, val);
                    } else {
                        let vname = lhs.trim();
                        let val = eval_pipeline(rhs, st)?;
                        st.assign_var(vname, val)?;
                    }
                } else {
                    let val = eval_pipeline(act, st)?;
                    out.push_str(&val.as_display_string());
                }
            }
            Node::If {
                cond,
                then_branch,
                else_branch,
            } => {
                st.push_scope();
                let branch_res = (|| {
                    let cond_val = if let Some((lhs, rhs)) = split_var_declaration_or_assignment(cond)
                    {
                        let vname = lhs.trim_end_matches(':').trim().to_owned();
                        let v = eval_pipeline(rhs, st)?;
                        st.declare_var(vname, v.clone());
                        v
                    } else {
                        eval_pipeline(cond, st)?
                    };
                    if cond_val.is_truthy() {
                        eval_block(then_branch, st, out)
                    } else {
                        eval_block(else_branch, st, out)
                    }
                })();
                st.pop_scope();
                branch_res?;
            }
            Node::With {
                expr,
                then_branch,
                else_branch,
            } => {
                let val = eval_pipeline(expr, st)?;
                if val.is_truthy() {
                    st.push_scope();
                    st.dot_stack.push(val);
                    let res = eval_block(then_branch, st, out);
                    st.dot_stack.pop();
                    st.pop_scope();
                    res?;
                } else {
                    st.push_scope();
                    let res = eval_block(else_branch, st, out);
                    st.pop_scope();
                    res?;
                }
            }
            Node::Range {
                header,
                body,
                else_branch,
            } => {
                let (idx_var, elem_var, pipe_str) = parse_range_header(header)?;
                let list_val = eval_pipeline(pipe_str, st)?;
                let items: Vec<TplVal> = match list_val {
                    TplVal::StrList(v) => v.into_iter().map(TplVal::Str).collect(),
                    _ => Vec::new(),
                };
                if items.is_empty() {
                    st.push_scope();
                    let res = eval_block(else_branch, st, out);
                    st.pop_scope();
                    res?;
                } else {
                    for (i, item) in items.into_iter().enumerate() {
                        st.push_scope();
                        if let Some(iv) = &idx_var {
                            st.declare_var(iv.clone(), TplVal::Int(i as i64));
                        }
                        if let Some(ev) = &elem_var {
                            st.declare_var(ev.clone(), item.clone());
                        }
                        st.dot_stack.push(item);
                        let res = eval_block(body, st, out);
                        st.dot_stack.pop();
                        st.pop_scope();
                        res?;
                    }
                }
            }
        }
    }
    Ok(())
}

fn parse_range_header(hdr: &str) -> Result<(Option<String>, Option<String>, &str), String> {
    if let Some((lhs, rhs)) = split_var_declaration_or_assignment(hdr) {
        let vars = lhs.trim_end_matches(':').trim();
        if let Some((k, v)) = vars.split_once(',') {
            Ok((
                Some(k.trim().to_owned()),
                Some(v.trim().to_owned()),
                rhs,
            ))
        } else {
            Ok((None, Some(vars.to_owned()), rhs))
        }
    } else {
        Ok((None, None, hdr))
    }
}

/// Detect top-level `$var := <rhs>` or `$var = <rhs>` outside quotes.
fn split_var_declaration_or_assignment(s: &str) -> Option<(&str, &str)> {
    let trimmed = s.trim();
    if !trimmed.starts_with('$') {
        return None;
    }
    let bytes = trimmed.as_bytes();
    let mut in_quote = false;
    let mut esc = false;
    for i in 0..bytes.len() {
        let c = bytes[i];
        if in_quote {
            if esc {
                esc = false;
            } else if c == b'\\' {
                esc = true;
            } else if c == b'"' {
                in_quote = false;
            }
            continue;
        }
        if c == b'"' {
            in_quote = true;
        } else if c == b':' && i + 1 < bytes.len() && bytes[i + 1] == b'=' {
            return Some((&trimmed[..=i], trimmed[i + 2..].trim()));
        } else if c == b'='
            && (i == 0 || !matches!(bytes[i - 1], b':' | b'!' | b'<' | b'>' | b'='))
            && (i + 1 >= bytes.len() || bytes[i + 1] != b'=')
        {
            return Some((&trimmed[..i], trimmed[i + 1..].trim()));
        }
    }
    None
}

/// Split pipeline stages on `|` outside string literals & parentheses, executing left-to-right
/// with Go's tail-argument pipeline rule (`prev | fn a b` -> `fn(a, b, prev)`).
fn eval_pipeline(pipe_src: &str, st: &mut EvalScopes<'_>) -> Result<TplVal, String> {
    let stages = split_outside_quotes(pipe_src, '|')?;
    let mut piped: Option<TplVal> = None;

    for stage in stages {
        let words = split_command_args(stage.trim())?;
        if words.is_empty() {
            return Err("empty pipeline stage".into());
        }
        if words.len() == 1 && piped.is_none() {
            if let Some(lit_or_var) = try_eval_atom(&words[0], st)? {
                piped = Some(lit_or_var);
                continue;
            }
        }
        let fn_name = &words[0];
        let mut args = Vec::with_capacity(words.len());
        for w in &words[1..] {
            let v = match try_eval_atom(w, st)? {
                Some(val) => val,
                None => return Err(format!("unexpected identifier `{w}` in call to `{fn_name}`")),
            };
            args.push(v);
        }
        // Tail-argument pipeline rule: append previous stage's result as the LAST argument!
        if let Some(prev) = piped.take() {
            args.push(prev);
        }
        piped = Some(call_template_fn(fn_name, &args, st.link)?);
    }

    piped.ok_or_else(|| "empty pipeline".into())
}

fn split_outside_quotes(s: &str, sep: char) -> Result<Vec<&str>, String> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut in_quote = false;
    let mut esc = false;
    let mut paren_depth = 0i32;

    for (idx, ch) in s.char_indices() {
        if in_quote {
            if esc {
                esc = false;
            } else if ch == '\\' {
                esc = true;
            } else if ch == '"' {
                in_quote = false;
            }
            continue;
        }
        match ch {
            '"' => in_quote = true,
            '(' => paren_depth += 1,
            ')' => paren_depth -= 1,
            c if c == sep && paren_depth == 0 => {
                parts.push(&s[start..idx]);
                start = idx + c.len_utf8();
            }
            _ => {}
        }
    }
    if in_quote {
        return Err(format!("unterminated string literal in `{s}`"));
    }
    parts.push(&s[start..]);
    Ok(parts)
}

fn split_command_args(s: &str) -> Result<Vec<String>, String> {
    let mut args = Vec::new();
    let mut cur = String::new();
    let mut in_quote = false;
    let mut esc = false;
    let mut paren_depth = 0i32;

    for ch in s.chars() {
        if in_quote {
            cur.push(ch);
            if esc {
                esc = false;
            } else if ch == '\\' {
                esc = true;
            } else if ch == '"' {
                in_quote = false;
            }
            continue;
        }
        match ch {
            '"' => {
                in_quote = true;
                cur.push(ch);
            }
            '(' => {
                paren_depth += 1;
                cur.push(ch);
            }
            ')' => {
                paren_depth -= 1;
                cur.push(ch);
            }
            c if c.is_whitespace() && paren_depth == 0 => {
                if !cur.is_empty() {
                    args.push(std::mem::take(&mut cur));
                }
            }
            _ => cur.push(ch),
        }
    }
    if in_quote {
        return Err(format!("unterminated quote in `{s}`"));
    }
    if !cur.is_empty() {
        args.push(cur);
    }
    Ok(args)
}

fn try_eval_atom(token: &str, st: &mut EvalScopes<'_>) -> Result<Option<TplVal>, String> {
    if token == "." {
        return Ok(Some(st.current_dot()));
    }
    if token.starts_with('$') {
        return st.get_var(token).map(Some);
    }
    if token == "true" {
        return Ok(Some(TplVal::Bool(true)));
    }
    if token == "false" {
        return Ok(Some(TplVal::Bool(false)));
    }
    if token.starts_with('"') && token.ends_with('"') && token.len() >= 2 {
        let parsed: String = serde_json::from_str(token)
            .map_err(|e| format!("invalid string literal `{token}`: {e}"))?;
        return Ok(Some(TplVal::Str(parsed)));
    }
    if token.starts_with('(') && token.ends_with(')') && token.len() >= 2 {
        return eval_pipeline(&token[1..token.len() - 1], st).map(Some);
    }
    if let Ok(n) = token.parse::<i64>() {
        return Ok(Some(TplVal::Int(n)));
    }
    Ok(None)
}

fn call_template_fn(
    name: &str,
    args: &[TplVal],
    link: &AbstractNonNativeLink,
) -> Result<TplVal, String> {
    match name {
        // --- Go `text/template` standard built-ins ---
        "not" => {
            if args.len() != 1 {
                return Err("`not` expects 1 argument".into());
            }
            Ok(TplVal::Bool(!args[0].is_truthy()))
        }
        "and" => {
            for a in args {
                if !a.is_truthy() {
                    return Ok(a.clone());
                }
            }
            Ok(args.last().cloned().unwrap_or(TplVal::Bool(true)))
        }
        "or" => {
            for a in args {
                if a.is_truthy() {
                    return Ok(a.clone());
                }
            }
            Ok(args.last().cloned().unwrap_or(TplVal::Bool(false)))
        }
        "len" => {
            if args.len() != 1 {
                return Err("`len` expects 1 argument".into());
            }
            let l = match &args[0] {
                TplVal::Str(s) => s.len() as i64,
                TplVal::StrList(v) => v.len() as i64,
                _ => return Err("`len` requires string or slice".into()),
            };
            Ok(TplVal::Int(l))
        }
        "eq" => {
            if args.len() < 2 {
                return Err("`eq` expects >= 2 arguments".into());
            }
            let first = &args[0];
            for other in &args[1..] {
                if tpl_vals_equal(first, other) {
                    return Ok(TplVal::Bool(true));
                }
            }
            Ok(TplVal::Bool(false))
        }
        "ne" => {
            if args.len() != 2 {
                return Err("`ne` expects 2 arguments".into());
            }
            Ok(TplVal::Bool(!tpl_vals_equal(&args[0], &args[1])))
        }
        "lt" | "le" | "gt" | "ge" => {
            if args.len() != 2 {
                return Err(format!("`{name}` expects 2 arguments"));
            }
            let a = args[0].as_i64()?;
            let b = args[1].as_i64()?;
            let ok = match name {
                "lt" => a < b,
                "le" => a <= b,
                "gt" => a > b,
                "ge" => a >= b,
                _ => unreachable!(),
            };
            Ok(TplVal::Bool(ok))
        }
        "print" => {
            let mut buf = String::new();
            for a in args {
                buf.push_str(&a.as_display_string());
            }
            Ok(TplVal::Str(buf))
        }
        "printf" => {
            if args.is_empty() {
                return Err("`printf` requires format string".into());
            }
            let fmt = args[0].as_str()?;
            Ok(TplVal::Str(eval_go_printf(&fmt, &args[1..])))
        }

        // --- All 10 V2Fly `DefMatcher` functions (`matchdef.go:30-146`) ---
        "assertExists" => {
            if args.is_empty() {
                return Err("assertExists requires env".into());
            }
            for key_val in &args[1..] {
                let k = key_val.as_str()?;
                if !link.values.contains_key(&k) {
                    return Err(format!("failed assertExists of {k}"));
                }
            }
            Ok(TplVal::Bool(true))
        }
        "assertIsOneOf" => {
            if args.len() < 2 {
                return Err("assertIsOneOf requires env and key".into());
            }
            let key = args[1].as_str()?;
            let actual = link
                .values
                .get(&key)
                .ok_or_else(|| format!("failed assertIsOneOf of non-existent {key}"))?;
            for allowed in &args[2..] {
                if &allowed.as_str()? == actual {
                    return Ok(TplVal::Bool(true));
                }
            }
            Err(format!("failed assertIsOneOf: `{actual}` not in allowed set"))
        }
        "assertValueIsOneOf" => {
            if args.is_empty() {
                return Err("assertValueIsOneOf requires value".into());
            }
            let actual = args[0].as_str()?;
            for allowed in &args[1..] {
                if allowed.as_str()? == actual {
                    return Ok(TplVal::Bool(true));
                }
            }
            Err(format!(
                "failed assertValueIsOneOf: `{actual}` not in allowed set"
            ))
        }
        "tryGet" => {
            if args.len() < 2 {
                return Err("tryGet requires env and >= 1 key".into());
            }
            for key_val in &args[1..] {
                let k = key_val.as_str()?;
                if let Some(found) = link.values.get(&k) {
                    return Ok(TplVal::Str(found.clone()));
                } else if k == "<default>" {
                    return Ok(TplVal::Str(String::new()));
                }
            }
            Err("failed tryGet: none of the requested keys exist".into())
        }
        "splitAndGetNth" => {
            if args.len() != 3 {
                return Err("splitAndGetNth expects (sep, n, content)".into());
            }
            let sep = args[0].as_str()?;
            let mut n = args[1].as_i64()?;
            let content = args[2].as_str()?;
            let parts: Vec<&str> = content.split(&sep).collect();
            let len = parts.len() as i64;
            if n < 0 {
                n += len;
            }
            if n < 0 || n >= len {
                return Err(format!(
                    "splitAndGetNth index out of bounds on `{content}`"
                ));
            }
            Ok(TplVal::Str(parts[n as usize].to_owned()))
        }
        "splitAndGetAfterNth" => {
            if args.len() != 3 {
                return Err("splitAndGetAfterNth expects (sep, n, content)".into());
            }
            let sep = args[0].as_str()?;
            let mut n = args[1].as_i64()?;
            let content = args[2].as_str()?;
            let parts: Vec<String> = content.split(&sep).map(str::to_owned).collect();
            let len = parts.len() as i64;
            if n < 0 {
                n += len;
            }
            if n < 0 || n >= len {
                return Err(format!(
                    "splitAndGetAfterNth index out of bounds on `{content}`"
                ));
            }
            Ok(TplVal::StrList(parts[n as usize..].to_vec()))
        }
        "splitAndGetBeforeNth" => {
            if args.len() != 3 {
                return Err("splitAndGetBeforeNth expects (sep, n, content)".into());
            }
            let sep = args[0].as_str()?;
            let mut n = args[1].as_i64()?;
            let content = args[2].as_str()?;
            let parts: Vec<String> = content.split(&sep).map(str::to_owned).collect();
            let len = parts.len() as i64;
            if n < 0 {
                n += len;
            }
            if n < 0 || n >= len {
                return Err(format!(
                    "splitAndGetBeforeNth index out of bounds on `{content}`"
                ));
            }
            Ok(TplVal::StrList(parts[..n as usize].to_vec()))
        }
        "jsonEncode" => {
            if args.len() != 1 {
                return Err("jsonEncode expects 1 argument".into());
            }
            let encoded = match &args[0] {
                TplVal::Str(s) => serde_json::to_string(s).map_err(|e| e.to_string())?,
                TplVal::StrList(v) => serde_json::to_string(v).map_err(|e| e.to_string())?,
                TplVal::Int(n) => serde_json::to_string(n).map_err(|e| e.to_string())?,
                TplVal::Bool(b) => serde_json::to_string(b).map_err(|e| e.to_string())?,
                TplVal::Dot => serde_json::to_string(&link.values).map_err(|e| e.to_string())?,
            };
            Ok(TplVal::Str(encoded))
        }
        "stringCutSuffix" => {
            if args.len() != 2 {
                return Err("stringCutSuffix expects (suffix, content)".into());
            }
            let suffix = args[0].as_str()?;
            let content = args[1].as_str()?;
            let rem = content
                .strip_suffix(&suffix)
                .ok_or_else(|| format!("suffix `{suffix}` not found in `{content}`"))?;
            Ok(TplVal::Str(rem.to_owned()))
        }
        "unalias" => {
            if args.len() < 2 {
                return Err("unalias expects (standardName, ...aliases, input)".into());
            }
            let standard = args[0].as_str()?;
            let actual = args[args.len() - 1].as_str()?;
            for alias_val in &args[1..args.len() - 1] {
                if alias_val.as_str()? == actual {
                    return Ok(TplVal::Str(standard));
                }
            }
            Ok(TplVal::Str(actual))
        }
        other => Err(format!("unknown template function `{other}`")),
    }
}

fn tpl_vals_equal(a: &TplVal, b: &TplVal) -> bool {
    match (a, b) {
        (TplVal::Int(x), TplVal::Int(y)) => x == y,
        (TplVal::Bool(x), TplVal::Bool(y)) => x == y,
        (TplVal::Str(x), TplVal::Str(y)) => x == y,
        (TplVal::StrList(x), TplVal::StrList(y)) => x == y,
        _ => false,
    }
}

fn eval_go_printf(fmt: &str, args: &[TplVal]) -> String {
    let mut out = String::new();
    let mut chars = fmt.chars().peekable();
    let mut arg_idx = 0usize;

    while let Some(c) = chars.next() {
        if c == '%' {
            match chars.peek().copied() {
                Some('%') => {
                    chars.next();
                    out.push('%');
                }
                Some(verb @ ('v' | 's' | 'd' | 'q')) => {
                    chars.next();
                    if let Some(val) = args.get(arg_idx) {
                        arg_idx += 1;
                        if verb == 'q' {
                            out.push_str(
                                &serde_json::to_string(&val.as_display_string())
                                    .unwrap_or_default(),
                            );
                        } else {
                            out.push_str(&val.as_display_string());
                        }
                    }
                }
                _ => out.push('%'),
            }
        } else {
            out.push(c);
        }
    }
    out
}
