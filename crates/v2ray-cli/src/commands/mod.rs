use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine as _;
use clap::{Parser, Subcommand};
use der::pem::{LineEnding, PemLabel};
use prost::{Message as _, Name as _};
use prost_types::Any as ProtoAny;
use std::ffi::OsString;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;
use v2ray_common::{ConnectionMeta, V2Error, V2Result};
use v2ray_conf::geodata::StandardGeoLoader;
use v2ray_conf::merge::{merge_documents, MergeInputFormat};
use v2ray_conf::v4::compile_v4_value;
use v2ray_conf::v5::{V5CompileContext, V5ImplementationRegistry};
use v2ray_core::{
    ComponentRegistry, FileSystemCapability, Instance, InstanceHandle, SandboxedFileSystem,
    SecurityEngine, TransportEnv,
};
use v2ray_distro::build_standard_distro;
use v2ray_proto::v2ray::core::app::log::command::logger_service_client::LoggerServiceClient;
use v2ray_proto::v2ray::core::app::log::command::RestartLoggerRequest;
use v2ray_proto::v2ray::core::app::proxyman::command::handler_service_client::HandlerServiceClient;
use v2ray_proto::v2ray::core::app::proxyman::command::{
    AddInboundRequest, AddOutboundRequest, RemoveInboundRequest, RemoveOutboundRequest,
};
use v2ray_proto::v2ray::core::app::router::command::routing_service_client::RoutingServiceClient;
use v2ray_proto::v2ray::core::app::router::command::{
    GetBalancerInfoRequest, OverrideBalancerTargetRequest,
};
use v2ray_proto::v2ray::core::app::stats::command::stats_service_client::StatsServiceClient;
use v2ray_proto::v2ray::core::app::stats::command::{
    GetStatsRequest, QueryStatsRequest, SysStatsRequest,
};
use v2ray_proto::v2ray::core::transport::internet::{
    request::roundtripper::httprt::{
        ClientConfig as HttpRtClientConfig, ServerConfig as HttpRtServerConfig,
    },
    tls::{
        certificate::Usage as TlsCertUsage, config::TlsVersion as ProtoTlsVersion,
        utls::{Config as UtlsProtoConfig, ForcedAlpn as UtlsForcedAlpn},
        Config as TlsProtoConfig,
    },
    tlsmirror::mirrorenrollment::{
        roundtripperenrollmentconfirmation::{
            ClientConfig as RttEnrollClientConfig, ServerConfig as RttEnrollServerConfig,
            ServerInverseRoleConfig as RttEnrollServerInverseRoleConfig,
        },
        Config as MirrorEnrollmentProtoConfig,
    },
};
use v2ray_proto::v2ray::core::Config as MasterConfig;
use v2ray_proto::{pack_any, strip_type_url};
use v2ray_transport::tls::{
    calculate_pem_cert_chain_sha256_hash, generate_self_signed_p256_cert, TlsSecurityEngine,
};
use v2ray_transport::tlsmirror::enrollment::{
    any_from_link as tlsmirror_any_from_link, link_from_any as tlsmirror_link_from_any,
};
use walkdir::WalkDir;
use x25519_dalek::{PublicKey, StaticSecret};
use x509_cert::Certificate;

pub const EXIT_CODE_ERROR: i32 = 1;
/// Matches Go v2ray `run` config/startup failure exit code (`23`) to avoid systemd crash loops.
pub const EXIT_CODE_RUN_FAILURE: i32 = 23;

#[derive(Debug)]
pub struct CliExitError {
    pub exit_code: i32,
    pub error: V2Error,
}

impl CliExitError {
    pub fn new(exit_code: i32, error: V2Error) -> Self {
        Self { exit_code, error }
    }
}

#[derive(Debug, Parser)]
#[command(
    name = "v2ray",
    version = env!("CARGO_PKG_VERSION"),
    about = "100% Pure-Rust V2Ray-Core v5 implementation"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Commands>,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Start V2Ray with configuration files or directories
    Run {
        #[arg(short = 'c', long = "config")]
        config: Vec<String>,
        #[arg(short = 'd', long = "confdir")]
        confdir: Vec<String>,
        #[arg(short = 'r', long = "recursive", default_value_t = false)]
        recursive: bool,
        #[arg(short = 'f', long = "format", default_value = "auto")]
        format: String,
    },
    /// Test configuration files without starting listeners
    Test {
        #[arg(short = 'c', long = "config")]
        config: Vec<String>,
        #[arg(short = 'd', long = "confdir")]
        confdir: Vec<String>,
        #[arg(short = 'r', long = "recursive", default_value_t = false)]
        recursive: bool,
        #[arg(short = 'f', long = "format", default_value = "auto")]
        format: String,
    },
    /// Compile and convert configuration into canonical Protobuf bytes
    Convert {
        #[arg(short = 'c', long = "config")]
        config: Vec<String>,
        #[arg(short = 'd', long = "confdir")]
        confdir: Vec<String>,
        #[arg(short = 'r', long = "recursive", default_value_t = false)]
        recursive: bool,
        #[arg(short = 'f', long = "format", default_value = "auto")]
        format: String,
        #[arg(short = 'o', long = "output")]
        output: Option<String>,
    },
    /// Print V2Ray version
    Version,
    /// Generate a random UUID v4
    Uuid,
    /// Generate a pure-Rust Curve25519 (X25519 / WireGuard) key pair
    X25519 {
        #[arg(short = 'i', long = "input")]
        input: Option<String>,
    },
    /// TLS certificate generation, Merkle chain hash, and TLS handshake ping utilities
    Tls {
        #[command(subcommand)]
        action: TlsSubcommand,
    },
    /// Invoke gRPC Commander API on a running V2Ray instance
    Api {
        #[command(subcommand)]
        action: ApiSubcommand,
    },
    /// Engineering & low-level protocol utility subcommands
    Engineering {
        #[command(subcommand)]
        action: EngineeringSubcommand,
    },
}

#[derive(Debug, Subcommand)]
pub enum EngineeringSubcommand {
    /// Convert TLSMirror enrollment configuration between Protobuf JSON and data URL link
    #[command(name = "tlsmirror-enrollment-link")]
    TlsmirrorEnrollmentLink {
        /// Input file path (optional, defaults to stdin)
        #[arg(short = 'c', long = "config")]
        input: Option<String>,
        /// Output file path (optional, defaults to stdout)
        #[arg(short = 'o', long = "output")]
        output: Option<String>,
        /// Conversion mode: 'link' (JSON -> data URL) or 'json' (data URL -> JSON)
        #[arg(long = "mode", default_value = "link")]
        mode: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum TlsSubcommand {
    /// Generate a self-signed ECDSA P-256 certificate and PKCS#8 private key in PEM format
    Cert {
        #[arg(long = "domain", default_value = "v2ray.internal")]
        domains: Vec<String>,
        #[arg(long = "ca", default_value_t = false)]
        ca: bool,
        #[arg(long = "json", default_value_t = false)]
        json: bool,
    },
    /// Calculate V2Ray cascaded Merkle SHA-256 pin hash of a PEM certificate chain
    #[command(alias = "certChainHash", alias = "cert-chain-hash")]
    Hash {
        #[arg(long = "cert")]
        cert: String,
    },
    /// Probe a remote TLS endpoint using pure-Rust TLS handshake
    Ping {
        /// Target domain / SNI
        domain: String,
        /// Optional IP address override to dial instead of resolving domain
        #[arg(long = "ip")]
        ip: Option<String>,
        /// Target TCP port
        #[arg(long = "port", default_value_t = 443)]
        port: u16,
    },
}

#[derive(Debug, Subcommand)]
pub enum ApiSubcommand {
    /// Query a single stats counter by exact name
    Stats {
        #[arg(long = "server", default_value = "127.0.0.1:10085")]
        server: String,
        #[arg(long = "name")]
        name: String,
        #[arg(long = "reset", default_value_t = false)]
        reset: bool,
    },
    /// Query stats counters matching pattern
    Statsquery {
        #[arg(long = "server", default_value = "127.0.0.1:10085")]
        server: String,
        #[arg(long = "pattern", default_value = "")]
        pattern: String,
        #[arg(long = "reset", default_value_t = false)]
        reset: bool,
    },
    /// Query runtime system stats
    Statssys {
        #[arg(long = "server", default_value = "127.0.0.1:10085")]
        server: String,
    },
    /// Restart logger service
    Log {
        #[arg(long = "server", default_value = "127.0.0.1:10085")]
        server: String,
    },
    /// Query balancer principle target & override info (`GetBalancerInfo`)
    #[command(alias = "get-balancer-info")]
    Bi {
        #[arg(long = "server", default_value = "127.0.0.1:10085")]
        server: String,
        #[arg(short = 'b', long = "tag")]
        tag: String,
    },
    /// Override a balancer's principle target (`OverrideBalancerTarget`)
    #[command(alias = "override-balancer-target")]
    Bo {
        #[arg(long = "server", default_value = "127.0.0.1:10085")]
        server: String,
        #[arg(short = 'b', long = "balancer")]
        balancer: String,
        #[arg(short = 't', long = "target", default_value = "")]
        target: String,
    },
    /// Dynamically add inbound handler(s) from config file(s) (`AddInbound`)
    #[command(alias = "add-inbound")]
    Addi {
        #[arg(long = "server", default_value = "127.0.0.1:10085")]
        server: String,
        #[arg(short = 'f', long = "format", default_value = "auto")]
        format: String,
        #[arg(required = true)]
        files: Vec<String>,
    },
    /// Dynamically add outbound handler(s) from config file(s) (`AddOutbound`)
    #[command(alias = "add-outbound")]
    Addo {
        #[arg(long = "server", default_value = "127.0.0.1:10085")]
        server: String,
        #[arg(short = 'f', long = "format", default_value = "auto")]
        format: String,
        #[arg(required = true)]
        files: Vec<String>,
    },
    /// Dynamically remove inbound handler(s) by tag (`RemoveInbound`)
    #[command(alias = "remove-inbound")]
    Rmi {
        #[arg(long = "server", default_value = "127.0.0.1:10085")]
        server: String,
        #[arg(required = true)]
        tags: Vec<String>,
    },
    /// Dynamically remove outbound handler(s) by tag (`RemoveOutbound`)
    #[command(alias = "remove-outbound")]
    Rmo {
        #[arg(long = "server", default_value = "127.0.0.1:10085")]
        server: String,
        #[arg(required = true)]
        tags: Vec<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigSource {
    File(PathBuf),
    Stdin,
}

fn read_env_with_dot_alias(upper: &str, dotted: &str) -> Option<String> {
    std::env::var(upper)
        .ok()
        .filter(|v| !v.trim().is_empty())
        .or_else(|| {
            std::env::var(dotted)
                .ok()
                .filter(|v| !v.trim().is_empty())
        })
}

fn resolve_location_config_entry(path: &Path) -> PathBuf {
    if path.is_dir() {
        let json = path.join("config.json");
        if json.exists() {
            return json;
        }
        let v5 = path.join("config.v5.json");
        if v5.exists() {
            return v5;
        }
        return json;
    }
    path.to_path_buf()
}

/// 6-tier V2Ray CLI configuration source discovery matching Go `main/commands/run.go`.
pub fn resolve_config_sources(
    configs: &[String],
    confdirs: &[String],
    recursive: bool,
    cwd: &Path,
) -> V2Result<Vec<ConfigSource>> {
    let mut out = Vec::new();

    // Tier 1: Explicit `-c` / `--config` arguments (supports `stdin:`)
    for c in configs {
        if c.eq_ignore_ascii_case("stdin:") || c == "-" {
            out.push(ConfigSource::Stdin);
        } else {
            out.push(ConfigSource::File(PathBuf::from(c)));
        }
    }

    // Tier 2: Explicit `-d` / `--confdir` (supports multiple `-d` flags)
    for dir in confdirs {
        collect_confdir(Path::new(dir), recursive, &mut out)?;
    }

    if !out.is_empty() {
        return Ok(out);
    }

    // Tier 3: `V2RAY_LOCATION_CONFDIR` / `v2ray.location.confdir`
    if let Some(env_dir) =
        read_env_with_dot_alias("V2RAY_LOCATION_CONFDIR", "v2ray.location.confdir")
    {
        collect_confdir(Path::new(&env_dir), recursive, &mut out)?;
        if !out.is_empty() {
            return Ok(out);
        }
    }

    // Tier 4: `V2RAY_LOCATION_CONFIG` / `v2ray.location.config` (supports directory or file)
    if let Some(env_cfg) =
        read_env_with_dot_alias("V2RAY_LOCATION_CONFIG", "v2ray.location.config")
    {
        out.push(ConfigSource::File(resolve_location_config_entry(
            Path::new(&env_cfg),
        )));
        return Ok(out);
    }

    // Tier 5: Working-directory default `config.json` / `config.v5.json`
    for default_name in ["config.json", "config.v5.json"] {
        let default_path = cwd.join(default_name);
        if default_path.exists() {
            out.push(ConfigSource::File(default_path));
            return Ok(out);
        }
    }

    // Tier 6: Fallback to stdin if no config file exists
    out.push(ConfigSource::Stdin);
    Ok(out)
}

fn collect_confdir(dir: &Path, recursive: bool, out: &mut Vec<ConfigSource>) -> V2Result<()> {
    if !dir.is_dir() {
        return Err(V2Error::config(format!(
            "confdir `{}` is not a readable directory",
            dir.display()
        )));
    }
    let mut files: Vec<PathBuf> = WalkDir::new(dir)
        .max_depth(if recursive { usize::MAX } else { 1 })
        .into_iter()
        .filter_map(Result::ok)
        .filter(|e| e.file_type().is_file())
        .map(|e| e.into_path())
        .filter(|p| {
            p.extension()
                .and_then(|s| s.to_str())
                .is_some_and(|ext| {
                    matches!(
                        ext.to_ascii_lowercase().as_str(),
                        "json" | "jsonc" | "yaml" | "yml" | "toml" | "pb" | "protobuf"
                    )
                })
        })
        .collect();
    files.sort();
    for p in files {
        out.push(ConfigSource::File(p));
    }
    Ok(())
}

fn detect_format_from_path(path: &Path) -> &'static str {
    let lower_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    if lower_name.ends_with(".v5.json") || lower_name.ends_with(".v5.jsonc") {
        return "jsonv5";
    }
    match path
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("yaml" | "yml") => "yaml",
        Some("toml") => "toml",
        Some("pb" | "protobuf") => "protobuf",
        _ => "auto",
    }
}

/// Read, merge (when multiple JSONC/YAML/TOML files are supplied), and compile config sources.
pub fn load_merged_config(
    sources: &[ConfigSource],
    format: &str,
    fs: &Arc<dyn FileSystemCapability>,
    registry: &ComponentRegistry,
) -> V2Result<MasterConfig> {
    if sources.is_empty() {
        return Err(V2Error::config("no configuration sources provided"));
    }

    let mut raw_docs: Vec<(Option<PathBuf>, Vec<u8>)> = Vec::with_capacity(sources.len());
    for src in sources {
        match src {
            ConfigSource::File(p) => {
                let bytes = std::fs::read(p).map_err(|e| {
                    V2Error::config(format!("failed to read config `{}`: {e}", p.display()))
                })?;
                raw_docs.push((Some(p.clone()), bytes));
            }
            ConfigSource::Stdin => {
                let mut buf = Vec::new();
                io::stdin().read_to_end(&mut buf)?;
                raw_docs.push((None, buf));
            }
        }
    }

    if raw_docs.len() == 1 {
        let (path_opt, bytes) = &raw_docs[0];
        let effective_fmt = if format.eq_ignore_ascii_case("auto") {
            path_opt
                .as_deref()
                .map(detect_format_from_path)
                .unwrap_or("auto")
        } else {
            format
        };
        return registry.load_config(effective_fmt, bytes, Some(fs), false);
    }

    // Multiple files: normalize each through JSONC / YAML / TOML and perform 3-phase AST merge
    let any_v5_file = raw_docs
        .iter()
        .any(|(p, _)| p.as_deref().is_some_and(|path| detect_format_from_path(path) == "jsonv5"));
    let mut merge_inputs: Vec<(MergeInputFormat, &[u8])> = Vec::with_capacity(raw_docs.len());
    for (path_opt, bytes) in &raw_docs {
        let fmt = path_opt
            .as_ref()
            .and_then(|p| p.to_str())
            .and_then(MergeInputFormat::from_extension_or_name)
            .or_else(|| MergeInputFormat::from_extension_or_name(format))
            .unwrap_or(MergeInputFormat::Jsonc);
        merge_inputs.push((fmt, bytes.as_slice()));
    }

    let merged_val = merge_documents(&merge_inputs)?;
    if format.eq_ignore_ascii_case("jsonv5") || (format.eq_ignore_ascii_case("auto") && any_v5_file)
    {
        let merged_bytes = serde_json::to_vec(&merged_val)
            .map_err(|e| V2Error::config(format!("failed to serialize merged v5 JSON: {e}")))?;
        registry.load_config("jsonv5", &merged_bytes, Some(fs), false)
    } else {
        compile_v4_value(merged_val, Some(fs.as_ref()), false)
    }
}

pub fn format_p256_cert_pem(domains: &[String], is_ca: bool) -> V2Result<(String, String)> {
    let (cert_der, key_der) = generate_self_signed_p256_cert(domains, is_ca)?;
    let cert_pem = der::pem::encode_string(Certificate::PEM_LABEL, LineEnding::LF, &cert_der)
        .map_err(|e| V2Error::crypto(format!("failed to encode certificate PEM: {e}")))?;
    let key_pem = der::pem::encode_string("PRIVATE KEY", LineEnding::LF, &key_der)
        .map_err(|e| V2Error::crypto(format!("failed to encode private key PEM: {e}")))?;
    Ok((cert_pem, key_pem))
}

pub fn generate_x25519_keypair(input_b64: Option<&str>) -> V2Result<(String, String)> {
    let secret = if let Some(raw) = input_b64 {
        let decoded = BASE64_STD
            .decode(raw.trim())
            .map_err(|e| V2Error::config(format!("invalid base64 x25519 private key: {e}")))?;
        let arr: [u8; 32] = decoded
            .try_into()
            .map_err(|_| V2Error::config("x25519 private key must decode to 32 bytes"))?;
        StaticSecret::from(arr)
    } else {
        StaticSecret::random_from_rng(rand::rngs::OsRng)
    };
    let public = PublicKey::from(&secret);
    Ok((
        BASE64_STD.encode(secret.to_bytes()),
        BASE64_STD.encode(public.as_bytes()),
    ))
}

async fn run_tls_ping(domain: &str, ip_override: Option<&str>, port: u16) -> V2Result<()> {
    let dial_host = ip_override.unwrap_or(domain);
    let dial_target = if dial_host.contains(':') && !dial_host.starts_with('[') {
        format!("[{dial_host}]:{port}")
    } else {
        format!("{dial_host}:{port}")
    };
    println!("Tls ping: {domain} (dialing {dial_target})");
    let tcp_start = Instant::now();
    let stream = tokio::net::TcpStream::connect(&dial_target).await?;
    let tcp_ms = tcp_start.elapsed().as_millis();
    let remote_addr = stream.peer_addr().ok();
    let local_addr = stream.local_addr().ok();

    let tls_cfg = TlsProtoConfig {
        server_name: domain.to_owned(),
        allow_insecure: true,
        next_protocol: vec!["h2".to_owned(), "http/1.1".to_owned()],
        ..TlsProtoConfig::default()
    };
    let mut meta = ConnectionMeta::default();
    meta.remote_addr = remote_addr;
    meta.local_addr = local_addr;

    let tls_start = Instant::now();
    let (_tls_stream, out_meta) = TlsSecurityEngine::new()
        .wrap_client(
            Box::new(stream),
            meta,
            &pack_any(&tls_cfg),
            Some(domain),
            &TransportEnv::standalone(),
            &InstanceHandle::detached(),
        )
        .await?;
    let tls_ms = tls_start.elapsed().as_millis();
    println!(
        "TLS handshake succeeded: remote={} tcp={}ms tls={}ms alpn={} peer_certs={}",
        remote_addr
            .map(|a| a.to_string())
            .unwrap_or_else(|| dial_target),
        tcp_ms,
        tls_ms,
        out_meta.negotiated_alpn.as_deref().unwrap_or("<none>"),
        out_meta.peer_cert_chain_der.len()
    );
    Ok(())
}

/// Normalize Go `flag`-style single-dash multi-char options (such as `-mode link` / `-mode=json`
/// under `v2ray engineering tlsmirror-enrollment-link`) so both Go and GNU flag syntaxes work.
pub fn normalize_go_cli_args<I, S>(args: I) -> Vec<OsString>
where
    I: IntoIterator<Item = S>,
    S: Into<OsString>,
{
    let raw: Vec<OsString> = args.into_iter().map(Into::into).collect();
    let is_enrollment_link_cmd = raw
        .iter()
        .any(|a| a.to_str() == Some("tlsmirror-enrollment-link"));
    if !is_enrollment_link_cmd {
        return raw;
    }
    raw.into_iter()
        .map(|arg| match arg.to_str() {
            Some("-mode") => OsString::from("--mode"),
            Some(s) if s.starts_with("-mode=") => OsString::from(format!("--{}", &s[1..])),
            _ => arg,
        })
        .collect()
}

fn protojson_to_any(
    input: &[u8],
    fs: Option<&dyn FileSystemCapability>,
) -> V2Result<ProtoAny> {
    let val: serde_json::Value = serde_json::from_slice(input)
        .map_err(|e| V2Error::config(format!("invalid JSON input for google.protobuf.Any: {e}")))?;
    let serde_json::Value::Object(mut map) = val else {
        return Err(V2Error::config(
            "google.protobuf.Any JSON representation must be a JSON object",
        ));
    };

    if map.is_empty() {
        return Ok(ProtoAny::default());
    }

    if let Some(at_type_val) = map.remove("@type") {
        let raw_type_url = at_type_val
            .as_str()
            .ok_or_else(|| V2Error::config("`@type` in google.protobuf.Any JSON must be a string"))?
            .to_owned();
        let bare = strip_type_url(&raw_type_url);
        if bare.is_empty() {
            return Err(V2Error::config("empty `@type` in google.protobuf.Any JSON"));
        }

        let reg = V5ImplementationRegistry::global()?;
        let geo = StandardGeoLoader::new();
        let ctx = V5CompileContext::new(false, fs, &geo);
        let body_bytes = serde_json::to_vec(&serde_json::Value::Object(map.clone()))
            .map_err(|e| V2Error::config(format!("failed to serialize Any body JSON: {e}")))?;
        match reg.load_by_alias(&ctx, "", &format!("#{bare}"), &body_bytes) {
            Ok(mut any) => {
                // Preserve exact `@type` URL string from input (matching Go `protojson.Unmarshal`).
                any.type_url = raw_type_url;
                return Ok(any);
            }
            Err(V2Error::NotFound(_)) => {
                // Fallback for unknown/custom test message types carrying base64 `"value"`.
                if let Some(raw_val_b64) = map.get("value").and_then(|v| v.as_str()) {
                    let bytes = BASE64_STD.decode(raw_val_b64).map_err(|e| {
                        V2Error::config(format!(
                            "invalid base64 `value` for unknown Any type `{raw_type_url}`: {e}"
                        ))
                    })?;
                    return Ok(ProtoAny {
                        type_url: raw_type_url,
                        value: bytes,
                    });
                }
                return Err(V2Error::NotFound(format!(
                    "unknown protobuf message `{bare}` in DescriptorPool"
                )));
            }
            Err(e) => return Err(e),
        }
    }

    // Raw Any struct fallback: `{ "typeUrl" | "type_url": "...", "value": "<base64>" }`
    if let Some(tu) = map
        .get("typeUrl")
        .or_else(|| map.get("type_url"))
        .and_then(|v| v.as_str())
    {
        let value = match map.get("value").and_then(|v| v.as_str()) {
            Some(b64) if !b64.is_empty() => BASE64_STD.decode(b64).map_err(|e| {
                V2Error::config(format!("invalid base64 `value` in raw Any JSON: {e}"))
            })?,
            _ => Vec::new(),
        };
        return Ok(ProtoAny {
            type_url: tu.to_owned(),
            value,
        });
    }

    Err(V2Error::config(
        "google.protobuf.Any JSON must include `@type` field",
    ))
}

fn tls_config_to_protojson_map(
    cfg: &TlsProtoConfig,
    map: &mut serde_json::Map<String, serde_json::Value>,
) {
    if cfg.allow_insecure {
        map.insert("allowInsecure".into(), serde_json::Value::Bool(true));
    }
    if !cfg.certificate.is_empty() {
        let certs: Vec<serde_json::Value> = cfg
            .certificate
            .iter()
            .map(|c| {
                let mut cm = serde_json::Map::new();
                if !c.certificate.is_empty() {
                    cm.insert(
                        "certificate".into(),
                        serde_json::Value::String(BASE64_STD.encode(&c.certificate)),
                    );
                }
                if !c.key.is_empty() {
                    cm.insert(
                        "key".into(),
                        serde_json::Value::String(BASE64_STD.encode(&c.key)),
                    );
                }
                if c.usage != 0 {
                    if let Ok(u) = TlsCertUsage::try_from(c.usage) {
                        cm.insert(
                            "usage".into(),
                            serde_json::Value::String(u.as_str_name().to_owned()),
                        );
                    }
                }
                if !c.certificate_file.is_empty() {
                    cm.insert(
                        "certificateFile".into(),
                        serde_json::Value::String(c.certificate_file.clone()),
                    );
                }
                if !c.key_file.is_empty() {
                    cm.insert(
                        "keyFile".into(),
                        serde_json::Value::String(c.key_file.clone()),
                    );
                }
                serde_json::Value::Object(cm)
            })
            .collect();
        map.insert("certificate".into(), serde_json::Value::Array(certs));
    }
    if !cfg.server_name.is_empty() {
        map.insert(
            "serverName".into(),
            serde_json::Value::String(cfg.server_name.clone()),
        );
    }
    if !cfg.next_protocol.is_empty() {
        map.insert(
            "nextProtocol".into(),
            serde_json::Value::Array(
                cfg.next_protocol
                    .iter()
                    .cloned()
                    .map(serde_json::Value::String)
                    .collect(),
            ),
        );
    }
    if cfg.enable_session_resumption {
        map.insert(
            "enableSessionResumption".into(),
            serde_json::Value::Bool(true),
        );
    }
    if cfg.disable_system_root {
        map.insert("disableSystemRoot".into(), serde_json::Value::Bool(true));
    }
    if !cfg.pinned_peer_certificate_chain_sha256.is_empty() {
        map.insert(
            "pinnedPeerCertificateChainSha256".into(),
            serde_json::Value::Array(
                cfg.pinned_peer_certificate_chain_sha256
                    .iter()
                    .map(|h| serde_json::Value::String(BASE64_STD.encode(h)))
                    .collect(),
            ),
        );
    }
    if cfg.verify_client_certificate {
        map.insert(
            "verifyClientCertificate".into(),
            serde_json::Value::Bool(true),
        );
    }
    if cfg.min_version != 0 {
        if let Ok(v) = ProtoTlsVersion::try_from(cfg.min_version) {
            map.insert(
                "minVersion".into(),
                serde_json::Value::String(v.as_str_name().to_owned()),
            );
        }
    }
    if cfg.max_version != 0 {
        if let Ok(v) = ProtoTlsVersion::try_from(cfg.max_version) {
            map.insert(
                "maxVersion".into(),
                serde_json::Value::String(v.as_str_name().to_owned()),
            );
        }
    }
    if cfg.allow_insecure_if_pinned_peer_certificate {
        map.insert(
            "allowInsecureIfPinnedPeerCertificate".into(),
            serde_json::Value::Bool(true),
        );
    }
    if !cfg.ech_config.is_empty() {
        map.insert(
            "echConfig".into(),
            serde_json::Value::String(BASE64_STD.encode(&cfg.ech_config)),
        );
    }
    if !cfg.ech_do_hserver.is_empty() {
        map.insert(
            "echDoHserver".into(),
            serde_json::Value::String(cfg.ech_do_hserver.clone()),
        );
    }
    if !cfg.ech_query_domain.is_empty() {
        map.insert(
            "echQueryDomain".into(),
            serde_json::Value::String(cfg.ech_query_domain.clone()),
        );
    }
    if !cfg.ciphersuites.is_empty() {
        map.insert(
            "ciphersuites".into(),
            serde_json::Value::Array(
                cfg.ciphersuites
                    .iter()
                    .map(|&cs| serde_json::Value::from(cs))
                    .collect(),
            ),
        );
    }
}

fn proto_any_to_protojson(any: &ProtoAny) -> V2Result<serde_json::Value> {
    if any.type_url.is_empty() && any.value.is_empty() {
        return Ok(serde_json::Value::Object(serde_json::Map::new()));
    }

    let mut map = serde_json::Map::new();
    map.insert(
        "@type".into(),
        serde_json::Value::String(any.type_url.clone()),
    );
    let bare = strip_type_url(&any.type_url);

    if bare == RttEnrollClientConfig::full_name() {
        let msg = RttEnrollClientConfig::decode(any.value.as_slice())?;
        if let Some(ref rt) = msg.round_tripper_client {
            map.insert("roundTripperClient".into(), proto_any_to_protojson(rt)?);
        }
        if let Some(ref sec) = msg.security_config {
            map.insert("securityConfig".into(), proto_any_to_protojson(sec)?);
        }
        if !msg.dest.is_empty() {
            map.insert("dest".into(), serde_json::Value::String(msg.dest));
        }
        if !msg.outbound_tag.is_empty() {
            map.insert(
                "outboundTag".into(),
                serde_json::Value::String(msg.outbound_tag),
            );
        }
        if !msg.server_identity.is_empty() {
            map.insert(
                "serverIdentity".into(),
                serde_json::Value::String(BASE64_STD.encode(&msg.server_identity)),
            );
        }
    } else if bare == RttEnrollServerInverseRoleConfig::full_name() {
        let msg = RttEnrollServerInverseRoleConfig::decode(any.value.as_slice())?;
        if let Some(ref rt) = msg.round_tripper_client {
            map.insert("roundTripperClient".into(), proto_any_to_protojson(rt)?);
        }
        if let Some(ref sec) = msg.security_config {
            map.insert("securityConfig".into(), proto_any_to_protojson(sec)?);
        }
        if !msg.dest.is_empty() {
            map.insert("dest".into(), serde_json::Value::String(msg.dest));
        }
        if !msg.outbound_tag.is_empty() {
            map.insert(
                "outboundTag".into(),
                serde_json::Value::String(msg.outbound_tag),
            );
        }
        if !msg.server_identity.is_empty() {
            map.insert(
                "serverIdentity".into(),
                serde_json::Value::String(BASE64_STD.encode(&msg.server_identity)),
            );
        }
    } else if bare == RttEnrollServerConfig::full_name() {
        let msg = RttEnrollServerConfig::decode(any.value.as_slice())?;
        if let Some(ref rt) = msg.round_tripper_server {
            map.insert("roundTripperServer".into(), proto_any_to_protojson(rt)?);
        }
        if !msg.listen.is_empty() {
            map.insert("listen".into(), serde_json::Value::String(msg.listen));
        }
    } else if bare == HttpRtClientConfig::full_name() {
        let msg = HttpRtClientConfig::decode(any.value.as_slice())?;
        if let Some(h) = msg.http {
            let mut hm = serde_json::Map::new();
            if !h.path.is_empty() {
                hm.insert("path".into(), serde_json::Value::String(h.path));
            }
            if !h.url_prefix.is_empty() {
                hm.insert("urlPrefix".into(), serde_json::Value::String(h.url_prefix));
            }
            map.insert("http".into(), serde_json::Value::Object(hm));
        }
        if msg.allow_http {
            map.insert("allowHttp".into(), serde_json::Value::Bool(true));
        }
        if msg.h2_pool_size != 0 {
            map.insert(
                "h2PoolSize".into(),
                serde_json::Value::from(msg.h2_pool_size),
            );
        }
    } else if bare == HttpRtServerConfig::full_name() {
        let msg = HttpRtServerConfig::decode(any.value.as_slice())?;
        if let Some(h) = msg.http {
            let mut hm = serde_json::Map::new();
            if !h.path.is_empty() {
                hm.insert("path".into(), serde_json::Value::String(h.path));
            }
            if !h.url_prefix.is_empty() {
                hm.insert("urlPrefix".into(), serde_json::Value::String(h.url_prefix));
            }
            map.insert("http".into(), serde_json::Value::Object(hm));
        }
        if msg.no_decoding_session_tag {
            map.insert("noDecodingSessionTag".into(), serde_json::Value::Bool(true));
        }
    } else if bare == MirrorEnrollmentProtoConfig::full_name() {
        let msg = MirrorEnrollmentProtoConfig::decode(any.value.as_slice())?;
        if !msg.primary_ingress_outbound.is_empty() {
            map.insert(
                "primaryIngressOutbound".into(),
                serde_json::Value::String(msg.primary_ingress_outbound),
            );
        }
        if !msg.primary_egress_outbound.is_empty() {
            map.insert(
                "primaryEgressOutbound".into(),
                serde_json::Value::String(msg.primary_egress_outbound),
            );
        }
        if !msg.bootstrap_ingress_url.is_empty() {
            map.insert(
                "bootstrapIngressUrl".into(),
                serde_json::Value::Array(
                    msg.bootstrap_ingress_url
                        .into_iter()
                        .map(serde_json::Value::String)
                        .collect(),
                ),
            );
        }
        if !msg.bootstrap_egress_url.is_empty() {
            map.insert(
                "bootstrapEgressUrl".into(),
                serde_json::Value::Array(
                    msg.bootstrap_egress_url
                        .into_iter()
                        .map(serde_json::Value::String)
                        .collect(),
                ),
            );
        }
        if !msg.bootstrap_ingress_config.is_empty() {
            let mut arr = Vec::with_capacity(msg.bootstrap_ingress_config.len());
            for item in &msg.bootstrap_ingress_config {
                arr.push(proto_any_to_protojson(item)?);
            }
            map.insert(
                "bootstrapIngressConfig".into(),
                serde_json::Value::Array(arr),
            );
        }
        if !msg.bootstrap_egress_config.is_empty() {
            let mut arr = Vec::with_capacity(msg.bootstrap_egress_config.len());
            for item in &msg.bootstrap_egress_config {
                arr.push(proto_any_to_protojson(item)?);
            }
            map.insert("bootstrapEgressConfig".into(), serde_json::Value::Array(arr));
        }
        if !msg.bootstrap_egress_outbound.is_empty() {
            map.insert(
                "bootstrapEgressOutbound".into(),
                serde_json::Value::String(msg.bootstrap_egress_outbound),
            );
        }
    } else if bare == TlsProtoConfig::full_name() {
        let msg = TlsProtoConfig::decode(any.value.as_slice())?;
        tls_config_to_protojson_map(&msg, &mut map);
    } else if bare == UtlsProtoConfig::full_name() {
        let msg = UtlsProtoConfig::decode(any.value.as_slice())?;
        if let Some(ref tc) = msg.tls_config {
            let mut tm = serde_json::Map::new();
            tls_config_to_protojson_map(tc, &mut tm);
            map.insert("tlsConfig".into(), serde_json::Value::Object(tm));
        }
        if !msg.imitate.is_empty() {
            map.insert("imitate".into(), serde_json::Value::String(msg.imitate));
        }
        if msg.no_sni {
            map.insert("noSni".into(), serde_json::Value::Bool(true));
        }
        if msg.force_alpn != 0 {
            if let Ok(fa) = UtlsForcedAlpn::try_from(msg.force_alpn) {
                map.insert(
                    "forceAlpn".into(),
                    serde_json::Value::String(fa.as_str_name().to_owned()),
                );
            }
        }
    } else if !any.value.is_empty() {
        map.insert(
            "value".into(),
            serde_json::Value::String(BASE64_STD.encode(&any.value)),
        );
    }

    Ok(serde_json::Value::Object(map))
}

/// Core converter for `v2ray engineering tlsmirror-enrollment-link`
/// (`transport/internet/tlsmirror/mirrorenrollment/clicommand/enrollmentlink_cli.go`).
/// Produces exact output bytes with NO trailing newline in both `link` and `json` modes.
pub fn convert_tlsmirror_enrollment_link(
    input: &[u8],
    mode: &str,
    fs: Option<&dyn FileSystemCapability>,
) -> V2Result<Vec<u8>> {
    match mode {
        "link" => {
            let any = protojson_to_any(input, fs)?;
            Ok(tlsmirror_link_from_any(&any).into_bytes())
        }
        "json" => {
            let link = std::str::from_utf8(input).map_err(|e| {
                V2Error::config(format!("enrollment link input is not valid UTF-8: {e}"))
            })?;
            let any = tlsmirror_any_from_link(link)?;
            let json_val = proto_any_to_protojson(&any)?;
            serde_json::to_vec(&json_val)
                .map_err(|e| V2Error::config(format!("failed to serialize Any to JSON: {e}")))
        }
        other => Err(V2Error::config(format!(
            "unknown tlsmirror-enrollment-link mode `{other}` (expected `link` or `json`)"
        ))),
    }
}

pub async fn run_cli() -> Result<(), CliExitError> {
    let default_level = std::env::var("V2RAY_LOG_LEVEL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "info".to_string());
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(default_level)),
        )
        .try_init();

    let cli = Cli::parse_from(normalize_go_cli_args(std::env::args_os()));
    let is_run_cmd = matches!(cli.command, Some(Commands::Run { .. }));
    let fail_code = if is_run_cmd {
        EXIT_CODE_RUN_FAILURE
    } else {
        EXIT_CODE_ERROR
    };

    run_cli_inner(cli)
        .await
        .map_err(|e| CliExitError::new(fail_code, e))
}

async fn run_cli_inner(cli: Cli) -> V2Result<()> {
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let fs: Arc<dyn FileSystemCapability> = Arc::new(SandboxedFileSystem::new(cwd.clone()));

    match cli.command {
        Some(Commands::Version) | None => {
            println!(
                "V2Ray {} (v2-core Pure Rust, {}/{})",
                env!("CARGO_PKG_VERSION"),
                std::env::consts::OS,
                std::env::consts::ARCH
            );
        }
        Some(Commands::Uuid) => {
            println!("{}", uuid::Uuid::new_v4());
        }
        Some(Commands::X25519 { input }) => {
            let (priv_b64, pub_b64) = generate_x25519_keypair(input.as_deref())?;
            println!("Private key: {priv_b64}");
            println!("Public key:  {pub_b64}");
        }
        Some(Commands::Tls { action }) => match action {
            TlsSubcommand::Cert { domains, ca, json } => {
                let (cert_pem, key_pem) = format_p256_cert_pem(&domains, ca)?;
                if json {
                    let obj = serde_json::json!({
                        "certificate": cert_pem.lines().collect::<Vec<_>>(),
                        "key": key_pem.lines().collect::<Vec<_>>(),
                    });
                    println!("{}", serde_json::to_string_pretty(&obj).unwrap());
                } else {
                    print!("{cert_pem}{key_pem}");
                }
            }
            TlsSubcommand::Hash { cert } => {
                let raw = std::fs::read(&cert).map_err(|e| {
                    V2Error::config(format!("failed to read cert file `{cert}`: {e}"))
                })?;
                let hash = calculate_pem_cert_chain_sha256_hash(&raw)?;
                println!("CERT CHAIN SHA256 HASH: {hash}");
            }
            TlsSubcommand::Ping { domain, ip, port } => {
                run_tls_ping(&domain, ip.as_deref(), port).await?;
            }
        },
        Some(Commands::Convert {
            config,
            confdir,
            recursive,
            format,
            output,
        }) => {
            let registry = build_standard_distro()?;
            let sources = resolve_config_sources(&config, &confdir, recursive, &cwd)?;
            let master = load_merged_config(&sources, &format, &fs, &registry)?;
            let pb = master.encode_to_vec();
            if let Some(out_path) = output {
                std::fs::write(&out_path, &pb)?;
            } else {
                io::stdout().write_all(&pb)?;
            }
        }
        Some(Commands::Test {
            config,
            confdir,
            recursive,
            format,
        }) => {
            let registry = build_standard_distro()?;
            let sources = resolve_config_sources(&config, &confdir, recursive, &cwd)?;
            let master = load_merged_config(&sources, &format, &fs, &registry)?;
            let instance = Instance::new_with_fs(master, registry, fs).await?;
            instance.close().await?;
            println!("Configuration OK.");
        }
        Some(Commands::Run {
            config,
            confdir,
            recursive,
            format,
        }) => {
            let registry = build_standard_distro()?;
            let sources = resolve_config_sources(&config, &confdir, recursive, &cwd)?;
            let master = load_merged_config(&sources, &format, &fs, &registry)?;
            let instance = Instance::new_with_fs(master, registry, fs).await?;
            instance.start().await?;
            tracing::info!(
                "V2Ray {} (v2-core Pure Rust) started",
                env!("CARGO_PKG_VERSION")
            );
            wait_for_shutdown_signal().await;
            tracing::info!("Shutdown signal received, stopping V2Ray instance...");
            instance.close().await?;
        }
        Some(Commands::Api { action }) => run_api_command(action, &fs).await?,
        Some(Commands::Engineering { action }) => match action {
            EngineeringSubcommand::TlsmirrorEnrollmentLink {
                input,
                output,
                mode,
            } => {
                let raw_in = if let Some(in_path) = input {
                    std::fs::read(&in_path).map_err(|e| {
                        V2Error::config(format!("failed to read input file `{in_path}`: {e}"))
                    })?
                } else {
                    let mut buf = Vec::new();
                    io::stdin().read_to_end(&mut buf)?;
                    buf
                };
                let out_bytes =
                    convert_tlsmirror_enrollment_link(&raw_in, &mode, Some(fs.as_ref()))?;
                if let Some(out_path) = output {
                    std::fs::write(&out_path, &out_bytes).map_err(|e| {
                        V2Error::config(format!("failed to write output file `{out_path}`: {e}"))
                    })?;
                } else {
                    io::stdout().write_all(&out_bytes)?;
                }
            }
        },
    }
    Ok(())
}

async fn run_api_command(
    action: ApiSubcommand,
    fs: &Arc<dyn FileSystemCapability>,
) -> V2Result<()> {
    let endpoint = |server: &str| {
        if server.starts_with("http://") || server.starts_with("https://") {
            server.to_owned()
        } else {
            format!("http://{server}")
        }
    };

    match action {
        ApiSubcommand::Stats {
            server,
            name,
            reset,
        } => {
            let mut client = StatsServiceClient::connect(endpoint(&server))
                .await
                .map_err(|e| V2Error::other(format!("gRPC connect failed: {e}")))?;
            let resp = client
                .get_stats(GetStatsRequest { name, reset })
                .await
                .map_err(|e| V2Error::other(format!("GetStats RPC failed: {e}")))?
                .into_inner();
            if let Some(stat) = resp.stat {
                println!(
                    "{}",
                    serde_json::json!({ "name": stat.name, "value": stat.value })
                );
            }
        }
        ApiSubcommand::Statsquery {
            server,
            pattern,
            reset,
        } => {
            let mut client = StatsServiceClient::connect(endpoint(&server))
                .await
                .map_err(|e| V2Error::other(format!("gRPC connect failed: {e}")))?;
            let resp = client
                .query_stats(QueryStatsRequest {
                    pattern,
                    reset,
                    patterns: Vec::new(),
                    regexp: true,
                })
                .await
                .map_err(|e| V2Error::other(format!("QueryStats RPC failed: {e}")))?
                .into_inner();
            let arr: Vec<_> = resp
                .stat
                .into_iter()
                .map(|s| serde_json::json!({ "name": s.name, "value": s.value }))
                .collect();
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({ "stat": arr })).unwrap()
            );
        }
        ApiSubcommand::Statssys { server } => {
            let mut client = StatsServiceClient::connect(endpoint(&server))
                .await
                .map_err(|e| V2Error::other(format!("gRPC connect failed: {e}")))?;
            let resp = client
                .get_sys_stats(SysStatsRequest {})
                .await
                .map_err(|e| V2Error::other(format!("GetSysStats RPC failed: {e}")))?
                .into_inner();
            println!(
                "{}",
                serde_json::json!({
                    "num_goroutine": resp.num_goroutine,
                    "num_gc": resp.num_gc,
                    "alloc": resp.alloc,
                    "uptime": resp.uptime,
                })
            );
        }
        ApiSubcommand::Log { server } => {
            let mut client = LoggerServiceClient::connect(endpoint(&server))
                .await
                .map_err(|e| V2Error::other(format!("gRPC connect failed: {e}")))?;
            client
                .restart_logger(RestartLoggerRequest {})
                .await
                .map_err(|e| V2Error::other(format!("RestartLogger RPC failed: {e}")))?;
            println!("Logger restarted.");
        }
        ApiSubcommand::Bi { server, tag } => {
            let mut client = RoutingServiceClient::connect(endpoint(&server))
                .await
                .map_err(|e| V2Error::other(format!("gRPC connect failed: {e}")))?;
            let resp = client
                .get_balancer_info(GetBalancerInfoRequest { tag })
                .await
                .map_err(|e| V2Error::other(format!("GetBalancerInfo RPC failed: {e}")))?
                .into_inner();
            let bal = resp.balancer.unwrap_or_default();
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "override": bal.r#override.map(|o| o.target),
                    "principle_target": bal.principle_target.map(|p| p.tag).unwrap_or_default(),
                }))
                .unwrap()
            );
        }
        ApiSubcommand::Bo {
            server,
            balancer,
            target,
        } => {
            let mut client = RoutingServiceClient::connect(endpoint(&server))
                .await
                .map_err(|e| V2Error::other(format!("gRPC connect failed: {e}")))?;
            client
                .override_balancer_target(OverrideBalancerTargetRequest {
                    balancer_tag: balancer,
                    target,
                })
                .await
                .map_err(|e| V2Error::other(format!("OverrideBalancerTarget RPC failed: {e}")))?;
            println!("Balancer override updated.");
        }
        ApiSubcommand::Addi {
            server,
            format,
            files,
        } => {
            let registry = build_standard_distro()?;
            let sources: Vec<ConfigSource> = files
                .iter()
                .map(|f| ConfigSource::File(PathBuf::from(f)))
                .collect();
            let master = load_merged_config(&sources, &format, fs, &registry)?;
            let mut client = HandlerServiceClient::connect(endpoint(&server))
                .await
                .map_err(|e| V2Error::other(format!("gRPC connect failed: {e}")))?;
            for inbound in master.inbound {
                let tag = inbound.tag.clone();
                client
                    .add_inbound(AddInboundRequest {
                        inbound: Some(inbound),
                    })
                    .await
                    .map_err(|e| V2Error::other(format!("AddInbound `{tag}` RPC failed: {e}")))?;
                println!("Added inbound: {tag}");
            }
        }
        ApiSubcommand::Addo {
            server,
            format,
            files,
        } => {
            let registry = build_standard_distro()?;
            let sources: Vec<ConfigSource> = files
                .iter()
                .map(|f| ConfigSource::File(PathBuf::from(f)))
                .collect();
            let master = load_merged_config(&sources, &format, fs, &registry)?;
            let mut client = HandlerServiceClient::connect(endpoint(&server))
                .await
                .map_err(|e| V2Error::other(format!("gRPC connect failed: {e}")))?;
            for outbound in master.outbound {
                let tag = outbound.tag.clone();
                client
                    .add_outbound(AddOutboundRequest {
                        outbound: Some(outbound),
                    })
                    .await
                    .map_err(|e| V2Error::other(format!("AddOutbound `{tag}` RPC failed: {e}")))?;
                println!("Added outbound: {tag}");
            }
        }
        ApiSubcommand::Rmi { server, tags } => {
            let mut client = HandlerServiceClient::connect(endpoint(&server))
                .await
                .map_err(|e| V2Error::other(format!("gRPC connect failed: {e}")))?;
            for tag in tags {
                client
                    .remove_inbound(RemoveInboundRequest { tag: tag.clone() })
                    .await
                    .map_err(|e| {
                        V2Error::other(format!("RemoveInbound `{tag}` RPC failed: {e}"))
                    })?;
                println!("Removed inbound: {tag}");
            }
        }
        ApiSubcommand::Rmo { server, tags } => {
            let mut client = HandlerServiceClient::connect(endpoint(&server))
                .await
                .map_err(|e| V2Error::other(format!("gRPC connect failed: {e}")))?;
            for tag in tags {
                client
                    .remove_outbound(RemoveOutboundRequest { tag: tag.clone() })
                    .await
                    .map_err(|e| {
                        V2Error::other(format!("RemoveOutbound `{tag}` RPC failed: {e}"))
                    })?;
                println!("Removed outbound: {tag}");
            }
        }
    }
    Ok(())
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        let mut sighup = signal(SignalKind::hangup()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
            _ = async {
                if let Some(ref mut s) = sighup {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_tmp_dir(prefix: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("v2ray_cli_{prefix}_{nanos}"));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn test_tls_cert_pem_and_merkle_hash_and_x25519() {
        let (cert_pem, key_pem) =
            format_p256_cert_pem(&["example.com".into(), "localhost".into()], false).unwrap();
        assert!(cert_pem.contains("BEGIN CERTIFICATE"));
        assert!(key_pem.contains("BEGIN PRIVATE KEY"));
        let hash = calculate_pem_cert_chain_sha256_hash(cert_pem.as_bytes()).unwrap();
        assert_eq!(hash.len(), 44);
        assert_eq!(BASE64_STD.decode(&hash).unwrap().len(), 32);

        let (priv_b64, pub_b64) = generate_x25519_keypair(None).unwrap();
        let (priv2, pub2) = generate_x25519_keypair(Some(&priv_b64)).unwrap();
        assert_eq!(priv_b64, priv2);
        assert_eq!(pub_b64, pub2);
    }

    #[test]
    fn test_cli_v5_json_detection_multi_confdir_and_aliases() {
        assert_eq!(
            detect_format_from_path(Path::new("/etc/v2ray/config.v5.json")),
            "jsonv5"
        );
        assert_eq!(
            detect_format_from_path(Path::new("/etc/v2ray/config.v5.jsonc")),
            "jsonv5"
        );
        assert_eq!(
            detect_format_from_path(Path::new("/etc/v2ray/config.json")),
            "auto"
        );

        let dir = unique_tmp_dir("loc_cfg");
        let cfg_path = dir.join("config.json");
        std::fs::write(&cfg_path, "{}").unwrap();
        assert_eq!(resolve_location_config_entry(&dir), cfg_path);
        let _ = std::fs::remove_dir_all(&dir);

        // Verify `tls certChainHash` alias and `api bi/bo/addi/addo/rmi/rmo` parse cleanly
        let parsed = Cli::try_parse_from(["v2ray", "tls", "certChainHash", "--cert", "a.pem"]);
        assert!(parsed.is_ok());
        let parsed_bo = Cli::try_parse_from([
            "v2ray",
            "api",
            "bo",
            "--balancer",
            "bal1",
            "--target",
            "out2",
        ]);
        assert!(parsed_bo.is_ok());
        let parsed_multi_d = Cli::try_parse_from(["v2ray", "run", "-d", "dir1", "-d", "dir2"]);
        assert!(parsed_multi_d.is_ok());
    }

    #[tokio::test]
    async fn test_cli_confdir_merge_and_dry_run_instance_boot() {
        let dir = unique_tmp_dir("merge");
        std::fs::write(
            dir.join("01_base.json"),
            r#"{
                // base config with JSONC comment
                "inbounds": [{"tag": "socks-in", "listen": "127.0.0.1", "port": 0, "protocol": "socks"}],
                "outbounds": [{"tag": "direct", "protocol": "freedom"}]
            }"#,
        )
        .unwrap();
        std::fs::write(
            dir.join("02_routing.toml"),
            r#"
            [routing]
            domainStrategy = "AsIs"
            "#,
        )
        .unwrap();

        let confdirs = vec![dir.to_str().unwrap().to_owned()];
        let sources = resolve_config_sources(&[], &confdirs, false, &dir).unwrap();
        assert_eq!(sources.len(), 2);

        let registry = build_standard_distro().unwrap();
        let fs: Arc<dyn FileSystemCapability> = Arc::new(SandboxedFileSystem::new(dir.clone()));
        let master = load_merged_config(&sources, "auto", &fs, &registry).unwrap();
        assert_eq!(master.inbound.len(), 1);
        assert_eq!(master.outbound.len(), 1);

        let inst = Instance::new_with_fs(master, registry, fs).await.unwrap();
        inst.close().await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn test_engineering_tlsmirror_enrollment_link_cli_roundtrip() {
        // 1. Verify Go single-dash `-mode` and GNU `--mode` CLI flag parsing
        let parsed_go = Cli::try_parse_from(normalize_go_cli_args([
            "v2ray",
            "engineering",
            "tlsmirror-enrollment-link",
            "-c",
            "in.json",
            "-o",
            "out.link",
            "-mode",
            "link",
        ]))
        .unwrap();
        assert!(matches!(
            parsed_go.command,
            Some(Commands::Engineering {
                action: EngineeringSubcommand::TlsmirrorEnrollmentLink {
                    input: Some(ref i),
                    output: Some(ref o),
                    mode: ref m,
                }
            }) if i == "in.json" && o == "out.link" && m == "link"
        ));

        let parsed_eq = Cli::try_parse_from(normalize_go_cli_args([
            "v2ray",
            "engineering",
            "tlsmirror-enrollment-link",
            "-mode=json",
        ]))
        .unwrap();
        assert!(matches!(
            parsed_eq.command,
            Some(Commands::Engineering {
                action: EngineeringSubcommand::TlsmirrorEnrollmentLink {
                    input: None,
                    output: None,
                    mode: ref m,
                }
            }) if m == "json"
        ));

        // 2. Full JSON -> link -> JSON -> link roundtrip for roundtripperenrollmentconfirmation.ClientConfig
        let input_json = serde_json::json!({
            "@type": "types.v2fly.org/v2ray.core.transport.internet.tlsmirror.mirrorenrollment.roundtripperenrollmentconfirmation.ClientConfig",
            "roundTripperClient": {
                "@type": "types.v2fly.org/v2ray.core.transport.internet.request.roundtripper.httprt.ClientConfig",
                "http": {
                    "path": "/enroll",
                    "urlPrefix": "https://bootstrap.example.com"
                },
                "allowHttp": true,
                "h2PoolSize": 2
            },
            "securityConfig": {
                "@type": "types.v2fly.org/v2ray.core.transport.internet.tls.Config",
                "serverName": "bootstrap.example.com",
                "nextProtocol": ["h2", "http/1.1"]
            },
            "dest": "bootstrap.example.com:443",
            "outboundTag": "direct",
            "serverIdentity": BASE64_STD.encode([0x11u8; 16])
        });
        let input_bytes = serde_json::to_vec(&input_json).unwrap();

        let link_bytes = convert_tlsmirror_enrollment_link(&input_bytes, "link", None).unwrap();
        assert!(
            !link_bytes.ends_with(b"\n"),
            "link mode must NOT emit trailing newline"
        );
        let link_str = std::str::from_utf8(&link_bytes).unwrap();
        assert!(link_str.starts_with("data:application/vnd.v2ray.tlsmirror-enrollment;base64,"));

        let decoded_any = tlsmirror_any_from_link(link_str).unwrap();
        assert_eq!(
            decoded_any.type_url,
            "types.v2fly.org/v2ray.core.transport.internet.tlsmirror.mirrorenrollment.roundtripperenrollmentconfirmation.ClientConfig"
        );
        let decoded_cfg = RttEnrollClientConfig::decode(decoded_any.value.as_slice()).unwrap();
        assert_eq!(decoded_cfg.dest, "bootstrap.example.com:443");
        assert_eq!(decoded_cfg.outbound_tag, "direct");
        assert_eq!(decoded_cfg.server_identity, vec![0x11u8; 16]);

        let json_bytes = convert_tlsmirror_enrollment_link(&link_bytes, "json", None).unwrap();
        assert!(
            !json_bytes.ends_with(b"\n"),
            "json mode must NOT emit trailing newline"
        );
        let roundtripped_json: serde_json::Value = serde_json::from_slice(&json_bytes).unwrap();
        assert_eq!(roundtripped_json["dest"], "bootstrap.example.com:443");
        assert_eq!(roundtripped_json["outboundTag"], "direct");
        assert_eq!(
            roundtripped_json["serverIdentity"],
            BASE64_STD.encode([0x11u8; 16])
        );
        assert_eq!(
            roundtripped_json["roundTripperClient"]["http"]["path"],
            "/enroll"
        );
        assert_eq!(
            roundtripped_json["securityConfig"]["serverName"],
            "bootstrap.example.com"
        );

        // Re-encode the JSON output back into a link and verify identical decoded Protobuf message!
        let link_bytes_2 = convert_tlsmirror_enrollment_link(&json_bytes, "link", None).unwrap();
        let decoded_any_2 =
            tlsmirror_any_from_link(std::str::from_utf8(&link_bytes_2).unwrap()).unwrap();
        let decoded_cfg_2 = RttEnrollClientConfig::decode(decoded_any_2.value.as_slice()).unwrap();
        assert_eq!(decoded_cfg, decoded_cfg_2);

        // 3. Verify file-to-file CLI execution via run_cli_inner
        let dir = unique_tmp_dir("enroll_link");
        let in_file = dir.join("in.json");
        let link_file = dir.join("out.link");
        let json_file = dir.join("out.json");
        std::fs::write(&in_file, &input_bytes).unwrap();

        let cli_to_link = Cli::try_parse_from(normalize_go_cli_args([
            "v2ray",
            "engineering",
            "tlsmirror-enrollment-link",
            "-c",
            in_file.to_str().unwrap(),
            "-o",
            link_file.to_str().unwrap(),
            "-mode",
            "link",
        ]))
        .unwrap();
        run_cli_inner(cli_to_link).await.unwrap();
        assert_eq!(std::fs::read(&link_file).unwrap(), link_bytes);

        let cli_to_json = Cli::try_parse_from(normalize_go_cli_args([
            "v2ray",
            "engineering",
            "tlsmirror-enrollment-link",
            "-c",
            link_file.to_str().unwrap(),
            "-o",
            json_file.to_str().unwrap(),
            "-mode",
            "json",
        ]))
        .unwrap();
        run_cli_inner(cli_to_json).await.unwrap();
        assert_eq!(std::fs::read(&json_file).unwrap(), json_bytes);

        // 4. Reject unknown mode and bad link
        assert!(convert_tlsmirror_enrollment_link(&input_bytes, "yaml", None).is_err());
        assert!(convert_tlsmirror_enrollment_link(b"not-a-link", "json", None).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
