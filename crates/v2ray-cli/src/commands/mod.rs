use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine as _;
use clap::{Parser, Subcommand};
use der::pem::{LineEnding, PemLabel};
use prost::Message as _;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;
use v2ray_common::{ConnectionMeta, V2Error, V2Result};
use v2ray_conf::merge::{merge_documents, MergeInputFormat};
use v2ray_conf::v4::compile_v4_value;
use v2ray_core::{
    ComponentRegistry, FileSystemCapability, Instance, InstanceHandle, SandboxedFileSystem,
    SecurityEngine, TransportEnv,
};
use v2ray_distro::build_standard_distro;
use v2ray_proto::pack_any;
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
use v2ray_proto::v2ray::core::transport::internet::tls::Config as TlsProtoConfig;
use v2ray_proto::v2ray::core::Config as MasterConfig;
use v2ray_transport::tls::{
    calculate_pem_cert_chain_sha256_hash, generate_self_signed_p256_cert, TlsSecurityEngine,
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

pub async fn run_cli() -> Result<(), CliExitError> {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .try_init();

    let cli = Cli::parse();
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
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                if let Some(ref mut s) = sigterm {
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
}
