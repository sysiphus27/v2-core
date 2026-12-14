use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine as _;
use clap::{Parser, Subcommand};
use der::pem::{LineEnding, PemLabel};
use prost::Message as _;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use v2ray_common::{V2Error, V2Result};
use v2ray_conf::merge::{merge_documents, MergeInputFormat};
use v2ray_conf::v4::compile_v4_value;
use v2ray_core::{ComponentRegistry, FileSystemCapability, Instance, SandboxedFileSystem};
use v2ray_distro::build_standard_distro;
use v2ray_proto::v2ray::core::app::log::command::logger_service_client::LoggerServiceClient;
use v2ray_proto::v2ray::core::app::log::command::RestartLoggerRequest;
use v2ray_proto::v2ray::core::app::stats::command::stats_service_client::StatsServiceClient;
use v2ray_proto::v2ray::core::app::stats::command::{
    GetStatsRequest, QueryStatsRequest, SysStatsRequest,
};
use v2ray_proto::v2ray::core::Config as MasterConfig;
use v2ray_transport::tls::{calculate_pem_cert_chain_sha256_hash, generate_self_signed_p256_cert};
use walkdir::WalkDir;
use x25519_dalek::{PublicKey, StaticSecret};
use x509_cert::Certificate;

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
        confdir: Option<String>,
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
        confdir: Option<String>,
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
        confdir: Option<String>,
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
    /// TLS certificate generation and Merkle chain hash utilities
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
    Hash {
        #[arg(long = "cert")]
        cert: String,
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
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigSource {
    File(PathBuf),
    Stdin,
}

/// 6-tier V2Ray CLI configuration source discovery matching Go `main/commands/run.go`.
pub fn resolve_config_sources(
    configs: &[String],
    confdir: Option<&str>,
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

    // Tier 2: Explicit `-d` / `--confdir`
    if let Some(dir) = confdir {
        collect_confdir(Path::new(dir), recursive, &mut out)?;
    }

    if !out.is_empty() {
        return Ok(out);
    }

    // Tier 3: `V2RAY_LOCATION_CONFDIR`
    if let Ok(env_dir) = std::env::var("V2RAY_LOCATION_CONFDIR") {
        if !env_dir.trim().is_empty() {
            collect_confdir(Path::new(&env_dir), recursive, &mut out)?;
            if !out.is_empty() {
                return Ok(out);
            }
        }
    }

    // Tier 4: `V2RAY_LOCATION_CONFIG`
    if let Ok(env_cfg) = std::env::var("V2RAY_LOCATION_CONFIG") {
        if !env_cfg.trim().is_empty() {
            out.push(ConfigSource::File(PathBuf::from(env_cfg)));
            return Ok(out);
        }
    }

    // Tier 5: Working-directory default `config.json`
    let default_path = cwd.join("config.json");
    if default_path.exists() {
        out.push(ConfigSource::File(default_path));
        return Ok(out);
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
                .as_ref()
                .and_then(|p| p.extension().and_then(|s| s.to_str()))
                .map(|ext| match ext.to_ascii_lowercase().as_str() {
                    "yaml" | "yml" => "yaml",
                    "toml" => "toml",
                    "pb" | "protobuf" => "protobuf",
                    _ => "auto",
                })
                .unwrap_or("auto")
        } else {
            format
        };
        return registry.load_config(effective_fmt, bytes, Some(fs), false);
    }

    // Multiple files: normalize each through JSONC / YAML / TOML and perform 3-phase AST merge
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
    if format.eq_ignore_ascii_case("jsonv5") {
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

pub async fn run_cli() -> V2Result<()> {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .try_init();

    let cli = Cli::parse();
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
        },
        Some(Commands::Convert {
            config,
            confdir,
            recursive,
            format,
            output,
        }) => {
            let registry = build_standard_distro()?;
            let sources = resolve_config_sources(&config, confdir.as_deref(), recursive, &cwd)?;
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
            let sources = resolve_config_sources(&config, confdir.as_deref(), recursive, &cwd)?;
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
            let sources = resolve_config_sources(&config, confdir.as_deref(), recursive, &cwd)?;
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
        Some(Commands::Api { action }) => run_api_command(action).await?,
    }
    Ok(())
}

async fn run_api_command(action: ApiSubcommand) -> V2Result<()> {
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

        let sources =
            resolve_config_sources(&[], Some(dir.to_str().unwrap()), false, &dir).unwrap();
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
