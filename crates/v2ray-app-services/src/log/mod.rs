use arc_swap::ArcSwapOption;
use async_trait::async_trait;
use parking_lot::Mutex;
use prost_types::Any;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::sync::Arc;
use tokio::sync::broadcast;
use tracing::Level;
use tracing_subscriber::filter::LevelFilter;
use v2ray_common::{V2Error, V2Result};
use v2ray_core::{AppEnv, ComponentRegistry, Feature, FeatureSlotTag, InstanceHandle};
use v2ray_proto::unpack_any;
use v2ray_proto::v2ray::core::{
    app::log::{Config as LogProtoConfig, LogSpecification, LogType},
    common::log::Severity,
};

/// Internal feature slot allowing `Commander`'s `LoggerService` to invoke `RestartLogger`
/// and subscribe to `FollowLog` streams on the active `LogService`.
#[async_trait]
pub trait LogController: Feature {
    fn restart_logger(&self) -> V2Result<()>;
    fn subscribe_logs(&self) -> broadcast::Receiver<String>;
    fn record_error(&self, severity: Severity, message: &str);
    fn record_access(&self, from: &str, to: &str, status: &str, reason: &str);
}

impl FeatureSlotTag for dyn LogController {
    const SLOT_NAME: &'static str = "v2ray.core.app.log.LogController";
}

enum SinkTarget {
    None,
    Console,
    File {
        path: PathBuf,
        handle: ArcSwapOption<Mutex<File>>,
    },
}

impl SinkTarget {
    fn from_spec(spec: Option<&LogSpecification>, base_dir: Option<&Path>) -> V2Result<Self> {
        let Some(s) = spec else {
            return Ok(Self::None);
        };
        match LogType::try_from(s.r#type).unwrap_or(LogType::None) {
            LogType::None => Ok(Self::None),
            LogType::Console | LogType::Event => Ok(Self::Console),
            LogType::File => {
                if s.path.is_empty() {
                    return Ok(Self::Console);
                }
                let p = Path::new(&s.path);
                let resolved = if p.is_absolute() {
                    p.to_path_buf()
                } else if let Some(base) = base_dir {
                    base.join(p)
                } else {
                    p.to_path_buf()
                };
                Ok(Self::File {
                    path: resolved,
                    handle: ArcSwapOption::empty(),
                })
            }
        }
    }

    fn reopen(&self) -> V2Result<()> {
        if let Self::File { path, handle } = self {
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent)?;
                }
            }
            let file = OpenOptions::new().create(true).append(true).open(path)?;
            handle.store(Some(Arc::new(Mutex::new(file))));
        }
        Ok(())
    }

    fn close_sink(&self) {
        if let Self::File { handle, .. } = self {
            handle.store(None);
        }
    }

    fn write_line(&self, line: &str) {
        match self {
            Self::None => {}
            Self::Console => {
                tracing::info!(target: "v2ray", "{line}");
            }
            Self::File { handle, .. } => {
                if let Some(file_arc) = handle.load_full() {
                    let mut g = file_arc.lock();
                    let _ = writeln!(g, "{line}");
                    let _ = g.flush();
                }
            }
        }
    }
}

/// V2Ray logging service (`v2ray.core.app.log.Config`) supporting `tracing` initialization,
/// access & error log formatting, atomic file reopening (`RestartLogger`), and `FollowLog` streaming.
pub struct LogService {
    error_level: Severity,
    error_sink: SinkTarget,
    access_sink: SinkTarget,
    follow_tx: broadcast::Sender<String>,
}

static TRACING_INIT: OnceLock<()> = OnceLock::new();

impl LogService {
    pub fn new(cfg: &LogProtoConfig, env: &AppEnv) -> V2Result<Self> {
        let base_dir = env.fs().base_dir();
        let error_level = cfg
            .error
            .as_ref()
            .and_then(|s| Severity::try_from(s.level).ok())
            .unwrap_or(Severity::Warning);

        let error_sink = SinkTarget::from_spec(cfg.error.as_ref(), base_dir)?;
        let access_sink = SinkTarget::from_spec(cfg.access.as_ref(), base_dir)?;
        let (follow_tx, _) = broadcast::channel(256);

        Ok(Self {
            error_level,
            error_sink,
            access_sink,
            follow_tx,
        })
    }

    pub fn severity_to_tracing_filter(sev: Severity, sink_disabled: bool) -> LevelFilter {
        if sink_disabled {
            return LevelFilter::OFF;
        }
        match sev {
            Severity::Debug => LevelFilter::from_level(Level::DEBUG),
            Severity::Info => LevelFilter::from_level(Level::INFO),
            Severity::Warning | Severity::Unknown => LevelFilter::from_level(Level::WARN),
            Severity::Error => LevelFilter::from_level(Level::ERROR),
        }
    }

    fn should_emit_error(&self, sev: Severity) -> bool {
        if matches!(self.error_sink, SinkTarget::None) || sev == Severity::Unknown {
            return false;
        }
        // In `v2ray.core.common.log.Severity`: Error=1, Warning=2, Info=3, Debug=4
        (sev as i32) <= (self.error_level as i32)
    }

    fn init_global_tracing_once(&self) {
        let filter = Self::severity_to_tracing_filter(
            self.error_level,
            matches!(self.error_sink, SinkTarget::None),
        );
        TRACING_INIT.get_or_init(|| {
            let _ = tracing_subscriber::fmt()
                .with_max_level(filter)
                .with_target(false)
                .try_init();
        });
    }
}

#[async_trait]
impl Feature for LogService {
    fn name(&self) -> &'static str {
        "app-log"
    }

    async fn start(&self) -> V2Result<()> {
        self.init_global_tracing_once();
        self.restart_logger()
    }

    async fn close(&self) -> V2Result<()> {
        self.error_sink.close_sink();
        self.access_sink.close_sink();
        Ok(())
    }
}

#[async_trait]
impl LogController for LogService {
    fn restart_logger(&self) -> V2Result<()> {
        self.error_sink
            .reopen()
            .map_err(|e| V2Error::other(format!("failed to open error log: {e}")))?;
        self.access_sink
            .reopen()
            .map_err(|e| V2Error::other(format!("failed to open access log: {e}")))?;
        Ok(())
    }

    fn subscribe_logs(&self) -> broadcast::Receiver<String> {
        self.follow_tx.subscribe()
    }

    fn record_error(&self, severity: Severity, message: &str) {
        if !self.should_emit_error(severity) {
            return;
        }
        let line = format!("[{}] {}", severity.as_str_name(), message);
        self.error_sink.write_line(&line);
        if self.follow_tx.receiver_count() > 0 {
            let _ = self.follow_tx.send(line);
        }
    }

    fn record_access(&self, from: &str, to: &str, status: &str, reason: &str) {
        if matches!(self.access_sink, SinkTarget::None) {
            return;
        }
        let line = if reason.is_empty() {
            format!("{from} {status} {to}")
        } else {
            format!("{from} {status} {to} [{reason}]")
        };
        self.access_sink.write_line(&line);
        if self.follow_tx.receiver_count() > 0 {
            let _ = self.follow_tx.send(line);
        }
    }
}

pub fn register(reg: &mut ComponentRegistry) {
    reg.register_app(
        "v2ray.core.app.log.Config",
        |any: &Any, env: AppEnv, handle: InstanceHandle| -> V2Result<()> {
            let cfg: LogProtoConfig = unpack_any(any)?;
            let svc = Arc::new(LogService::new(&cfg, &env)?);
            handle.add_feature::<dyn LogController>(Arc::clone(&svc) as _, svc)
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use v2ray_core::{DeferredStorageController, RootEnv, SandboxedFileSystem};
    use tokio_util::sync::CancellationToken;

    #[tokio::test]
    async fn test_log_service_file_rotation_and_follow_stream() {
        let dir = std::env::temp_dir().join(format!("v2ray_log_test_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();

        let fs: Arc<dyn v2ray_core::FileSystemCapability> =
            Arc::new(SandboxedFileSystem::new(&dir));
        let (_ctrl, persist) = DeferredStorageController::new();
        let root_env = RootEnv::new(fs, persist, CancellationToken::new());
        let app_env = root_env.app_environment("v2ray.core.app.log.Config");

        let cfg = LogProtoConfig {
            error: Some(LogSpecification {
                r#type: LogType::File as i32,
                level: Severity::Info as i32,
                path: "error.log".into(),
            }),
            access: Some(LogSpecification {
                r#type: LogType::File as i32,
                level: Severity::Unknown as i32,
                path: "access.log".into(),
            }),
        };

        let svc = LogService::new(&cfg, &app_env).unwrap();
        svc.start().await.unwrap();

        let mut rx = svc.subscribe_logs();
        svc.record_error(Severity::Debug, "filtered debug");
        svc.record_error(Severity::Info, "started cleanly");
        svc.record_access("127.0.0.1:50000", "tcp:example.com:443", "accepted", "proxy");

        assert_eq!(rx.recv().await.unwrap(), "[Info] started cleanly");
        assert_eq!(
            rx.recv().await.unwrap(),
            "127.0.0.1:50000 accepted tcp:example.com:443 [proxy]"
        );

        let err_content = std::fs::read_to_string(dir.join("error.log")).unwrap();
        assert!(err_content.contains("[Info] started cleanly"));
        assert!(!err_content.contains("filtered debug"));

        // Simulate logrotate deletion + RestartLogger
        std::fs::remove_file(dir.join("error.log")).unwrap();
        svc.restart_logger().unwrap();
        svc.record_error(Severity::Error, "after rotate");
        let rotated = std::fs::read_to_string(dir.join("error.log")).unwrap();
        assert!(rotated.contains("[Error] after rotate"));

        svc.close().await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
