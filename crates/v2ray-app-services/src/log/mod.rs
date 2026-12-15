use arc_swap::ArcSwapOption;
use async_trait::async_trait;
use parking_lot::Mutex;
use prost_types::Any;
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use tokio::sync::broadcast;
use tracing::field::{Field, Visit};
use tracing::{Event, Level, Subscriber};
use tracing_subscriber::filter::LevelFilter;
use tracing_subscriber::layer::{Context, SubscriberExt};
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::Layer;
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
    fn from_spec(
        spec: Option<&LogSpecification>,
        default_when_missing: SinkTarget,
        base_dir: Option<&Path>,
    ) -> V2Result<Self> {
        let Some(s) = spec else {
            return Ok(default_when_missing);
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
                // Write directly to stderr so emitting from inside `V2RayTracingLayer::on_event`
                // can never recurse back into `tracing`.
                let _ = writeln!(std::io::stderr(), "{line}");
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

struct SharedLogState {
    error_level: Severity,
    error_sink: SinkTarget,
    access_sink: SinkTarget,
    follow_tx: broadcast::Sender<String>,
}

impl SharedLogState {
    fn should_emit_error(&self, sev: Severity) -> bool {
        if matches!(self.error_sink, SinkTarget::None) || sev == Severity::Unknown {
            return false;
        }
        // In `v2ray.core.common.log.Severity`: Error=1, Warning=2, Info=3, Debug=4
        (sev as i32) <= (self.error_level as i32)
    }

    fn emit_error(&self, severity: Severity, message: &str) {
        if !self.should_emit_error(severity) {
            return;
        }
        let line = format!("[{}] {}", severity.as_str_name(), message);
        self.error_sink.write_line(&line);
        if self.follow_tx.receiver_count() > 0 {
            let _ = self.follow_tx.send(line);
        }
    }

    fn emit_access_line(&self, line: String) {
        if matches!(self.access_sink, SinkTarget::None) {
            return;
        }
        self.access_sink.write_line(&line);
        if self.follow_tx.receiver_count() > 0 {
            let _ = self.follow_tx.send(line);
        }
    }
}

static ACTIVE_LOG_STATE: OnceLock<ArcSwapOption<SharedLogState>> = OnceLock::new();
static TRACING_INIT: OnceLock<()> = OnceLock::new();

fn active_log_slot() -> &'static ArcSwapOption<SharedLogState> {
    ACTIVE_LOG_STATE.get_or_init(ArcSwapOption::empty)
}

struct EventMessageVisitor {
    message: Option<String>,
    fields: Vec<(String, String)>,
}

impl EventMessageVisitor {
    fn new() -> Self {
        Self {
            message: None,
            fields: Vec::new(),
        }
    }

    fn into_formatted(self) -> String {
        let mut out = self.message.unwrap_or_default();
        for (k, v) in self.fields {
            if !out.is_empty() {
                out.push(' ');
            }
            out.push_str(&k);
            out.push('=');
            out.push_str(&v);
        }
        out
    }
}

impl Visit for EventMessageVisitor {
    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            self.message = Some(value.to_owned());
        } else {
            self.fields.push((field.name().to_owned(), value.to_owned()));
        }
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        let rendered = format!("{value:?}");
        if field.name() == "message" {
            self.message = Some(rendered);
        } else {
            self.fields.push((field.name().to_owned(), rendered));
        }
    }
}

fn level_to_severity(level: &Level) -> Severity {
    match *level {
        Level::ERROR => Severity::Error,
        Level::WARN => Severity::Warning,
        Level::INFO => Severity::Info,
        Level::DEBUG | Level::TRACE => Severity::Debug,
    }
}

/// Hot-swappable `tracing_subscriber::Layer` routing workspace `tracing::*` events
/// to the active `LogService`'s configured file/console sinks and `FollowLog` subscribers.
#[derive(Debug, Default, Clone, Copy)]
pub struct V2RayTracingLayer;

impl<S: Subscriber> Layer<S> for V2RayTracingLayer {
    fn on_event(&self, event: &Event<'_>, _ctx: Context<'_, S>) {
        let Some(state) = active_log_slot().load_full() else {
            return;
        };

        let meta = event.metadata();
        let target = meta.target();
        let mut visitor = EventMessageVisitor::new();
        event.record(&mut visitor);
        let msg = visitor.into_formatted();

        if target == "v2ray::access" || target == "v2ray_access" {
            state.emit_access_line(msg);
            return;
        }

        let sev = level_to_severity(meta.level());
        state.emit_error(sev, &msg);
    }

    fn max_level_hint(&self) -> Option<LevelFilter> {
        // Keep dynamic filtering inside `on_event` so hot-swapping severity works at runtime.
        None
    }
}

fn ensure_global_layer_installed() {
    TRACING_INIT.get_or_init(|| {
        let _ = tracing_subscriber::registry()
            .with(V2RayTracingLayer)
            .try_init();
    });
}

/// V2Ray logging service (`v2ray.core.app.log.Config`) supporting a hot-swappable
/// `tracing_subscriber::Layer`, access & error log formatting, atomic file reopening
/// (`RestartLogger`), and live `FollowLog` streaming.
pub struct LogService {
    state: Arc<SharedLogState>,
}

impl LogService {
    pub fn new(cfg: &LogProtoConfig, env: &AppEnv) -> V2Result<Self> {
        let base_dir = env.fs().base_dir();
        let error_level = cfg
            .error
            .as_ref()
            .and_then(|s| Severity::try_from(s.level).ok())
            .filter(|&sev| sev != Severity::Unknown)
            .unwrap_or(Severity::Warning);

        // Align with Go `app/log/log.go`: missing `error` defaults to `Console` + `Warning`;
        // missing `access` defaults to `None`.
        let error_sink = SinkTarget::from_spec(cfg.error.as_ref(), SinkTarget::Console, base_dir)?;
        let access_sink = SinkTarget::from_spec(cfg.access.as_ref(), SinkTarget::None, base_dir)?;
        let (follow_tx, _) = broadcast::channel(256);

        Ok(Self {
            state: Arc::new(SharedLogState {
                error_level,
                error_sink,
                access_sink,
                follow_tx,
            }),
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
}

#[async_trait]
impl Feature for LogService {
    fn name(&self) -> &'static str {
        "app-log"
    }

    async fn start(&self) -> V2Result<()> {
        ensure_global_layer_installed();
        self.restart_logger()?;
        active_log_slot().store(Some(Arc::clone(&self.state)));
        Ok(())
    }

    async fn close(&self) -> V2Result<()> {
        let slot = active_log_slot();
        if let Some(cur) = slot.load_full() {
            if Arc::ptr_eq(&cur, &self.state) {
                slot.store(None);
            }
        }
        self.state.error_sink.close_sink();
        self.state.access_sink.close_sink();
        Ok(())
    }
}

#[async_trait]
impl LogController for LogService {
    fn restart_logger(&self) -> V2Result<()> {
        self.state
            .error_sink
            .reopen()
            .map_err(|e| V2Error::other(format!("failed to open error log: {e}")))?;
        self.state
            .access_sink
            .reopen()
            .map_err(|e| V2Error::other(format!("failed to open access log: {e}")))?;
        Ok(())
    }

    fn subscribe_logs(&self) -> broadcast::Receiver<String> {
        self.state.follow_tx.subscribe()
    }

    fn record_error(&self, severity: Severity, message: &str) {
        self.state.emit_error(severity, message);
    }

    fn record_access(&self, from: &str, to: &str, status: &str, reason: &str) {
        let line = if reason.is_empty() {
            format!("{from} {status} {to}")
        } else {
            format!("{from} {status} {to} [{reason}]")
        };
        self.state.emit_access_line(line);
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
    use tokio_util::sync::CancellationToken;
    use v2ray_core::{DeferredStorageController, RootEnv, SandboxedFileSystem};

    #[tokio::test]
    async fn test_log_service_file_rotation_tracing_layer_and_follow_stream() {
        let dir = std::env::temp_dir().join(format!("v2ray_log_test_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();

        let fs: Arc<dyn v2ray_core::FileSystemCapability> =
            Arc::new(SandboxedFileSystem::new(&dir));
        let (_ctrl, persist) = DeferredStorageController::new();
        let root_env = RootEnv::new(fs, persist, CancellationToken::new());
        let app_env = root_env.app_environment("v2ray.core.app.log.Config");

        // Verify Go defaults when `error` is omitted: Console + Warning.
        let default_svc = LogService::new(&LogProtoConfig::default(), &app_env).unwrap();
        assert!(matches!(default_svc.state.error_sink, SinkTarget::Console));
        assert_eq!(default_svc.state.error_level, Severity::Warning);
        assert!(matches!(default_svc.state.access_sink, SinkTarget::None));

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

        // Verify live `tracing::*` events flow through `V2RayTracingLayer` into file sink & `FollowLog`!
        let sub = tracing_subscriber::registry().with(V2RayTracingLayer);
        tracing::subscriber::with_default(sub, || {
            tracing::debug!("filtered-tracing-debug");
            tracing::warn!("traced-warning-event");
            tracing::info!(target: "v2ray::access", "10.0.0.1:1234 accepted tcp:example.org:80");
        });

        let msg1 = rx.recv().await.unwrap();
        assert!(msg1.contains("[Warning]") && msg1.contains("traced-warning-event"));
        let msg2 = rx.recv().await.unwrap();
        assert!(msg2.contains("10.0.0.1:1234 accepted tcp:example.org:80"));

        let err_content = std::fs::read_to_string(dir.join("error.log")).unwrap();
        assert!(err_content.contains("[Info] started cleanly"));
        assert!(err_content.contains("traced-warning-event"));
        assert!(!err_content.contains("filtered debug"));
        assert!(!err_content.contains("filtered-tracing-debug"));

        let access_content = std::fs::read_to_string(dir.join("access.log")).unwrap();
        assert!(access_content.contains("10.0.0.1:1234 accepted tcp:example.org:80"));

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
