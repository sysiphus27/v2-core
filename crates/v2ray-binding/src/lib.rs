#![forbid(unsafe_code)]

use parking_lot::Mutex;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use v2ray_common::{V2Error, V2Result};
use v2ray_core::{
    ComponentRegistry, FileSystemCapability, Instance, InstanceManagement, SandboxedFileSystem,
};
use v2ray_distro::build_standard_distro;
use v2ray_proto::pack_any;
use v2ray_proto::v2ray::core::app::commander::Config as CommanderConfig;
use v2ray_proto::v2ray::core::app::dispatcher::Config as DispatcherConfig;
use v2ray_proto::v2ray::core::app::instman::command::Config as InstManCmdConfig;
use v2ray_proto::v2ray::core::app::instman::Config as InstManConfig;
use v2ray_proto::v2ray::core::app::proxyman::{
    InboundConfig, OutboundConfig, ReceiverConfig,
};
use v2ray_proto::v2ray::core::app::router::{Config as RouterConfig, RoutingRule};
use v2ray_proto::v2ray::core::common::net::{ip_or_domain, IpOrDomain, PortRange};
use v2ray_proto::v2ray::core::proxy::dokodemo::Config as DokodemoConfig;
use v2ray_proto::v2ray::core::{Config as MasterConfig, InboundHandlerConfig};

static NEXT_HANDLE_ID: AtomicU64 = AtomicU64::new(1);

/// Sandboxed host/mobile binding engine (eliminates Go `v2binding/startUp.go:22` global `os.Chdir` pollution).
///
/// Mirrors Go's resilient dual-layer architecture:
/// - A non-crashing host API instance (`127.0.0.1:<port>`, default `10999`) running `Commander` + `InstanceManagement`,
/// - Plus managed child instances (`default`, etc.) and `<basedir>/last_err.txt` diagnostic persistence.
pub struct V2BindingEngine {
    base_dir: PathBuf,
    registry: Arc<ComponentRegistry>,
    instances: Mutex<HashMap<u64, Arc<Instance>>>,
}

impl V2BindingEngine {
    pub fn new(base_dir: impl Into<PathBuf>) -> V2Result<Self> {
        Ok(Self {
            base_dir: base_dir.into(),
            registry: build_standard_distro()?,
            instances: Mutex::new(HashMap::new()),
        })
    }

    #[inline]
    pub fn base_dir(&self) -> &Path {
        &self.base_dir
    }

    fn sandboxed_fs(&self) -> Arc<dyn FileSystemCapability> {
        Arc::new(SandboxedFileSystem::new(self.base_dir.clone()))
    }

    fn record_last_error(&self, err: &V2Error) {
        let _ = std::fs::create_dir_all(&self.base_dir);
        let _ = std::fs::write(self.base_dir.join("last_err.txt"), err.to_string());
    }

    fn clear_last_error(&self) {
        let p = self.base_dir.join("last_err.txt");
        if p.exists() {
            let _ = std::fs::remove_file(p);
        }
    }

    /// Start a standalone sandboxed V2Ray instance from raw configuration bytes (`"auto"`, `"json"`, `"jsonv5"`, `"yaml"`, `"toml"`, `"protobuf"`).
    pub async fn start_instance_from_bytes(
        &self,
        format: &str,
        config_bytes: &[u8],
    ) -> V2Result<u64> {
        let fs = self.sandboxed_fs();
        let res = async {
            let cfg = self
                .registry
                .load_config(format, config_bytes, Some(&fs), false)?;
            let inst = Instance::new_with_fs(cfg, Arc::clone(&self.registry), fs).await?;
            inst.start().await?;
            Ok::<Instance, V2Error>(inst)
        }
        .await;

        match res {
            Ok(inst) => {
                self.clear_last_error();
                let id = NEXT_HANDLE_ID.fetch_add(1, Ordering::Relaxed);
                self.instances.lock().insert(id, Arc::new(inst));
                Ok(id)
            }
            Err(err) => {
                self.record_last_error(&err);
                Err(err)
            }
        }
    }

    /// Start the host `Commander` + `InstanceManagement` API control-plane instance on `127.0.0.1:<api_port>`
    /// (Go `StartAPIInstance(basedir)` equivalent, defaulting to port `10999`, without calling `os.Chdir`!).
    pub async fn start_api_instance(&self, api_port: u16) -> V2Result<u64> {
        let host_cfg = MasterConfig {
            inbound: vec![InboundHandlerConfig {
                tag: "api-in".into(),
                receiver_settings: Some(pack_any(&ReceiverConfig {
                    port_range: Some(PortRange {
                        from: u32::from(api_port),
                        to: u32::from(api_port),
                    }),
                    listen: Some(IpOrDomain {
                        address: Some(ip_or_domain::Address::Ip(vec![127, 0, 0, 1])),
                    }),
                    ..Default::default()
                })),
                proxy_settings: Some(pack_any(&DokodemoConfig {
                    address: Some(IpOrDomain {
                        address: Some(ip_or_domain::Address::Ip(vec![127, 0, 0, 1])),
                    }),
                    port: u32::from(api_port),
                    networks: vec![v2ray_proto::v2ray::core::common::net::Network::Tcp as i32],
                    ..Default::default()
                })),
            }],
            outbound: Vec::new(),
            app: vec![
                pack_any(&DispatcherConfig::default()),
                pack_any(&InboundConfig::default()),
                pack_any(&OutboundConfig::default()),
                pack_any(&RouterConfig {
                    rule: vec![RoutingRule {
                        inbound_tag: vec!["api-in".into()],
                        target_tag: Some(
                            v2ray_proto::v2ray::core::app::router::routing_rule::TargetTag::Tag(
                                "api".into(),
                            ),
                        ),
                        ..Default::default()
                    }],
                    ..Default::default()
                }),
                pack_any(&InstManConfig::default()),
                pack_any(&CommanderConfig {
                    tag: "api".into(),
                    service: vec![pack_any(&InstManCmdConfig::default())],
                }),
            ],
            ..Default::default()
        };

        let fs = self.sandboxed_fs();
        let inst = match Instance::new_with_fs(host_cfg, Arc::clone(&self.registry), fs).await {
            Ok(inst) => inst,
            Err(err) => {
                self.record_last_error(&err);
                return Err(err);
            }
        };
        if let Err(err) = inst.start().await {
            self.record_last_error(&err);
            return Err(err);
        }

        // If `<base_dir>/config.json` exists, load it as the managed `"default"` child instance
        let default_cfg_path = self.base_dir.join("config.json");
        if default_cfg_path.exists() {
            if let Ok(bytes) = std::fs::read(&default_cfg_path) {
                if let Some(im) = inst.get_feature::<dyn InstanceManagement>() {
                    if let Err(err) = im.add_instance("default", "auto", &bytes).await {
                        self.record_last_error(&err);
                    } else if let Err(err) = im.start_instance("default").await {
                        self.record_last_error(&err);
                    }
                }
            }
        }

        let id = NEXT_HANDLE_ID.fetch_add(1, Ordering::Relaxed);
        self.instances.lock().insert(id, Arc::new(inst));
        Ok(id)
    }

    pub fn get_instance(&self, id: u64) -> Option<Arc<Instance>> {
        self.instances.lock().get(&id).cloned()
    }

    pub async fn stop_instance(&self, id: u64) -> V2Result<()> {
        let inst = self
            .instances
            .lock()
            .remove(&id)
            .ok_or_else(|| V2Error::NotFound(format!("binding instance handle `{id}` not found")))?;
        inst.close().await
    }

    pub async fn stop_all(&self) -> V2Result<()> {
        let drained: Vec<Arc<Instance>> = self.instances.lock().drain().map(|(_, v)| v).collect();
        for inst in drained {
            inst.close().await?;
        }
        Ok(())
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
        let dir = std::env::temp_dir().join(format!("v2ray_binding_{prefix}_{nanos}"));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[tokio::test]
    async fn test_binding_sandbox_does_not_mutate_process_cwd_and_records_last_err() {
        let cwd_before = std::env::current_dir().unwrap();
        let dir = unique_tmp_dir("sandbox");
        let engine = V2BindingEngine::new(&dir).unwrap();

        // 1. Invalid config writes `<basedir>/last_err.txt` without panicking or changing cwd
        let err = engine
            .start_instance_from_bytes("json", b"{ invalid json")
            .await
            .unwrap_err();
        assert!(err.to_string().len() > 0);
        assert!(dir.join("last_err.txt").exists());
        assert_eq!(std::env::current_dir().unwrap(), cwd_before);

        // 2. Valid config clears `last_err.txt`, boots cleanly, and tears down cleanly
        let handle = engine
            .start_instance_from_bytes(
                "json",
                br#"{"outbounds":[{"tag":"direct","protocol":"freedom"}]}"#,
            )
            .await
            .unwrap();
        assert!(!dir.join("last_err.txt").exists());
        engine.stop_instance(handle).await.unwrap();

        // 3. Host API instance (`Commander` + `InstanceManagement`) boots on ephemeral port 0
        let api_handle = engine.start_api_instance(0).await.unwrap();
        assert!(engine.get_instance(api_handle).is_some());
        engine.stop_all().await.unwrap();

        assert_eq!(std::env::current_dir().unwrap(), cwd_before);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
