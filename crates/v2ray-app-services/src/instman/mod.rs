use async_trait::async_trait;
use prost_types::Any;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::RwLock;
use v2ray_common::{V2Error, V2Result};
use v2ray_core::{
    AppEnv, ComponentRegistry, Feature, FileSystemCapability, Instance, InstanceHandle,
    InstanceManagement,
};
use v2ray_proto::unpack_any;
use v2ray_proto::v2ray::core::app::instman::Config as InstmanProtoConfig;

/// Multi-instance lifecycle manager (`v2ray.core.app.instman.Config`).
///
/// Fixes 3 defects in Go `app/instman/instman.go`:
/// 1. Holds only a weak `InstanceHandle` to the host `InstanceKernel` (0 `Arc` reference cycles).
/// 2. Guards child instances behind an async `RwLock` (Go's unguarded `map[string]*core.Instance` races on concurrent gRPC calls).
/// 3. Cleanly returns `V2Error::NotFound` on unknown instance names (Go nil-pointer panics on `StartInstance`/`StopInstance`)
///    and shuts down all managed child instances when the parent `Instance` closes.
pub struct InstanceManager {
    parent_handle: InstanceHandle,
    fs: Arc<dyn FileSystemCapability>,
    children: RwLock<HashMap<String, Instance>>,
}

impl InstanceManager {
    pub fn new(env: &AppEnv, parent_handle: InstanceHandle) -> Self {
        Self {
            parent_handle,
            fs: Arc::clone(env.fs()),
            children: RwLock::new(HashMap::new()),
        }
    }
}

#[async_trait]
impl Feature for InstanceManager {
    fn name(&self) -> &'static str {
        "app-instman"
    }

    async fn close(&self) -> V2Result<()> {
        let drained: Vec<Instance> = {
            let mut g = self.children.write().await;
            g.drain().map(|(_, inst)| inst).collect()
        };
        let mut first_err = None;
        for inst in drained {
            if let Err(e) = inst.close().await {
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        }
        if let Some(e) = first_err {
            return Err(e);
        }
        Ok(())
    }
}

#[async_trait]
impl InstanceManagement for InstanceManager {
    async fn list_instances(&self) -> V2Result<Vec<String>> {
        let g = self.children.read().await;
        let mut names: Vec<String> = g.keys().cloned().collect();
        names.sort();
        Ok(names)
    }

    async fn add_instance(&self, name: &str, config_type: &str, content: &[u8]) -> V2Result<()> {
        if name.is_empty() {
            return Err(V2Error::config("child instance name must not be empty"));
        }
        let registry = self
            .parent_handle
            .registry()
            .ok_or_else(|| V2Error::other("parent instance already dropped"))?;

        let fmt = if config_type.is_empty() {
            "auto"
        } else {
            config_type
        };
        let master_cfg = registry.load_config(fmt, content, Some(&self.fs), false)?;
        let child = Instance::new_with_fs(master_cfg, registry, Arc::clone(&self.fs)).await?;

        let replaced = self.children.write().await.insert(name.to_owned(), child);
        if let Some(old) = replaced {
            let _ = old.close().await;
        }
        Ok(())
    }

    async fn start_instance(&self, name: &str) -> V2Result<()> {
        let g = self.children.read().await;
        let inst = g
            .get(name)
            .ok_or_else(|| V2Error::NotFound(format!("managed instance `{name}` not found")))?;
        inst.start().await
    }

    async fn stop_instance(&self, name: &str) -> V2Result<()> {
        let g = self.children.read().await;
        let inst = g
            .get(name)
            .ok_or_else(|| V2Error::NotFound(format!("managed instance `{name}` not found")))?;
        inst.close().await
    }

    async fn unmanage_instance(&self, name: &str) -> V2Result<()> {
        let removed = self.children.write().await.remove(name);
        if removed.is_none() {
            return Err(V2Error::NotFound(format!(
                "managed instance `{name}` not found"
            )));
        }
        Ok(())
    }
}

pub fn register(reg: &mut ComponentRegistry) {
    reg.register_app(
        "v2ray.core.app.instman.Config",
        |any: &Any, env: AppEnv, handle: InstanceHandle| -> V2Result<()> {
            let _cfg: InstmanProtoConfig = unpack_any(any)?;
            let mgr = Arc::new(InstanceManager::new(&env, handle.clone()));
            handle.add_feature::<dyn InstanceManagement>(Arc::clone(&mgr) as _, mgr)
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use prost::Message;
    use v2ray_proto::pack_any;
    use v2ray_proto::v2ray::core::Config as MasterConfig;

    #[tokio::test]
    async fn test_instance_manager_lifecycle_without_reference_cycles() {
        let mut reg = ComponentRegistry::new();
        super::register(&mut reg);
        reg.register_format_loader(v2ray_core::ConfigFormatLoader {
            name: "protobuf",
            extensions: &[".pb"],
            load: Arc::new(|bytes, _fs, _restricted, _reg| {
                MasterConfig::decode(bytes).map_err(V2Error::from)
            }),
        });
        let reg = Arc::new(reg);

        let host_cfg = MasterConfig {
            app: vec![pack_any(&InstmanProtoConfig {})],
            ..Default::default()
        };
        let host = Instance::new(host_cfg, Arc::clone(&reg)).await.unwrap();
        host.start().await.unwrap();

        let instman = host.get_feature::<dyn InstanceManagement>().unwrap();
        assert!(instman.list_instances().await.unwrap().is_empty());

        let child_bytes = MasterConfig::default().encode_to_vec();
        instman
            .add_instance("worker-1", "protobuf", &child_bytes)
            .await
            .unwrap();
        assert_eq!(
            instman.list_instances().await.unwrap(),
            vec!["worker-1".to_owned()]
        );

        instman.start_instance("worker-1").await.unwrap();
        instman.stop_instance("worker-1").await.unwrap();
        assert!(instman.start_instance("nonexistent").await.is_err());

        instman.unmanage_instance("worker-1").await.unwrap();
        assert!(instman.list_instances().await.unwrap().is_empty());

        let weak_kernel = host.handle();
        drop(instman);
        host.close().await.unwrap();
        drop(host);
        // Zero reference cycles: InstanceKernel must be dropped immediately!
        assert!(weak_kernel.upgrade().is_none());
    }
}
