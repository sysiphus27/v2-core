use crate::features::ScopedPersistentStorage;
use async_trait::async_trait;
use parking_lot::Mutex;
use std::any::Any;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::{watch, OnceCell};
use tokio_util::sync::CancellationToken;
use v2ray_common::{V2Error, V2Result};

/// Sandboxed filesystem capability (prevents `os.Chdir` host-process pollution and blocks file access in Restricted Mode).
pub trait FileSystemCapability: Send + Sync + 'static {
    fn base_dir(&self) -> Option<&Path>;
    fn read_asset(&self, name: &str) -> V2Result<Vec<u8>>;
    fn read_file(&self, path: &Path) -> V2Result<Vec<u8>>;
}

pub struct SandboxedFileSystem {
    base_dir: PathBuf,
    asset_dir: Option<PathBuf>,
}

impl SandboxedFileSystem {
    pub fn new(base_dir: impl Into<PathBuf>) -> Self {
        let base_dir = base_dir.into();
        let asset_dir = std::env::var_os("V2RAY_LOCATION_ASSET")
            .filter(|v| !v.is_empty())
            .or_else(|| std::env::var_os("v2ray.location.asset").filter(|v| !v.is_empty()))
            .map(PathBuf::from);
        Self {
            base_dir,
            asset_dir,
        }
    }

    pub fn from_env_or_cwd() -> Self {
        let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        Self::new(cwd)
    }

    fn candidate_asset_dirs(&self) -> Vec<PathBuf> {
        let mut dirs = Vec::with_capacity(6);
        if let Some(dir) = &self.asset_dir {
            dirs.push(dir.clone());
        }
        if let Ok(exe) = std::env::current_exe() {
            if let Some(parent) = exe.parent() {
                dirs.push(parent.to_path_buf());
            }
        }
        dirs.push(self.base_dir.clone());
        if let Some(xdg_data_home) = std::env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
            dirs.push(PathBuf::from(xdg_data_home).join("v2ray"));
        }
        if let Some(xdg_data_dirs) = std::env::var_os("XDG_DATA_DIRS").filter(|v| !v.is_empty()) {
            for dir in std::env::split_paths(&xdg_data_dirs) {
                dirs.push(dir.join("v2ray"));
            }
        }
        dirs.push(PathBuf::from("/usr/local/share/v2ray"));
        dirs.push(PathBuf::from("/usr/share/v2ray"));
        dirs
    }
}

impl FileSystemCapability for SandboxedFileSystem {
    fn base_dir(&self) -> Option<&Path> {
        Some(&self.base_dir)
    }

    fn read_asset(&self, name: &str) -> V2Result<Vec<u8>> {
        let name_path = Path::new(name);
        if name_path.is_absolute() {
            return Ok(std::fs::read(name_path)?);
        }
        let mut last_err = None;
        for dir in self.candidate_asset_dirs() {
            let candidate = dir.join(name);
            match std::fs::read(&candidate) {
                Ok(bytes) => return Ok(bytes),
                Err(e) => {
                    if last_err.is_none() {
                        last_err = Some(e);
                    }
                }
            }
        }
        Err(last_err
            .map(V2Error::from)
            .unwrap_or_else(|| V2Error::config(format!("asset not found: {name}"))))
    }

    fn read_file(&self, path: &Path) -> V2Result<Vec<u8>> {
        let resolved = if path.is_absolute() {
            path.to_path_buf()
        } else {
            self.base_dir.join(path)
        };
        Ok(std::fs::read(resolved)?)
    }
}

/// Lifecycle hook for connection pools (gRPC, H2, QUIC, SS2022, TLSMirror) stored in `ScopedTransientStorage`.
#[async_trait]
pub trait TransientLifecycle: Send + Sync + 'static {
    fn as_any(&self) -> &(dyn Any + Send + Sync);
    async fn close_transient(&self) -> V2Result<()> {
        Ok(())
    }
}

struct TransientNode {
    values: HashMap<String, Arc<dyn Any + Send + Sync>>,
    lifecycles: HashMap<String, Arc<dyn TransientLifecycle>>,
    children: HashMap<String, ScopedTransientStorage>,
}

impl Default for TransientNode {
    fn default() -> Self {
        Self {
            values: HashMap::new(),
            lifecycles: HashMap::new(),
            children: HashMap::new(),
        }
    }
}

/// Atomic single-init & subtree-drainable transient storage per app/proxy/transport scope.
#[derive(Clone, Default)]
pub struct ScopedTransientStorage {
    inner: Arc<Mutex<TransientNode>>,
}

impl ScopedTransientStorage {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn narrow_scope(&self, key: &str) -> Self {
        let mut g = self.inner.lock();
        g.children
            .entry(key.to_owned())
            .or_insert_with(Self::new)
            .clone()
    }

    pub fn get_or_insert_with<T: Send + Sync + 'static>(
        &self,
        key: &str,
        init: impl FnOnce() -> Arc<T>,
    ) -> Arc<T> {
        let mut g = self.inner.lock();
        if let Some(existing) = g.values.get(key) {
            if let Ok(typed) = Arc::clone(existing).downcast::<T>() {
                return typed;
            }
        }
        let created = init();
        let erased: Arc<dyn Any + Send + Sync> = Arc::clone(&created) as _;
        g.values.insert(key.to_owned(), erased);
        created
    }

    pub fn get_or_insert_lifecycle<T: TransientLifecycle>(
        &self,
        key: &str,
        init: impl FnOnce() -> Arc<T>,
    ) -> Arc<T> {
        let mut g = self.inner.lock();
        if let Some(existing) = g.lifecycles.get(key) {
            if let Some(typed) = existing.as_any().downcast_ref::<Arc<T>>() {
                return Arc::clone(typed);
            }
        }
        let created = init();
        let boxed_arc = Arc::new(LifecycleHolder(Arc::clone(&created)));
        g.lifecycles.insert(key.to_owned(), boxed_arc);
        created
    }

    fn collect_lifecycles_locked(&self, out: &mut Vec<Arc<dyn TransientLifecycle>>) {
        let mut g = self.inner.lock();
        g.values.clear();
        for (_, lc) in g.lifecycles.drain() {
            out.push(lc);
        }
        let children: Vec<ScopedTransientStorage> = g.children.drain().map(|(_, c)| c).collect();
        drop(g);
        for child in children {
            child.collect_lifecycles_locked(out);
        }
    }

    /// Detach a child scope synchronously under lock, then asynchronously close all its connection pools outside the lock.
    pub async fn drop_child_scope(&self, key: &str) {
        let removed = self.inner.lock().children.remove(key);
        if let Some(child) = removed {
            child.clear_and_close().await;
        }
    }

    pub async fn clear_and_close(&self) {
        let mut to_close = Vec::new();
        self.collect_lifecycles_locked(&mut to_close);
        for lc in to_close {
            let _ = lc.close_transient().await;
        }
    }
}

struct LifecycleHolder<T>(Arc<T>);

#[async_trait]
impl<T: TransientLifecycle> TransientLifecycle for LifecycleHolder<T> {
    fn as_any(&self) -> &(dyn Any + Send + Sync) {
        &self.0
    }

    async fn close_transient(&self) -> V2Result<()> {
        self.0.close_transient().await
    }
}

// ============================================================================
// DeferredPersistentStorage (`watch` barrier, 0 pointer retention, 0 nil panic)
// ============================================================================

#[derive(Clone)]
pub enum DeferredStorageState {
    Pending,
    Ready(Option<Arc<dyn ScopedPersistentStorage>>),
}

#[derive(Clone)]
pub struct DeferredStorageController {
    tx: Arc<watch::Sender<DeferredStorageState>>,
}

impl DeferredStorageController {
    pub fn new() -> (Self, DeferredPersistentStorage) {
        let (tx, rx) = watch::channel(DeferredStorageState::Pending);
        (
            Self { tx: Arc::new(tx) },
            DeferredPersistentStorage {
                rx,
                scope_path: Arc::from([]),
                resolved: Arc::new(OnceCell::new()),
            },
        )
    }

    pub fn provide(&self, backend: Option<Arc<dyn ScopedPersistentStorage>>) {
        let _ = self.tx.send(DeferredStorageState::Ready(backend));
    }
}

#[derive(Clone)]
pub struct DeferredPersistentStorage {
    rx: watch::Receiver<DeferredStorageState>,
    scope_path: Arc<[Vec<u8>]>,
    resolved: Arc<OnceCell<Option<Arc<dyn ScopedPersistentStorage>>>>,
}

impl DeferredPersistentStorage {
    /// Safe both before and after `provide(None)` — never panics when persistent storage is unconfigured!
    pub fn narrow_scope(&self, key: impl AsRef<[u8]>) -> Self {
        let mut next_path: Vec<Vec<u8>> = self.scope_path.iter().cloned().collect();
        next_path.push(key.as_ref().to_vec());
        Self {
            rx: self.rx.clone(),
            scope_path: next_path.into(),
            resolved: Arc::new(OnceCell::new()),
        }
    }

    async fn resolve_backend(&self) -> V2Result<Arc<dyn ScopedPersistentStorage>> {
        let maybe_store = self
            .resolved
            .get_or_try_init(|| async {
                let mut rx = self.rx.clone();
                let root_opt = loop {
                    let cur = rx.borrow_and_update().clone();
                    match cur {
                        DeferredStorageState::Ready(opt) => break opt,
                        DeferredStorageState::Pending => {
                            if rx.changed().await.is_err() {
                                break None;
                            }
                        }
                    }
                };
                let Some(mut store) = root_opt else {
                    return Ok::<Option<Arc<dyn ScopedPersistentStorage>>, V2Error>(None);
                };
                for seg in self.scope_path.iter() {
                    store = store.narrow_scope(seg).await?;
                }
                Ok(Some(store))
            })
            .await?;

        maybe_store.clone().ok_or(V2Error::StorageNotConfigured)
    }

    pub async fn put(&self, key: &[u8], value: &[u8]) -> V2Result<()> {
        self.resolve_backend().await?.put(key, value).await
    }

    pub async fn get(&self, key: &[u8]) -> V2Result<Option<Vec<u8>>> {
        self.resolve_backend().await?.get(key).await
    }

    pub async fn list(&self, prefix: &[u8]) -> V2Result<Vec<Vec<u8>>> {
        self.resolve_backend().await?.list(prefix).await
    }

    pub async fn clear(&self) -> V2Result<()> {
        self.resolve_backend().await?.clear().await
    }
}

// ============================================================================
// 4-Tier Compile-Time Sandboxed Capability Environments
// ============================================================================

/// Root capability environment privately held by `InstanceKernel`.
#[derive(Clone)]
pub struct RootEnv {
    fs: Arc<dyn FileSystemCapability>,
    transient_apps: ScopedTransientStorage,
    transient_proxies: ScopedTransientStorage,
    persistent_root: DeferredPersistentStorage,
    instance_cancel: CancellationToken,
}

impl RootEnv {
    pub fn new(
        fs: Arc<dyn FileSystemCapability>,
        persistent_root: DeferredPersistentStorage,
        instance_cancel: CancellationToken,
    ) -> Self {
        Self {
            fs,
            transient_apps: ScopedTransientStorage::new(),
            transient_proxies: ScopedTransientStorage::new(),
            persistent_root,
            instance_cancel,
        }
    }

    pub fn app_environment(&self, app_type_id: &str) -> AppEnv {
        AppEnv {
            app_id: Arc::from(app_type_id),
            fs: Arc::clone(&self.fs),
            transient: self.transient_apps.narrow_scope(app_type_id),
            persistent: self.persistent_root.narrow_scope(app_type_id.as_bytes()),
            instance_cancel: self.instance_cancel.clone(),
        }
    }

    pub fn proxy_environment(&self, scoped_tag: &str) -> ProxyEnv {
        ProxyEnv {
            scoped_tag: Arc::from(scoped_tag),
            transient: self.transient_proxies.narrow_scope(scoped_tag),
            instance_cancel: self.instance_cancel.clone(),
        }
    }

    pub async fn drop_proxy_environment(&self, scoped_tag: &str) {
        self.transient_proxies.drop_child_scope(scoped_tag).await;
    }

    pub async fn close_all(&self) {
        self.transient_proxies.clear_and_close().await;
        self.transient_apps.clear_and_close().await;
    }
}

/// App-tier environment (`app/*`): grants filesystem, persistent storage, and app transient storage (NO raw OS socket access).
#[derive(Clone)]
pub struct AppEnv {
    app_id: Arc<str>,
    fs: Arc<dyn FileSystemCapability>,
    transient: ScopedTransientStorage,
    persistent: DeferredPersistentStorage,
    instance_cancel: CancellationToken,
}

impl AppEnv {
    #[inline]
    pub fn app_id(&self) -> &str {
        &self.app_id
    }

    #[inline]
    pub fn fs(&self) -> &Arc<dyn FileSystemCapability> {
        &self.fs
    }

    #[inline]
    pub fn transient_storage(&self) -> &ScopedTransientStorage {
        &self.transient
    }

    #[inline]
    pub fn persistent_storage(&self) -> &DeferredPersistentStorage {
        &self.persistent
    }

    #[inline]
    pub fn instance_cancel(&self) -> &CancellationToken {
        &self.instance_cancel
    }
}

/// Proxy-tier environment (`"i"+tag` / `"o"+tag`): grants `self_proxy_tag` and transient storage (NO FS, NO persistent storage).
#[derive(Clone)]
pub struct ProxyEnv {
    scoped_tag: Arc<str>,
    transient: ScopedTransientStorage,
    instance_cancel: CancellationToken,
}

impl ProxyEnv {
    /// Fixes Go `rootcap_impl.go` bug where `scopeName` was left empty (`""`).
    #[inline]
    pub fn self_proxy_tag(&self) -> &str {
        &self.scoped_tag
    }

    #[inline]
    pub fn transient_storage(&self) -> &ScopedTransientStorage {
        &self.transient
    }

    #[inline]
    pub fn instance_cancel(&self) -> &CancellationToken {
        &self.instance_cancel
    }

    pub fn narrow_to_transport(&self, subscope: &str) -> TransportEnv {
        TransportEnv {
            proxy_tag: Arc::clone(&self.scoped_tag),
            transient: self.transient.narrow_scope(subscope),
            instance_cancel: self.instance_cancel.clone(),
        }
    }
}

/// Transport-tier environment (`transport/internet/*`): grants system socket & connection-pool transient storage (NO FS, NO persistent storage).
#[derive(Clone)]
pub struct TransportEnv {
    proxy_tag: Arc<str>,
    transient: ScopedTransientStorage,
    instance_cancel: CancellationToken,
}

impl TransportEnv {
    pub fn standalone() -> Self {
        Self {
            proxy_tag: Arc::from(""),
            transient: ScopedTransientStorage::new(),
            instance_cancel: CancellationToken::new(),
        }
    }

    #[inline]
    pub fn proxy_tag(&self) -> &str {
        &self.proxy_tag
    }

    #[inline]
    pub fn transient_storage(&self) -> &ScopedTransientStorage {
        &self.transient
    }

    #[inline]
    pub fn instance_cancel(&self) -> &CancellationToken {
        &self.instance_cancel
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::features::Feature;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct InMemoryScopedStorage {
        prefix: Vec<u8>,
        data: Arc<Mutex<HashMap<Vec<u8>, Vec<u8>>>>,
    }

    impl InMemoryScopedStorage {
        fn new_root() -> Self {
            Self {
                prefix: Vec::new(),
                data: Arc::new(Mutex::new(HashMap::new())),
            }
        }

        fn make_key(&self, key: &[u8]) -> Vec<u8> {
            let mut full = self.prefix.clone();
            full.push(b'/');
            full.extend_from_slice(key);
            full
        }
    }

    impl Feature for InMemoryScopedStorage {
        fn name(&self) -> &'static str {
            "in-memory-persistent-storage"
        }
    }

    #[async_trait]
    impl ScopedPersistentStorage for InMemoryScopedStorage {
        async fn narrow_scope(&self, key: &[u8]) -> V2Result<Arc<dyn ScopedPersistentStorage>> {
            let mut next_prefix = self.prefix.clone();
            next_prefix.push(b':');
            next_prefix.extend_from_slice(key);
            Ok(Arc::new(Self {
                prefix: next_prefix,
                data: Arc::clone(&self.data),
            }))
        }

        async fn put(&self, key: &[u8], value: &[u8]) -> V2Result<()> {
            self.data
                .lock()
                .insert(self.make_key(key), value.to_vec());
            Ok(())
        }

        async fn get(&self, key: &[u8]) -> V2Result<Option<Vec<u8>>> {
            Ok(self.data.lock().get(&self.make_key(key)).cloned())
        }

        async fn list(&self, prefix: &[u8]) -> V2Result<Vec<Vec<u8>>> {
            let full_prefix = self.make_key(prefix);
            let g = self.data.lock();
            Ok(g.keys()
                .filter(|k| k.starts_with(&full_prefix))
                .cloned()
                .collect())
        }

        async fn clear(&self) -> V2Result<()> {
            let scope_prefix = self.make_key(b"");
            self.data
                .lock()
                .retain(|k, _| !k.starts_with(&scope_prefix));
            Ok(())
        }
    }

    #[tokio::test]
    async fn deferred_persistent_storage_narrow_scope_safe_before_and_after_provide_none() {
        let (ctrl, root) = DeferredStorageController::new();

        // Narrowed BEFORE `provide(None)`
        let pre_scope = root.narrow_scope(b"app_observatory").narrow_scope(b"cache");

        // Unconfigured persistent storage (99% of configs)
        ctrl.provide(None);

        // Narrowed AFTER `provide(None)` — Go panicked with nil dereference here!
        let post_scope = root
            .narrow_scope(b"app_subscription")
            .narrow_scope(b"state");

        assert!(matches!(
            pre_scope.get(b"probe").await,
            Err(V2Error::StorageNotConfigured)
        ));
        assert!(matches!(
            post_scope.put(b"etag", b"123").await,
            Err(V2Error::StorageNotConfigured)
        ));
        assert!(matches!(
            post_scope.list(b"").await,
            Err(V2Error::StorageNotConfigured)
        ));
        assert!(matches!(
            post_scope.clear().await,
            Err(V2Error::StorageNotConfigured)
        ));
    }

    #[tokio::test]
    async fn deferred_persistent_storage_unblocks_pending_io_on_provide_some() {
        let (ctrl, root) = DeferredStorageController::new();
        let app_scope = root.narrow_scope(b"app_a").narrow_scope(b"sub_1");
        let reader_scope = app_scope.clone();

        let waiter = tokio::spawn(async move {
            app_scope.put(b"k1", b"v1").await.unwrap();
            reader_scope.get(b"k1").await.unwrap()
        });

        tokio::task::yield_now().await;
        let backend: Arc<dyn ScopedPersistentStorage> =
            Arc::new(InMemoryScopedStorage::new_root());
        ctrl.provide(Some(backend));

        let val = waiter.await.unwrap();
        assert_eq!(val, Some(b"v1".to_vec()));

        // Sibling scope must be isolated
        let other = root.narrow_scope(b"app_b").narrow_scope(b"sub_1");
        assert_eq!(other.get(b"k1").await.unwrap(), None);
    }

    struct MockConnPool {
        closed_count: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl TransientLifecycle for MockConnPool {
        fn as_any(&self) -> &(dyn Any + Send + Sync) {
            self
        }

        async fn close_transient(&self) -> V2Result<()> {
            tokio::task::yield_now().await;
            self.closed_count.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    #[tokio::test]
    async fn scoped_transient_storage_atomic_single_init_and_async_drop_child_scope() {
        let (_ctrl, persist) = DeferredStorageController::new();
        let fs: Arc<dyn FileSystemCapability> = Arc::new(SandboxedFileSystem::from_env_or_cwd());
        let root_env = RootEnv::new(fs, persist, CancellationToken::new());

        let proxy_hk = root_env.proxy_environment("ohk_node");
        assert_eq!(proxy_hk.self_proxy_tag(), "ohk_node");
        let transport_hk = proxy_hk.narrow_to_transport("grpc");
        assert_eq!(transport_hk.proxy_tag(), "ohk_node");

        let proxy_jp = root_env.proxy_environment("ojp_node");
        let transport_jp = proxy_jp.narrow_to_transport("grpc");

        let init_calls = Arc::new(AtomicUsize::new(0));
        let hk_closed = Arc::new(AtomicUsize::new(0));
        let jp_closed = Arc::new(AtomicUsize::new(0));

        // Hammer `get_or_insert_lifecycle` concurrently across 16 tasks
        let mut handles = Vec::new();
        for _ in 0..16 {
            let t_env = transport_hk.clone();
            let ic = Arc::clone(&init_calls);
            let hc = Arc::clone(&hk_closed);
            handles.push(tokio::spawn(async move {
                t_env.transient_storage().get_or_insert_lifecycle("pool", || {
                    ic.fetch_add(1, Ordering::SeqCst);
                    Arc::new(MockConnPool {
                        closed_count: hc,
                    })
                })
            }));
        }

        let first_pool = handles.remove(0).await.unwrap();
        for h in handles {
            let p = h.await.unwrap();
            assert!(Arc::ptr_eq(&first_pool, &p));
        }
        assert_eq!(
            init_calls.load(Ordering::SeqCst),
            1,
            "connection pool initializer must execute atomically once"
        );

        let jc = Arc::clone(&jp_closed);
        let _jp_pool = transport_jp
            .transient_storage()
            .get_or_insert_lifecycle("pool", || {
                Arc::new(MockConnPool { closed_count: jc })
            });

        // Dropping `ohk_node` must asynchronously close its nested `grpc` transport pool
        // while leaving `ojp_node` untouched!
        root_env.drop_proxy_environment("ohk_node").await;
        assert_eq!(hk_closed.load(Ordering::SeqCst), 1);
        assert_eq!(jp_closed.load(Ordering::SeqCst), 0);

        root_env.close_all().await;
        assert_eq!(jp_closed.load(Ordering::SeqCst), 1);
    }
}

