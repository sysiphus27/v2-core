use crate::env::{
    DeferredStorageController, FileSystemCapability, ProxyEnv, RootEnv, SandboxedFileSystem,
};
use crate::features::{
    AtomicStatsCounter, Dispatcher, DnsClient, Feature, FeatureSlotTag, InboundManager, IpOption,
    OutboundManager, PickedRoute, PolicyManager, Router, RoutingContext, ScopedPersistentStorage,
    SessionPolicy, StatsBroadcastChannel, StatsManager, SystemPolicy,
};
use crate::registry::ComponentRegistry;
use async_trait::async_trait;
use dashmap::DashMap;
use parking_lot::{Mutex, RwLock};
use std::any::{Any, TypeId};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Weak};
use tokio::sync::Mutex as AsyncMutex;
use tokio_util::sync::CancellationToken;
use v2ray_common::{
    Destination, IoBuffer, LinkAsyncStream, MultiBuffer, Network, SessionContext, V2Error, V2Result,
};
use v2ray_proto::v2ray::core::{
    Config as MasterConfig, InboundHandlerConfig, OutboundHandlerConfig,
};

// ============================================================================
// TypedFeatureMap & Zero-Reflection Tuple Dependency Injection (`RequireDeps`)
// ============================================================================

#[derive(Default)]
pub struct TypedFeatureMap {
    ordered: Vec<Arc<dyn Feature>>,
    by_slot: HashMap<TypeId, Box<dyn Any + Send + Sync>>,
}

impl TypedFeatureMap {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert<Trait: ?Sized + FeatureSlotTag>(
        &mut self,
        trait_obj: Arc<Trait>,
        lifecycle_obj: Arc<dyn Feature>,
    ) {
        self.by_slot
            .insert(TypeId::of::<Trait>(), Box::new(trait_obj));
        let raw_addr = Arc::as_ptr(&lifecycle_obj) as *const () as usize;
        if !self
            .ordered
            .iter()
            .any(|f| (Arc::as_ptr(f) as *const () as usize) == raw_addr)
        {
            self.ordered.push(lifecycle_obj);
        }
    }

    #[inline]
    pub fn get<Trait: ?Sized + FeatureSlotTag>(&self) -> Option<Arc<Trait>> {
        self.by_slot
            .get(&TypeId::of::<Trait>())
            .and_then(|b| b.downcast_ref::<Arc<Trait>>())
            .cloned()
    }

    #[inline]
    pub fn contains<Trait: ?Sized + FeatureSlotTag>(&self) -> bool {
        self.by_slot.contains_key(&TypeId::of::<Trait>())
    }

    pub fn ordered_features(&self) -> Vec<Arc<dyn Feature>> {
        self.ordered.clone()
    }
}

pub trait RequireDeps: Sized + Send + 'static {
    fn try_resolve(map: &TypedFeatureMap) -> Option<Self>;
    fn missing_description(map: &TypedFeatureMap) -> String;
}

impl<T: ?Sized + FeatureSlotTag> RequireDeps for Arc<T> {
    #[inline]
    fn try_resolve(map: &TypedFeatureMap) -> Option<Self> {
        map.get::<T>()
    }

    fn missing_description(map: &TypedFeatureMap) -> String {
        if map.contains::<T>() {
            String::new()
        } else {
            T::SLOT_NAME.to_owned()
        }
    }
}

macro_rules! impl_tuple_deps {
    ($($T:ident),+) => {
        impl<$($T: ?Sized + FeatureSlotTag),+> RequireDeps for ($(Arc<$T>),+) {
            #[inline]
            fn try_resolve(map: &TypedFeatureMap) -> Option<Self> {
                Some(($(map.get::<$T>()?),+))
            }

            fn missing_description(map: &TypedFeatureMap) -> String {
                let mut missing = Vec::new();
                $(
                    if !map.contains::<$T>() {
                        missing.push($T::SLOT_NAME);
                    }
                )+
                missing.join(", ")
            }
        }
    };
}

impl_tuple_deps!(A, B);
impl_tuple_deps!(A, B, C);
impl_tuple_deps!(A, B, C, D);
impl_tuple_deps!(A, B, C, D, E);
impl_tuple_deps!(A, B, C, D, E, F);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KernelPhase {
    Bootstrapping,
    Sealed,
    Running,
    Closed,
}

struct PendingResolution {
    missing_desc: Box<dyn Fn(&TypedFeatureMap) -> String + Send>,
    try_take:
        Box<dyn FnMut(&TypedFeatureMap) -> Option<Box<dyn FnOnce() -> V2Result<()> + Send>> + Send>,
}

struct RegistryState {
    phase: KernelPhase,
    features: TypedFeatureMap,
    pending: Mutex<Vec<PendingResolution>>,
}

// ============================================================================
// InstanceKernel & Weak Cycle-Breaking InstanceHandle
// ============================================================================

pub struct InstanceKernel {
    state: RwLock<RegistryState>,
    lifecycle_lock: AsyncMutex<()>,
    root_env: RootEnv,
    storage_ctrl: DeferredStorageController,
    cancel: CancellationToken,
    registry: Arc<ComponentRegistry>,
}

/// Weak cycle-breaking handle passed to all internal Features, Proxies, and Transports.
#[derive(Clone)]
pub struct InstanceHandle {
    inner: Weak<InstanceKernel>,
}

impl InstanceHandle {
    #[inline]
    pub fn detached() -> Self {
        Self { inner: Weak::new() }
    }

    #[inline]
    pub fn upgrade(&self) -> Option<Arc<InstanceKernel>> {
        self.inner.upgrade()
    }

    #[inline]
    pub fn registry(&self) -> Option<Arc<ComponentRegistry>> {
        self.inner.upgrade().map(|k| Arc::clone(&k.registry))
    }

    #[inline]
    pub fn proxy_environment(&self, scoped_tag: &str) -> Option<ProxyEnv> {
        self.inner
            .upgrade()
            .map(|k| k.root_env.proxy_environment(scoped_tag))
    }

    pub async fn drop_proxy_environment(&self, scoped_tag: &str) {
        if let Some(k) = self.inner.upgrade() {
            k.root_env.drop_proxy_environment(scoped_tag).await;
        }
    }

    #[inline]
    pub fn get_feature<Trait: ?Sized + FeatureSlotTag>(&self) -> Option<Arc<Trait>> {
        let kernel = self.inner.upgrade()?;
        let g = kernel.state.read();
        g.features.get::<Trait>()
    }

    /// Re-entrant safe feature registration with lock-free fixpoint callback draining.
    pub fn add_feature<Trait: ?Sized + FeatureSlotTag>(
        &self,
        trait_obj: Arc<Trait>,
        lifecycle_obj: Arc<dyn Feature>,
    ) -> V2Result<()> {
        let kernel = self
            .inner
            .upgrade()
            .ok_or_else(|| V2Error::other("instance already dropped"))?;
        kernel.add_feature::<Trait>(trait_obj, lifecycle_obj)
    }

    /// Compile-time strongly-typed deferred dependency injection (`Sealed` gate prevents runtime data-race/leak).
    pub fn require_features<D, F>(&self, callback: F) -> V2Result<()>
    where
        D: RequireDeps,
        F: FnOnce(D) -> V2Result<()> + Send + 'static,
    {
        let kernel = self
            .inner
            .upgrade()
            .ok_or_else(|| V2Error::other("instance already dropped"))?;
        kernel.require_features(callback)
    }
}

impl InstanceKernel {
    pub fn handle(self: &Arc<Self>) -> InstanceHandle {
        InstanceHandle {
            inner: Arc::downgrade(self),
        }
    }

    pub fn add_feature<Trait: ?Sized + FeatureSlotTag>(
        &self,
        trait_obj: Arc<Trait>,
        lifecycle_obj: Arc<dyn Feature>,
    ) -> V2Result<()> {
        {
            let mut g = self.state.write();
            if g.phase == KernelPhase::Closed {
                return Err(V2Error::other("cannot add feature to closed instance"));
            }
            g.features.insert::<Trait>(trait_obj, lifecycle_obj);
        }
        self.drain_ready_resolutions()
    }

    fn drain_ready_resolutions(&self) -> V2Result<()> {
        loop {
            let ready_job = {
                let g = self.state.read();
                let mut pending = g.pending.lock();
                let mut found_idx = None;
                let mut job = None;
                for (i, item) in pending.iter_mut().enumerate() {
                    if let Some(thunk) = (item.try_take)(&g.features) {
                        found_idx = Some(i);
                        job = Some(thunk);
                        break;
                    }
                }
                if let Some(idx) = found_idx {
                    pending.remove(idx);
                }
                job
            };

            // CRITICAL: Execute callback OUTSIDE the RwLock so re-entrant `add_feature`
            // (e.g. `app/dns` registering `FakeDnsEngine`) or nested `require_features` never deadlocks!
            match ready_job {
                Some(thunk) => thunk()?,
                None => break,
            }
        }
        Ok(())
    }

    pub fn require_features<D, F>(&self, callback: F) -> V2Result<()>
    where
        D: RequireDeps,
        F: FnOnce(D) -> V2Result<()> + Send + 'static,
    {
        // Fast path: read lock
        let fast_deps = {
            let g = self.state.read();
            D::try_resolve(&g.features)
        };
        if let Some(deps) = fast_deps {
            return callback(deps);
        }

        // Slow path: upgrade to write lock, double-check before enqueuing
        let mut cb_opt = Some(callback);
        let immediate_deps = {
            let g = self.state.write();
            if let Some(deps) = D::try_resolve(&g.features) {
                Some(deps)
            } else {
                if g.phase != KernelPhase::Bootstrapping {
                    let missing = D::missing_description(&g.features);
                    return Err(V2Error::MissingFeature(missing));
                }
                let mut owned_cb = cb_opt.take();
                g.pending.lock().push(PendingResolution {
                    missing_desc: Box::new(|map| D::missing_description(map)),
                    try_take: Box::new(move |map| {
                        let deps = D::try_resolve(map)?;
                        let f = owned_cb.take()?;
                        Some(Box::new(move || f(deps)))
                    }),
                });
                None
            }
        };

        if let Some(deps) = immediate_deps {
            if let Some(cb) = cb_opt.take() {
                return cb(deps);
            }
        }
        Ok(())
    }
}

// ============================================================================
// 4 Default Fallback Features (Policy, Stats, Router, Local DNS)
// ============================================================================

pub struct DefaultPolicyManager;

impl Feature for DefaultPolicyManager {
    fn name(&self) -> &'static str {
        "default-policy-manager"
    }
}

impl PolicyManager for DefaultPolicyManager {
    fn for_level(&self, _level: u32) -> SessionPolicy {
        SessionPolicy::default()
    }

    fn for_system(&self) -> SystemPolicy {
        SystemPolicy::default()
    }
}

#[derive(Default)]
pub struct DefaultStatsManager {
    counters: DashMap<String, Arc<AtomicStatsCounter>>,
    channels: DashMap<String, Arc<StatsBroadcastChannel>>,
}

impl Feature for DefaultStatsManager {
    fn name(&self) -> &'static str {
        "default-stats-manager"
    }
}

impl StatsManager for DefaultStatsManager {
    fn register_counter(&self, name: &str) -> V2Result<Arc<AtomicStatsCounter>> {
        if self.counters.contains_key(name) {
            return Err(V2Error::config(format!("counter `{name}` already registered")));
        }
        let c = Arc::new(AtomicStatsCounter::new(0));
        self.counters.insert(name.to_owned(), Arc::clone(&c));
        Ok(c)
    }

    fn unregister_counter(&self, name: &str) -> V2Result<()> {
        self.counters.remove(name);
        Ok(())
    }

    fn get_counter(&self, name: &str) -> Option<Arc<AtomicStatsCounter>> {
        self.counters.get(name).map(|r| Arc::clone(r.value()))
    }

    fn visit_counters(&self, visitor: &mut dyn FnMut(&str, &Arc<AtomicStatsCounter>) -> bool) {
        for entry in self.counters.iter() {
            if !visitor(entry.key(), entry.value()) {
                break;
            }
        }
    }

    fn register_channel(&self, name: &str) -> V2Result<Arc<StatsBroadcastChannel>> {
        if self.channels.contains_key(name) {
            return Err(V2Error::config(format!("channel `{name}` already registered")));
        }
        let ch = Arc::new(StatsBroadcastChannel::new(64));
        self.channels.insert(name.to_owned(), Arc::clone(&ch));
        Ok(ch)
    }

    fn unregister_channel(&self, name: &str) -> V2Result<()> {
        self.channels.remove(name);
        Ok(())
    }

    fn get_channel(&self, name: &str) -> Option<Arc<StatsBroadcastChannel>> {
        self.channels.get(name).map(|r| Arc::clone(r.value()))
    }
}

pub struct DefaultRouter;

impl Feature for DefaultRouter {
    fn name(&self) -> &'static str {
        "default-router"
    }
}

#[async_trait]
impl Router for DefaultRouter {
    async fn pick_route(&self, _ctx: &mut RoutingContext) -> V2Result<PickedRoute> {
        Err(V2Error::NoRoute)
    }
}

pub struct LocalDnsClient;

impl Feature for LocalDnsClient {
    fn name(&self) -> &'static str {
        "local-system-dns"
    }
}

#[async_trait]
impl DnsClient for LocalDnsClient {
    async fn lookup_ip(&self, domain: &str, opt: IpOption) -> V2Result<Vec<IpAddr>> {
        if let Ok(ip) = domain.parse::<IpAddr>() {
            return Ok(vec![ip]);
        }
        let addrs = tokio::net::lookup_host((domain, 0)).await?;
        let mut out = Vec::new();
        for sa in addrs {
            let ip = sa.ip();
            if (ip.is_ipv4() && opt.ipv4_enable) || (ip.is_ipv6() && opt.ipv6_enable) {
                if !out.contains(&ip) {
                    out.push(ip);
                }
            }
        }
        if out.is_empty() {
            return Err(V2Error::NotFound(format!("DNS lookup returned no IPs for `{domain}`")));
        }
        Ok(out)
    }
}

// ============================================================================
// Sole Strong-Root `Instance` (7-Phase Deterministic Startup + Embedded SDK)
// ============================================================================

pub struct Instance {
    kernel: Arc<InstanceKernel>,
}

impl Instance {
    pub async fn new(
        config: MasterConfig,
        registry: Arc<ComponentRegistry>,
    ) -> V2Result<Self> {
        Self::new_with_fs(
            config,
            registry,
            Arc::new(SandboxedFileSystem::from_env_or_cwd()),
        )
        .await
    }

    pub async fn new_with_fs(
        config: MasterConfig,
        registry: Arc<ComponentRegistry>,
        fs: Arc<dyn FileSystemCapability>,
    ) -> V2Result<Self> {
        // Phase 1: RootEnv & watch-based DeferredPersistentStorage controller
        let cancel = CancellationToken::new();
        let (storage_ctrl, persistent_root) = DeferredStorageController::new();
        let root_env = RootEnv::new(fs, persistent_root, cancel.clone());

        let kernel = Arc::new(InstanceKernel {
            state: RwLock::new(RegistryState {
                phase: KernelPhase::Bootstrapping,
                features: TypedFeatureMap::new(),
                pending: Mutex::new(Vec::new()),
            }),
            lifecycle_lock: AsyncMutex::new(()),
            root_env,
            storage_ctrl,
            cancel,
            registry: Arc::clone(&registry),
        });
        if let Err(err) = Self::init_kernel(&kernel, &config, &registry).await {
            let ordered = {
                let mut g = kernel.state.write();
                g.phase = KernelPhase::Closed;
                g.features.ordered_features()
            };
            kernel.cancel.cancel();
            kernel.storage_ctrl.provide(None);
            for feat in ordered.into_iter().rev() {
                let _ = feat.close().await;
            }
            kernel.root_env.close_all().await;
            return Err(err);
        }

        Ok(Self { kernel })
    }

    async fn init_kernel(
        kernel: &Arc<InstanceKernel>,
        config: &MasterConfig,
        registry: &Arc<ComponentRegistry>,
    ) -> V2Result<()> {
        let handle = kernel.handle();

        // Phase 2: Instantiate all configured `app` features (fixpoint worklist drains `RequireDeps`)
        for app_any in &config.app {
            let type_id = v2ray_proto::strip_type_url(&app_any.type_url);
            let app_env = kernel.root_env.app_environment(type_id);
            registry.build_app(app_any, app_env, handle.clone())?;
        }

        // Phase 3: Inject the 4 default fallback features if omitted by user config
        if handle.get_feature::<dyn PolicyManager>().is_none() {
            let p = Arc::new(DefaultPolicyManager);
            handle.add_feature::<dyn PolicyManager>(Arc::clone(&p) as _, p)?;
        }
        if handle.get_feature::<dyn StatsManager>().is_none() {
            let s = Arc::new(DefaultStatsManager::default());
            handle.add_feature::<dyn StatsManager>(Arc::clone(&s) as _, s)?;
        }
        if handle.get_feature::<dyn Router>().is_none() {
            let r = Arc::new(DefaultRouter);
            handle.add_feature::<dyn Router>(Arc::clone(&r) as _, r)?;
        }
        if handle.get_feature::<dyn DnsClient>().is_none() {
            let d = Arc::new(LocalDnsClient);
            handle.add_feature::<dyn DnsClient>(Arc::clone(&d) as _, d)?;
        }

        // Phase 4: Verify zero unresolved dependencies and transition to `KernelPhase::Sealed`
        {
            let mut g = kernel.state.write();
            let pending = g.pending.lock();
            if !pending.is_empty() {
                let missing: Vec<String> = pending
                    .iter()
                    .map(|p| (p.missing_desc)(&g.features))
                    .collect();
                return Err(V2Error::MissingFeature(missing.join("; ")));
            }
            drop(pending);
            g.phase = KernelPhase::Sealed;
        }

        // Phase 5: Unblock `DeferredPersistentStorage` (`Ready(Some)` or `Ready(None)`)
        let persist_backend = handle.get_feature::<dyn ScopedPersistentStorage>();
        kernel.storage_ctrl.provide(persist_backend);

        // Phase 6: Build and register all inbound (`"i"+tag`) and outbound (`"o"+tag`) handlers
        if !config.inbound.is_empty() {
            let im = handle
                .get_feature::<dyn InboundManager>()
                .ok_or_else(|| V2Error::MissingFeature("InboundManager".into()))?;
            for in_cfg in &config.inbound {
                im.build_and_add_handler(in_cfg).await?;
            }
        }
        if !config.outbound.is_empty() {
            let om = handle
                .get_feature::<dyn OutboundManager>()
                .ok_or_else(|| V2Error::MissingFeature("OutboundManager".into()))?;
            for out_cfg in &config.outbound {
                om.build_and_add_handler(out_cfg).await?;
            }
        }

        Ok(())
    }

    pub async fn start_from_bytes(
        format: &str,
        bytes: &[u8],
        registry: Arc<ComponentRegistry>,
    ) -> V2Result<Self> {
        let fs: Arc<dyn FileSystemCapability> = Arc::new(SandboxedFileSystem::from_env_or_cwd());
        let cfg = registry.load_config(format, bytes, Some(&fs), false)?;
        let inst = Self::new_with_fs(cfg, registry, fs).await?;
        inst.start().await?;
        Ok(inst)
    }

    #[inline]
    pub fn handle(&self) -> InstanceHandle {
        self.kernel.handle()
    }

    #[inline]
    pub fn get_feature<Trait: ?Sized + FeatureSlotTag>(&self) -> Option<Arc<Trait>> {
        self.handle().get_feature::<Trait>()
    }

    pub async fn start(&self) -> V2Result<()> {
        let _guard = self.kernel.lifecycle_lock.lock().await;
        let ordered = {
            let mut g = self.kernel.state.write();
            if g.phase == KernelPhase::Closed {
                return Err(V2Error::other("cannot start closed instance"));
            }
            if g.phase == KernelPhase::Running {
                return Ok(());
            }
            g.phase = KernelPhase::Running;
            g.features.ordered_features()
        };
        for feat in ordered {
            if let Err(err) = feat.start().await {
                let _ = self.close_unlocked().await;
                return Err(err);
            }
        }
        Ok(())
    }

    pub async fn close(&self) -> V2Result<()> {
        let _guard = self.kernel.lifecycle_lock.lock().await;
        self.close_unlocked().await
    }

    async fn close_unlocked(&self) -> V2Result<()> {
        let ordered = {
            let mut g = self.kernel.state.write();
            if g.phase == KernelPhase::Closed {
                return Ok(());
            }
            g.phase = KernelPhase::Closed;
            g.features.ordered_features()
        };
        self.kernel.cancel.cancel();
        let mut first_err = None;
        for feat in ordered.into_iter().rev() {
            if let Err(e) = feat.close().await {
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        }
        self.kernel.root_env.close_all().await;
        if let Some(e) = first_err {
            return Err(e);
        }
        Ok(())
    }

    pub async fn add_inbound_handler(&self, cfg: &InboundHandlerConfig) -> V2Result<()> {
        let im = self
            .get_feature::<dyn InboundManager>()
            .ok_or_else(|| V2Error::MissingFeature("InboundManager".into()))?;
        im.build_and_add_handler(cfg).await
    }

    pub async fn remove_inbound_handler(&self, tag: &str) -> V2Result<()> {
        if tag.is_empty() {
            return Err(V2Error::config("inbound tag must not be empty"));
        }
        let im = self
            .get_feature::<dyn InboundManager>()
            .ok_or_else(|| V2Error::MissingFeature("InboundManager".into()))?;
        im.remove_handler(tag).await?;
        // Fix Go leak: clean up `"i"+tag` transient scope symmetrically!
        self.kernel
            .root_env
            .drop_proxy_environment(&format!("i{tag}"))
            .await;
        Ok(())
    }

    pub async fn add_outbound_handler(&self, cfg: &OutboundHandlerConfig) -> V2Result<()> {
        let om = self
            .get_feature::<dyn OutboundManager>()
            .ok_or_else(|| V2Error::MissingFeature("OutboundManager".into()))?;
        om.build_and_add_handler(cfg).await
    }

    pub async fn remove_outbound_handler(&self, tag: &str) -> V2Result<()> {
        if tag.is_empty() {
            return Err(V2Error::config("outbound tag must not be empty"));
        }
        let om = self
            .get_feature::<dyn OutboundManager>()
            .ok_or_else(|| V2Error::MissingFeature("OutboundManager".into()))?;
        om.remove_handler(tag).await?;
        self.kernel
            .root_env
            .drop_proxy_environment(&format!("o{tag}"))
            .await;
        Ok(())
    }

    /// In-process embedded Rust SDK stream dialer (`functions.go:Dial` equivalent).
    pub async fn dial_stream(&self, dest: Destination) -> V2Result<LinkAsyncStream> {
        let dispatcher = self
            .get_feature::<dyn Dispatcher>()
            .ok_or_else(|| V2Error::MissingFeature("Dispatcher".into()))?;
        let ctx = SessionContext::new();
        let link = dispatcher.dispatch(ctx, dest).await?;
        Ok(LinkAsyncStream::new(link))
    }

    /// In-process embedded Rust SDK UDP packet socket (`functions.go:DialUDP` equivalent).
    pub fn dial_udp(&self) -> V2Result<EmbeddedUdpSocket> {
        let dispatcher = self
            .get_feature::<dyn Dispatcher>()
            .ok_or_else(|| V2Error::MissingFeature("Dispatcher".into()))?;
        Ok(EmbeddedUdpSocket::new(dispatcher))
    }
}

/// Embedded asynchronous UDP socket routing each target destination through `Dispatcher`.
pub struct EmbeddedUdpSocket {
    dispatcher: Arc<dyn Dispatcher>,
    flows: Arc<AsyncMutex<HashMap<Destination, (u64, v2ray_common::PipeWriter)>>>,
    next_flow_id: std::sync::atomic::AtomicU64,
    cancel: CancellationToken,
    rx_tx: tokio::sync::mpsc::Sender<(Vec<u8>, Destination)>,
    rx: AsyncMutex<tokio::sync::mpsc::Receiver<(Vec<u8>, Destination)>>,
}

impl EmbeddedUdpSocket {
    pub fn new(dispatcher: Arc<dyn Dispatcher>) -> Self {
        let (rx_tx, rx) = tokio::sync::mpsc::channel(256);
        Self {
            dispatcher,
            flows: Arc::new(AsyncMutex::new(HashMap::new())),
            next_flow_id: std::sync::atomic::AtomicU64::new(1),
            cancel: CancellationToken::new(),
            rx_tx,
            rx: AsyncMutex::new(rx),
        }
    }

    pub async fn send_to(&self, payload: &[u8], dest: Destination) -> V2Result<usize> {
        let udp_dest = Destination::new(Network::Udp, dest.address, dest.port);
        for attempt in 0..2 {
            let (flow_id, writer) = {
                let mut g = self.flows.lock().await;
                let existing_live = g
                    .get(&udp_dest)
                    .filter(|(_, w)| !w.is_closed_or_errored())
                    .map(|(id, w)| (*id, w.clone()));
                if let Some(pair) = existing_live {
                    pair
                } else {
                    g.remove(&udp_dest);
                    let link = self
                        .dispatcher
                        .dispatch(SessionContext::new(), udp_dest.clone())
                        .await?;
                    let reader = link.reader;
                    let writer = link.writer;
                    let flow_id = self
                        .next_flow_id
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let tx = self.rx_tx.clone();
                    let default_src = udp_dest.clone();
                    let flows_ref = Arc::clone(&self.flows);
                    let cancel = self.cancel.clone();
                    let writer_for_cleanup = writer.clone();
                    tokio::spawn(async move {
                        loop {
                            tokio::select! {
                                _ = cancel.cancelled() => break,
                                res = reader.read_multi_buffer() => {
                                    match res {
                                        Ok(Some(mb)) => {
                                            for chunk in mb {
                                                let src = chunk
                                                    .endpoint
                                                    .clone()
                                                    .unwrap_or_else(|| default_src.clone());
                                                if tx.send((chunk.as_slice().to_vec(), src)).await.is_err() {
                                                    writer_for_cleanup.close();
                                                    reader.interrupt();
                                                    let mut map = flows_ref.lock().await;
                                                    if map.get(&default_src).map(|(id, _)| *id) == Some(flow_id) {
                                                        map.remove(&default_src);
                                                    }
                                                    return;
                                                }
                                            }
                                        }
                                        _ => break,
                                    }
                                }
                            }
                        }
                        writer_for_cleanup.close();
                        reader.interrupt();
                        let mut map = flows_ref.lock().await;
                        if map.get(&default_src).map(|(id, _)| *id) == Some(flow_id) {
                            map.remove(&default_src);
                        }
                    });
                    g.insert(udp_dest.clone(), (flow_id, writer.clone()));
                    (flow_id, writer)
                }
            };

            let mut buf = IoBuffer::from_slice(payload);
            buf.endpoint = Some(udp_dest.clone());
            let mut mb = MultiBuffer::new();
            mb.push(buf);
            match writer.write_multi_buffer(mb).await {
                Ok(()) => return Ok(payload.len()),
                Err(V2Error::PipeClosed | V2Error::Canceled) if attempt == 0 => {
                    let mut g = self.flows.lock().await;
                    if g.get(&udp_dest).map(|(id, _)| *id) == Some(flow_id) {
                        g.remove(&udp_dest);
                    }
                    continue;
                }
                Err(err) => return Err(err),
            }
        }
        Err(V2Error::PipeClosed)
    }

    pub async fn recv_from(&self) -> V2Result<(Vec<u8>, Destination)> {
        let mut rx = self.rx.lock().await;
        rx.recv().await.ok_or(V2Error::PipeClosed)
    }
}

impl Drop for EmbeddedUdpSocket {
    fn drop(&mut self) {
        self.cancel.cancel();
        if let Ok(mut g) = self.flows.try_lock() {
            for (_, (_, w)) in g.drain() {
                w.close();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::env::TransientLifecycle;
    use crate::features::{
        FakeDnsEngine, InboundHandler, Observatory, OutboundHandler,
    };
    use prost_types::Any;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use v2ray_common::{
        link_pair, multi_buffer_from_slice, Address, Link, PipeOptions,
    };

    struct MockFakeDns;

    impl Feature for MockFakeDns {
        fn name(&self) -> &'static str {
            "mock-fake-dns"
        }
    }

    impl FakeDnsEngine for MockFakeDns {
        fn get_fake_ip_for_domain(&self, _domain: &str) -> Vec<IpAddr> {
            vec!["198.18.0.1".parse().unwrap()]
        }
        fn get_fake_ip_for_domain3(&self, _domain: &str, _ipv4: bool, _ipv6: bool) -> Vec<IpAddr> {
            vec!["198.18.0.1".parse().unwrap()]
        }
        fn get_domain_from_fake_dns(&self, _ip: IpAddr) -> Option<Arc<str>> {
            Some(Arc::from("fake.v2fly.org"))
        }
        fn is_ip_in_ip_pool(&self, ip: IpAddr) -> bool {
            ip == "198.18.0.1".parse::<IpAddr>().unwrap()
        }
    }

    #[tokio::test]
    async fn reentrant_add_feature_inside_require_features_without_deadlock() {
        let mut reg = ComponentRegistry::new();
        let fake_dns_resolved = Arc::new(AtomicUsize::new(0));
        let fdr_clone = Arc::clone(&fake_dns_resolved);

        // App 1: Consumer waiting on `FakeDnsEngine` BEFORE `DnsApp` even registers it
        reg.register_app("test.app.FakeDnsConsumer", move |_any, _env, handle| {
            let fdr = Arc::clone(&fdr_clone);
            handle.require_features(move |fake: Arc<dyn FakeDnsEngine>| {
                assert_eq!(
                    fake.get_domain_from_fake_dns("198.18.0.1".parse().unwrap())
                        .as_deref(),
                    Some("fake.v2fly.org")
                );
                fdr.fetch_add(1, Ordering::SeqCst);
                Ok(())
            })
        });

        // App 2: Mirrors `app/dns/dns.go:215` — calls `handle.add_feature::<dyn FakeDnsEngine>`
        // RE-ENTRANTLY from inside its `require_features` callback!
        reg.register_app("test.app.MockDnsApp", move |_any, _env, handle| {
            let h_reentrant = handle.clone();
            handle.require_features(
                move |(_router, _policy): (Arc<dyn Router>, Arc<dyn PolicyManager>)| {
                    let fake = Arc::new(MockFakeDns);
                    h_reentrant.add_feature::<dyn FakeDnsEngine>(Arc::clone(&fake) as _, fake)?;
                    Ok(())
                },
            )
        });

        let cfg = MasterConfig {
            app: vec![
                Any {
                    type_url: "type.googleapis.com/test.app.FakeDnsConsumer".into(),
                    value: Vec::new(),
                },
                Any {
                    type_url: "type.googleapis.com/test.app.MockDnsApp".into(),
                    value: Vec::new(),
                },
            ],
            ..Default::default()
        };

        let inst = Instance::new(cfg, Arc::new(reg)).await.unwrap();
        assert_eq!(fake_dns_resolved.load(Ordering::SeqCst), 1);
        assert!(inst.get_feature::<dyn FakeDnsEngine>().is_some());

        // Also verify fast-path re-entrant `add_feature` when dependencies already exist!
        let handle = inst.handle();
        let fast_reentrant_ran = Arc::new(AtomicUsize::new(0));
        let frr = Arc::clone(&fast_reentrant_ran);
        let h2 = handle.clone();
        handle
            .require_features(move |_dns: Arc<dyn DnsClient>| {
                let p = Arc::new(DefaultPolicyManager);
                h2.add_feature::<dyn PolicyManager>(Arc::clone(&p) as _, p)?;
                frr.fetch_add(1, Ordering::SeqCst);
                Ok(())
            })
            .unwrap();
        assert_eq!(fast_reentrant_ran.load(Ordering::SeqCst), 1);
        inst.close().await.unwrap();
    }

    #[test]
    fn out_of_order_multi_tuple_resolution_fires_strictly_once_when_all_present() {
        let cancel = CancellationToken::new();
        let (storage_ctrl, persist) = DeferredStorageController::new();
        let root_env = RootEnv::new(
            Arc::new(SandboxedFileSystem::from_env_or_cwd()),
            persist,
            cancel.clone(),
        );
        let kernel = Arc::new(InstanceKernel {
            state: RwLock::new(RegistryState {
                phase: KernelPhase::Bootstrapping,
                features: TypedFeatureMap::new(),
                pending: Mutex::new(Vec::new()),
            }),
            lifecycle_lock: AsyncMutex::new(()),
            root_env,
            storage_ctrl,
            cancel,
            registry: Arc::new(ComponentRegistry::new()),
        });
        let handle = kernel.handle();

        let resolved_count = Arc::new(AtomicUsize::new(0));
        let rc = Arc::clone(&resolved_count);

        handle
            .require_features(
                move |(router, policy, stats): (
                    Arc<dyn Router>,
                    Arc<dyn PolicyManager>,
                    Arc<dyn StatsManager>,
                )| {
                    assert_eq!(router.name(), "default-router");
                    assert_eq!(policy.name(), "default-policy-manager");
                    assert_eq!(stats.name(), "default-stats-manager");
                    rc.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                },
            )
            .unwrap();

        assert_eq!(resolved_count.load(Ordering::SeqCst), 0);

        // Register out-of-order: 3rd element (`StatsManager`), then 1st (`Router`), then 2nd (`PolicyManager`)
        let stats = Arc::new(DefaultStatsManager::default());
        handle
            .add_feature::<dyn StatsManager>(Arc::clone(&stats) as _, stats)
            .unwrap();
        assert_eq!(resolved_count.load(Ordering::SeqCst), 0);

        let router = Arc::new(DefaultRouter);
        handle
            .add_feature::<dyn Router>(Arc::clone(&router) as _, router)
            .unwrap();
        assert_eq!(resolved_count.load(Ordering::SeqCst), 0);

        let policy = Arc::new(DefaultPolicyManager);
        handle
            .add_feature::<dyn PolicyManager>(Arc::clone(&policy) as _, policy)
            .unwrap();
        assert_eq!(resolved_count.load(Ordering::SeqCst), 1);
        assert!(kernel.state.read().pending.lock().is_empty());
    }

    #[tokio::test]
    async fn sealed_phase_rejects_late_missing_require_features_with_zero_closure_leak() {
        let reg = Arc::new(ComponentRegistry::new());
        let inst = Instance::new(MasterConfig::default(), reg).await.unwrap();
        let handle = inst.handle();

        assert_eq!(inst.kernel.state.read().phase, KernelPhase::Sealed);

        // Requesting an unconfigured feature in `Sealed` phase must fail immediately
        // instead of appending to `pending` (fixing Go's data-plane race + closure leak!).
        let err = handle
            .require_features(|_obs: Arc<dyn Observatory>| Ok(()))
            .unwrap_err();
        assert!(matches!(err, V2Error::MissingFeature(_)));
        assert_eq!(inst.kernel.state.read().pending.lock().len(), 0);

        // Transition to `Running` and verify the same protection holds
        inst.start().await.unwrap();
        assert_eq!(inst.kernel.state.read().phase, KernelPhase::Running);
        let err_running = handle
            .require_features(|_obs: Arc<dyn Observatory>| Ok(()))
            .unwrap_err();
        assert!(matches!(err_running, V2Error::MissingFeature(_)));
        assert_eq!(inst.kernel.state.read().pending.lock().len(), 0);

        inst.close().await.unwrap();
    }

    struct CycleBreakingTestFeature {
        _back_handle: InstanceHandle,
        drop_counter: Arc<AtomicUsize>,
    }

    impl Drop for CycleBreakingTestFeature {
        fn drop(&mut self) {
            self.drop_counter.fetch_add(1, Ordering::SeqCst);
        }
    }

    impl Feature for CycleBreakingTestFeature {
        fn name(&self) -> &'static str {
            "cycle-breaking-test-feature"
        }
    }

    #[async_trait]
    impl Observatory for CycleBreakingTestFeature {
        async fn get_observation(&self) -> V2Result<Vec<crate::features::OutboundHealthStatus>> {
            Ok(Vec::new())
        }
    }

    #[tokio::test]
    async fn weak_instance_handle_guarantees_zero_cycle_deterministic_drop() {
        let mut reg = ComponentRegistry::new();
        let drop_counter = Arc::new(AtomicUsize::new(0));
        let dc_clone = Arc::clone(&drop_counter);

        reg.register_app("test.app.CycleFeature", move |_any, _env, handle| {
            let feat = Arc::new(CycleBreakingTestFeature {
                _back_handle: handle.clone(),
                drop_counter: Arc::clone(&dc_clone),
            });
            handle.add_feature::<dyn Observatory>(Arc::clone(&feat) as _, feat)
        });

        let cfg = MasterConfig {
            app: vec![Any {
                type_url: "type.googleapis.com/test.app.CycleFeature".into(),
                value: Vec::new(),
            }],
            ..Default::default()
        };

        let inst = Instance::new(cfg, Arc::new(reg)).await.unwrap();
        let external_weak = inst.handle();
        assert!(external_weak.upgrade().is_some());
        assert_eq!(drop_counter.load(Ordering::SeqCst), 0);

        // Drop `Instance` directly without calling `close()` — sole strong `Arc<InstanceKernel>`
        // hits refcount 0 immediately, freeing `TypedFeatureMap` and `CycleBreakingTestFeature`!
        drop(inst);
        assert!(external_weak.upgrade().is_none());
        assert_eq!(drop_counter.load(Ordering::SeqCst), 1);
    }

    struct TrackingInboundManager {
        removed: Mutex<Vec<String>>,
    }

    impl Feature for TrackingInboundManager {
        fn name(&self) -> &'static str {
            "tracking-inbound-manager"
        }
    }

    #[async_trait]
    impl InboundManager for TrackingInboundManager {
        async fn get_handler(&self, _tag: &str) -> Option<Arc<dyn InboundHandler>> {
            None
        }
        async fn add_handler(&self, _handler: Arc<dyn InboundHandler>) -> V2Result<()> {
            Ok(())
        }
        async fn remove_handler(&self, tag: &str) -> V2Result<()> {
            self.removed.lock().push(tag.to_owned());
            Ok(())
        }
    }

    struct TrackingOutboundManager {
        removed: Mutex<Vec<String>>,
    }

    impl Feature for TrackingOutboundManager {
        fn name(&self) -> &'static str {
            "tracking-outbound-manager"
        }
    }

    #[async_trait]
    impl OutboundManager for TrackingOutboundManager {
        fn get_handler(&self, _tag: &str) -> Option<Arc<dyn OutboundHandler>> {
            None
        }
        fn get_default_handler(&self) -> Option<Arc<dyn OutboundHandler>> {
            None
        }
        async fn add_handler(&self, _handler: Arc<dyn OutboundHandler>) -> V2Result<()> {
            Ok(())
        }
        async fn remove_handler(&self, tag: &str) -> V2Result<()> {
            self.removed.lock().push(tag.to_owned());
            Ok(())
        }
        fn select(&self, _selectors: &[String]) -> Vec<Arc<str>> {
            Vec::new()
        }
    }

    struct TrackingTransientPool(Arc<AtomicUsize>);

    #[async_trait]
    impl TransientLifecycle for TrackingTransientPool {
        fn as_any(&self) -> &(dyn std::any::Any + Send + Sync) {
            self
        }
        async fn close_transient(&self) -> V2Result<()> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    #[tokio::test]
    async fn remove_inbound_and_outbound_handler_drops_and_closes_scoped_transient_pools() {
        let mut reg = ComponentRegistry::new();
        reg.register_app("test.app.Managers", |_any, _env, handle| {
            let im = Arc::new(TrackingInboundManager {
                removed: Mutex::new(Vec::new()),
            });
            handle.add_feature::<dyn InboundManager>(Arc::clone(&im) as _, im)?;
            let om = Arc::new(TrackingOutboundManager {
                removed: Mutex::new(Vec::new()),
            });
            handle.add_feature::<dyn OutboundManager>(Arc::clone(&om) as _, om)?;
            Ok(())
        });

        let cfg = MasterConfig {
            app: vec![Any {
                type_url: "type.googleapis.com/test.app.Managers".into(),
                value: Vec::new(),
            }],
            ..Default::default()
        };

        let inst = Instance::new(cfg, Arc::new(reg)).await.unwrap();
        let handle = inst.handle();

        let in_closed = Arc::new(AtomicUsize::new(0));
        let out_closed = Arc::new(AtomicUsize::new(0));

        // Attach connection pools to `"iin_socks"` -> `"ws"` and `"oout_grpc"` -> `"grpc"`
        let in_trans = handle
            .proxy_environment("iin_socks")
            .unwrap()
            .narrow_to_transport("ws");
        let ic = Arc::clone(&in_closed);
        in_trans
            .transient_storage()
            .get_or_insert_lifecycle("ws_pool", || Arc::new(TrackingTransientPool(ic)));

        let out_trans = handle
            .proxy_environment("oout_grpc")
            .unwrap()
            .narrow_to_transport("grpc");
        let oc = Arc::clone(&out_closed);
        out_trans
            .transient_storage()
            .get_or_insert_lifecycle("h2_pool", || Arc::new(TrackingTransientPool(oc)));

        // Remove inbound `"in_socks"` -> fixes Go's `"i"+tag` leak by closing `in_closed`!
        inst.remove_inbound_handler("in_socks").await.unwrap();
        assert_eq!(in_closed.load(Ordering::SeqCst), 1);
        assert_eq!(out_closed.load(Ordering::SeqCst), 0);

        // Remove outbound `"out_grpc"` -> closes `out_closed`!
        inst.remove_outbound_handler("out_grpc").await.unwrap();
        assert_eq!(out_closed.load(Ordering::SeqCst), 1);

        inst.close().await.unwrap();
    }

    struct EchoDispatcher;

    impl Feature for EchoDispatcher {
        fn name(&self) -> &'static str {
            "echo-dispatcher"
        }
    }

    #[async_trait]
    impl Dispatcher for EchoDispatcher {
        async fn dispatch(&self, _ctx: SessionContext, dest: Destination) -> V2Result<Link> {
            let (caller, remote) = link_pair(PipeOptions::default());
            tokio::spawn(async move {
                while let Ok(Some(mut mb)) = remote.reader.read_multi_buffer().await {
                    for chunk in &mut mb {
                        chunk.endpoint = Some(dest.clone());
                    }
                    if remote.writer.write_multi_buffer(mb).await.is_err() {
                        break;
                    }
                }
                remote.writer.close();
            });
            Ok(caller)
        }
    }

    #[tokio::test]
    async fn embedded_sdk_dial_stream_and_dial_udp_roundtrip() {
        let mut reg = ComponentRegistry::new();
        reg.register_app("test.app.EchoDispatcher", |_any, _env, handle| {
            let d = Arc::new(EchoDispatcher);
            handle.add_feature::<dyn Dispatcher>(Arc::clone(&d) as _, d)
        });
        let cfg = MasterConfig {
            app: vec![Any {
                type_url: "type.googleapis.com/test.app.EchoDispatcher".into(),
                value: Vec::new(),
            }],
            ..Default::default()
        };

        let inst = Instance::new(cfg, Arc::new(reg)).await.unwrap();
        inst.start().await.unwrap();

        let mut stream = inst
            .dial_stream(Destination::tcp(Address::localhost_v4(), 8080))
            .await
            .unwrap();
        stream.write_all(&multi_buffer_from_slice(b"hello-sdk")[0].as_slice()).await.unwrap();
        stream.shutdown().await.unwrap();
        let mut echoed = Vec::new();
        stream.read_to_end(&mut echoed).await.unwrap();
        assert_eq!(echoed, b"hello-sdk");

        let udp = inst.dial_udp().unwrap();
        let target = Destination::udp(Address::localhost_v4(), 5353);
        udp.send_to(b"udp-ping", target.clone()).await.unwrap();
        let (pkt, from) = udp.recv_from().await.unwrap();
        assert_eq!(pkt, b"udp-ping");
        assert_eq!(from, target);

        inst.close().await.unwrap();
    }
}

