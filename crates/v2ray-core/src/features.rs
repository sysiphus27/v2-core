use async_trait::async_trait;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::broadcast;
use v2ray_common::{Address, Destination, Link, Network, SessionContext, V2Error, V2Result};
use v2ray_proto::v2ray::core::{InboundHandlerConfig, OutboundHandlerConfig};

/// Marker trait naming each unique microkernel feature slot (`TypeId::of::<Self>()`).
pub trait FeatureSlotTag: Send + Sync + 'static {
    const SLOT_NAME: &'static str;
}

/// Base lifecycle contract for every V2Ray microkernel feature.
#[async_trait]
pub trait Feature: Send + Sync + 'static {
    fn name(&self) -> &'static str;

    async fn start(&self) -> V2Result<()> {
        Ok(())
    }

    async fn close(&self) -> V2Result<()> {
        Ok(())
    }
}

// ============================================================================
// 1. Dispatcher
// ============================================================================

#[async_trait]
pub trait Dispatcher: Feature {
    async fn dispatch(&self, ctx: SessionContext, dest: Destination) -> V2Result<Link>;
}

impl FeatureSlotTag for dyn Dispatcher {
    const SLOT_NAME: &'static str = "v2ray.core.features.routing.Dispatcher";
}

// ============================================================================
// 2. Router & Observatory
// ============================================================================

#[derive(Debug, Clone)]
pub struct RoutingContext {
    pub inbound_tag: Option<Arc<str>>,
    pub source_ips: Vec<IpAddr>,
    pub source_port: u16,
    pub target_domain: Option<Arc<str>>,
    pub target_ips: Vec<IpAddr>,
    pub target_port: u16,
    pub network: Option<Network>,
    pub protocol: Option<Arc<str>>,
    pub user: Option<Arc<str>>,
    pub attributes: HashMap<String, String>,
    pub skip_dns_resolve: bool,
}

impl RoutingContext {
    pub fn from_session(ctx: &SessionContext, dest: &Destination) -> Self {
        let mut source_ips = Vec::new();
        let mut source_port = 0;
        if let Some(inb) = &ctx.inbound {
            if let Some(src) = &inb.source {
                source_port = src.port;
                if let Some(ip) = src.address.as_ip() {
                    source_ips.push(ip);
                }
            }
        }
        let mut target_ips = Vec::new();
        let mut target_domain = None;
        let effective_target = ctx
            .outbound
            .as_ref()
            .and_then(|o| o.route_target.as_ref())
            .unwrap_or(dest);
        match &effective_target.address {
            Address::Ip(ip) => target_ips.push(*ip),
            Address::Domain(d) => target_domain = Some(Arc::clone(d)),
        }
        if target_domain.is_none() {
            if let Some(sniffed) = &ctx.content.sniffer_domain {
                target_domain = Some(Arc::clone(sniffed));
            }
        }
        Self {
            inbound_tag: ctx.inbound.as_ref().map(|i| Arc::clone(&i.tag)),
            source_ips,
            source_port,
            target_domain,
            target_ips,
            target_port: effective_target.port,
            network: Some(effective_target.network),
            protocol: ctx.content.protocol.clone(),
            user: ctx.inbound.as_ref().and_then(|i| i.user_email.clone()),
            attributes: ctx.content.attributes.clone(),
            skip_dns_resolve: ctx.content.skip_dns_resolve,
        }
    }
}

#[derive(Debug, Clone)]
pub struct PickedRoute {
    pub rule_tag: Option<Arc<str>>,
    pub balancing_tag: Option<Arc<str>>,
    pub target_tag: Arc<str>,
    pub set_attributes: Vec<(String, String)>,
}

#[async_trait]
pub trait Router: Feature {
    async fn pick_route(&self, ctx: &mut RoutingContext) -> V2Result<PickedRoute>;

    /// Query the current principle target(s) for a configured balancer tag (`GetBalancerInfo`).
    async fn get_balancer_info(&self, _tag: &str) -> V2Result<Vec<String>> {
        Err(V2Error::Unsupported(
            "router does not support balancer introspection".into(),
        ))
    }

    /// Pin/override (or clear when `target` is empty) a balancer's principle target (`OverrideBalancerTarget`).
    async fn override_balancer_target(&self, _tag: &str, _target: &str) -> V2Result<()> {
        Err(V2Error::Unsupported(
            "router does not support balancer override".into(),
        ))
    }
}

impl FeatureSlotTag for dyn Router {
    const SLOT_NAME: &'static str = "v2ray.core.features.routing.Router";
}

#[derive(Debug, Clone)]
pub struct OutboundHealthStatus {
    pub outbound_tag: Arc<str>,
    pub alive: bool,
    pub delay_ms: i64,
    pub last_error_reason: Option<String>,
    pub last_try_time: i64,
    pub last_seen_time: i64,
    pub health_ping: Option<BurstPingStats>,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct BurstPingStats {
    pub all_count: u32,
    pub fail_count: u32,
    pub deviation_ns: u64,
    pub average_ns: u64,
    pub max_ns: u64,
    pub min_ns: u64,
}

#[async_trait]
pub trait Observatory: Feature {
    async fn get_observation(&self) -> V2Result<Vec<OutboundHealthStatus>>;

    /// Query observations for a specific named observer tag (used by `MultiObservatory`).
    async fn get_observation_for_tag(&self, _tag: &str) -> V2Result<Vec<OutboundHealthStatus>> {
        self.get_observation().await
    }
}

impl FeatureSlotTag for dyn Observatory {
    const SLOT_NAME: &'static str = "v2ray.core.features.extension.Observatory";
}

// ============================================================================
// 3. DNS & FakeDNS
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct IpOption {
    pub ipv4_enable: bool,
    pub ipv6_enable: bool,
    pub fake_enable: bool,
}

impl Default for IpOption {
    fn default() -> Self {
        Self {
            ipv4_enable: true,
            ipv6_enable: true,
            fake_enable: false,
        }
    }
}

pub trait FakeDnsEngine: Feature {
    fn get_fake_ip_for_domain(&self, domain: &str) -> Vec<IpAddr>;
    fn get_fake_ip_for_domain3(&self, domain: &str, ipv4: bool, ipv6: bool) -> Vec<IpAddr>;
    fn get_domain_from_fake_dns(&self, ip: IpAddr) -> Option<Arc<str>>;
    fn is_ip_in_ip_pool(&self, ip: IpAddr) -> bool;
}

impl FeatureSlotTag for dyn FakeDnsEngine {
    const SLOT_NAME: &'static str = "v2ray.core.features.dns.FakeDNSEngine";
}

#[async_trait]
pub trait DnsClient: Feature {
    async fn lookup_ip(&self, domain: &str, opt: IpOption) -> V2Result<Vec<IpAddr>>;

    fn is_own_link(&self, _ctx: &SessionContext) -> bool {
        false
    }

    fn as_fake_dns(&self) -> Option<Arc<dyn FakeDnsEngine>> {
        None
    }
}

impl FeatureSlotTag for dyn DnsClient {
    const SLOT_NAME: &'static str = "v2ray.core.features.dns.Client";
}

// ============================================================================
// 4. InboundManager & OutboundManager
// ============================================================================

#[async_trait]
pub trait InboundHandler: Send + Sync + 'static {
    fn tag(&self) -> &str;
    async fn start(&self) -> V2Result<()>;
    async fn close(&self) -> V2Result<()>;
    fn get_random_inbound_proxy(&self) -> Option<(Arc<dyn crate::proxy::InboundProxy>, u16, u32)> {
        None
    }
}

#[async_trait]
pub trait InboundManager: Feature {
    async fn get_handler(&self, tag: &str) -> Option<Arc<dyn InboundHandler>>;
    async fn add_handler(&self, handler: Arc<dyn InboundHandler>) -> V2Result<()>;
    async fn remove_handler(&self, tag: &str) -> V2Result<()>;
    async fn build_and_add_handler(&self, cfg: &InboundHandlerConfig) -> V2Result<()> {
        let _ = cfg;
        Err(V2Error::Unsupported("build_and_add_handler not wired".into()))
    }
    fn list_tags(&self) -> Vec<String> {
        Vec::new()
    }
}

impl FeatureSlotTag for dyn InboundManager {
    const SLOT_NAME: &'static str = "v2ray.core.features.inbound.Manager";
}

#[async_trait]
pub trait OutboundHandler: Send + Sync + 'static {
    fn tag(&self) -> &str;
    async fn start(&self) -> V2Result<()>;
    async fn close(&self) -> V2Result<()>;
    async fn dispatch(&self, ctx: SessionContext, link: Link) -> V2Result<()>;
    fn address(&self) -> Option<Address> {
        None
    }
}

#[async_trait]
pub trait OutboundManager: Feature {
    fn get_handler(&self, tag: &str) -> Option<Arc<dyn OutboundHandler>>;
    fn get_default_handler(&self) -> Option<Arc<dyn OutboundHandler>>;
    async fn add_handler(&self, handler: Arc<dyn OutboundHandler>) -> V2Result<()>;
    async fn remove_handler(&self, tag: &str) -> V2Result<()>;
    async fn build_and_add_handler(&self, cfg: &OutboundHandlerConfig) -> V2Result<()> {
        let _ = cfg;
        Err(V2Error::Unsupported("build_and_add_handler not wired".into()))
    }
    fn select(&self, selectors: &[String]) -> Vec<Arc<str>>;
    fn list_tags(&self) -> Vec<String> {
        Vec::new()
    }
}

impl FeatureSlotTag for dyn OutboundManager {
    const SLOT_NAME: &'static str = "v2ray.core.features.outbound.Manager";
}

// ============================================================================
// 5. PolicyManager & StatsManager
// ============================================================================

#[derive(Debug, Clone, Copy)]
pub struct SessionTimeouts {
    pub handshake: Duration,
    pub connection_idle: Duration,
    pub uplink_only: Duration,
    pub downlink_only: Duration,
}

impl Default for SessionTimeouts {
    fn default() -> Self {
        Self {
            handshake: Duration::from_secs(4),
            connection_idle: Duration::from_secs(300),
            uplink_only: Duration::from_secs(1),
            downlink_only: Duration::from_secs(1),
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct SessionStatsPolicy {
    pub user_uplink: bool,
    pub user_downlink: bool,
}

impl Default for SessionStatsPolicy {
    fn default() -> Self {
        Self {
            user_uplink: false,
            user_downlink: false,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct SessionPolicy {
    pub timeouts: SessionTimeouts,
    pub stats: SessionStatsPolicy,
    /// Per-connection pipe buffer ceiling (`0` = unlimited, default `512 KiB`).
    pub buffer_size: Option<usize>,
}

impl Default for SessionPolicy {
    fn default() -> Self {
        Self {
            timeouts: SessionTimeouts::default(),
            stats: SessionStatsPolicy::default(),
            buffer_size: Some(512 * 1024),
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct SystemPolicy {
    pub inbound_uplink: bool,
    pub inbound_downlink: bool,
    pub outbound_uplink: bool,
    pub outbound_downlink: bool,
    pub override_access_log_dest: bool,
}

pub trait PolicyManager: Feature {
    fn for_level(&self, level: u32) -> SessionPolicy;
    fn for_system(&self) -> SystemPolicy;
}

impl FeatureSlotTag for dyn PolicyManager {
    const SLOT_NAME: &'static str = "v2ray.core.features.policy.Manager";
}

#[derive(Debug, Default)]
pub struct AtomicStatsCounter(AtomicI64);

impl AtomicStatsCounter {
    #[inline]
    pub const fn new(initial: i64) -> Self {
        Self(AtomicI64::new(initial))
    }

    #[inline]
    pub fn value(&self) -> i64 {
        self.0.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn set(&self, val: i64) -> i64 {
        self.0.swap(val, Ordering::Relaxed)
    }

    #[inline]
    pub fn add(&self, delta: i64) -> i64 {
        self.0.fetch_add(delta, Ordering::Relaxed) + delta
    }
}

pub struct StatsBroadcastChannel {
    tx: broadcast::Sender<Arc<str>>,
}

impl StatsBroadcastChannel {
    pub fn new(capacity: usize) -> Self {
        let (tx, _) = broadcast::channel(capacity.max(16));
        Self { tx }
    }

    pub fn publish(&self, msg: impl Into<Arc<str>>) {
        let _ = self.tx.send(msg.into());
    }

    pub fn subscribe(&self) -> broadcast::Receiver<Arc<str>> {
        self.tx.subscribe()
    }
}

pub trait StatsManager: Feature {
    fn register_counter(&self, name: &str) -> V2Result<Arc<AtomicStatsCounter>>;
    fn unregister_counter(&self, name: &str) -> V2Result<()>;
    fn get_counter(&self, name: &str) -> Option<Arc<AtomicStatsCounter>>;
    fn visit_counters(&self, visitor: &mut dyn FnMut(&str, &Arc<AtomicStatsCounter>) -> bool);

    fn register_channel(&self, name: &str) -> V2Result<Arc<StatsBroadcastChannel>>;
    fn unregister_channel(&self, name: &str) -> V2Result<()>;
    fn get_channel(&self, name: &str) -> Option<Arc<StatsBroadcastChannel>>;
}

impl FeatureSlotTag for dyn StatsManager {
    const SLOT_NAME: &'static str = "v2ray.core.features.stats.Manager";
}

// ============================================================================
// 6. Extension Service Feature Slots (Storage, InstMan, BrowserForwarder)
// ============================================================================

#[async_trait]
pub trait ScopedPersistentStorage: Feature {
    async fn narrow_scope(&self, key: &[u8]) -> V2Result<Arc<dyn ScopedPersistentStorage>>;
    async fn put(&self, key: &[u8], value: &[u8]) -> V2Result<()>;
    async fn get(&self, key: &[u8]) -> V2Result<Option<Vec<u8>>>;
    async fn list(&self, prefix: &[u8]) -> V2Result<Vec<Vec<u8>>>;
    async fn clear(&self) -> V2Result<()>;
}

impl FeatureSlotTag for dyn ScopedPersistentStorage {
    const SLOT_NAME: &'static str = "v2ray.core.features.extension.PersistentStorage";
}

#[async_trait]
pub trait InstanceManagement: Feature {
    async fn list_instances(&self) -> V2Result<Vec<String>>;
    async fn add_instance(&self, name: &str, config_type: &str, content: &[u8]) -> V2Result<()>;
    async fn start_instance(&self, name: &str) -> V2Result<()>;
    async fn stop_instance(&self, name: &str) -> V2Result<()>;
    async fn unmanage_instance(&self, name: &str) -> V2Result<()>;
}

impl FeatureSlotTag for dyn InstanceManagement {
    const SLOT_NAME: &'static str = "v2ray.core.features.extension.InstanceManagement";
}

#[async_trait]
pub trait BrowserForwarder: Feature {
    async fn dial_websocket(
        &self,
        url: &str,
        early_data: Option<&[u8]>,
    ) -> V2Result<crate::transport::BoxedTransportStream>;
}

impl FeatureSlotTag for dyn BrowserForwarder {
    const SLOT_NAME: &'static str = "v2ray.core.features.ext.BrowserForwarder";
}
