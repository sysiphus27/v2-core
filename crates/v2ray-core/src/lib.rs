#![forbid(unsafe_code)]

pub mod env;
pub mod features;
pub mod kernel;
pub mod proxy;
pub mod registry;
pub mod transport;

pub use env::{
    AppEnv, DeferredPersistentStorage, DeferredStorageController, FileSystemCapability, ProxyEnv,
    RootEnv, SandboxedFileSystem, ScopedTransientStorage, TransientLifecycle, TransportEnv,
};
pub use features::{
    AtomicStatsCounter, BrowserForwarder, BurstPingStats, Dispatcher, DnsClient, FakeDnsEngine,
    Feature, FeatureSlotTag, InboundHandler, InboundManager, InstanceManagement, IpOption,
    Observatory, OutboundHandler, OutboundHealthStatus, OutboundManager, PickedRoute,
    PolicyManager, Router, RoutingContext, ScopedPersistentStorage, SessionPolicy,
    SessionStatsPolicy, SessionTimeouts, StatsBroadcastChannel, StatsManager, SystemPolicy,
};
pub use kernel::{
    DefaultPolicyManager, DefaultRouter, DefaultStatsManager, EmbeddedUdpSocket, Instance,
    InstanceHandle, InstanceKernel, KernelPhase, LocalDnsClient, RequireDeps, TypedFeatureMap,
};
pub use proxy::{InboundProxy, OutboundProxy, UserManager};
pub use registry::{
    AppFeatureBuilder, ComponentRegistry, ConfigFormatLoader, InboundProxyBuilder,
    OutboundProxyBuilder, SimplifiedConfigConverter,
};
pub use transport::{
    BoxedPacketConn, BoxedTransportListener, BoxedTransportStream, Dialer, OnInboundConnection,
    OnInboundDatagram, PacketConn, SecurityEngine, TransportListener, TransportPlugin,
    TransportStream,
};
