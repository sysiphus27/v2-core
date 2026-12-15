#![forbid(unsafe_code)]

pub mod inbound;
pub mod mux;
pub mod outbound;
pub mod packet_addr;

pub use inbound::{
    AllocatedPortGuard, AlwaysOnInboundHandler, DefaultInboundManager, DynamicInboundHandler,
    DynamicPortPool, UdpConnKey, UdpSessionEntry, UdpWorker,
};
pub use outbound::{
    DefaultOutboundHandler, DefaultOutboundManager, OutboundDialerCore, MAX_PROXY_CHAIN_DEPTH,
};

pub use packet_addr::{StatCounterPacketConn, StatCounterStream};

use prost::Name;
use std::sync::Arc;
use v2ray_core::{ComponentRegistry, InboundManager, OutboundManager};
use v2ray_proto::unpack_any;
use v2ray_proto::v2ray::core::app::proxyman::{InboundConfig, OutboundConfig};

// Cross-crate `SessionContext::content::attributes` keys shared with `v2ray-app-dispatcher` & `v2ray-app-dns`.
pub const ATTR_SNIFF_ENABLED: &str = "__v2ray.sniff.enabled";
pub const ATTR_SNIFF_METADATA_ONLY: &str = "__v2ray.sniff.metadata_only";
pub const ATTR_SNIFF_ROUTE_ONLY: &str = "__v2ray.sniff.route_only";
pub const ATTR_SNIFF_OVERRIDE: &str = "__v2ray.sniff.override";

pub const ATTR_FORCED_OUTBOUND_TAG: &str = "__v2ray.forced_outbound_tag";
pub const ATTR_FORCED_OUTBOUND_TAG_PUBLIC: &str = "forced_outbound_tag";
pub const ATTR_FORCED_OUTBOUND_TAG_GO: &str = "forcedOutboundTag";

pub const ATTR_TRANSPORT_LAYER_PROXY_TAG: &str = "__v2ray.transport_layer_proxy_tag";
pub const ATTR_TRANSPORT_LAYER_PROXY_TAG_PUBLIC: &str = "transport_layer_proxy_tag";
pub const ATTR_TRANSPORT_LAYER_PROXY_TAG_GO: &str = "transportLayerOutgoingTag";

pub const ATTR_MUX_PREFERRED: &str = "__v2ray.mux_preferred";
pub const ATTR_MUX_PREFERRED_PUBLIC: &str = "mux_preferred";

pub const ATTR_DOMAIN_STRATEGY: &str = "__v2ray.domain_strategy";

pub fn register(reg: &mut ComponentRegistry) {
    reg.register_app(InboundConfig::full_name(), |any, env, handle| {
        let _cfg: InboundConfig = unpack_any(any)?;
        let mgr = Arc::new(DefaultInboundManager::new(env, handle.clone()));
        handle.add_feature::<dyn InboundManager>(Arc::clone(&mgr) as _, mgr)
    });

    reg.register_app(OutboundConfig::full_name(), |any, env, handle| {
        let _cfg: OutboundConfig = unpack_any(any)?;
        let mgr = Arc::new(DefaultOutboundManager::new(env, handle.clone()));
        handle.add_feature::<dyn OutboundManager>(Arc::clone(&mgr) as _, mgr)
    });
}
