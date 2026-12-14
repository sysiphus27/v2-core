use crate::features::Dispatcher;
use crate::transport::{BoxedTransportStream, Dialer};
use async_trait::async_trait;
use std::sync::Arc;
use v2ray_common::{ConnectionMeta, Link, Network, SessionContext, V2Result};
use v2ray_proto::v2ray::core::common::protocol::User as ProtoUser;

/// Online subscriber hot-reload contract for `AlterInbound` gRPC commands (VMess, VLESS, Trojan, Shadowsocks).
pub trait UserManager: Send + Sync {
    fn add_user(&self, user: &ProtoUser) -> V2Result<()>;
    fn remove_user(&self, email: &str) -> V2Result<()>;
}

/// Unified inbound proxy protocol contract (`proxy/*`).
#[async_trait]
pub trait InboundProxy: Send + Sync + 'static {
    fn supported_networks(&self) -> &'static [Network];

    async fn process(
        &self,
        ctx: SessionContext,
        network: Network,
        conn: BoxedTransportStream,
        meta: ConnectionMeta,
        dispatcher: Arc<dyn Dispatcher>,
    ) -> V2Result<()>;

    fn user_manager(&self) -> Option<&dyn UserManager> {
        None
    }
}

/// Unified outbound proxy protocol contract (`proxy/*`).
#[async_trait]
pub trait OutboundProxy: Send + Sync + 'static {
    async fn process(
        &self,
        ctx: &mut SessionContext,
        link: Link,
        dialer: &dyn Dialer,
    ) -> V2Result<()>;
}
