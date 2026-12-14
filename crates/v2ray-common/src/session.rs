use crate::net::Destination;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use tokio_util::sync::CancellationToken;

static NEXT_SESSION_ID: AtomicU32 = AtomicU32::new(1);

#[derive(Debug, Clone)]
pub struct InboundSessionInfo {
    pub source: Option<Destination>,
    pub gateway: Option<Destination>,
    pub tag: Arc<str>,
    pub user_email: Option<Arc<str>>,
    pub user_level: u32,
    pub can_splice_copy: u8,
}

impl InboundSessionInfo {
    pub fn new(tag: impl Into<Arc<str>>) -> Self {
        Self {
            source: None,
            gateway: None,
            tag: tag.into(),
            user_email: None,
            user_level: 0,
            can_splice_copy: 3,
        }
    }
}

#[derive(Debug, Clone)]
pub struct OutboundSessionInfo {
    pub target: Destination,
    pub original_target: Option<Destination>,
    pub route_target: Option<Destination>,
    pub gateway: Option<IpAddr>,
}

impl OutboundSessionInfo {
    pub fn new(target: Destination) -> Self {
        Self {
            target,
            original_target: None,
            route_target: None,
            gateway: None,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct SockoptSessionInfo {
    pub mark: u32,
}

#[derive(Debug, Clone, Default)]
pub struct ContentSessionInfo {
    pub protocol: Option<Arc<str>>,
    pub sniffer_domain: Option<Arc<str>>,
    pub attributes: HashMap<String, String>,
    pub skip_dns_resolve: bool,
}

/// Strongly-typed connection session context replacing Go's untyped `context.Context` values.
#[derive(Debug, Clone)]
pub struct SessionContext {
    pub id: u32,
    pub inbound: Option<InboundSessionInfo>,
    pub outbound: Option<OutboundSessionInfo>,
    pub sockopt: SockoptSessionInfo,
    pub content: ContentSessionInfo,
    /// Guard against infinite proxy chain recursion (`<= 8` hops).
    pub proxy_chain_depth: u8,
    /// Per-connection cancellation token (decoupled from background pool lifecycles).
    pub cancel: CancellationToken,
}

impl Default for SessionContext {
    fn default() -> Self {
        Self::new()
    }
}

impl SessionContext {
    pub fn new() -> Self {
        Self {
            id: NEXT_SESSION_ID.fetch_add(1, Ordering::Relaxed),
            inbound: None,
            outbound: None,
            sockopt: SockoptSessionInfo::default(),
            content: ContentSessionInfo::default(),
            proxy_chain_depth: 0,
            cancel: CancellationToken::new(),
        }
    }

    pub fn with_inbound_tag(tag: impl Into<Arc<str>>) -> Self {
        let mut ctx = Self::new();
        ctx.inbound = Some(InboundSessionInfo::new(tag));
        ctx
    }

    pub fn user_level(&self) -> u32 {
        self.inbound.as_ref().map_or(0, |i| i.user_level)
    }

    pub fn inbound_tag(&self) -> Option<&str> {
        self.inbound.as_ref().map(|i| i.tag.as_ref())
    }
}

/// Zero-downcast transport metadata sidecar populated by underlying sockets, PROXY protocol, and TLS/uTLS.
#[derive(Debug, Clone, Default)]
pub struct ConnectionMeta {
    pub local_addr: Option<SocketAddr>,
    pub remote_addr: Option<SocketAddr>,
    pub original_dst: Option<Destination>,
    pub negotiated_alpn: Option<Arc<str>>,
    pub sni: Option<Arc<str>>,
    pub peer_cert_chain_der: Vec<Box<[u8]>>,
}
