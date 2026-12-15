use crate::mux::MuxClientManager;
use crate::packet_addr::{
    PacketAddrStreamWrapper, StatCounterPacketConn, StatCounterStream, TokioUdpPacketConn,
};
use crate::{
    ATTR_DOMAIN_STRATEGY, ATTR_FORCED_OUTBOUND_TAG, ATTR_FORCED_OUTBOUND_TAG_GO,
    ATTR_FORCED_OUTBOUND_TAG_PUBLIC, ATTR_MUX_PREFERRED, ATTR_MUX_PREFERRED_PUBLIC,
    ATTR_TRANSPORT_LAYER_PROXY_TAG, ATTR_TRANSPORT_LAYER_PROXY_TAG_GO,
    ATTR_TRANSPORT_LAYER_PROXY_TAG_PUBLIC,
};
use async_trait::async_trait;
use parking_lot::RwLock;
use rand::Rng;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use v2ray_common::mux::MUX_COOL_DOMAIN;
use v2ray_common::packetaddr::{is_packet_addr_destination, SEQ_PACKET_ADDR_DOMAIN};
use v2ray_common::{
    link_pair, Address, ConnectionMeta, Destination, Link, LinkAsyncStream, OutboundSessionInfo,
    PipeOptions, SessionContext, V2Error, V2Result,
};
use v2ray_core::{
    AppEnv, AtomicStatsCounter, BoxedPacketConn, BoxedTransportStream, Dialer, Dispatcher,
    DnsClient, Feature, InstanceHandle, IpOption, OutboundHandler, OutboundManager, OutboundProxy,
    PolicyManager, ProxyEnv, StatsManager,
};
use v2ray_proto::unpack_any;
use v2ray_proto::v2ray::core::app::proxyman::{sender_config, MultiplexingConfig, SenderConfig};
use v2ray_proto::v2ray::core::transport::internet::StreamConfig;
use v2ray_proto::v2ray::core::OutboundHandlerConfig;

pub const MAX_PROXY_CHAIN_DEPTH: u8 = 8;

fn get_or_register_counter(
    stats: &dyn StatsManager,
    name: &str,
) -> Option<Arc<AtomicStatsCounter>> {
    stats
        .get_counter(name)
        .or_else(|| stats.register_counter(name).ok())
}

fn resolve_outbound_counters(
    instance: &InstanceHandle,
    tag: &str,
) -> (
    Option<Arc<AtomicStatsCounter>>,
    Option<Arc<AtomicStatsCounter>>,
) {
    if tag.is_empty() {
        return (None, None);
    }
    let Some(pm) = instance.get_feature::<dyn PolicyManager>() else {
        return (None, None);
    };
    let sys = pm.for_system();
    if !sys.outbound_uplink && !sys.outbound_downlink {
        return (None, None);
    }
    let Some(sm) = instance.get_feature::<dyn StatsManager>() else {
        return (None, None);
    };
    let up = if sys.outbound_uplink {
        get_or_register_counter(sm.as_ref(), &format!("outbound>>>{tag}>>>traffic>>>uplink"))
    } else {
        None
    };
    let down = if sys.outbound_downlink {
        get_or_register_counter(
            sm.as_ref(),
            &format!("outbound>>>{tag}>>>traffic>>>downlink"),
        )
    } else {
        None
    };
    (up, down)
}

fn is_mux_preferred(ctx: &SessionContext) -> bool {
    ctx.content
        .attributes
        .get(ATTR_MUX_PREFERRED)
        .or_else(|| ctx.content.attributes.get(ATTR_MUX_PREFERRED_PUBLIC))
        .is_some_and(|v| v == "true" || v == "1")
}

// ============================================================================
// DAG Leaf: `OutboundDialerCore` (no reference back to `DefaultOutboundHandler` or `MuxClientManager`)
// ============================================================================

pub struct OutboundDialerCore {
    tag: Arc<str>,
    sender_settings: Option<SenderConfig>,
    via_addr: Option<Address>,
    domain_strategy: sender_config::DomainStrategy,
    proxy_env: ProxyEnv,
    instance: InstanceHandle,
    uplink_counter: Option<Arc<AtomicStatsCounter>>,
    downlink_counter: Option<Arc<AtomicStatsCounter>>,
}

impl OutboundDialerCore {
    #[inline]
    pub fn tag(&self) -> &str {
        &self.tag
    }

    #[inline]
    pub fn via_address(&self) -> Option<&Address> {
        self.via_addr.as_ref()
    }

    #[inline]
    pub fn domain_strategy(&self) -> sender_config::DomainStrategy {
        self.domain_strategy
    }

    #[inline]
    pub fn stream_settings(&self) -> Option<&StreamConfig> {
        self.sender_settings
            .as_ref()
            .and_then(|s| s.stream_settings.as_ref())
    }

    /// Resolve a target domain name according to `SenderConfig::DomainStrategy` via `DnsClient`.
    pub async fn resolve_ip(&self, domain: &str) -> Option<IpAddr> {
        if self.domain_strategy == sender_config::DomainStrategy::AsIs {
            return None;
        }
        let dns = self.instance.get_feature::<dyn DnsClient>()?;
        let via_ip = self.via_addr.as_ref().and_then(Address::as_ip);
        let ipv4_enable = matches!(
            self.domain_strategy,
            sender_config::DomainStrategy::UseIp | sender_config::DomainStrategy::UseIp4
        ) || via_ip.is_some_and(|ip| ip.is_ipv4());
        let ipv6_enable = matches!(
            self.domain_strategy,
            sender_config::DomainStrategy::UseIp | sender_config::DomainStrategy::UseIp6
        ) || via_ip.is_some_and(|ip| ip.is_ipv6());

        let ips = dns
            .lookup_ip(
                domain,
                IpOption {
                    ipv4_enable,
                    ipv6_enable,
                    fake_enable: false,
                },
            )
            .await
            .ok()?;
        if ips.is_empty() {
            return None;
        }
        let idx = rand::thread_rng().gen_range(0..ips.len());
        Some(ips[idx])
    }

    /// Wrap an outbound connection with stats counters:
    /// `read_counter` = downlink (remote -> local), `write_counter` = uplink (local -> remote).
    fn wrap_stat_stream(&self, stream: BoxedTransportStream) -> BoxedTransportStream {
        StatCounterStream::wrap(
            stream,
            self.downlink_counter.clone(),
            self.uplink_counter.clone(),
        )
    }

    /// Wrap an outbound `PacketConn` with stats counters (`REV-P1-07`):
    /// `read_counter` = downlink (`recv_from`), `write_counter` = uplink (`send_to`).
    fn wrap_stat_packet_conn(&self, conn: BoxedPacketConn) -> BoxedPacketConn {
        StatCounterPacketConn::wrap(
            conn,
            self.downlink_counter.clone(),
            self.uplink_counter.clone(),
        )
    }

    async fn bind_packet_conn(&self, ctx: &SessionContext) -> V2Result<BoxedPacketConn> {
        let transport_env = self.proxy_env.narrow_to_transport("transport");
        let bind_local = self
            .via_addr
            .as_ref()
            .and_then(Address::as_ip)
            .map(|ip| SocketAddr::new(ip, 0));

        match v2ray_transport::internet::dial_datagram(
            ctx,
            bind_local,
            self.stream_settings(),
            &transport_env,
            &self.instance,
        )
        .await
        {
            Ok(pc) => Ok(pc),
            Err(V2Error::NotFound(_)) => {
                let addr = bind_local
                    .unwrap_or_else(|| SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0));
                let sock = tokio::net::UdpSocket::bind(addr).await?;
                Ok(Box::new(TokioUdpPacketConn::new(sock)))
            }
            Err(e) => Err(e),
        }
    }
}

#[async_trait]
impl Dialer for OutboundDialerCore {
    async fn dial(
        &self,
        ctx: &SessionContext,
        dest: Destination,
    ) -> V2Result<(BoxedTransportStream, ConnectionMeta)> {
        if ctx.proxy_chain_depth >= MAX_PROXY_CHAIN_DEPTH {
            return Err(V2Error::protocol(format!(
                "outbound proxy chain loop detected (depth >= {MAX_PROXY_CHAIN_DEPTH})"
            )));
        }

        let transport_env = self.proxy_env.narrow_to_transport("transport");
        let proxy_cfg = self
            .sender_settings
            .as_ref()
            .and_then(|s| s.proxy_settings.as_ref())
            .filter(|p| !p.tag.is_empty());

        // ====================================================================
        // Mode A: Protocol-layer Proxy Chaining (`!transport_layer_proxy`)
        // Invokes `OutboundManager::get_handler(tag)` directly (`REV-P1-07`, matching Go
        // `handler.go:198-227` and eliminating double user-traffic stats billing via `Dispatcher`),
        // falling back to `Dispatcher` only if `OutboundManager` does not contain `tag`.
        // Layers ONLY this outbound's `SecurityEngine` (honoring empty `security_settings`).
        // ====================================================================
        if let Some(pc) = proxy_cfg.filter(|p| !p.transport_layer_proxy) {
            let next_tag = pc.tag.clone();
            let mut chained_ctx = ctx.clone();
            chained_ctx.proxy_chain_depth = ctx.proxy_chain_depth + 1;
            chained_ctx.outbound = Some(OutboundSessionInfo::new(dest.clone()));
            chained_ctx.content.skip_dns_resolve = true;
            chained_ctx
                .content
                .attributes
                .insert(ATTR_FORCED_OUTBOUND_TAG.to_owned(), next_tag.clone());
            chained_ctx
                .content
                .attributes
                .insert(ATTR_FORCED_OUTBOUND_TAG_PUBLIC.to_owned(), next_tag.clone());
            chained_ctx
                .content
                .attributes
                .insert(ATTR_FORCED_OUTBOUND_TAG_GO.to_owned(), next_tag.clone());

            let next_handler_opt = self
                .instance
                .get_feature::<dyn OutboundManager>()
                .and_then(|om| om.get_handler(&next_tag));

            let link = if let Some(next_handler) = next_handler_opt {
                let pipe_opts = self
                    .instance
                    .get_feature::<dyn PolicyManager>()
                    .and_then(|pm| pm.for_level(chained_ctx.user_level()).buffer_size)
                    .filter(|&sz| sz > 0)
                    .map(PipeOptions::with_size_limit)
                    .unwrap_or_default();
                let (caller_side, handler_side) = link_pair(pipe_opts);
                let err_r = handler_side.reader.clone();
                let err_w = handler_side.writer.clone();
                tokio::spawn(async move {
                    if next_handler.dispatch(chained_ctx, handler_side).await.is_err() {
                        err_r.interrupt();
                        err_w.interrupt();
                    }
                });
                caller_side
            } else if let Some(disp) = self.instance.get_feature::<dyn Dispatcher>() {
                disp.dispatch(chained_ctx, dest.clone()).await?
            } else {
                return Err(V2Error::NotFound(format!(
                    "chained outbound handler `{next_tag}` not found"
                )));
            };

            let stream: BoxedTransportStream = Box::new(LinkAsyncStream::new(link));
            let meta = ConnectionMeta::default();

            let (stream, meta) = v2ray_transport::internet::wrap_security_client(
                stream,
                meta,
                self.stream_settings(),
                dest.address.as_domain(),
                None,
                &transport_env,
                &self.instance,
            )
            .await?;

            return Ok((self.wrap_stat_stream(stream), meta));
        }

        // ====================================================================
        // Mode B (`transport_layer_proxy == true`), `via`, PacketAddr, or Direct Transport Dial
        // ====================================================================
        let mut dial_ctx = ctx.clone();
        dial_ctx.proxy_chain_depth = ctx.proxy_chain_depth + 1;

        if let Some(via_ip) = self.via_addr.as_ref().and_then(Address::as_ip) {
            dial_ctx
                .outbound
                .get_or_insert_with(|| OutboundSessionInfo::new(dest.clone()))
                .gateway = Some(via_ip);
        }

        let mut enable_packet_addr_capture = true;
        let is_mode_b = proxy_cfg.is_some_and(|p| p.transport_layer_proxy);
        if let Some(pc) = proxy_cfg.filter(|p| p.transport_layer_proxy) {
            dial_ctx.content.attributes.insert(
                ATTR_TRANSPORT_LAYER_PROXY_TAG.to_owned(),
                pc.tag.clone(),
            );
            dial_ctx.content.attributes.insert(
                ATTR_TRANSPORT_LAYER_PROXY_TAG_PUBLIC.to_owned(),
                pc.tag.clone(),
            );
            dial_ctx.content.attributes.insert(
                ATTR_TRANSPORT_LAYER_PROXY_TAG_GO.to_owned(),
                pc.tag.clone(),
            );
            enable_packet_addr_capture = false;
        }

        if enable_packet_addr_capture && is_packet_addr_destination(&dest) {
            let is_stream = dest.address.as_domain() == Some(SEQ_PACKET_ADDR_DOMAIN);
            let packet_conn = self.bind_packet_conn(&dial_ctx).await?;
            let local_addr = packet_conn.local_addr();
            let stream: BoxedTransportStream =
                Box::new(PacketAddrStreamWrapper::new(packet_conn, is_stream));
            let meta = ConnectionMeta {
                local_addr,
                ..ConnectionMeta::default()
            };
            return Ok((self.wrap_stat_stream(stream), meta));
        }

        // REV-P0-11: Preserve original domain name in `dest.address` so TLS SNI, WS `Host`,
        // H2 `:authority`, gRPC authority, and QUIC SNI always receive the domain!
        // In Mode B (`is_mode_b`), skip local DNS resolution completely so the remote chain
        // proxy resolves the domain without local DNS leaks.
        if !is_mode_b && self.domain_strategy != sender_config::DomainStrategy::AsIs {
            let strategy_str = match self.domain_strategy {
                sender_config::DomainStrategy::UseIp => "UseIP",
                sender_config::DomainStrategy::UseIp4 => "UseIP4",
                sender_config::DomainStrategy::UseIp6 => "UseIP6",
                sender_config::DomainStrategy::AsIs => "AsIs",
            };
            dial_ctx
                .content
                .attributes
                .insert(ATTR_DOMAIN_STRATEGY.to_owned(), strategy_str.to_owned());
        }

        let (stream, meta) = v2ray_transport::internet::dial_stream(
            &dial_ctx,
            dest,
            self.stream_settings(),
            &transport_env,
            &self.instance,
        )
        .await?;

        Ok((self.wrap_stat_stream(stream), meta))
    }

    async fn dial_udp(&self, ctx: &SessionContext) -> V2Result<BoxedPacketConn> {
        if ctx.proxy_chain_depth >= MAX_PROXY_CHAIN_DEPTH {
            return Err(V2Error::protocol(format!(
                "outbound proxy chain loop detected (depth >= {MAX_PROXY_CHAIN_DEPTH})"
            )));
        }
        let pc = self.bind_packet_conn(ctx).await?;
        Ok(self.wrap_stat_packet_conn(pc))
    }

    fn dest_ip_address(&self) -> Option<IpAddr> {
        self.via_addr.as_ref().and_then(Address::as_ip)
    }
}

// ============================================================================
// DAG Root: `DefaultOutboundHandler` (implements `OutboundHandler` AND `Dialer`)
// ============================================================================

fn build_mux_client_manager(
    mux_cfg: Option<&MultiplexingConfig>,
    proxy: Arc<dyn OutboundProxy>,
    dialer: Arc<dyn Dialer>,
    instance: InstanceHandle,
) -> V2Result<Option<Arc<MuxClientManager>>> {
    let Some(cfg) = mux_cfg else {
        return Ok(None);
    };
    if (cfg.concurrency as i32) < 0 {
        return Err(V2Error::config(format!(
            "invalid mux concurrency: {} (must be in 1..=1024)",
            cfg.concurrency as i32
        )));
    }
    let concurrency = if cfg.concurrency == 0 {
        if cfg.enabled {
            8
        } else {
            return Ok(None);
        }
    } else {
        cfg.concurrency
    };
    if !(1..=1024).contains(&concurrency) {
        return Err(V2Error::config(format!(
            "invalid mux concurrency: {concurrency} (must be in 1..=1024)"
        )));
    }
    Ok(Some(Arc::new(MuxClientManager::new(
        cfg.enabled,
        concurrency,
        proxy,
        dialer,
        instance,
    ))))
}

pub struct DefaultOutboundHandler {
    tag: Arc<str>,
    proxy: Arc<dyn OutboundProxy>,
    dialer_core: Arc<OutboundDialerCore>,
    mux: Option<Arc<MuxClientManager>>,
}

impl DefaultOutboundHandler {
    pub fn build(
        cfg: &OutboundHandlerConfig,
        proxy_env: ProxyEnv,
        instance: InstanceHandle,
    ) -> V2Result<Self> {
        let reg = instance
            .registry()
            .ok_or_else(|| V2Error::other("instance registry unavailable"))?;

        let sender_settings = match &cfg.sender_settings {
            Some(any) => Some(unpack_any::<SenderConfig>(any)?),
            None => None,
        };

        let via_addr = match sender_settings.as_ref().and_then(|s| s.via.as_ref()) {
            Some(pb) => {
                let addr = Address::from_proto(pb)?;
                if addr.as_ip().is_none() {
                    return Err(V2Error::config(
                        "SenderConfig.via must be an IPv4 or IPv6 address",
                    ));
                }
                Some(addr)
            }
            None => None,
        };

        let domain_strategy = sender_settings
            .as_ref()
            .and_then(|s| sender_config::DomainStrategy::try_from(s.domain_strategy).ok())
            .unwrap_or(sender_config::DomainStrategy::AsIs);

        let proxy_any = cfg.proxy_settings.as_ref().ok_or_else(|| {
            V2Error::config(format!(
                "outbound handler `{}` missing proxy_settings",
                cfg.tag
            ))
        })?;
        let proxy = reg.build_outbound_proxy(proxy_any, proxy_env.clone(), instance.clone())?;

        let (uplink_counter, downlink_counter) = resolve_outbound_counters(&instance, &cfg.tag);
        let tag: Arc<str> = Arc::from(cfg.tag.as_str());

        let dialer_core = Arc::new(OutboundDialerCore {
            tag: Arc::clone(&tag),
            sender_settings: sender_settings.clone(),
            via_addr,
            domain_strategy,
            proxy_env,
            instance: instance.clone(),
            uplink_counter,
            downlink_counter,
        });

        let mux = build_mux_client_manager(
            sender_settings
                .as_ref()
                .and_then(|s| s.multiplex_settings.as_ref()),
            Arc::clone(&proxy),
            Arc::clone(&dialer_core) as Arc<dyn Dialer>,
            instance,
        )?;

        Ok(Self {
            tag,
            proxy,
            dialer_core,
            mux,
        })
    }

    pub fn from_parts(
        tag: impl Into<Arc<str>>,
        sender_settings: Option<SenderConfig>,
        proxy: Arc<dyn OutboundProxy>,
        proxy_env: ProxyEnv,
        instance: InstanceHandle,
    ) -> V2Result<Self> {
        let tag: Arc<str> = tag.into();
        let via_addr = match sender_settings.as_ref().and_then(|s| s.via.as_ref()) {
            Some(pb) => Some(Address::from_proto(pb)?),
            None => None,
        };
        let domain_strategy = sender_settings
            .as_ref()
            .and_then(|s| sender_config::DomainStrategy::try_from(s.domain_strategy).ok())
            .unwrap_or(sender_config::DomainStrategy::AsIs);
        let (uplink_counter, downlink_counter) = resolve_outbound_counters(&instance, &tag);

        let dialer_core = Arc::new(OutboundDialerCore {
            tag: Arc::clone(&tag),
            sender_settings: sender_settings.clone(),
            via_addr,
            domain_strategy,
            proxy_env,
            instance: instance.clone(),
            uplink_counter,
            downlink_counter,
        });

        let mux = build_mux_client_manager(
            sender_settings
                .as_ref()
                .and_then(|s| s.multiplex_settings.as_ref()),
            Arc::clone(&proxy),
            Arc::clone(&dialer_core) as Arc<dyn Dialer>,
            instance,
        )?;

        Ok(Self {
            tag,
            proxy,
            dialer_core,
            mux,
        })
    }

    #[inline]
    pub fn dialer_core(&self) -> &Arc<OutboundDialerCore> {
        &self.dialer_core
    }
}

#[async_trait]
impl Dialer for DefaultOutboundHandler {
    async fn dial(
        &self,
        ctx: &SessionContext,
        dest: Destination,
    ) -> V2Result<(BoxedTransportStream, ConnectionMeta)> {
        self.dialer_core.dial(ctx, dest).await
    }

    async fn dial_udp(&self, ctx: &SessionContext) -> V2Result<BoxedPacketConn> {
        self.dialer_core.dial_udp(ctx).await
    }

    fn dest_ip_address(&self) -> Option<IpAddr> {
        self.dialer_core.dest_ip_address()
    }
}

#[async_trait]
impl OutboundHandler for DefaultOutboundHandler {
    fn tag(&self) -> &str {
        &self.tag
    }

    async fn start(&self) -> V2Result<()> {
        Ok(())
    }

    async fn close(&self) -> V2Result<()> {
        if let Some(mux) = &self.mux {
            mux.close().await;
        }
        Ok(())
    }

    fn address(&self) -> Option<Address> {
        self.dialer_core.via_address().cloned()
    }

    async fn dispatch(&self, mut ctx: SessionContext, link: Link) -> V2Result<()> {
        if ctx.proxy_chain_depth > MAX_PROXY_CHAIN_DEPTH {
            link.writer.interrupt();
            link.reader.interrupt();
            return Err(V2Error::protocol(format!(
                "outbound proxy chain loop detected (depth > {MAX_PROXY_CHAIN_DEPTH})"
            )));
        }

        if self.dialer_core.domain_strategy() != sender_config::DomainStrategy::AsIs {
            if let Some(out) = ctx.outbound.as_mut() {
                if let Some(domain) = out.target.address.as_domain().map(str::to_owned) {
                    if domain != MUX_COOL_DOMAIN && !is_packet_addr_destination(&out.target) {
                        if let Some(ip) = self.dialer_core.resolve_ip(&domain).await {
                            if out.original_target.is_none() {
                                out.original_target = Some(out.target.clone());
                            }
                            out.target.address = Address::Ip(ip);
                        }
                    }
                }
            }
        }

        if let Some(mux) = &self.mux {
            if mux.enabled || is_mux_preferred(&ctx) {
                if let Err(e) = mux.dispatch(ctx, link.clone()).await {
                    link.writer.interrupt();
                    return Err(e);
                }
                return Ok(());
            }
        }

        match self
            .proxy
            .process(&mut ctx, link.clone(), self.dialer_core.as_ref())
            .await
        {
            Ok(()) => {
                link.writer.close();
                link.reader.interrupt();
                Ok(())
            }
            Err(e) => {
                tracing::debug!(outbound_tag = %self.tag, error = %e, "outbound connection ended with error");
                link.writer.interrupt();
                link.reader.interrupt();
                Err(e)
            }
        }
    }
}

// ============================================================================
// `DefaultOutboundManager`
// ============================================================================

#[derive(Default)]
struct OutboundManagerState {
    default_handler: Option<Arc<dyn OutboundHandler>>,
    tagged: HashMap<String, Arc<dyn OutboundHandler>>,
    untagged: Vec<Arc<dyn OutboundHandler>>,
}

pub struct DefaultOutboundManager {
    _env: AppEnv,
    instance: InstanceHandle,
    running: AtomicBool,
    state: RwLock<OutboundManagerState>,
}

impl DefaultOutboundManager {
    pub fn new(env: AppEnv, instance: InstanceHandle) -> Self {
        Self {
            _env: env,
            instance,
            running: AtomicBool::new(false),
            state: RwLock::new(OutboundManagerState::default()),
        }
    }

    pub fn build_handler(&self, cfg: &OutboundHandlerConfig) -> V2Result<Arc<dyn OutboundHandler>> {
        let proxy_env = self
            .instance
            .proxy_environment(&format!("o{}", cfg.tag))
            .ok_or_else(|| V2Error::other("instance dropped while building outbound handler"))?;
        Ok(Arc::new(DefaultOutboundHandler::build(
            cfg,
            proxy_env,
            self.instance.clone(),
        )?))
    }
}

#[async_trait]
impl Feature for DefaultOutboundManager {
    fn name(&self) -> &'static str {
        "proxyman-outbound-manager"
    }

    async fn start(&self) -> V2Result<()> {
        self.running.store(true, Ordering::Release);
        let handlers: Vec<Arc<dyn OutboundHandler>> = {
            let g = self.state.read();
            g.tagged
                .values()
                .cloned()
                .chain(g.untagged.iter().cloned())
                .collect()
        };
        for h in handlers {
            h.start().await?;
        }
        Ok(())
    }

    async fn close(&self) -> V2Result<()> {
        self.running.store(false, Ordering::Release);
        let handlers: Vec<Arc<dyn OutboundHandler>> = {
            let g = self.state.read();
            g.tagged
                .values()
                .cloned()
                .chain(g.untagged.iter().cloned())
                .collect()
        };
        let mut first_err = None;
        for h in handlers {
            if let Err(e) = h.close().await {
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
impl OutboundManager for DefaultOutboundManager {
    fn get_handler(&self, tag: &str) -> Option<Arc<dyn OutboundHandler>> {
        self.state.read().tagged.get(tag).cloned()
    }

    fn get_default_handler(&self) -> Option<Arc<dyn OutboundHandler>> {
        self.state.read().default_handler.clone()
    }

    async fn add_handler(&self, handler: Arc<dyn OutboundHandler>) -> V2Result<()> {
        let tag = handler.tag().to_owned();
        let replaced = {
            let mut g = self.state.write();
            let update_default = match &g.default_handler {
                None => true,
                Some(def) => !tag.is_empty() && def.tag() == tag,
            };
            if update_default {
                g.default_handler = Some(Arc::clone(&handler));
            }
            if !tag.is_empty() {
                g.tagged.insert(tag, Arc::clone(&handler))
            } else {
                g.untagged.push(Arc::clone(&handler));
                None
            }
        };
        if let Some(old) = replaced {
            let _ = old.close().await;
        }
        if self.running.load(Ordering::Acquire) {
            handler.start().await?;
        }
        Ok(())
    }

    async fn remove_handler(&self, tag: &str) -> V2Result<()> {
        if tag.is_empty() {
            return Err(V2Error::NotFound("outbound tag must not be empty".into()));
        }
        let removed = {
            let mut g = self.state.write();
            let res = g.tagged.remove(tag);
            if res.is_some()
                && g.default_handler
                    .as_ref()
                    .is_some_and(|def| def.tag() == tag)
            {
                g.default_handler = None;
            }
            res
        };
        match removed {
            Some(h) => {
                let _ = h.close().await;
                Ok(())
            }
            None => Err(V2Error::NotFound(format!(
                "outbound handler `{tag}` not found"
            ))),
        }
    }

    async fn build_and_add_handler(&self, cfg: &OutboundHandlerConfig) -> V2Result<()> {
        let handler = self.build_handler(cfg)?;
        self.add_handler(handler).await
    }

    fn select(&self, selectors: &[String]) -> Vec<Arc<str>> {
        let g = self.state.read();
        let mut matched: Vec<Arc<str>> = g
            .tagged
            .keys()
            .filter(|tag| selectors.iter().any(|sel| tag.starts_with(sel.as_str())))
            .map(|tag| Arc::from(tag.as_str()))
            .collect();
        matched.sort();
        matched
    }

    fn list_tags(&self) -> Vec<String> {
        let mut tags: Vec<String> = self.state.read().tagged.keys().cloned().collect();
        tags.sort();
        tags
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use parking_lot::Mutex;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use v2ray_common::multi_buffer_from_slice;
    use v2ray_core::{
        BoxedTransportListener, ComponentRegistry, Instance, OnInboundConnection, TransportEnv,
        TransportPlugin,
    };
    use v2ray_proto::v2ray::core::transport::internet::ProxyConfig;
    use v2ray_proto::v2ray::core::Config as MasterConfig;

    struct EchoTransport {
        seen_tags: Arc<Mutex<Vec<Option<String>>>>,
        seen_gateways: Arc<Mutex<Vec<Option<IpAddr>>>>,
    }

    #[async_trait]
    impl TransportPlugin for EchoTransport {
        fn protocol_name(&self) -> &'static str {
            "tcp"
        }

        async fn dial_stream(
            &self,
            ctx: &SessionContext,
            _dest: Destination,
            _stream_config: Option<&StreamConfig>,
            _env: &TransportEnv,
            _instance: &InstanceHandle,
        ) -> V2Result<(BoxedTransportStream, ConnectionMeta)> {
            self.seen_tags.lock().push(
                ctx.content
                    .attributes
                    .get(ATTR_TRANSPORT_LAYER_PROXY_TAG)
                    .cloned(),
            );
            self.seen_gateways
                .lock()
                .push(ctx.outbound.as_ref().and_then(|o| o.gateway));
            let (client, mut server) = tokio::io::duplex(4096);
            tokio::spawn(async move {
                let mut buf = [0u8; 256];
                if let Ok(n) = server.read(&mut buf).await {
                    let _ = server.write_all(&buf[..n]).await;
                }
            });
            Ok((Box::new(client), ConnectionMeta::default()))
        }

        async fn listen_stream(
            &self,
            _bind_addr: Destination,
            _stream_config: Option<&StreamConfig>,
            _env: &TransportEnv,
            _instance: &InstanceHandle,
            _on_conn: OnInboundConnection,
        ) -> V2Result<BoxedTransportListener> {
            Err(V2Error::Unsupported("not needed".into()))
        }
    }

    struct MockRelayDispatcher {
        seen_forced: Arc<Mutex<Vec<Option<String>>>>,
    }

    impl Feature for MockRelayDispatcher {
        fn name(&self) -> &'static str {
            "mock-relay-dispatcher"
        }
    }

    #[async_trait]
    impl Dispatcher for MockRelayDispatcher {
        async fn dispatch(&self, ctx: SessionContext, _dest: Destination) -> V2Result<Link> {
            self.seen_forced.lock().push(
                ctx.content
                    .attributes
                    .get(ATTR_FORCED_OUTBOUND_TAG)
                    .cloned(),
            );
            let (caller_side, remote_side) = link_pair(PipeOptions::default());
            tokio::spawn(async move {
                if let Ok(Some(mb)) = remote_side.reader.read_multi_buffer().await {
                    let mut reply = b"modeA:".to_vec();
                    for b in mb {
                        reply.extend_from_slice(b.as_slice());
                    }
                    let _ = remote_side
                        .writer
                        .write_multi_buffer(multi_buffer_from_slice(&reply))
                        .await;
                    remote_side.writer.close();
                }
            });
            Ok(caller_side)
        }
    }

    struct DummyProxy;

    #[async_trait]
    impl OutboundProxy for DummyProxy {
        async fn process(
            &self,
            _ctx: &mut SessionContext,
            _link: Link,
            _dialer: &dyn Dialer,
        ) -> V2Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn outbound_mode_a_mode_b_and_cycle_protection() {
        let seen_mode_b_tags = Arc::new(Mutex::new(Vec::new()));
        let seen_gateways = Arc::new(Mutex::new(Vec::new()));
        let mut reg = ComponentRegistry::new();
        crate::register(&mut reg);
        reg.register_transport(
            Arc::new(EchoTransport {
                seen_tags: Arc::clone(&seen_mode_b_tags),
                seen_gateways: Arc::clone(&seen_gateways),
            }),
            &[],
        );

        let mut master = MasterConfig::default();
        master.app.push(v2ray_proto::pack_any(
            &v2ray_proto::v2ray::core::app::proxyman::OutboundConfig {},
        ));
        let inst = Instance::new(master, Arc::new(reg)).await.unwrap();
        let handle = inst.handle();

        let seen_forced = Arc::new(Mutex::new(Vec::new()));
        let mock_disp = Arc::new(MockRelayDispatcher {
            seen_forced: Arc::clone(&seen_forced),
        });
        handle
            .add_feature::<dyn Dispatcher>(Arc::clone(&mock_disp) as _, mock_disp)
            .unwrap();

        let om = inst.get_feature::<dyn OutboundManager>().unwrap();

        // 1. Mode A (`transport_layer_proxy: false`) -> chains through Dispatcher -> LinkAsyncStream!
        let mode_a_sender = SenderConfig {
            proxy_settings: Some(ProxyConfig {
                tag: "front-socks".to_owned(),
                transport_layer_proxy: false,
            }),
            ..SenderConfig::default()
        };
        let h_a = Arc::new(
            DefaultOutboundHandler::from_parts(
                "hk-node-a",
                Some(mode_a_sender),
                Arc::new(DummyProxy),
                handle.proxy_environment("ohk-node-a").unwrap(),
                handle.clone(),
            )
            .unwrap(),
        );
        om.add_handler(h_a.clone()).await.unwrap();

        let dest = Destination::tcp(Address::parse("example.com"), 443);
        let (mut stream_a, _) = h_a.dial(&SessionContext::new(), dest.clone()).await.unwrap();
        stream_a.write_all(b"ping").await.unwrap();
        let mut resp = vec![0u8; 10];
        stream_a.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"modeA:ping");
        assert_eq!(
            seen_forced.lock().as_slice(),
            &[Some("front-socks".to_owned())]
        );

        // 2. Mode B (`transport_layer_proxy: true` + `via`) -> dials transport with proxy tag & gateway!
        let mode_b_sender = SenderConfig {
            via: Some(Address::Ip("10.0.0.2".parse().unwrap()).to_proto()),
            proxy_settings: Some(ProxyConfig {
                tag: "front-ws".to_owned(),
                transport_layer_proxy: true,
            }),
            ..SenderConfig::default()
        };
        let h_b = Arc::new(
            DefaultOutboundHandler::from_parts(
                "hk-node-b",
                Some(mode_b_sender),
                Arc::new(DummyProxy),
                handle.proxy_environment("ohk-node-b").unwrap(),
                handle.clone(),
            )
            .unwrap(),
        );
        om.add_handler(h_b.clone()).await.unwrap();

        let (mut stream_b, _) = h_b.dial(&SessionContext::new(), dest.clone()).await.unwrap();
        stream_b.write_all(b"hello").await.unwrap();
        let mut echo = [0u8; 5];
        stream_b.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"hello");
        assert_eq!(
            seen_mode_b_tags.lock().as_slice(),
            &[Some("front-ws".to_owned())]
        );
        assert_eq!(
            seen_gateways.lock().as_slice(),
            &[Some("10.0.0.2".parse::<IpAddr>().unwrap())]
        );

        // 3. Prefix/exact `select` and default handler verification.
        assert_eq!(om.get_default_handler().unwrap().tag(), "hk-node-a");
        let selected = om.select(&["hk-node-".to_owned()]);
        assert_eq!(
            selected,
            vec![Arc::from("hk-node-a"), Arc::from("hk-node-b")]
        );

        // 4. Cycle protection (`proxy_chain_depth >= 8` rejected immediately).
        let mut deep_ctx = SessionContext::new();
        deep_ctx.proxy_chain_depth = MAX_PROXY_CHAIN_DEPTH;
        assert!(h_a.dial(&deep_ctx, dest).await.is_err());
    }

    struct RecordingDestTransport {
        seen_dests: Arc<Mutex<Vec<Destination>>>,
    }

    #[async_trait]
    impl TransportPlugin for RecordingDestTransport {
        fn protocol_name(&self) -> &'static str {
            "tcp"
        }

        async fn dial_stream(
            &self,
            _ctx: &SessionContext,
            dest: Destination,
            _stream_config: Option<&StreamConfig>,
            _env: &TransportEnv,
            _instance: &InstanceHandle,
        ) -> V2Result<(BoxedTransportStream, ConnectionMeta)> {
            self.seen_dests.lock().push(dest);
            let (client, _server) = tokio::io::duplex(256);
            Ok((Box::new(client), ConnectionMeta::default()))
        }

        async fn listen_stream(
            &self,
            _bind_addr: Destination,
            _stream_config: Option<&StreamConfig>,
            _env: &TransportEnv,
            _instance: &InstanceHandle,
            _on_conn: OnInboundConnection,
        ) -> V2Result<BoxedTransportListener> {
            Err(V2Error::Unsupported("not needed".into()))
        }
    }

    struct CountingDnsClient {
        lookups: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl Feature for CountingDnsClient {
        fn name(&self) -> &'static str {
            "counting-dns"
        }
    }

    #[async_trait]
    impl DnsClient for CountingDnsClient {
        async fn lookup_ip(&self, _domain: &str, _opt: IpOption) -> V2Result<Vec<IpAddr>> {
            self.lookups.fetch_add(1, Ordering::SeqCst);
            Ok(vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))])
        }
    }

    #[tokio::test]
    async fn outbound_dial_preserves_domain_for_sni_and_skips_local_dns_in_mode_b() {
        let seen_dests = Arc::new(Mutex::new(Vec::new()));
        let mut reg = ComponentRegistry::new();
        crate::register(&mut reg);
        reg.register_transport(
            Arc::new(RecordingDestTransport {
                seen_dests: Arc::clone(&seen_dests),
            }),
            &[],
        );

        let inst = Instance::new(MasterConfig::default(), Arc::new(reg))
            .await
            .unwrap();
        let handle = inst.handle();
        let dns_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let dns = Arc::new(CountingDnsClient {
            lookups: Arc::clone(&dns_calls),
        });
        handle
            .add_feature::<dyn DnsClient>(Arc::clone(&dns) as _, dns)
            .unwrap();

        // 1. Direct dial with `UseIp4`: `dest.address` MUST remain the original domain for TLS SNI / WS Host!
        let direct_sender = SenderConfig {
            domain_strategy: sender_config::DomainStrategy::UseIp4 as i32,
            ..SenderConfig::default()
        };
        let h_direct = DefaultOutboundHandler::from_parts(
            "direct-useip4",
            Some(direct_sender),
            Arc::new(DummyProxy),
            handle.proxy_environment("odirect-useip4").unwrap(),
            handle.clone(),
        )
        .unwrap();
        let target = Destination::tcp(Address::parse("sni.example.test"), 443);
        let _ = h_direct
            .dial(&SessionContext::new(), target.clone())
            .await
            .unwrap();
        assert_eq!(
            seen_dests.lock().last().unwrap().address.as_domain(),
            Some("sni.example.test"),
            "REV-P0-11: dial() must preserve domain in dest.address for SNI/Host/authority"
        );

        // 2. Mode B (`transport_layer_proxy: true`) with `UseIp`: MUST NOT trigger local DNS lookup!
        let mode_b_sender = SenderConfig {
            domain_strategy: sender_config::DomainStrategy::UseIp as i32,
            proxy_settings: Some(ProxyConfig {
                tag: "upstream-hop".to_owned(),
                transport_layer_proxy: true,
            }),
            ..SenderConfig::default()
        };
        let h_mode_b = DefaultOutboundHandler::from_parts(
            "mode-b-node",
            Some(mode_b_sender),
            Arc::new(DummyProxy),
            handle.proxy_environment("omode-b-node").unwrap(),
            handle.clone(),
        )
        .unwrap();
        let before = dns_calls.load(Ordering::SeqCst);
        let _ = h_mode_b.dial(&SessionContext::new(), target).await.unwrap();
        assert_eq!(
            dns_calls.load(Ordering::SeqCst),
            before,
            "REV-P0-11: Mode B proxy chain must never leak local DNS lookups"
        );
        assert_eq!(
            seen_dests.lock().last().unwrap().address.as_domain(),
            Some("sni.example.test")
        );
    }

    struct DirectChainOutboundHandler {
        tag: String,
        dispatched: Arc<std::sync::atomic::AtomicUsize>,
    }

    #[async_trait]
    impl OutboundHandler for DirectChainOutboundHandler {
        fn tag(&self) -> &str {
            &self.tag
        }

        async fn start(&self) -> V2Result<()> {
            Ok(())
        }

        async fn close(&self) -> V2Result<()> {
            Ok(())
        }

        async fn dispatch(&self, _ctx: SessionContext, link: Link) -> V2Result<()> {
            self.dispatched.fetch_add(1, Ordering::SeqCst);
            if let Ok(Some(mb)) = link.reader.read_multi_buffer().await {
                let mut reply = b"directOM:".to_vec();
                for b in mb {
                    reply.extend_from_slice(b.as_slice());
                }
                let _ = link
                    .writer
                    .write_multi_buffer(multi_buffer_from_slice(&reply))
                    .await;
                link.writer.close();
            }
            Ok(())
        }
    }

    struct RecordingSecurityEngine {
        seen_sni: Arc<Mutex<Vec<Option<String>>>>,
    }

    #[async_trait]
    impl v2ray_core::SecurityEngine for RecordingSecurityEngine {
        fn protocol_name(&self) -> &'static str {
            "tls"
        }

        async fn wrap_client(
            &self,
            conn: BoxedTransportStream,
            mut meta: ConnectionMeta,
            _security_settings: &prost_types::Any,
            server_name_fallback: Option<&str>,
            _env: &TransportEnv,
            _instance: &InstanceHandle,
        ) -> V2Result<(BoxedTransportStream, ConnectionMeta)> {
            self.seen_sni
                .lock()
                .push(server_name_fallback.map(ToOwned::to_owned));
            meta.sni = server_name_fallback.map(Arc::from);
            Ok((conn, meta))
        }

        async fn wrap_server(
            &self,
            conn: BoxedTransportStream,
            meta: ConnectionMeta,
            _security_settings: &prost_types::Any,
            _env: &TransportEnv,
            _instance: &InstanceHandle,
        ) -> V2Result<(BoxedTransportStream, ConnectionMeta)> {
            Ok((conn, meta))
        }
    }

    struct StatsEnabledPolicy;

    impl Feature for StatsEnabledPolicy {
        fn name(&self) -> &'static str {
            "stats-enabled-policy"
        }
    }

    impl PolicyManager for StatsEnabledPolicy {
        fn for_level(&self, _level: u32) -> v2ray_core::SessionPolicy {
            v2ray_core::SessionPolicy::default()
        }

        fn for_system(&self) -> v2ray_core::SystemPolicy {
            v2ray_core::SystemPolicy {
                outbound_uplink: true,
                outbound_downlink: true,
                ..v2ray_core::SystemPolicy::default()
            }
        }
    }

    #[tokio::test]
    async fn rev_p1_07_mode_a_direct_om_default_tls_and_udp_stats_metering() {
        let seen_sni = Arc::new(Mutex::new(Vec::new()));
        let mut reg = ComponentRegistry::new();
        crate::register(&mut reg);
        reg.register_security(
            Arc::new(RecordingSecurityEngine {
                seen_sni: Arc::clone(&seen_sni),
            }),
            &["v2ray.core.transport.internet.tls.Config"],
        );

        let mut master = MasterConfig::default();
        master.app.push(v2ray_proto::pack_any(
            &v2ray_proto::v2ray::core::app::proxyman::OutboundConfig {},
        ));
        let inst = Instance::new(master, Arc::new(reg)).await.unwrap();
        let handle = inst.handle();

        let policy = Arc::new(StatsEnabledPolicy);
        handle
            .add_feature::<dyn PolicyManager>(Arc::clone(&policy) as _, policy)
            .unwrap();

        let disp_calls = Arc::new(Mutex::new(Vec::new()));
        let mock_disp = Arc::new(MockRelayDispatcher {
            seen_forced: Arc::clone(&disp_calls),
        });
        handle
            .add_feature::<dyn Dispatcher>(Arc::clone(&mock_disp) as _, mock_disp)
            .unwrap();

        let om = inst.get_feature::<dyn OutboundManager>().unwrap();
        let direct_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let hop = Arc::new(DirectChainOutboundHandler {
            tag: "front-hop".to_owned(),
            dispatched: Arc::clone(&direct_calls),
        });
        om.add_handler(hop).await.unwrap();

        // Mode A with `security_type = "tls"` and EMPTY `security_settings`!
        let mode_a_tls_sender = SenderConfig {
            proxy_settings: Some(ProxyConfig {
                tag: "front-hop".to_owned(),
                transport_layer_proxy: false,
            }),
            stream_settings: Some(StreamConfig {
                security_type: "tls".to_owned(),
                security_settings: Vec::new(),
                ..StreamConfig::default()
            }),
            ..SenderConfig::default()
        };
        let h = Arc::new(
            DefaultOutboundHandler::from_parts(
                "metered-out",
                Some(mode_a_tls_sender),
                Arc::new(DummyProxy),
                handle.proxy_environment("ometered-out").unwrap(),
                handle.clone(),
            )
            .unwrap(),
        );
        om.add_handler(h.clone()).await.unwrap();

        let (mut stream, meta) = h
            .dial(
                &SessionContext::new(),
                Destination::tcp(Address::parse("tls-default.example"), 443),
            )
            .await
            .unwrap();
        stream.write_all(b"hi").await.unwrap();
        let mut resp = [0u8; 11];
        stream.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"directOM:hi");
        assert_eq!(direct_calls.load(Ordering::SeqCst), 1);
        assert!(
            disp_calls.lock().is_empty(),
            "Mode A must invoke OutboundManager::get_handler directly without Dispatcher double-billing"
        );
        assert_eq!(meta.sni.as_deref(), Some("tls-default.example"));
        assert_eq!(
            seen_sni.lock().as_slice(),
            &[Some("tls-default.example".to_owned())],
            "Empty security_settings with security_type=tls must still invoke default TLS wrapping"
        );

        // Verify `dial_udp` wraps returned `PacketConn` in `StatCounterPacketConn`!
        let udp_srv = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_srv_addr = udp_srv.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 256];
            if let Ok((n, peer)) = udp_srv.recv_from(&mut buf).await {
                let _ = udp_srv.send_to(&buf[..n], peer).await;
            }
        });

        let sm = inst.get_feature::<dyn StatsManager>().unwrap();
        let up_before = sm
            .get_counter("outbound>>>metered-out>>>traffic>>>uplink")
            .unwrap()
            .value();
        let down_before = sm
            .get_counter("outbound>>>metered-out>>>traffic>>>downlink")
            .unwrap()
            .value();

        let pc = h.dial_udp(&SessionContext::new()).await.unwrap();
        pc.send_to(
            b"udp-1234",
            &Destination::from_socket_addr(v2ray_common::Network::Udp, udp_srv_addr),
        )
        .await
        .unwrap();
        let mut rbuf = [0u8; 64];
        let (n, _) = pc.recv_from(&mut rbuf).await.unwrap();
        assert_eq!(&rbuf[..n], b"udp-1234");
        assert_eq!(
            sm.get_counter("outbound>>>metered-out>>>traffic>>>uplink")
                .unwrap()
                .value()
                - up_before,
            8
        );
        assert_eq!(
            sm.get_counter("outbound>>>metered-out>>>traffic>>>downlink")
                .unwrap()
                .value()
                - down_before,
            8
        );
    }

    #[tokio::test]
    async fn rev_p2_pm_1_mux_concurrency_defaults_and_negative_rejection() {
        let reg = Arc::new(ComponentRegistry::new());
        let inst = Instance::new(MasterConfig::default(), reg).await.unwrap();
        let handle = inst.handle();

        // 1. `enabled: true, concurrency: 0` -> defaults to 8
        let h_default = DefaultOutboundHandler::from_parts(
            "mux-default-8",
            Some(SenderConfig {
                multiplex_settings: Some(MultiplexingConfig {
                    enabled: true,
                    concurrency: 0,
                }),
                ..SenderConfig::default()
            }),
            Arc::new(DummyProxy),
            handle.proxy_environment("omux-default-8").unwrap(),
            handle.clone(),
        )
        .unwrap();
        assert_eq!(h_default.mux.as_ref().unwrap().concurrency(), 8);

        // 2. `enabled: false, concurrency: 0` -> cleanly disabled (no error)
        let h_disabled = DefaultOutboundHandler::from_parts(
            "mux-disabled-0",
            Some(SenderConfig {
                multiplex_settings: Some(MultiplexingConfig {
                    enabled: false,
                    concurrency: 0,
                }),
                ..SenderConfig::default()
            }),
            Arc::new(DummyProxy),
            handle.proxy_environment("omux-disabled-0").unwrap(),
            handle.clone(),
        )
        .unwrap();
        assert!(h_disabled.mux.is_none());

        // 3. Negative concurrency (`-1` encoded as `u32::MAX`) and `> 1024` -> rejected cleanly
        assert!(DefaultOutboundHandler::from_parts(
            "mux-neg",
            Some(SenderConfig {
                multiplex_settings: Some(MultiplexingConfig {
                    enabled: true,
                    concurrency: (-1i32) as u32,
                }),
                ..SenderConfig::default()
            }),
            Arc::new(DummyProxy),
            handle.proxy_environment("omux-neg").unwrap(),
            handle.clone(),
        )
        .is_err());

        assert!(DefaultOutboundHandler::from_parts(
            "mux-too-high",
            Some(SenderConfig {
                multiplex_settings: Some(MultiplexingConfig {
                    enabled: true,
                    concurrency: 1025,
                }),
                ..SenderConfig::default()
            }),
            Arc::new(DummyProxy),
            handle.proxy_environment("omux-too-high").unwrap(),
            handle.clone(),
        )
        .is_err());
    }
}
