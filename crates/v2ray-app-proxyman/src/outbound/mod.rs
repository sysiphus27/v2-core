use crate::mux::MuxClientManager;
use crate::packet_addr::{PacketAddrStreamWrapper, StatCounterStream, TokioUdpPacketConn};
use crate::{
    ATTR_FORCED_OUTBOUND_TAG, ATTR_FORCED_OUTBOUND_TAG_GO, ATTR_FORCED_OUTBOUND_TAG_PUBLIC,
    ATTR_MUX_PREFERRED, ATTR_MUX_PREFERRED_PUBLIC, ATTR_TRANSPORT_LAYER_PROXY_TAG,
    ATTR_TRANSPORT_LAYER_PROXY_TAG_GO, ATTR_TRANSPORT_LAYER_PROXY_TAG_PUBLIC,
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
use v2ray_proto::v2ray::core::app::proxyman::{sender_config, SenderConfig};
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
        mut dest: Destination,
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
        // Chains through `Dispatcher::dispatch` (with `forced_outbound_tag`) -> `LinkAsyncStream`,
        // falling back to `OutboundManager::get_handler` when `Dispatcher` is absent,
        // and layers ONLY this outbound's `SecurityEngine` (skipping WS/gRPC transport).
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

            let link = if let Some(disp) = self.instance.get_feature::<dyn Dispatcher>() {
                disp.dispatch(chained_ctx, dest.clone()).await?
            } else if let Some(om) = self.instance.get_feature::<dyn OutboundManager>() {
                let next_handler = om.get_handler(&next_tag).ok_or_else(|| {
                    V2Error::NotFound(format!("chained outbound handler `{next_tag}` not found"))
                })?;
                let pipe_opts = self
                    .instance
                    .get_feature::<dyn PolicyManager>()
                    .and_then(|pm| pm.for_level(chained_ctx.user_level()).buffer_size)
                    .filter(|&sz| sz > 0)
                    .map(PipeOptions::with_size_limit)
                    .unwrap_or_default();
                let (caller_side, handler_side) = link_pair(pipe_opts);
                tokio::spawn(async move {
                    let _ = next_handler.dispatch(chained_ctx, handler_side).await;
                });
                caller_side
            } else {
                return Err(V2Error::MissingFeature(
                    "Dispatcher or OutboundManager".into(),
                ));
            };

            let mut stream: BoxedTransportStream = Box::new(LinkAsyncStream::new(link));
            let mut meta = ConnectionMeta::default();

            if let Some(sc) = self.stream_settings() {
                if !sc.security_type.is_empty() {
                    if let Some(reg) = self.instance.registry() {
                        if let Some(sec_engine) = reg.get_security(&sc.security_type) {
                            if let Some(sec_any) = sc.security_settings.first() {
                                let sni_fallback = dest.address.as_domain();
                                (stream, meta) = sec_engine
                                    .wrap_client(
                                        stream,
                                        meta,
                                        sec_any,
                                        sni_fallback,
                                        &transport_env,
                                        &self.instance,
                                    )
                                    .await?;
                            }
                        }
                    }
                }
            }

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

        if self.domain_strategy != sender_config::DomainStrategy::AsIs {
            if let Some(domain) = dest.address.as_domain() {
                if domain != MUX_COOL_DOMAIN && !is_packet_addr_destination(&dest) {
                    if let Some(ip) = self.resolve_ip(domain).await {
                        dest.address = Address::Ip(ip);
                    }
                }
            }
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
        self.bind_packet_conn(ctx).await
    }

    fn dest_ip_address(&self) -> Option<IpAddr> {
        self.via_addr.as_ref().and_then(Address::as_ip)
    }
}

// ============================================================================
// DAG Root: `DefaultOutboundHandler` (implements `OutboundHandler` AND `Dialer`)
// ============================================================================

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
            instance,
            uplink_counter,
            downlink_counter,
        });

        let mux = if let Some(mux_cfg) = sender_settings
            .as_ref()
            .and_then(|s| s.multiplex_settings.as_ref())
        {
            let concurrency = if mux_cfg.concurrency == 0 && mux_cfg.enabled {
                8
            } else {
                mux_cfg.concurrency
            };
            if !(1..=1024).contains(&concurrency) {
                return Err(V2Error::config(format!(
                    "invalid mux concurrency: {concurrency} (must be in 1..=1024)"
                )));
            }
            let dialer_trait: Arc<dyn Dialer> = Arc::clone(&dialer_core) as _;
            Some(Arc::new(MuxClientManager::new(
                mux_cfg.enabled,
                concurrency,
                Arc::clone(&proxy),
                dialer_trait,
            )))
        } else {
            // Instantiate standby disabled MuxClientManager so `mux_preferred` (e.g. DoH over proxy) works seamlessly!
            let dialer_trait: Arc<dyn Dialer> = Arc::clone(&dialer_core) as _;
            Some(Arc::new(MuxClientManager::new(
                false,
                8,
                Arc::clone(&proxy),
                dialer_trait,
            )))
        };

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
            instance,
            uplink_counter,
            downlink_counter,
        });

        let mux = if let Some(mux_cfg) = sender_settings
            .as_ref()
            .and_then(|s| s.multiplex_settings.as_ref())
        {
            let concurrency = if mux_cfg.concurrency == 0 {
                8
            } else {
                mux_cfg.concurrency
            };
            if !(1..=1024).contains(&concurrency) {
                return Err(V2Error::config(format!(
                    "invalid mux concurrency: {concurrency}"
                )));
            }
            Some(Arc::new(MuxClientManager::new(
                mux_cfg.enabled,
                concurrency,
                Arc::clone(&proxy),
                Arc::clone(&dialer_core) as _,
            )))
        } else {
            None
        };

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
            mux.close();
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
}
