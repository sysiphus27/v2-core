#![forbid(unsafe_code)]

pub mod cached_reader;
pub mod sniffer;
pub mod stats;

pub use cached_reader::CachedReader;
pub use sniffer::{SniffError, SniffOutcome, Sniffer, SnifferScope};
pub use stats::{get_or_register_counter, metered_pipe, SizeStatWriter};

use async_trait::async_trait;
use prost::Name;
use std::sync::Arc;
use std::time::{Duration, Instant};
use v2ray_common::{
    Address, Destination, Link, OutboundSessionInfo, PipeOptions, SessionContext, V2Error, V2Result,
};
use v2ray_core::{
    ComponentRegistry, DefaultPolicyManager, DefaultRouter, DefaultStatsManager, Dispatcher,
    FakeDnsEngine, Feature, InstanceHandle, OutboundHandler, OutboundManager, PolicyManager,
    Router, RoutingContext, StatsManager,
};
use v2ray_proto::unpack_any;
use v2ray_proto::v2ray::core::app::dispatcher::Config as DispatcherConfig;

// Cross-crate `SessionContext::content::attributes` keys shared with `v2ray-app-proxyman`.
pub const ATTR_SNIFF_ENABLED: &str = "__v2ray.sniff.enabled";
pub const ATTR_SNIFF_METADATA_ONLY: &str = "__v2ray.sniff.metadata_only";
pub const ATTR_SNIFF_ROUTE_ONLY: &str = "__v2ray.sniff.route_only";
pub const ATTR_SNIFF_OVERRIDE: &str = "__v2ray.sniff.override";

pub const ATTR_FORCED_OUTBOUND_TAG: &str = "__v2ray.forced_outbound_tag";
pub const ATTR_FORCED_OUTBOUND_TAG_PUBLIC: &str = "forced_outbound_tag";
pub const ATTR_FORCED_OUTBOUND_TAG_GO: &str = "forcedOutboundTag";

pub const SNIFF_TOTAL_BUDGET: Duration = Duration::from_millis(200);
pub const SNIFF_MAX_ATTEMPTS: usize = 2;

#[derive(Debug, Clone, Default)]
pub struct SniffRequest {
    pub enabled: bool,
    pub metadata_only: bool,
    pub route_only: bool,
    pub destination_override: Vec<String>,
}

impl SniffRequest {
    /// Extract and strip internal `__v2ray.sniff.*` keys from `SessionContext` so downstream
    /// Starlark `attrs` rules never observe internal plumbing keys.
    pub fn take_from_context(ctx: &mut SessionContext) -> Self {
        let enabled = ctx
            .content
            .attributes
            .remove(ATTR_SNIFF_ENABLED)
            .is_some_and(|v| v == "true" || v == "1");
        let metadata_only = ctx
            .content
            .attributes
            .remove(ATTR_SNIFF_METADATA_ONLY)
            .is_some_and(|v| v == "true" || v == "1");
        let route_only = ctx
            .content
            .attributes
            .remove(ATTR_SNIFF_ROUTE_ONLY)
            .is_some_and(|v| v == "true" || v == "1");
        let destination_override = ctx
            .content
            .attributes
            .remove(ATTR_SNIFF_OVERRIDE)
            .map(|raw| {
                raw.split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();

        Self {
            enabled,
            metadata_only,
            route_only,
            destination_override,
        }
    }

    pub fn inject_into_context(&self, ctx: &mut SessionContext) {
        if self.enabled {
            ctx.content
                .attributes
                .insert(ATTR_SNIFF_ENABLED.to_owned(), "true".to_owned());
            ctx.content.attributes.insert(
                ATTR_SNIFF_METADATA_ONLY.to_owned(),
                if self.metadata_only { "true" } else { "false" }.to_owned(),
            );
            ctx.content.attributes.insert(
                ATTR_SNIFF_ROUTE_ONLY.to_owned(),
                if self.route_only { "true" } else { "false" }.to_owned(),
            );
            ctx.content.attributes.insert(
                ATTR_SNIFF_OVERRIDE.to_owned(),
                self.destination_override.join(","),
            );
        }
    }
}

fn take_forced_outbound_tag(ctx: &mut SessionContext) -> Option<String> {
    let a = ctx.content.attributes.remove(ATTR_FORCED_OUTBOUND_TAG);
    let b = ctx
        .content
        .attributes
        .remove(ATTR_FORCED_OUTBOUND_TAG_PUBLIC);
    let c = ctx.content.attributes.remove(ATTR_FORCED_OUTBOUND_TAG_GO);
    a.or(b).or(c).filter(|s| !s.is_empty())
}

enum DispatcherDeps {
    Kernel(InstanceHandle),
    Direct {
        outbound_manager: Arc<dyn OutboundManager>,
        router: Arc<dyn Router>,
        policy: Arc<dyn PolicyManager>,
        stats: Arc<dyn StatsManager>,
        fake_dns: Option<Arc<dyn FakeDnsEngine>>,
    },
}

pub struct DefaultDispatcher {
    deps: DispatcherDeps,
}

impl DefaultDispatcher {
    pub fn from_instance(instance: InstanceHandle) -> Self {
        Self {
            deps: DispatcherDeps::Kernel(instance),
        }
    }

    pub fn with_components(
        outbound_manager: Arc<dyn OutboundManager>,
        router: Arc<dyn Router>,
        policy: Arc<dyn PolicyManager>,
        stats: Arc<dyn StatsManager>,
        fake_dns: Option<Arc<dyn FakeDnsEngine>>,
    ) -> Self {
        Self {
            deps: DispatcherDeps::Direct {
                outbound_manager,
                router,
                policy,
                stats,
                fake_dns,
            },
        }
    }

    fn policy_manager(&self) -> Arc<dyn PolicyManager> {
        match &self.deps {
            DispatcherDeps::Kernel(h) => h
                .get_feature::<dyn PolicyManager>()
                .unwrap_or_else(|| Arc::new(DefaultPolicyManager)),
            DispatcherDeps::Direct { policy, .. } => Arc::clone(policy),
        }
    }

    fn stats_manager(&self) -> Arc<dyn StatsManager> {
        match &self.deps {
            DispatcherDeps::Kernel(h) => h
                .get_feature::<dyn StatsManager>()
                .unwrap_or_else(|| Arc::new(DefaultStatsManager::default())),
            DispatcherDeps::Direct { stats, .. } => Arc::clone(stats),
        }
    }

    fn router(&self) -> Arc<dyn Router> {
        match &self.deps {
            DispatcherDeps::Kernel(h) => h
                .get_feature::<dyn Router>()
                .unwrap_or_else(|| Arc::new(DefaultRouter)),
            DispatcherDeps::Direct { router, .. } => Arc::clone(router),
        }
    }

    fn outbound_manager(&self) -> Option<Arc<dyn OutboundManager>> {
        match &self.deps {
            DispatcherDeps::Kernel(h) => h.get_feature::<dyn OutboundManager>(),
            DispatcherDeps::Direct {
                outbound_manager, ..
            } => Some(Arc::clone(outbound_manager)),
        }
    }

    fn fake_dns_engine(&self) -> Option<Arc<dyn FakeDnsEngine>> {
        match &self.deps {
            DispatcherDeps::Kernel(h) => h.get_feature::<dyn FakeDnsEngine>(),
            DispatcherDeps::Direct { fake_dns, .. } => fake_dns.clone(),
        }
    }

    fn create_links(&self, ctx: &SessionContext) -> (Link, Link, PipeOptions) {
        let pm = self.policy_manager();
        let level_policy = pm.for_level(ctx.user_level());
        let pipe_opts = match level_policy.buffer_size {
            Some(sz) if sz > 0 => PipeOptions::with_size_limit(sz),
            _ => PipeOptions::default(),
        };

        let mut user_up_counter = None;
        let mut user_down_counter = None;

        if let Some(email) = ctx
            .inbound
            .as_ref()
            .and_then(|i| i.user_email.as_deref())
            .filter(|e| !e.is_empty())
        {
            if level_policy.stats.user_uplink || level_policy.stats.user_downlink {
                let sm = self.stats_manager();
                if level_policy.stats.user_uplink {
                    user_up_counter = get_or_register_counter(
                        sm.as_ref(),
                        &format!("user>>>{email}>>>traffic>>>uplink"),
                    );
                }
                if level_policy.stats.user_downlink {
                    user_down_counter = get_or_register_counter(
                        sm.as_ref(),
                        &format!("user>>>{email}>>>traffic>>>downlink"),
                    );
                }
            }
        }

        let (up_rx, up_tx) = metered_pipe(pipe_opts, user_up_counter);
        let (down_rx, down_tx) = metered_pipe(pipe_opts, user_down_counter);

        let inbound_link = Link {
            reader: down_rx,
            writer: up_tx,
        };
        let outbound_link = Link {
            reader: up_rx,
            writer: down_tx,
        };
        (inbound_link, outbound_link, pipe_opts)
    }

    async fn run_sniffing_pipeline(
        fake_dns: Option<Arc<dyn FakeDnsEngine>>,
        cancel: &tokio_util::sync::CancellationToken,
        cached_reader: &CachedReader,
        metadata_only: bool,
        target: &Destination,
    ) -> Option<SniffOutcome> {
        let mut sniffer = Sniffer::new(fake_dns);
        let meta_res = sniffer.sniff_metadata(target).ok();

        if metadata_only {
            return meta_res;
        }

        let content_res = async {
            let mut scratch = vec![0u8; CachedReader::MAX_PEEK];
            let mut quic_reassembly = Box::new([0u8; CachedReader::MAX_PEEK]);
            let mut remaining = SNIFF_TOTAL_BUDGET;
            let mut attempts = 0usize;

            loop {
                if cancel.is_cancelled() || remaining.is_zero() {
                    return None;
                }
                let started = Instant::now();
                let peek_res = tokio::select! {
                    _ = cancel.cancelled() => return None,
                    res = cached_reader.peek_more(&mut scratch, remaining) => res,
                };
                remaining = remaining.saturating_sub(started.elapsed());

                let cache_timed_out = matches!(peek_res, Err(V2Error::Timeout));
                let peek_len = match peek_res {
                    Ok(n) => n,
                    Err(V2Error::Timeout) => cached_reader.copy_snapshot(&mut scratch),
                    Err(_) => return None,
                };

                if peek_len > 0 {
                    match sniffer.sniff_payload(
                        target,
                        &mut scratch[..peek_len],
                        &mut quic_reassembly,
                    ) {
                        Ok(outcome) => return Some(outcome),
                        Err(SniffError::NoClue) => {
                            attempts += 1;
                        }
                        Err(SniffError::NeedMoreData) => {
                            if cache_timed_out {
                                attempts += 1;
                            }
                        }
                        Err(SniffError::NotMatched) => return None,
                    }
                } else if cache_timed_out {
                    attempts += 1;
                } else {
                    // Immediate EOF before any payload bytes arrived.
                    return None;
                }

                if attempts >= SNIFF_MAX_ATTEMPTS || remaining.is_zero() {
                    return None;
                }
            }
        }
        .await;

        match (meta_res, content_res) {
            (Some(m), Some(c)) => Some(SniffOutcome::composite(m, c)),
            (Some(m), None) => Some(m),
            (None, Some(c)) => Some(c),
            (None, None) => None,
        }
    }

    async fn routed_dispatch(
        outbound_manager: Option<Arc<dyn OutboundManager>>,
        router: Arc<dyn Router>,
        mut ctx: SessionContext,
        outbound_link: Link,
        dest: Destination,
    ) {
        let Some(om) = outbound_manager else {
            outbound_link.writer.close();
            outbound_link.reader.interrupt();
            return;
        };

        let handler: Option<Arc<dyn OutboundHandler>> =
            if let Some(forced_tag) = take_forced_outbound_tag(&mut ctx) {
                // Priority 1: Forced outbound detour (`tagged` Mode B, Mode A proxy chain, Observatory).
                // Per Go `default.go:303-313`, if the forced tag does not exist, close/interrupt immediately
                // without falling back to the default outbound!
                let Some(h) = om.get_handler(&forced_tag) else {
                    tracing::error!(
                        forced_tag = %forced_tag,
                        dest = %dest,
                        "non-existing outbound tag for forced detour"
                    );
                    outbound_link.writer.close();
                    outbound_link.reader.interrupt();
                    return;
                };
                Some(h)
            } else {
                // Priority 2: Rule-based `Router::pick_route`, falling back to `get_default_handler()`.
                let mut rctx = RoutingContext::from_session(&ctx, &dest);
                let picked = match router.pick_route(&mut rctx).await {
                    Ok(route) => {
                        for (k, v) in route.set_attributes {
                            ctx.content.attributes.insert(k, v);
                        }
                        om.get_handler(&route.target_tag)
                    }
                    Err(_) => None,
                };
                picked.or_else(|| om.get_default_handler())
            };

        let Some(handler) = handler else {
            outbound_link.writer.close();
            outbound_link.reader.interrupt();
            return;
        };

        let _ = handler.dispatch(ctx, outbound_link).await;
    }
}

impl Feature for DefaultDispatcher {
    fn name(&self) -> &'static str {
        "default-dispatcher"
    }
}

#[async_trait]
impl Dispatcher for DefaultDispatcher {
    async fn dispatch(&self, mut ctx: SessionContext, mut dest: Destination) -> V2Result<Link> {
        let existing_orig = ctx
            .outbound
            .as_ref()
            .and_then(|o| o.original_target.clone());
        let existing_gateway = ctx.outbound.as_ref().and_then(|o| o.gateway);
        let mut ob = OutboundSessionInfo::new(dest.clone());
        ob.original_target = existing_orig;
        ob.gateway = existing_gateway;
        ctx.outbound = Some(ob);

        let sniff_req = SniffRequest::take_from_context(&mut ctx);
        let (inbound_link, mut outbound_link, pipe_opts) = self.create_links(&ctx);

        let om = self.outbound_manager();
        let router = self.router();

        if !sniff_req.enabled {
            tokio::spawn(async move {
                Self::routed_dispatch(om, router, ctx, outbound_link, dest).await;
            });
        } else {
            let fake_dns = self.fake_dns_engine();
            tokio::spawn(async move {
                let c_reader = CachedReader::new(outbound_link.reader);
                if let Some(outcome) = Self::run_sniffing_pipeline(
                    fake_dns,
                    &ctx.cancel,
                    &c_reader,
                    sniff_req.metadata_only,
                    &dest,
                )
                .await
                {
                    ctx.content.protocol = Some(Arc::clone(&outcome.protocol));
                    for (k, v) in &outcome.extra_attributes {
                        ctx.content
                            .attributes
                            .entry(k.clone())
                            .or_insert_with(|| v.clone());
                    }

                    if outcome.should_override(&sniff_req.destination_override) {
                        if let Some(domain) = &outcome.domain {
                            let valid_domain = match Address::parse(domain) {
                                Address::Ip(ip) => Some((Arc::clone(domain), Address::Ip(ip))),
                                Address::Domain(_) => {
                                    v2ray_common::strmatcher::to_domain(domain)
                                        .ok()
                                        .filter(|d| !d.is_empty())
                                        .map(|norm| {
                                            let norm_arc: Arc<str> = Arc::from(norm.as_str());
                                            (Arc::clone(&norm_arc), Address::Domain(norm_arc))
                                        })
                                }
                            };
                            if let Some((validated_str, overridden_addr)) = valid_domain {
                                ctx.content.sniffer_domain = Some(validated_str);
                                if sniff_req.route_only {
                                    if let Some(out) = ctx.outbound.as_mut() {
                                        out.route_target = Some(Destination::new(
                                            dest.network,
                                            overridden_addr,
                                            dest.port,
                                        ));
                                    }
                                } else {
                                    let prev = dest.clone();
                                    dest.address = overridden_addr;
                                    if let Some(out) = ctx.outbound.as_mut() {
                                        if out.original_target.is_none() {
                                            out.original_target = Some(prev);
                                        }
                                        out.target = dest.clone();
                                    }
                                }
                            }
                        }
                    }
                }

                outbound_link.reader = c_reader.into_pipe_reader(pipe_opts);
                Self::routed_dispatch(om, router, ctx, outbound_link, dest).await;
            });
        }

        Ok(inbound_link)
    }
}

pub fn register(reg: &mut ComponentRegistry) {
    reg.register_app(DispatcherConfig::full_name(), |any, _env, handle| {
        let _cfg: DispatcherConfig = unpack_any(any)?;
        let disp = Arc::new(DefaultDispatcher::from_instance(handle.clone()));
        handle.add_feature::<dyn Dispatcher>(Arc::clone(&disp) as _, disp)
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use parking_lot::Mutex;
    use std::collections::HashMap;
    use v2ray_common::{multi_buffer_from_slice, multi_buffer_to_vec, InboundSessionInfo};
    use v2ray_core::{PickedRoute, SessionPolicy, SessionStatsPolicy, SystemPolicy};

    struct RecordingOutbound {
        tag: String,
        seen: Arc<Mutex<Vec<(SessionContext, Vec<u8>)>>>,
    }

    #[async_trait]
    impl OutboundHandler for RecordingOutbound {
        fn tag(&self) -> &str {
            &self.tag
        }
        async fn start(&self) -> V2Result<()> {
            Ok(())
        }
        async fn close(&self) -> V2Result<()> {
            Ok(())
        }
        async fn dispatch(&self, ctx: SessionContext, link: Link) -> V2Result<()> {
            let mut collected = Vec::new();
            while let Ok(Some(mb)) = link.reader.read_multi_buffer().await {
                collected.extend_from_slice(&multi_buffer_to_vec(&mb));
            }
            self.seen.lock().push((ctx, collected));
            link.writer
                .write_multi_buffer(multi_buffer_from_slice(b"HTTP/1.1 200 OK\r\n\r\n"))
                .await?;
            link.writer.close();
            Ok(())
        }
    }

    struct MiniOutboundManager {
        default_tag: String,
        handlers: HashMap<String, Arc<dyn OutboundHandler>>,
    }

    impl Feature for MiniOutboundManager {
        fn name(&self) -> &'static str {
            "mini-om"
        }
    }

    #[async_trait]
    impl OutboundManager for MiniOutboundManager {
        fn get_handler(&self, tag: &str) -> Option<Arc<dyn OutboundHandler>> {
            self.handlers.get(tag).cloned()
        }
        fn get_default_handler(&self) -> Option<Arc<dyn OutboundHandler>> {
            self.handlers.get(&self.default_tag).cloned()
        }
        async fn add_handler(&self, _handler: Arc<dyn OutboundHandler>) -> V2Result<()> {
            Ok(())
        }
        async fn remove_handler(&self, _tag: &str) -> V2Result<()> {
            Ok(())
        }
        fn select(&self, _selectors: &[String]) -> Vec<Arc<str>> {
            vec![]
        }
    }

    struct DomainRuleRouter;

    impl Feature for DomainRuleRouter {
        fn name(&self) -> &'static str {
            "domain-rule-router"
        }
    }

    #[async_trait]
    impl Router for DomainRuleRouter {
        async fn pick_route(&self, ctx: &mut RoutingContext) -> V2Result<PickedRoute> {
            if ctx.target_domain.as_deref() == Some("sniffed.example.com")
                && ctx.attributes.get(":path").map(String::as_str) == Some("/v1/ping")
            {
                return Ok(PickedRoute {
                    rule_tag: None,
                    balancing_tag: None,
                    target_tag: Arc::from("proxy-out"),
                    set_attributes: vec![("matched_by".to_owned(), "http-sniff".to_owned())],
                });
            }
            Err(V2Error::NoRoute)
        }
    }

    struct UserStatPolicy;

    impl Feature for UserStatPolicy {
        fn name(&self) -> &'static str {
            "user-stat-policy"
        }
    }

    impl PolicyManager for UserStatPolicy {
        fn for_level(&self, _level: u32) -> SessionPolicy {
            SessionPolicy {
                stats: SessionStatsPolicy {
                    user_uplink: true,
                    user_downlink: true,
                },
                ..SessionPolicy::default()
            }
        }
        fn for_system(&self) -> SystemPolicy {
            SystemPolicy::default()
        }
    }

    #[tokio::test]
    async fn dispatcher_sniffs_overrides_or_route_only_and_accounts_user_stats() {
        let seen_default = Arc::new(Mutex::new(Vec::new()));
        let seen_proxy = Arc::new(Mutex::new(Vec::new()));
        let mut handlers: HashMap<String, Arc<dyn OutboundHandler>> = HashMap::new();
        handlers.insert(
            "direct-out".to_owned(),
            Arc::new(RecordingOutbound {
                tag: "direct-out".to_owned(),
                seen: Arc::clone(&seen_default),
            }),
        );
        handlers.insert(
            "proxy-out".to_owned(),
            Arc::new(RecordingOutbound {
                tag: "proxy-out".to_owned(),
                seen: Arc::clone(&seen_proxy),
            }),
        );

        let om = Arc::new(MiniOutboundManager {
            default_tag: "direct-out".to_owned(),
            handlers,
        });
        let stats = Arc::new(DefaultStatsManager::default());
        let disp = DefaultDispatcher::with_components(
            om,
            Arc::new(DomainRuleRouter),
            Arc::new(UserStatPolicy),
            Arc::clone(&stats) as _,
            None,
        );

        // 1. Sniffing with `route_only: false` -> rewrites target IP `93.184.216.34` to `sniffed.example.com`,
        // routes to `proxy-out` via HTTP `:path`, forwards 100% of bytes, and records user uplink/downlink!
        let mut ctx1 = SessionContext::new();
        let mut inb = InboundSessionInfo::new("in-socks");
        inb.user_email = Some(Arc::from("alice@v2ray.test"));
        ctx1.inbound = Some(inb);
        SniffRequest {
            enabled: true,
            metadata_only: false,
            route_only: false,
            destination_override: vec!["http".to_owned()],
        }
        .inject_into_context(&mut ctx1);

        let orig_dest = Destination::tcp(Address::Ip("93.184.216.34".parse().unwrap()), 80);
        let link1 = disp.dispatch(ctx1, orig_dest.clone()).await.unwrap();
        let payload = b"GET /v1/ping?ts=1 HTTP/1.1\r\nHost: Sniffed.Example.COM\r\n\r\n";
        link1
            .writer
            .write_multi_buffer(multi_buffer_from_slice(payload))
            .await
            .unwrap();
        link1.writer.close();

        let resp_mb = link1.reader.read_multi_buffer().await.unwrap().unwrap();
        let resp = multi_buffer_to_vec(&resp_mb);
        assert_eq!(&resp, b"HTTP/1.1 200 OK\r\n\r\n");

        {
            let recorded = seen_proxy.lock();
            assert_eq!(recorded.len(), 1);
            let (out_ctx, forwarded_bytes) = &recorded[0];
            assert_eq!(forwarded_bytes, payload);
            assert_eq!(
                out_ctx.outbound.as_ref().unwrap().target.address,
                Address::Domain(Arc::from("sniffed.example.com"))
            );
            assert_eq!(
                out_ctx.content.attributes.get("matched_by").map(String::as_str),
                Some("http-sniff")
            );
        }

        let up_c = stats
            .get_counter("user>>>alice@v2ray.test>>>traffic>>>uplink")
            .unwrap();
        let down_c = stats
            .get_counter("user>>>alice@v2ray.test>>>traffic>>>downlink")
            .unwrap();
        assert_eq!(up_c.value(), payload.len() as i64);
        assert_eq!(down_c.value(), resp.len() as i64);

        // 2. Sniffing with `route_only: true` -> still routes to `proxy-out` by sniffed domain,
        // BUT keeps `outbound.target.address` as the original IP `93.184.216.34`!
        let mut ctx2 = SessionContext::new();
        SniffRequest {
            enabled: true,
            metadata_only: false,
            route_only: true,
            destination_override: vec!["http".to_owned()],
        }
        .inject_into_context(&mut ctx2);

        let link2 = disp.dispatch(ctx2, orig_dest.clone()).await.unwrap();
        link2
            .writer
            .write_multi_buffer(multi_buffer_from_slice(payload))
            .await
            .unwrap();
        link2.writer.close();
        let _ = link2.reader.read_multi_buffer().await.unwrap();

        {
            let recorded = seen_proxy.lock();
            assert_eq!(recorded.len(), 2);
            let (out_ctx2, _) = &recorded[1];
            assert_eq!(
                out_ctx2.outbound.as_ref().unwrap().target.address,
                orig_dest.address
            );
            assert_eq!(
                out_ctx2
                    .outbound
                    .as_ref()
                    .unwrap()
                    .route_target
                    .as_ref()
                    .unwrap()
                    .address,
                Address::Domain(Arc::from("sniffed.example.com"))
            );
        }
    }
}
