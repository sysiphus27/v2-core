//! Loopback router re-entry Outbound Proxy (`proxy/loopback/**`).
//!
//! Strips/rewrites `inbound.tag` to `config.inbound_tag`, sets `content.skip_dns_resolve = true`,
//! guards `proxy_chain_depth < 8`, and re-dispatches into `InstanceHandle::get_feature::<dyn Dispatcher>()`.

use async_trait::async_trait;
use prost_types::Any;
use std::sync::Arc;
use v2ray_common::{
    InboundSessionInfo, Link, PipeReader, PipeWriter, SessionContext, V2Error, V2Result,
};
use v2ray_core::{
    ComponentRegistry, Dialer, Dispatcher, InstanceHandle, OutboundProxy, ProxyEnv,
};
use v2ray_proto::v2ray::core::proxy::loopback::Config;
use v2ray_proto::unpack_any;

pub const MAX_LOOPBACK_DEPTH: u8 = 8;

pub struct LoopbackOutbound {
    inbound_tag: Arc<str>,
    instance: InstanceHandle,
}

impl LoopbackOutbound {
    pub fn new(cfg: &Config, instance: InstanceHandle) -> Self {
        Self {
            inbound_tag: Arc::from(cfg.inbound_tag.as_str()),
            instance,
        }
    }
}

#[async_trait]
impl OutboundProxy for LoopbackOutbound {
    async fn process(
        &self,
        ctx: &mut SessionContext,
        link: Link,
        _dialer: &dyn Dialer,
    ) -> V2Result<()> {
        if ctx.proxy_chain_depth >= MAX_LOOPBACK_DEPTH {
            return Err(V2Error::protocol(format!(
                "loopback recursion depth exceeded maximum ({MAX_LOOPBACK_DEPTH})"
            )));
        }

        let target = ctx
            .outbound
            .as_ref()
            .map(|o| o.target.clone())
            .ok_or_else(|| V2Error::protocol("Loopback outbound target not specified"))?;

        let dispatcher = self
            .instance
            .get_feature::<dyn Dispatcher>()
            .ok_or_else(|| V2Error::MissingFeature("Dispatcher".into()))?;

        let mut reentry_ctx = ctx.clone();
        reentry_ctx.proxy_chain_depth += 1;
        // Match Go `loopback.go:42-50`: reset `Content` with `skip_dns_resolve = true` and rewrite `inbound.tag`!
        reentry_ctx.content = v2ray_common::ContentSessionInfo::default();
        reentry_ctx.content.skip_dns_resolve = true;
        match &mut reentry_ctx.inbound {
            Some(inb) => {
                inb.tag = Arc::clone(&self.inbound_tag);
            }
            None => {
                reentry_ctx.inbound = Some(InboundSessionInfo::new(Arc::clone(&self.inbound_tag)));
            }
        }

        let inner_link = dispatcher.dispatch(reentry_ctx, target).await?;

        let up_r = link.reader.clone();
        let up_w = inner_link.writer.clone();
        let down_r = inner_link.reader.clone();
        let down_w = link.writer.clone();

        let uplink = forward_pipe(&up_r, &up_w);
        let downlink = forward_pipe(&down_r, &down_w);

        let res = tokio::select! {
            () = ctx.cancel.cancelled() => Err(V2Error::Canceled),
            r = async { tokio::try_join!(uplink, downlink) } => r.map(|_| ()),
        };

        if res.is_err() {
            link.reader.interrupt();
            link.writer.interrupt();
            inner_link.reader.interrupt();
            inner_link.writer.interrupt();
        }
        res
    }
}

async fn forward_pipe(src: &PipeReader, dst: &PipeWriter) -> V2Result<()> {
    while let Some(mb) = src.read_multi_buffer().await? {
        dst.write_multi_buffer(mb).await?;
    }
    dst.close();
    Ok(())
}

pub fn register(reg: &mut ComponentRegistry) {
    reg.register_outbound_proxy(
        <Config as prost::Name>::full_name(),
        |any: &Any, _env: ProxyEnv, handle: InstanceHandle| {
            let cfg: Config = unpack_any(any)?;
            Ok(Arc::new(LoopbackOutbound::new(&cfg, handle)))
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use v2ray_common::{
        link_pair, Address, ConnectionMeta, Destination, LinkAsyncStream, OutboundSessionInfo,
        PipeOptions,
    };
    use v2ray_core::{BoxedTransportStream, Feature};

    struct InspectingDispatcher {
        seen_tag_and_skip_dns: Mutex<Option<(String, bool, bool)>>,
    }
    impl Feature for InspectingDispatcher {
        fn name(&self) -> &'static str {
            "loopback-test-disp"
        }
    }
    #[async_trait]
    impl Dispatcher for InspectingDispatcher {
        async fn dispatch(&self, ctx: SessionContext, _dest: Destination) -> V2Result<Link> {
            let tag = ctx.inbound_tag().unwrap_or("").to_owned();
            let content_cleared = ctx.content.protocol.is_none()
                && ctx.content.sniffer_domain.is_none()
                && ctx.content.attributes.is_empty();
            *self.seen_tag_and_skip_dns.lock().unwrap() =
                Some((tag, ctx.content.skip_dns_resolve, content_cleared));
            let (c_link, s_link) = link_pair(PipeOptions::default());
            tokio::spawn(async move {
                let mut s = LinkAsyncStream::new(s_link);
                let mut buf = vec![0u8; 1024];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
                let _ = s.shutdown().await;
            });
            Ok(c_link)
        }
    }

    struct UnusedDialer;
    #[async_trait]
    impl Dialer for UnusedDialer {
        async fn dial(
            &self,
            _ctx: &SessionContext,
            _dest: Destination,
        ) -> V2Result<(BoxedTransportStream, ConnectionMeta)> {
            unreachable!()
        }
    }

    #[tokio::test]
    async fn loopback_rewrites_inbound_tag_sets_skip_dns_and_guards_recursion_depth() {
        let inst = v2ray_core::Instance::new(
            v2ray_proto::v2ray::core::Config::default(),
            Arc::new(ComponentRegistry::new()),
        )
        .await
        .unwrap();
        let handle = inst.handle();
        let disp = Arc::new(InspectingDispatcher {
            seen_tag_and_skip_dns: Mutex::new(None),
        });
        handle
            .add_feature::<dyn Dispatcher>(Arc::clone(&disp) as _, Arc::clone(&disp) as _)
            .unwrap();

        let lb = LoopbackOutbound::new(
            &Config {
                inbound_tag: "reentered-tag".into(),
            },
            handle,
        );

        let (app_l, proxy_l) = link_pair(PipeOptions::default());
        let mut ctx = SessionContext::with_inbound_tag("original-tag");
        ctx.content.protocol = Some("tls".into());
        ctx.content.sniffer_domain = Some("stale.example.com".into());
        ctx.content
            .attributes
            .insert("host".into(), "stale.example.com".into());
        ctx.outbound = Some(OutboundSessionInfo::new(Destination::tcp(
            Address::parse("v2fly.org"),
            443,
        )));

        let (_, res) = tokio::join!(
            async {
                let mut s = LinkAsyncStream::new(app_l);
                s.write_all(b"loopback-data").await.unwrap();
                s.shutdown().await.unwrap();
                let mut out = Vec::new();
                s.read_to_end(&mut out).await.unwrap();
                assert_eq!(out, b"loopback-data");
            },
            lb.process(&mut ctx, proxy_l, &UnusedDialer)
        );
        res.unwrap();
        assert_eq!(
            *disp.seen_tag_and_skip_dns.lock().unwrap(),
            Some(("reentered-tag".into(), true, true))
        );

        // Recursion guard check
        let (_a2, p2) = link_pair(PipeOptions::default());
        ctx.proxy_chain_depth = MAX_LOOPBACK_DEPTH;
        assert!(lb.process(&mut ctx, p2, &UnusedDialer).await.is_err());
    }
}
