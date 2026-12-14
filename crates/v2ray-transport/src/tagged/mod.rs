use crate::sockopt;
use v2ray_common::{
    link_pair, ConnectionMeta, Destination, LinkAsyncStream, OutboundSessionInfo, PipeOptions,
    SessionContext, V2Error, V2Result,
};
use v2ray_core::features::{Dispatcher, OutboundManager, PolicyManager};
use v2ray_core::{BoxedTransportStream, InstanceHandle};
use v2ray_proto::v2ray::core::transport::internet::SocketConfig;

/// Attribute key on `SessionContext.content.attributes` signaling Mode B transport-layer proxy chaining.
pub const ATTR_TRANSPORT_LAYER_PROXY_TAG: &str = "transport_layer_proxy_tag";
/// Attribute key on `SessionContext.content.attributes` signaling forced outbound routing in `Dispatcher`.
pub const ATTR_FORCED_OUTBOUND_TAG: &str = "forced_outbound_tag";
/// Maximum allowed recursive proxy chain hops before short-circuiting to prevent loop OOM.
pub const MAX_PROXY_CHAIN_DEPTH: u8 = 8;

#[inline]
pub fn get_transport_layer_proxy_tag(ctx: &SessionContext) -> Option<&str> {
    ctx.content
        .attributes
        .get(ATTR_TRANSPORT_LAYER_PROXY_TAG)
        .map(String::as_str)
        .filter(|s| !s.is_empty())
}

#[inline]
pub fn set_transport_layer_proxy_tag(ctx: &mut SessionContext, tag: impl Into<String>) {
    ctx.content
        .attributes
        .insert(ATTR_TRANSPORT_LAYER_PROXY_TAG.to_owned(), tag.into());
}

/// Equivalent of Go `taggedimpl.DialTaggedOutbound(ctx, dest, tag)`.
/// Routes an outbound stream connection through the specified `OutboundHandler` (via `OutboundManager` or `Dispatcher`).
pub async fn dial_tagged_outbound(
    ctx: &SessionContext,
    dest: Destination,
    tag: &str,
    instance: &InstanceHandle,
) -> V2Result<(BoxedTransportStream, ConnectionMeta)> {
    if tag.is_empty() {
        return Err(V2Error::config("tagged outbound tag must not be empty"));
    }
    if ctx.proxy_chain_depth >= MAX_PROXY_CHAIN_DEPTH {
        return Err(V2Error::protocol(format!(
            "proxy chain depth limit ({MAX_PROXY_CHAIN_DEPTH}) exceeded while dialing tagged outbound `{tag}`"
        )));
    }

    let mut sub_ctx = ctx.clone();
    sub_ctx.proxy_chain_depth = ctx.proxy_chain_depth.saturating_add(1);
    sub_ctx
        .content
        .attributes
        .remove(ATTR_TRANSPORT_LAYER_PROXY_TAG);
    sub_ctx.content.skip_dns_resolve = true;
    sub_ctx.outbound = Some(OutboundSessionInfo::new(dest.clone()));

    if let Some(om) = instance.get_feature::<dyn OutboundManager>() {
        let handler = om.get_handler(tag).ok_or_else(|| {
            V2Error::NotFound(format!("tagged outbound handler `{tag}` not found"))
        })?;
        let buf_limit = instance
            .get_feature::<dyn PolicyManager>()
            .and_then(|pm| pm.for_level(sub_ctx.user_level()).buffer_size)
            .or(Some(512 * 1024));
        let (client_link, outbound_link) = link_pair(PipeOptions {
            size_limit: buf_limit,
            discard_overflow: false,
        });
        let err_r = outbound_link.reader.clone();
        let err_w = outbound_link.writer.clone();
        tokio::spawn(async move {
            if handler.dispatch(sub_ctx, outbound_link).await.is_err() {
                err_r.interrupt();
                err_w.interrupt();
            }
        });
        return Ok((
            Box::new(LinkAsyncStream::new(client_link)),
            ConnectionMeta::default(),
        ));
    }

    if let Some(dispatcher) = instance.get_feature::<dyn Dispatcher>() {
        sub_ctx
            .content
            .attributes
            .insert(ATTR_FORCED_OUTBOUND_TAG.to_owned(), tag.to_owned());
        let link = dispatcher.dispatch(sub_ctx, dest).await?;
        return Ok((
            Box::new(LinkAsyncStream::new(link)),
            ConnectionMeta::default(),
        ));
    }

    Err(V2Error::MissingFeature(
        "OutboundManager or Dispatcher required for tagged outbound dial".into(),
    ))
}

/// System stream dialer (`internet.DialSystem` equivalent): transparently intercepts connections
/// when `ATTR_TRANSPORT_LAYER_PROXY_TAG` is present on `ctx`, otherwise dials a tuned OS TCP socket.
pub async fn dial_system_stream(
    ctx: &SessionContext,
    dest: Destination,
    sockopt_cfg: Option<&SocketConfig>,
    instance: &InstanceHandle,
) -> V2Result<(BoxedTransportStream, ConnectionMeta)> {
    if let Some(tag) = get_transport_layer_proxy_tag(ctx) {
        return dial_tagged_outbound(ctx, dest, tag, instance).await;
    }

    let tcp = sockopt::dial_tcp_with_sockopt(ctx, &dest, sockopt_cfg, instance).await?;
    let meta = ConnectionMeta {
        local_addr: tcp.local_addr().ok(),
        remote_addr: tcp.peer_addr().ok(),
        ..Default::default()
    };
    Ok((Box::new(tcp), meta))
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use std::collections::HashMap;
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use v2ray_common::{multi_buffer_from_slice, multi_buffer_to_vec, Address, Link};
    use v2ray_core::features::{Feature, OutboundHandler};
    use v2ray_proto::v2ray::core::Config as MasterConfig;

    struct EchoOutboundHandler {
        tag: String,
    }

    #[async_trait]
    impl OutboundHandler for EchoOutboundHandler {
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
            tokio::spawn(async move {
                while let Ok(Some(mb)) = link.reader.read_multi_buffer().await {
                    let data = multi_buffer_to_vec(&mb);
                    if link
                        .writer
                        .write_multi_buffer(multi_buffer_from_slice(&data))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
                link.writer.close();
            });
            Ok(())
        }
    }

    struct MockOutboundManager {
        handlers: HashMap<String, Arc<dyn OutboundHandler>>,
    }

    impl Feature for MockOutboundManager {
        fn name(&self) -> &'static str {
            "mock-om"
        }
    }

    #[async_trait]
    impl OutboundManager for MockOutboundManager {
        fn get_handler(&self, tag: &str) -> Option<Arc<dyn OutboundHandler>> {
            self.handlers.get(tag).cloned()
        }
        fn get_default_handler(&self) -> Option<Arc<dyn OutboundHandler>> {
            None
        }
        async fn add_handler(&self, _h: Arc<dyn OutboundHandler>) -> V2Result<()> {
            Ok(())
        }
        async fn remove_handler(&self, _tag: &str) -> V2Result<()> {
            Ok(())
        }
        fn select(&self, _selectors: &[String]) -> Vec<Arc<str>> {
            Vec::new()
        }
    }

    #[tokio::test]
    async fn test_tagged_outbound_dial_and_depth_guard() {
        let reg = Arc::new(v2ray_core::ComponentRegistry::new());
        let inst = v2ray_core::Instance::new(MasterConfig::default(), reg)
            .await
            .unwrap();
        let handle = inst.handle();

        let mut handlers: HashMap<String, Arc<dyn OutboundHandler>> = HashMap::new();
        handlers.insert(
            "proxy-hop".into(),
            Arc::new(EchoOutboundHandler {
                tag: "proxy-hop".into(),
            }),
        );
        let om = Arc::new(MockOutboundManager { handlers });
        handle
            .add_feature::<dyn OutboundManager>(Arc::clone(&om) as _, om)
            .unwrap();

        let mut ctx = SessionContext::new();
        set_transport_layer_proxy_tag(&mut ctx, "proxy-hop");
        let dest = Destination::tcp(Address::parse("example.com"), 443);

        let (mut stream, _) = dial_system_stream(&ctx, dest.clone(), None, &handle)
            .await
            .unwrap();
        stream.write_all(b"hello-tagged").await.unwrap();
        stream.shutdown().await.unwrap();

        let mut out = Vec::new();
        stream.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, b"hello-tagged");

        // Verify loop depth guard
        ctx.proxy_chain_depth = MAX_PROXY_CHAIN_DEPTH;
        let err = dial_tagged_outbound(&ctx, dest, "proxy-hop", &handle).await;
        assert!(err.is_err());
    }
}
