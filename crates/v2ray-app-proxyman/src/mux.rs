//! Thin microkernel adapters wiring `v2ray_common::mux` (`MuxServer`, `MuxClientPool`,
//! `MuxClientWorker`, `ClientStrategy`) to `v2ray_core` (`Dispatcher`, `OutboundProxy`, `Dialer`).
//!
//! All Mux.Cool (`v1.mux.cool:9527`) framing, 8 KiB TCP / 2 KiB UDP chunking, 16 s idle worker
//! reaping, and trunk write serialization live exclusively in `v2ray_common::mux`.

pub use v2ray_common::mux::*;

use async_trait::async_trait;
use std::sync::Arc;
use tokio_util::sync::CancellationToken;
use v2ray_common::{
    link_pair, Destination, Link, OutboundSessionInfo, PipeOptions, SessionContext, V2Error,
    V2Result,
};
use v2ray_core::{Dialer, Dispatcher, Feature, InstanceHandle, OutboundProxy, PolicyManager};

// ============================================================================
// Inbound Mux Server Adapter (`v1.mux.cool:9527` -> `v2ray_core::Dispatcher`)
// ============================================================================

struct InstanceMuxDispatcher {
    instance: InstanceHandle,
}

#[async_trait]
impl MuxDispatcher for InstanceMuxDispatcher {
    async fn dispatch_subsession(&self, ctx: SessionContext, dest: Destination) -> V2Result<Link> {
        let dispatcher = self
            .instance
            .get_feature::<dyn Dispatcher>()
            .ok_or_else(|| V2Error::MissingFeature("Dispatcher".into()))?;
        dispatcher.dispatch(ctx, dest).await
    }
}

/// Inbound `Dispatcher` wrapper intercepting `v1.mux.cool:9527` trunks via `v2ray_common::mux::MuxServer`
/// and forwarding normal connections & demultiplexed sub-sessions to the instance `Dispatcher`.
pub struct InboundMuxServer {
    inner: MuxServer,
    cancel: CancellationToken,
}

impl InboundMuxServer {
    pub fn new(instance: InstanceHandle, cancel: CancellationToken) -> Self {
        let dispatcher: Arc<dyn MuxDispatcher> = Arc::new(InstanceMuxDispatcher { instance });
        Self {
            inner: MuxServer::new(dispatcher),
            cancel,
        }
    }

    pub fn close(&self) {
        self.cancel.cancel();
    }
}

impl Feature for InboundMuxServer {
    fn name(&self) -> &'static str {
        "proxyman-mux-server"
    }
}

#[async_trait]
impl Dispatcher for InboundMuxServer {
    async fn dispatch(&self, mut ctx: SessionContext, dest: Destination) -> V2Result<Link> {
        if self.cancel.is_cancelled() {
            return Err(V2Error::Canceled);
        }

        if is_mux_cool_destination(&dest) {
            // Link both `self.cancel` (inbound close) and caller `ctx.cancel` to the trunk worker.
            let trunk_cancel = self.cancel.child_token();
            let orig_cancel = ctx.cancel.clone();
            let forward_cancel = trunk_cancel.clone();
            tokio::spawn(async move {
                tokio::select! {
                    () = orig_cancel.cancelled() => forward_cancel.cancel(),
                    () = forward_cancel.cancelled() => {}
                }
            });
            ctx.cancel = trunk_cancel;
        }

        self.inner.dispatch(ctx, dest).await
    }
}

// ============================================================================
// Outbound Mux Client Pool Adapter (`v2ray_common::mux::MuxClientPool`)
// ============================================================================

struct DialingTrunkFactory {
    proxy: Arc<dyn OutboundProxy>,
    dialer: Arc<dyn Dialer>,
    instance: InstanceHandle,
    cancel: CancellationToken,
}

#[async_trait]
impl MuxClientFactory for DialingTrunkFactory {
    async fn create_trunk_link(&self) -> V2Result<Link> {
        if self.cancel.is_cancelled() {
            return Err(V2Error::Canceled);
        }

        let pipe_opts = self
            .instance
            .get_feature::<dyn PolicyManager>()
            .and_then(|pm| pm.for_level(0).buffer_size)
            .filter(|&sz| sz > 0)
            .map(PipeOptions::with_size_limit)
            .unwrap_or_default();

        let (worker_side, proxy_side) = link_pair(pipe_opts);
        let mut trunk_ctx = SessionContext::new();
        trunk_ctx.cancel = self.cancel.child_token();
        trunk_ctx.outbound = Some(OutboundSessionInfo::new(mux_cool_destination()));

        let proxy = Arc::clone(&self.proxy);
        let dialer = Arc::clone(&self.dialer);
        tokio::spawn(async move {
            match proxy
                .process(&mut trunk_ctx, proxy_side.clone(), dialer.as_ref())
                .await
            {
                Ok(()) => {
                    proxy_side.writer.close();
                    proxy_side.reader.interrupt();
                }
                Err(_) => {
                    proxy_side.writer.interrupt();
                    proxy_side.reader.interrupt();
                }
            }
        });

        Ok(worker_side)
    }
}

/// Outbound Mux client pool backed directly by `v2ray_common::mux::MuxClientPool`.
pub struct MuxClientManager {
    pub enabled: bool,
    concurrency: u32,
    pool: Arc<MuxClientPool>,
    cancel: CancellationToken,
}

impl MuxClientManager {
    pub fn new(
        enabled: bool,
        concurrency: u32,
        proxy: Arc<dyn OutboundProxy>,
        dialer: Arc<dyn Dialer>,
        instance: InstanceHandle,
    ) -> Self {
        let cancel = CancellationToken::new();
        let factory: Arc<dyn MuxClientFactory> = Arc::new(DialingTrunkFactory {
            proxy,
            dialer,
            instance,
            cancel: cancel.clone(),
        });
        let strategy = ClientStrategy {
            max_concurrency: concurrency,
            max_connection: 128,
        };
        let pool = Arc::new(MuxClientPool::new(factory, strategy));
        Self {
            enabled,
            concurrency,
            pool,
            cancel,
        }
    }

    #[inline]
    pub fn concurrency(&self) -> u32 {
        self.concurrency
    }

    pub async fn dispatch(&self, ctx: SessionContext, link: Link) -> V2Result<()> {
        let target = ctx
            .outbound
            .as_ref()
            .map(|o| o.target.clone())
            .ok_or_else(|| V2Error::protocol("mux outbound dispatch missing target destination"))?;
        self.pool.dispatch(ctx, target, link).await
    }

    pub async fn worker_count(&self) -> usize {
        self.pool.worker_count().await
    }

    pub async fn close(&self) {
        self.cancel.cancel();
        self.pool.close_all().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use v2ray_common::{multi_buffer_from_slice, multi_buffer_to_vec, Address, LinkAsyncStream};
    use v2ray_core::{
        BoxedPacketConn, BoxedTransportStream, ComponentRegistry, Instance,
    };
    use v2ray_proto::v2ray::core::Config as MasterConfig;

    struct EchoDispatcher;

    impl Feature for EchoDispatcher {
        fn name(&self) -> &'static str {
            "echo-dispatcher"
        }
    }

    #[async_trait]
    impl Dispatcher for EchoDispatcher {
        async fn dispatch(&self, _ctx: SessionContext, _dest: Destination) -> V2Result<Link> {
            let (caller_side, service_side) = link_pair(PipeOptions::default());
            tokio::spawn(async move {
                while let Ok(Some(mb)) = service_side.reader.read_multi_buffer().await {
                    let bytes = multi_buffer_to_vec(&mb);
                    if service_side
                        .writer
                        .write_multi_buffer(multi_buffer_from_slice(&bytes))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
                service_side.writer.close();
            });
            Ok(caller_side)
        }
    }

    struct InMemoryTrunkProxy {
        mux_server: Arc<InboundMuxServer>,
        trunk_dials: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl OutboundProxy for InMemoryTrunkProxy {
        async fn process(
            &self,
            ctx: &mut SessionContext,
            link: Link,
            _dialer: &dyn Dialer,
        ) -> V2Result<()> {
            self.trunk_dials.fetch_add(1, Ordering::SeqCst);
            let target = ctx.outbound.as_ref().unwrap().target.clone();
            assert!(is_mux_cool_destination(&target));
            let srv_link = self.mux_server.dispatch(ctx.clone(), target).await?;

            let up = tokio::spawn(async move {
                while let Ok(Some(mb)) = link.reader.read_multi_buffer().await {
                    if srv_link.writer.write_multi_buffer(mb).await.is_err() {
                        break;
                    }
                }
                srv_link.writer.close();
            });
            let down = tokio::spawn(async move {
                while let Ok(Some(mb)) = srv_link.reader.read_multi_buffer().await {
                    if link.writer.write_multi_buffer(mb).await.is_err() {
                        break;
                    }
                }
                link.writer.close();
            });
            let _ = tokio::join!(up, down);
            Ok(())
        }
    }

    struct UnusedDialer;

    #[async_trait]
    impl Dialer for UnusedDialer {
        async fn dial(
            &self,
            _ctx: &SessionContext,
            _dest: Destination,
        ) -> V2Result<(BoxedTransportStream, v2ray_common::ConnectionMeta)> {
            Err(V2Error::Unsupported("unused".into()))
        }

        async fn dial_udp(&self, _ctx: &SessionContext) -> V2Result<BoxedPacketConn> {
            Err(V2Error::Unsupported("unused".into()))
        }
    }

    #[tokio::test]
    async fn proxyman_mux_adapters_multiplex_concurrent_sessions_via_common_mux() {
        let reg = Arc::new(ComponentRegistry::new());
        let inst = Instance::new(MasterConfig::default(), reg).await.unwrap();
        let handle = inst.handle();

        let echo_disp = Arc::new(EchoDispatcher);
        handle
            .add_feature::<dyn Dispatcher>(Arc::clone(&echo_disp) as _, echo_disp)
            .unwrap();

        let srv_cancel = CancellationToken::new();
        let mux_server = Arc::new(InboundMuxServer::new(handle.clone(), srv_cancel));
        let trunk_dials = Arc::new(AtomicUsize::new(0));
        let proxy: Arc<dyn OutboundProxy> = Arc::new(InMemoryTrunkProxy {
            mux_server: Arc::clone(&mux_server),
            trunk_dials: Arc::clone(&trunk_dials),
        });
        let dialer: Arc<dyn Dialer> = Arc::new(UnusedDialer);
        let client_mgr = Arc::new(MuxClientManager::new(
            true,
            4,
            proxy,
            dialer,
            handle.clone(),
        ));

        let mut tasks = Vec::new();
        for i in 0..4u16 {
            let mgr = Arc::clone(&client_mgr);
            tasks.push(tokio::spawn(async move {
                let (app_link, out_link) = link_pair(PipeOptions::default());
                let mut ctx = SessionContext::new();
                ctx.outbound = Some(OutboundSessionInfo::new(Destination::tcp(
                    Address::parse("mux.target.test"),
                    8000 + i,
                )));
                mgr.dispatch(ctx, out_link).await.unwrap();

                let mut s = LinkAsyncStream::new(app_link);
                let msg = format!("proxyman-mux-session-{i}");
                s.write_all(msg.as_bytes()).await.unwrap();
                s.shutdown().await.unwrap();

                let mut reply = Vec::new();
                s.read_to_end(&mut reply).await.unwrap();
                assert_eq!(reply, msg.as_bytes());
            }));
        }
        for t in tasks {
            t.await.unwrap();
        }
        assert_eq!(trunk_dials.load(Ordering::SeqCst), 1);

        client_mgr.close().await;
        mux_server.close();
    }
}
