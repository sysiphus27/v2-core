use crate::buf::MultiBuffer;
use crate::error::{V2Error, V2Result};
use crate::mux::frame::{
    discard_frame_payload, encode_mux_data_frames, read_frame_payload, FrameMetadata,
    SessionStatus,
};
use crate::mux::is_mux_cool_destination;
use crate::mux::session::{MuxSubSession, SessionManager};
use crate::net::{Destination, Network};
use crate::pipe::{link_pair, Link, LinkAsyncStream, PipeOptions, PipeWriter};
use crate::session::{OutboundSessionInfo, SessionContext};
use async_trait::async_trait;
use std::future::Future;
use std::sync::Arc;

/// Abstract sub-session dispatcher decoupling `v2ray-common::mux` from `v2ray-core::Dispatcher`.
#[async_trait]
pub trait MuxDispatcher: Send + Sync + 'static {
    async fn dispatch_subsession(&self, ctx: SessionContext, dest: Destination) -> V2Result<Link>;
}

#[async_trait]
impl<F, Fut> MuxDispatcher for F
where
    F: Fn(SessionContext, Destination) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = V2Result<Link>> + Send + 'static,
{
    async fn dispatch_subsession(&self, ctx: SessionContext, dest: Destination) -> V2Result<Link> {
        (self)(ctx, dest).await
    }
}

async fn write_trunk_frames(
    trunk_writer: &tokio::sync::Mutex<PipeWriter>,
    frames: MultiBuffer,
) -> V2Result<()> {
    let w = trunk_writer.lock().await;
    w.write_multi_buffer(frames).await
}

async fn send_end_frame(
    trunk_writer: &tokio::sync::Mutex<PipeWriter>,
    session_id: u16,
    has_error: bool,
) {
    if let Ok(buf) = FrameMetadata::end(session_id, has_error).encode_to_iobuf() {
        let mut mb = MultiBuffer::new();
        mb.push(buf);
        let _ = write_trunk_frames(trunk_writer, mb).await;
    }
}

fn spawn_downlink_pump(
    sub: MuxSubSession,
    trunk_writer: Arc<tokio::sync::Mutex<PipeWriter>>,
    sessions: Arc<SessionManager>,
) {
    tokio::spawn(async move {
        let mut has_err = false;
        loop {
            match sub.input.read_multi_buffer().await {
                Ok(Some(mb)) => {
                    match encode_mux_data_frames(
                        sub.id,
                        SessionStatus::Keep,
                        None,
                        None,
                        sub.network,
                        mb,
                    ) {
                        Ok(frames) => {
                            if write_trunk_frames(&trunk_writer, frames).await.is_err() {
                                sub.input.interrupt();
                                break;
                            }
                        }
                        Err(_) => {
                            has_err = true;
                            break;
                        }
                    }
                }
                Ok(None) => break,
                Err(_) => {
                    has_err = true;
                    break;
                }
            }
        }
        // Only send End if session is still active in table
        if sessions.remove(sub.id).is_some() {
            sub.output.close();
            send_end_frame(&trunk_writer, sub.id, has_err).await;
        }
    });
}

/// Active server-side Mux trunk demultiplexer (`common/mux/server.go:ServerWorker`).
pub struct MuxServerWorker {
    sessions: Arc<SessionManager>,
}

impl MuxServerWorker {
    pub fn spawn(
        base_ctx: SessionContext,
        dispatcher: Arc<dyn MuxDispatcher>,
        trunk_link: Link,
    ) -> Arc<Self> {
        let sessions = Arc::new(SessionManager::new());
        let worker = Arc::new(Self {
            sessions: Arc::clone(&sessions),
        });

        tokio::spawn(async move {
            let trunk_reader_raw = trunk_link.reader.clone();
            let trunk_writer_raw = trunk_link.writer.clone();
            let trunk_writer_lock = Arc::new(tokio::sync::Mutex::new(trunk_writer_raw.clone()));
            let mut stream = LinkAsyncStream::new(trunk_link);

            let res = Self::run_loop(
                &base_ctx,
                &dispatcher,
                &sessions,
                &mut stream,
                &trunk_writer_lock,
            )
            .await;

            if let Err(e) = &res {
                tracing::debug!(error = %e, "mux server worker ended with error");
                trunk_reader_raw.interrupt();
            }
            sessions.close_all();
            trunk_writer_raw.close();
        });

        worker
    }

    #[inline]
    pub fn active_connections(&self) -> u32 {
        self.sessions.size() as u32
    }

    #[inline]
    pub fn closed(&self) -> bool {
        self.sessions.closed()
    }

    async fn run_loop(
        base_ctx: &SessionContext,
        dispatcher: &Arc<dyn MuxDispatcher>,
        sessions: &Arc<SessionManager>,
        reader: &mut LinkAsyncStream,
        trunk_writer: &Arc<tokio::sync::Mutex<PipeWriter>>,
    ) -> V2Result<()> {
        loop {
            if base_ctx.cancel.is_cancelled() {
                return Ok(());
            }

            let maybe_meta = tokio::select! {
                biased;
                () = base_ctx.cancel.cancelled() => return Ok(()),
                r = FrameMetadata::read_from(reader) => r?,
            };

            let Some(meta) = maybe_meta else {
                return Ok(());
            };

            match meta.status {
                SessionStatus::KeepAlive => {
                    if meta.option.has_data() {
                        discard_frame_payload(reader).await?;
                    }
                }
                SessionStatus::New => {
                    let target = meta.target.clone().ok_or_else(|| {
                        V2Error::protocol("mux New frame missing target destination")
                    })?;
                    let is_udp = target.network == Network::Udp;

                    let mut sub_ctx = SessionContext::new();
                    sub_ctx.inbound = base_ctx.inbound.clone();
                    sub_ctx.sockopt = base_ctx.sockopt.clone();
                    sub_ctx.content = base_ctx.content.clone();
                    sub_ctx.proxy_chain_depth = base_ctx.proxy_chain_depth;
                    sub_ctx.outbound = Some(OutboundSessionInfo::new(target.clone()));

                    match dispatcher.dispatch_subsession(sub_ctx, target.clone()).await {
                        Ok(sub_link) => {
                            let sub = MuxSubSession {
                                id: meta.session_id,
                                network: target.network,
                                target: Some(target.clone()),
                                input: sub_link.reader,
                                output: sub_link.writer,
                            };
                            sessions.insert(sub.clone());
                            spawn_downlink_pump(
                                sub.clone(),
                                Arc::clone(trunk_writer),
                                Arc::clone(sessions),
                            );

                            if meta.option.has_data() {
                                let payload = read_frame_payload(
                                    reader,
                                    is_udp,
                                    if is_udp { Some(&target) } else { None },
                                )
                                .await?;
                                if sub.output.write_multi_buffer(payload).await.is_err() {
                                    sessions.close_session(meta.session_id, true);
                                    send_end_frame(trunk_writer, meta.session_id, true).await;
                                }
                            }
                        }
                        Err(_) => {
                            if meta.option.has_data() {
                                discard_frame_payload(reader).await?;
                            }
                            send_end_frame(trunk_writer, meta.session_id, true).await;
                        }
                    }
                }
                SessionStatus::Keep => {
                    if !meta.option.has_data() {
                        continue;
                    }
                    let Some(sub) = sessions.get(meta.session_id) else {
                        // Fast reset for unknown session: drain payload first so trunk stays aligned,
                        // then notify remote peer with SessionStatus::End (`server.go:162-169`).
                        discard_frame_payload(reader).await?;
                        send_end_frame(trunk_writer, meta.session_id, false).await;
                        continue;
                    };
                    let is_udp = sub.network == Network::Udp;
                    let payload =
                        read_frame_payload(reader, is_udp, sub.target.as_ref()).await?;
                    if sub.output.write_multi_buffer(payload).await.is_err() {
                        sessions.close_session(meta.session_id, true);
                        send_end_frame(trunk_writer, meta.session_id, false).await;
                    }
                }
                SessionStatus::End => {
                    if meta.option.has_error() {
                        sessions.close_session(meta.session_id, true);
                    } else if let Some(sub) = sessions.get(meta.session_id) {
                        sub.output.close();
                    }
                    if meta.option.has_data() {
                        discard_frame_payload(reader).await?;
                    }
                }
            }
        }
    }
}

/// Top-level Mux server interceptor (`common/mux/server.go:Server`).
/// Intercepts `v1.mux.cool:9527` trunks and demultiplexes sub-sessions into `dispatcher`.
#[derive(Clone)]
pub struct MuxServer {
    dispatcher: Arc<dyn MuxDispatcher>,
}

impl MuxServer {
    pub fn new(dispatcher: Arc<dyn MuxDispatcher>) -> Self {
        Self { dispatcher }
    }

    pub async fn dispatch(&self, ctx: SessionContext, dest: Destination) -> V2Result<Link> {
        if !is_mux_cool_destination(&dest) {
            return self.dispatcher.dispatch_subsession(ctx, dest).await;
        }
        let (caller_side, worker_side) = link_pair(PipeOptions::default());
        MuxServerWorker::spawn(ctx, Arc::clone(&self.dispatcher), worker_side);
        Ok(caller_side)
    }
}
