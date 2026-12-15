use crate::buf::MultiBuffer;
use crate::error::{V2Error, V2Result};
use crate::mux::frame::{
    discard_frame_payload, encode_mux_data_frames, read_frame_payload, FrameMetadata,
    SessionStatus,
};
use crate::mux::session::{MuxSubSession, SessionManager};
use crate::net::Destination;
use crate::pipe::{Link, LinkAsyncStream, PipeReader, PipeWriter};
use crate::session::SessionContext;
use async_trait::async_trait;
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex as AsyncMutex;
use tokio_util::sync::CancellationToken;

pub const FIRST_PAYLOAD_PIGGYBACK_TIMEOUT: Duration = Duration::from_millis(100);
pub const DEFAULT_IDLE_WORKER_TIMEOUT: Duration = Duration::from_secs(16);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientStrategy {
    pub max_concurrency: u32,
    pub max_connection: u32,
}

impl Default for ClientStrategy {
    fn default() -> Self {
        Self {
            max_concurrency: 8,
            max_connection: 128,
        }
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

/// Multiplexes concurrent client sub-sessions onto a single `v1.mux.cool:9527` trunk `Link`
/// (`common/mux/client.go:ClientWorker`).
pub struct MuxClientWorker {
    sessions: Arc<SessionManager>,
    trunk_writer: PipeWriter,
    trunk_writer_lock: Arc<tokio::sync::Mutex<PipeWriter>>,
    trunk_reader: PipeReader,
    strategy: ClientStrategy,
    done_flag: AtomicBool,
    done_token: CancellationToken,
}

impl MuxClientWorker {
    pub fn spawn(trunk_link: Link, strategy: ClientStrategy) -> Arc<Self> {
        Self::spawn_with_idle_timeout(trunk_link, strategy, DEFAULT_IDLE_WORKER_TIMEOUT)
    }

    pub fn spawn_with_idle_timeout(
        trunk_link: Link,
        strategy: ClientStrategy,
        idle_timeout: Duration,
    ) -> Arc<Self> {
        let sessions = Arc::new(SessionManager::new());
        let done_token = CancellationToken::new();
        let worker = Arc::new(Self {
            sessions: Arc::clone(&sessions),
            trunk_writer: trunk_link.writer.clone(),
            trunk_writer_lock: Arc::new(tokio::sync::Mutex::new(trunk_link.writer.clone())),
            trunk_reader: trunk_link.reader.clone(),
            strategy,
            done_flag: AtomicBool::new(false),
            done_token: done_token.clone(),
        });

        // Downlink demultiplexer task
        let w_out = Arc::clone(&worker);
        tokio::spawn(async move {
            let mut stream = LinkAsyncStream::new(trunk_link);
            let _ = w_out.fetch_output(&mut stream).await;
            w_out.shutdown_worker();
        });

        // 16s idle self-destruct watchdog (`client.go:monitor`)
        let w_mon = Arc::clone(&worker);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(idle_timeout);
            // Skip immediate first tick at t = 0
            ticker.tick().await;
            loop {
                tokio::select! {
                    biased;
                    () = w_mon.done_token.cancelled() => return,
                    _ = ticker.tick() => {
                        if w_mon.sessions.size() == 0 && w_mon.sessions.close_if_no_session() {
                            w_mon.shutdown_worker();
                            return;
                        }
                    }
                }
            }
        });

        worker
    }

    fn shutdown_worker(&self) {
        if !self.done_flag.swap(true, Ordering::AcqRel) {
            self.done_token.cancel();
            self.sessions.close_all();
            self.trunk_writer.close();
            self.trunk_reader.interrupt();
        }
    }

    #[inline]
    pub fn close(&self) {
        self.shutdown_worker();
    }

    #[inline]
    pub fn closed(&self) -> bool {
        self.done_flag.load(Ordering::Acquire) || self.sessions.closed()
    }

    #[inline]
    pub fn total_connections(&self) -> u32 {
        self.sessions.count()
    }

    #[inline]
    pub fn active_connections(&self) -> u32 {
        self.sessions.size() as u32
    }

    #[inline]
    pub fn session_manager(&self) -> &Arc<SessionManager> {
        &self.sessions
    }

    #[inline]
    pub fn is_closing(&self) -> bool {
        self.strategy.max_connection > 0 && self.total_connections() >= self.strategy.max_connection
    }

    #[inline]
    pub fn is_full(&self) -> bool {
        if self.closed() || self.is_closing() {
            return true;
        }
        self.strategy.max_concurrency > 0
            && self.active_connections() >= self.strategy.max_concurrency
    }

    /// Attempts to schedule a sub-session onto this worker. Returns `false` if full or closed.
    pub fn try_dispatch(
        &self,
        ctx: SessionContext,
        target: Destination,
        sub_link: Link,
        global_id: Option<[u8; 8]>,
    ) -> bool {
        if self.is_full() {
            return false;
        }
        let Some(sub) = self.sessions.allocate(
            target.network,
            Some(target.clone()),
            sub_link.reader,
            sub_link.writer,
        ) else {
            return false;
        };

        let trunk_writer = Arc::clone(&self.trunk_writer_lock);
        let sessions = Arc::clone(&self.sessions);
        tokio::spawn(async move {
            Self::pump_uplink(ctx, sub, target, global_id, trunk_writer, sessions).await;
        });
        true
    }

    async fn pump_uplink(
        ctx: SessionContext,
        sub: MuxSubSession,
        target: Destination,
        global_id: Option<[u8; 8]>,
        trunk_writer: Arc<tokio::sync::Mutex<PipeWriter>>,
        sessions: Arc<SessionManager>,
    ) {
        let network = target.network;
        let mut has_error = false;
        let mut eof_reached = false;

        // 0-RTT First-Payload Piggybacking: wait up to 100ms to bundle initial application
        // bytes inside `SessionStatus::New` (`client.go:writeFirstPayload`).
        let first_wait = tokio::select! {
            biased;
            () = ctx.cancel.cancelled() => {
                has_error = true;
                None
            }
            res = tokio::time::timeout(FIRST_PAYLOAD_PIGGYBACK_TIMEOUT, sub.input.read_multi_buffer()) => {
                match res {
                    Ok(Ok(Some(mb))) => Some(mb),
                    Ok(Ok(None)) => {
                        eof_reached = true;
                        Some(MultiBuffer::new())
                    }
                    Ok(Err(_)) => {
                        has_error = true;
                        None
                    }
                    Err(_timeout) => Some(MultiBuffer::new()),
                }
            }
        };

        if let Some(first_mb) = first_wait {
            match encode_mux_data_frames(
                sub.id,
                SessionStatus::New,
                Some(target),
                global_id,
                network,
                first_mb,
            ) {
                Ok(frames) => {
                    if write_trunk_frames(&trunk_writer, frames).await.is_err() {
                        has_error = true;
                    }
                }
                Err(_) => {
                    has_error = true;
                }
            }
        }

        while !has_error && !eof_reached {
            let next = tokio::select! {
                biased;
                () = ctx.cancel.cancelled() => {
                    has_error = true;
                    break;
                }
                r = sub.input.read_multi_buffer() => r,
            };

            match next {
                Ok(Some(mb)) => {
                    match encode_mux_data_frames(
                        sub.id,
                        SessionStatus::Keep,
                        None,
                        None,
                        network,
                        mb,
                    ) {
                        Ok(frames) => {
                            if write_trunk_frames(&trunk_writer, frames).await.is_err() {
                                has_error = true;
                                break;
                            }
                        }
                        Err(_) => {
                            has_error = true;
                            break;
                        }
                    }
                }
                Ok(None) => break,
                Err(_) => {
                    has_error = true;
                    break;
                }
            }
        }

        if has_error {
            sub.input.interrupt();
        }
        // Note: on client uplink EOF, we send `SessionStatus::End` to close our write half
        // while keeping `sub` in `sessions` if without error so server downlink response
        // frames can still arrive until the server replies with `SessionStatus::End`!
        send_end_frame(&trunk_writer, sub.id, has_error).await;
        if has_error {
            sessions.close_session(sub.id, true);
        }
    }

    async fn fetch_output(&self, reader: &mut LinkAsyncStream) -> V2Result<()> {
        loop {
            let Some(meta) = FrameMetadata::read_from(reader).await? else {
                return Ok(());
            };

            match meta.status {
                SessionStatus::KeepAlive | SessionStatus::New => {
                    if meta.option.has_data() {
                        discard_frame_payload(reader).await?;
                    }
                }
                SessionStatus::Keep => {
                    if !meta.option.has_data() {
                        continue;
                    }
                    let Some(sub) = self.sessions.get(meta.session_id) else {
                        // Drain payload first, then notify peer to end unknown session (`client.go:336-343`).
                        discard_frame_payload(reader).await?;
                        send_end_frame(&self.trunk_writer_lock, meta.session_id, false).await;
                        continue;
                    };
                    let is_udp = sub.network == crate::net::Network::Udp;
                    let payload =
                        read_frame_payload(reader, is_udp, sub.target.as_ref()).await?;
                    if sub.output.write_multi_buffer(payload).await.is_err() {
                        self.sessions.close_session(meta.session_id, true);
                        send_end_frame(&self.trunk_writer_lock, meta.session_id, false).await;
                    }
                }
                SessionStatus::End => {
                    self.sessions
                        .close_session(meta.session_id, meta.option.has_error());
                    if meta.option.has_data() {
                        discard_frame_payload(reader).await?;
                    }
                }
            }
        }
    }
}

/// Abstract trunk link factory for `MuxClientPool`.
#[async_trait]
pub trait MuxClientFactory: Send + Sync + 'static {
    async fn create_trunk_link(&self) -> V2Result<Link>;
}

#[async_trait]
impl<F, Fut> MuxClientFactory for F
where
    F: Fn() -> Fut + Send + Sync + 'static,
    Fut: Future<Output = V2Result<Link>> + Send + 'static,
{
    async fn create_trunk_link(&self) -> V2Result<Link> {
        (self)().await
    }
}

/// Incremental Mux worker pool (`common/mux/client.go:IncrementalWorkerPicker` + `ClientManager`),
/// fixing Go's swap-before-return bug where `pickInternal` swapped `workers[idx]` with `workers[n-1]`
/// and then returned `workers[idx]` (which could be a full worker!).
pub struct MuxClientPool {
    factory: Arc<dyn MuxClientFactory>,
    strategy: ClientStrategy,
    idle_timeout: Duration,
    workers: AsyncMutex<Vec<Arc<MuxClientWorker>>>,
}

impl MuxClientPool {
    pub fn new(factory: Arc<dyn MuxClientFactory>, strategy: ClientStrategy) -> Self {
        Self {
            factory,
            strategy,
            idle_timeout: DEFAULT_IDLE_WORKER_TIMEOUT,
            workers: AsyncMutex::new(Vec::new()),
        }
    }

    pub fn with_idle_timeout(mut self, idle_timeout: Duration) -> Self {
        self.idle_timeout = idle_timeout;
        self
    }

    /// Picks a non-full `MuxClientWorker` (cloning BEFORE rotating to the tail!) or dials a new trunk.
    pub async fn pick_available(&self) -> V2Result<Arc<MuxClientWorker>> {
        let mut g = self.workers.lock().await;
        g.retain(|w| !w.closed());

        if let Some(idx) = g.iter().position(|w| !w.is_full()) {
            // FIX over Go `client.go:92-96`: clone the chosen available worker BEFORE swapping
            // with the tail slot so we never accidentally return a full tail worker!
            let chosen = Arc::clone(&g[idx]);
            let last = g.len() - 1;
            if g.len() > 1 && idx != last {
                g.swap(idx, last);
            }
            return Ok(chosen);
        }

        let trunk_link = self.factory.create_trunk_link().await?;
        let worker = MuxClientWorker::spawn_with_idle_timeout(
            trunk_link,
            self.strategy,
            self.idle_timeout,
        );
        g.push(Arc::clone(&worker));
        Ok(worker)
    }

    pub async fn dispatch(
        &self,
        ctx: SessionContext,
        target: Destination,
        sub_link: Link,
    ) -> V2Result<()> {
        self.dispatch_with_global_id(ctx, target, sub_link, None)
            .await
    }

    pub async fn dispatch_with_global_id(
        &self,
        ctx: SessionContext,
        target: Destination,
        sub_link: Link,
        global_id: Option<[u8; 8]>,
    ) -> V2Result<()> {
        // Hold `sub_link` in an Option Wait: `try_dispatch` clones or consumes `Link`.
        // Since `Link` is `Clone` (Arc-backed pipes), cloning on retry only passes it once on success.
        for _ in 0..16 {
            let worker = self.pick_available().await?;
            if worker.try_dispatch(
                ctx.clone(),
                target.clone(),
                sub_link.clone(),
                global_id,
            ) {
                return Ok(());
            }
        }
        Err(V2Error::other("unable to find an available mux client worker"))
    }

    pub async fn worker_count(&self) -> usize {
        let mut g = self.workers.lock().await;
        g.retain(|w| !w.closed());
        g.len()
    }

    pub async fn close_all(&self) {
        let drained: Vec<Arc<MuxClientWorker>> = {
            let mut g = self.workers.lock().await;
            std::mem::take(&mut *g)
        };
        for w in drained {
            w.close();
        }
    }
}
