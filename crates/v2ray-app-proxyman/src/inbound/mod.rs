use crate::mux::InboundMuxServer;
use crate::packet_addr::StatCounterStream;
use crate::{
    ATTR_SNIFF_ENABLED, ATTR_SNIFF_METADATA_ONLY, ATTR_SNIFF_OVERRIDE,
};
use async_trait::async_trait;
use dashmap::DashMap;
use futures::FutureExt;
use parking_lot::{Mutex, RwLock};
use prost_types::Any;
use rand::Rng;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::ops::RangeInclusive;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;
use v2ray_common::{
    pipe, Address, ConnectionMeta, Destination, InboundSessionInfo, IoBuffer, MultiBuffer, Network,
    OutboundSessionInfo, PipeOptions, PipeReader, PipeWriter, SessionContext, V2Error, V2Result,
};
use v2ray_core::{
    AppEnv, AtomicStatsCounter, BoxedTransportListener, BoxedTransportStream, Dispatcher, Feature,
    InboundHandler, InboundManager, InboundProxy, InstanceHandle, OnInboundConnection,
    OnInboundDatagram, PacketConn, PolicyManager, ProxyEnv, StatsManager, TransportEnv,
};
use v2ray_proto::unpack_any;
use v2ray_proto::v2ray::core::app::proxyman::{
    allocation_strategy, KnownProtocols, ReceiverConfig, SniffingConfig,
};
use v2ray_proto::v2ray::core::transport::internet::{
    socket_config::TProxyMode, SocketConfig, StreamConfig,
};
use v2ray_proto::v2ray::core::InboundHandlerConfig;

fn unix_now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn get_or_register_counter(
    stats: &dyn StatsManager,
    name: &str,
) -> Option<Arc<AtomicStatsCounter>> {
    stats
        .get_counter(name)
        .or_else(|| stats.register_counter(name).ok())
}

fn resolve_inbound_counters(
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
    if !sys.inbound_uplink && !sys.inbound_downlink {
        return (None, None);
    }
    let Some(sm) = instance.get_feature::<dyn StatsManager>() else {
        return (None, None);
    };
    let up = if sys.inbound_uplink {
        get_or_register_counter(sm.as_ref(), &format!("inbound>>>{tag}>>>traffic>>>uplink"))
    } else {
        None
    };
    let down = if sys.inbound_downlink {
        get_or_register_counter(
            sm.as_ref(),
            &format!("inbound>>>{tag}>>>traffic>>>downlink"),
        )
    } else {
        None
    };
    (up, down)
}

/// Normalize `ReceiverConfig` sniffing configuration, supporting legacy `domain_override`.
#[allow(deprecated)]
pub fn effective_sniffing_config(rc: &ReceiverConfig) -> Option<SniffingConfig> {
    if let Some(sn) = &rc.sniffing_settings {
        return Some(sn.clone());
    }
    if !rc.domain_override.is_empty() {
        let mut overrides = Vec::new();
        for raw in &rc.domain_override {
            match KnownProtocols::try_from(*raw).ok() {
                Some(KnownProtocols::Http) => overrides.push("http".to_owned()),
                Some(KnownProtocols::Tls) => overrides.push("tls".to_owned()),
                None => {}
            }
        }
        return Some(SniffingConfig {
            enabled: true,
            destination_override: overrides,
            metadata_only: false,
        });
    }
    None
}

fn apply_sniffing_to_context(ctx: &mut SessionContext, sniffing: Option<&SniffingConfig>) {
    if let Some(sn) = sniffing {
        if sn.enabled {
            ctx.content
                .attributes
                .insert(ATTR_SNIFF_ENABLED.to_owned(), "true".to_owned());
            ctx.content.attributes.insert(
                ATTR_SNIFF_METADATA_ONLY.to_owned(),
                if sn.metadata_only { "true" } else { "false" }.to_owned(),
            );
            ctx.content.attributes.insert(
                ATTR_SNIFF_OVERRIDE.to_owned(),
                sn.destination_override.join(","),
            );
        }
    }
}

fn normalize_receiver_stream_config(rc: &ReceiverConfig) -> Option<StreamConfig> {
    let mut sc = rc.stream_settings.clone();
    if rc.receive_original_destination {
        let stream_cfg = sc.get_or_insert_with(StreamConfig::default);
        let sock = stream_cfg
            .socket_settings
            .get_or_insert_with(SocketConfig::default);
        if sock.tproxy == TProxyMode::Off as i32 {
            sock.tproxy = TProxyMode::Redirect as i32;
        }
        sock.receive_original_dest_address = true;
    }
    sc
}

#[inline]
fn is_unix_domain_listen_addr(addr: &Address) -> bool {
    addr.as_domain()
        .is_some_and(|d| d.starts_with('/') || d.starts_with('@'))
}

#[inline]
fn is_domainsocket_stream_config(sc: Option<&StreamConfig>) -> bool {
    let proto = v2ray_transport::internet::effective_protocol_name(sc);
    matches!(
        v2ray_proto::strip_type_url(proto),
        "domainsocket" | "uds" | "unix" | "v2ray.core.transport.internet.domainsocket.Config"
    )
}

fn ensure_domainsocket_stream_config(sc: Option<&StreamConfig>) -> Option<StreamConfig> {
    let proto = v2ray_transport::internet::effective_protocol_name(sc);
    let is_default_tcp = matches!(
        v2ray_proto::strip_type_url(proto),
        "" | "tcp" | "v2ray.core.transport.internet.tcp.Config"
    );
    if is_default_tcp {
        let mut updated = sc.cloned().unwrap_or_default();
        updated.protocol_name = "domainsocket".to_owned();
        Some(updated)
    } else {
        sc.cloned()
    }
}

fn normalize_ip_listen_addr(addr: Address) -> V2Result<Address> {
    if addr.as_ip().is_some() {
        return Ok(addr);
    }
    if addr
        .as_domain()
        .is_some_and(|d| d.eq_ignore_ascii_case("localhost"))
    {
        return Ok(Address::localhost_v4());
    }
    Err(V2Error::config(format!(
        "domain address `{addr}` is not allowed for TCP/UDP listening"
    )))
}

// ============================================================================
// ABA-Safe UDP Session Table & `UdpWorker`
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct UdpConnKey {
    pub src: SocketAddr,
    pub orig_dst: Option<SocketAddr>,
}

pub struct UdpSessionEntry {
    pub session_gen: u64,
    pub tx: PipeWriter,
    pub last_seen_sec: Arc<AtomicI64>,
    pub cancel: CancellationToken,
}

/// Non-blocking push into a `PipeOptions::udp_discarding(16 * 1024)` pipe inside synchronous datagram callbacks.
///
/// Because `discard_overflow` is `true`, the first poll of `write_multi_buffer` always commits or drops
/// synchronously inside `PipeInner` without suspending on backpressure.
pub fn try_push_udp_datagram(tx: &PipeWriter, buf: IoBuffer) {
    let mut mb = MultiBuffer::new();
    mb.push(buf);
    let fut = tx.write_multi_buffer(mb);
    tokio::pin!(fut);
    let waker = futures::task::noop_waker_ref();
    let mut cx = Context::from_waker(waker);
    let _ = fut.poll(&mut cx);
}

type BoxUdpWriteFuture = Pin<Box<dyn Future<Output = V2Result<usize>> + Send>>;

struct UdpSessionStream {
    rx: PipeReader,
    pending_read: MultiBuffer,
    chunk_idx: usize,
    packet_conn: Arc<dyn PacketConn>,
    src_dest: Destination,
    last_seen_sec: Arc<AtomicI64>,
    uplink_counter: Option<Arc<AtomicStatsCounter>>,
    downlink_counter: Option<Arc<AtomicStatsCounter>>,
    pending_write: Mutex<Option<(usize, BoxUdpWriteFuture)>>,
}

impl AsyncRead for UdpSessionStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        while self.chunk_idx >= self.pending_read.len() {
            self.pending_read.clear();
            self.chunk_idx = 0;
            match self.rx.poll_read_multi_buffer(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(None)) => return Poll::Ready(Ok(())),
                Poll::Ready(Ok(Some(mb))) => {
                    let bytes: usize = mb.iter().map(IoBuffer::len).sum();
                    if bytes > 0 {
                        self.last_seen_sec.store(unix_now_secs(), Ordering::Relaxed);
                        if let Some(c) = &self.uplink_counter {
                            c.add(bytes as i64);
                        }
                    }
                    self.pending_read = mb;
                }
                Poll::Ready(Err(e)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        e.to_string(),
                    )));
                }
            }
        }

        let idx = self.chunk_idx;
        let chunk = &mut self.pending_read[idx];
        let take = buf.remaining().min(chunk.len());
        buf.put_slice(&chunk.as_slice()[..take]);
        chunk.advance(take);
        if chunk.is_empty() {
            self.chunk_idx += 1;
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for UdpSessionStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        {
            let mut g = self.pending_write.lock();
            if let Some((orig_len, fut)) = g.as_mut() {
                let reported = *orig_len;
                return match fut.poll_unpin(cx) {
                    Poll::Pending => Poll::Pending,
                    Poll::Ready(Ok(n)) => {
                        *g = None;
                        self.last_seen_sec.store(unix_now_secs(), Ordering::Relaxed);
                        if let Some(c) = &self.downlink_counter {
                            c.add(n as i64);
                        }
                        Poll::Ready(Ok(reported))
                    }
                    Poll::Ready(Err(e)) => {
                        *g = None;
                        Poll::Ready(Err(io::Error::other(e.to_string())))
                    }
                };
            }
        }

        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        let pc = Arc::clone(&self.packet_conn);
        let dst = self.src_dest.clone();
        let payload = buf.to_vec();
        let orig_len = buf.len();
        let mut fut: BoxUdpWriteFuture = Box::pin(async move { pc.send_to(&payload, &dst).await });
        match fut.poll_unpin(cx) {
            Poll::Ready(Ok(n)) => {
                self.last_seen_sec.store(unix_now_secs(), Ordering::Relaxed);
                if let Some(c) = &self.downlink_counter {
                    c.add(n as i64);
                }
                Poll::Ready(Ok(orig_len))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(io::Error::other(e.to_string()))),
            Poll::Pending => {
                *self.pending_write.lock() = Some((orig_len, fut));
                Poll::Pending
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut g = self.pending_write.lock();
        if let Some((_, fut)) = g.as_mut() {
            match fut.poll_unpin(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(n)) => {
                    *g = None;
                    self.last_seen_sec.store(unix_now_secs(), Ordering::Relaxed);
                    if let Some(c) = &self.downlink_counter {
                        c.add(n as i64);
                    }
                }
                Poll::Ready(Err(e)) => {
                    *g = None;
                    return Poll::Ready(Err(io::Error::other(e.to_string())));
                }
            }
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_flush(cx)
    }
}

#[async_trait]
trait InboundWorker: Send + Sync + 'static {
    fn port(&self) -> u16;
    fn proxy(&self) -> Arc<dyn InboundProxy>;
    async fn start(&self) -> V2Result<()>;
    async fn close(&self) -> V2Result<()>;
}

struct StreamWorker {
    network: Network,
    address: Address,
    port: u16,
    tag: Arc<str>,
    proxy: Arc<dyn InboundProxy>,
    stream_settings: Option<StreamConfig>,
    recv_orig_dest: bool,
    sock_mark: u32,
    sniffing: Option<SniffingConfig>,
    uplink_counter: Option<Arc<AtomicStatsCounter>>,
    downlink_counter: Option<Arc<AtomicStatsCounter>>,
    mux_dispatcher: Arc<dyn Dispatcher>,
    transport_env: TransportEnv,
    instance: InstanceHandle,
    listener: tokio::sync::Mutex<Option<BoxedTransportListener>>,
    cancel: CancellationToken,
}

#[async_trait]
impl InboundWorker for StreamWorker {
    fn port(&self) -> u16 {
        self.port
    }

    fn proxy(&self) -> Arc<dyn InboundProxy> {
        Arc::clone(&self.proxy)
    }

    async fn start(&self) -> V2Result<()> {
        let mut guard = self.listener.lock().await;
        if guard.is_some() {
            return Ok(());
        }

        let is_unix = self.network == Network::Unix || is_unix_domain_listen_addr(&self.address);
        let eff_network = if is_unix { Network::Unix } else { self.network };
        let eff_port = if is_unix { 0 } else { self.port };
        let bind_addr = Destination::new(eff_network, self.address.clone(), eff_port);
        let effective_stream_settings = if is_unix {
            ensure_domainsocket_stream_config(self.stream_settings.as_ref())
        } else {
            self.stream_settings.clone()
        };

        let tproxy_mode = effective_stream_settings
            .as_ref()
            .and_then(|s| s.socket_settings.as_ref())
            .and_then(|sock| TProxyMode::try_from(sock.tproxy).ok())
            .unwrap_or(TProxyMode::Off);

        let tag = Arc::clone(&self.tag);
        let address = self.address.clone();
        let port = eff_port;
        let network = eff_network;
        let recv_orig_dest = self.recv_orig_dest;
        let sock_mark = self.sock_mark;
        let sniffing = self.sniffing.clone();
        let uplink = self.uplink_counter.clone();
        let downlink = self.downlink_counter.clone();
        let proxy = Arc::clone(&self.proxy);
        let dispatcher = Arc::clone(&self.mux_dispatcher);
        let worker_cancel = self.cancel.clone();

        let on_conn: OnInboundConnection =
            Arc::new(move |raw_stream: BoxedTransportStream, meta: ConnectionMeta| {
                let mut ctx = SessionContext::new();
                ctx.cancel = worker_cancel.child_token();
                ctx.sockopt.mark = sock_mark;

                if recv_orig_dest && network == Network::Tcp {
                    let orig = match tproxy_mode {
                        TProxyMode::Redirect => meta.original_dst.clone(),
                        TProxyMode::TProxy => meta
                            .local_addr
                            .map(|la| Destination::from_socket_addr(Network::Tcp, la))
                            .or_else(|| meta.original_dst.clone()),
                        TProxyMode::Off => meta.original_dst.clone(),
                    };
                    if let Some(d) = orig {
                        ctx.outbound = Some(OutboundSessionInfo::new(d));
                    }
                }

                let mut inb = InboundSessionInfo::new(Arc::clone(&tag));
                inb.source = meta
                    .remote_addr
                    .map(|sa| Destination::from_socket_addr(network, sa));
                inb.gateway = Some(Destination::new(network, address.clone(), port));
                ctx.inbound = Some(inb);

                apply_sniffing_to_context(&mut ctx, sniffing.as_ref());

                // Inbound stream: reads from client = uplink, writes to client = downlink.
                let counted_stream =
                    StatCounterStream::wrap(raw_stream, uplink.clone(), downlink.clone());

                let proxy_c = Arc::clone(&proxy);
                let disp_c = Arc::clone(&dispatcher);
                let tag_c = Arc::clone(&tag);
                tokio::spawn(async move {
                    if let Err(e) = proxy_c
                        .process(ctx, network, counted_stream, meta, disp_c)
                        .await
                    {
                        tracing::debug!(inbound_tag = %tag_c, error = %e, "inbound connection ended with error");
                    }
                });
            });

        let listener = v2ray_transport::internet::listen_stream(
            bind_addr,
            effective_stream_settings.as_ref(),
            &self.transport_env,
            &self.instance,
            on_conn,
        )
        .await?;

        *guard = Some(listener);
        Ok(())
    }

    async fn close(&self) -> V2Result<()> {
        self.cancel.cancel();
        let listener = self.listener.lock().await.take();
        if let Some(l) = listener {
            l.close().await?;
        }
        Ok(())
    }
}

/// Race-free one-shot readiness barrier pairing `OnceLock` with `tokio::sync::Notify` (`REV-P0-09`),
/// ensuring early UDP datagrams arriving before `listen_datagram` returns never drop their reply handle.
struct PacketConnReady {
    cell: OnceLock<Arc<dyn PacketConn>>,
    notify: Notify,
    aborted: AtomicBool,
}

impl PacketConnReady {
    fn new() -> Self {
        Self {
            cell: OnceLock::new(),
            notify: Notify::new(),
            aborted: AtomicBool::new(false),
        }
    }

    fn set(&self, pc: Arc<dyn PacketConn>) {
        let _ = self.cell.set(pc);
        self.notify.notify_waiters();
    }

    fn abort(&self) {
        self.aborted.store(true, Ordering::Release);
        self.notify.notify_waiters();
    }

    async fn get(&self, cancel: &CancellationToken) -> Option<Arc<dyn PacketConn>> {
        if let Some(pc) = self.cell.get() {
            return Some(Arc::clone(pc));
        }
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            // Register waiter BEFORE checking `cell` and `aborted` to prevent lost wakeups.
            notified.as_mut().enable();
            if let Some(pc) = self.cell.get() {
                return Some(Arc::clone(pc));
            }
            if self.aborted.load(Ordering::Acquire) || cancel.is_cancelled() {
                return None;
            }
            tokio::select! {
                biased;
                _ = cancel.cancelled() => return None,
                _ = notified => {}
            }
        }
    }
}

pub struct UdpWorker {
    address: Address,
    port: u16,
    tag: Arc<str>,
    proxy: Arc<dyn InboundProxy>,
    stream_settings: Option<StreamConfig>,
    sock_mark: u32,
    sniffing: Option<SniffingConfig>,
    uplink_counter: Option<Arc<AtomicStatsCounter>>,
    downlink_counter: Option<Arc<AtomicStatsCounter>>,
    mux_dispatcher: Arc<dyn Dispatcher>,
    transport_env: TransportEnv,
    instance: InstanceHandle,
    active_conns: Arc<DashMap<UdpConnKey, UdpSessionEntry>>,
    next_gen: Arc<AtomicU64>,
    cleaner_running: Arc<AtomicBool>,
    listener: tokio::sync::Mutex<Option<BoxedTransportListener>>,
    packet_conn_ready: Arc<Mutex<Option<Arc<PacketConnReady>>>>,
    cancel: CancellationToken,
}

impl UdpWorker {
    pub const PIPE_LIMIT_BYTES: usize = 16 * 1024;
    pub const CLEAN_INTERVAL: Duration = Duration::from_secs(16);
    pub const IDLE_TIMEOUT_SECS: i64 = 8;

    /// Evict sessions idle strictly longer than `idle_timeout_secs` using generation-checked `remove_if`.
    pub fn evict_idle_sessions(
        active_conns: &DashMap<UdpConnKey, UdpSessionEntry>,
        now_sec: i64,
        idle_timeout_secs: i64,
    ) -> usize {
        let mut stale = Vec::new();
        for item in active_conns.iter() {
            let last = item.value().last_seen_sec.load(Ordering::Relaxed);
            if now_sec.saturating_sub(last) > idle_timeout_secs {
                stale.push((*item.key(), item.value().session_gen));
            }
        }
        let mut evicted = 0usize;
        for (key, gen) in stale {
            if let Some((_, entry)) = active_conns.remove_if(&key, |_, e| e.session_gen == gen) {
                entry.tx.close();
                entry.cancel.cancel();
                evicted += 1;
            }
        }
        evicted
    }

    /// ABA-safe session teardown on worker/proxy completion: only removes if `session_gen` matches!
    pub fn remove_session_if_gen(
        active_conns: &DashMap<UdpConnKey, UdpSessionEntry>,
        key: &UdpConnKey,
        expected_gen: u64,
    ) -> bool {
        if let Some((_, entry)) = active_conns.remove_if(key, |_, e| e.session_gen == expected_gen)
        {
            entry.tx.close();
            entry.cancel.cancel();
            true
        } else {
            false
        }
    }
}

#[async_trait]
impl InboundWorker for UdpWorker {
    fn port(&self) -> u16 {
        self.port
    }

    fn proxy(&self) -> Arc<dyn InboundProxy> {
        Arc::clone(&self.proxy)
    }

    async fn start(&self) -> V2Result<()> {
        let mut guard = self.listener.lock().await;
        if guard.is_some() {
            return Ok(());
        }

        let bind_ip = self
            .address
            .as_ip()
            .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        let bind_sa = SocketAddr::new(bind_ip, self.port);

        let active_conns = Arc::clone(&self.active_conns);
        let next_gen = Arc::clone(&self.next_gen);
        let cleaner_running = Arc::clone(&self.cleaner_running);
        let pc_ready = Arc::new(PacketConnReady::new());
        *self.packet_conn_ready.lock() = Some(Arc::clone(&pc_ready));
        let pc_ready_cb = Arc::clone(&pc_ready);
        let tag = Arc::clone(&self.tag);
        let address = self.address.clone();
        let port = self.port;
        let sock_mark = self.sock_mark;
        let sniffing = self.sniffing.clone();
        let uplink = self.uplink_counter.clone();
        let downlink = self.downlink_counter.clone();
        let proxy = Arc::clone(&self.proxy);
        let dispatcher = Arc::clone(&self.mux_dispatcher);
        let worker_cancel = self.cancel.clone();

        let on_packet: OnInboundDatagram = Arc::new(
            move |payload: Vec<u8>, src: SocketAddr, orig_dst: Option<Destination>| {
                let orig_sa = orig_dst.as_ref().and_then(Destination::to_socket_addr);
                let key = UdpConnKey {
                    src,
                    orig_dst: orig_sa,
                };

                let mut new_session: Option<(u64, PipeReader, Arc<AtomicI64>, CancellationToken)> =
                    None;

                let tx = {
                    let entry = active_conns.entry(key).or_insert_with(|| {
                        let gen = next_gen.fetch_add(1, Ordering::Relaxed);
                        let (rx, tx) = pipe(PipeOptions::udp_discarding(Self::PIPE_LIMIT_BYTES));
                        let last_seen = Arc::new(AtomicI64::new(unix_now_secs()));
                        let sess_cancel = worker_cancel.child_token();
                        new_session =
                            Some((gen, rx, Arc::clone(&last_seen), sess_cancel.clone()));
                        UdpSessionEntry {
                            session_gen: gen,
                            tx,
                            last_seen_sec: last_seen,
                            cancel: sess_cancel,
                        }
                    });
                    entry.last_seen_sec.store(unix_now_secs(), Ordering::Relaxed);
                    entry.tx.clone()
                };

                let mut buf = IoBuffer::from_slice(&payload);
                buf.endpoint = orig_dst.clone();
                try_push_udp_datagram(&tx, buf);

                if let Some((my_gen, rx, last_seen, sess_cancel)) = new_session {
                    // Lazily wake the adaptive 16s cleaner when transitioning Idle -> Active.
                    if cleaner_running
                        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                        .is_ok()
                    {
                        let map_c = Arc::clone(&active_conns);
                        let flag_c = Arc::clone(&cleaner_running);
                        let cancel_c = worker_cancel.clone();
                        tokio::spawn(async move {
                            loop {
                                tokio::select! {
                                    _ = cancel_c.cancelled() => {
                                        flag_c.store(false, Ordering::Release);
                                        break;
                                    }
                                    _ = tokio::time::sleep(Self::CLEAN_INTERVAL) => {}
                                }
                                Self::evict_idle_sessions(
                                    &map_c,
                                    unix_now_secs(),
                                    Self::IDLE_TIMEOUT_SECS,
                                );
                                if map_c.is_empty() {
                                    flag_c.store(false, Ordering::Release);
                                    if map_c.is_empty()
                                        || flag_c
                                            .compare_exchange(
                                                false,
                                                true,
                                                Ordering::AcqRel,
                                                Ordering::Acquire,
                                            )
                                            .is_err()
                                    {
                                        break;
                                    }
                                }
                            }
                        });
                    }

                    let mut ctx = SessionContext::new();
                    ctx.cancel = sess_cancel.clone();
                    ctx.sockopt.mark = sock_mark;
                    if let Some(od) = &orig_dst {
                        ctx.outbound = Some(OutboundSessionInfo::new(od.clone()));
                    }
                    let mut inb = InboundSessionInfo::new(Arc::clone(&tag));
                    inb.source = Some(Destination::from_socket_addr(Network::Udp, src));
                    inb.gateway = Some(Destination::new(Network::Udp, address.clone(), port));
                    ctx.inbound = Some(inb);
                    apply_sniffing_to_context(&mut ctx, sniffing.as_ref());

                    let meta = ConnectionMeta {
                        local_addr: Some(bind_sa),
                        remote_addr: Some(src),
                        original_dst: orig_dst,
                        ..ConnectionMeta::default()
                    };

                    let pc_wait = Arc::clone(&pc_ready_cb);
                    let uplink_c = uplink.clone();
                    let downlink_c = downlink.clone();
                    let proxy_c = Arc::clone(&proxy);
                    let disp_c = Arc::clone(&dispatcher);
                    let map_c = Arc::clone(&active_conns);
                    tokio::spawn(async move {
                        let Some(packet_conn) = pc_wait.get(&sess_cancel).await else {
                            Self::remove_session_if_gen(&map_c, &key, my_gen);
                            return;
                        };
                        let stream = UdpSessionStream {
                            rx,
                            pending_read: MultiBuffer::new(),
                            chunk_idx: 0,
                            packet_conn,
                            src_dest: Destination::from_socket_addr(Network::Udp, src),
                            last_seen_sec: last_seen,
                            uplink_counter: uplink_c,
                            downlink_counter: downlink_c,
                            pending_write: Mutex::new(None),
                        };
                        let _ = proxy_c
                            .process(ctx, Network::Udp, Box::new(stream), meta, disp_c)
                            .await;
                        Self::remove_session_if_gen(&map_c, &key, my_gen);
                    });
                }
            },
        );

        let (listener, packet_conn) = match v2ray_transport::internet::listen_datagram(
            bind_sa,
            self.stream_settings.as_ref(),
            &self.transport_env,
            &self.instance,
            on_packet,
        )
        .await
        {
            Ok(pair) => pair,
            Err(e) => {
                pc_ready.abort();
                *self.packet_conn_ready.lock() = None;
                return Err(e);
            }
        };

        pc_ready.set(packet_conn);
        *guard = Some(listener);
        Ok(())
    }

    async fn close(&self) -> V2Result<()> {
        self.cancel.cancel();
        if let Some(ready) = self.packet_conn_ready.lock().take() {
            ready.abort();
        }
        for item in self.active_conns.iter() {
            item.value().tx.close();
            item.value().cancel.cancel();
        }
        self.active_conns.clear();

        let listener = self.listener.lock().await.take();
        if let Some(l) = listener {
            l.close().await?;
        }
        Ok(())
    }
}

// ============================================================================
// `AlwaysOnInboundHandler`
// ============================================================================

pub struct AlwaysOnInboundHandler {
    tag: Arc<str>,
    proxy: Arc<dyn InboundProxy>,
    workers: Vec<Arc<dyn InboundWorker>>,
    mux_server: Arc<InboundMuxServer>,
    cancel: CancellationToken,
}

impl AlwaysOnInboundHandler {
    pub fn build(
        tag: Arc<str>,
        receiver_cfg: &ReceiverConfig,
        proxy_any: &Any,
        proxy_env: ProxyEnv,
        instance: InstanceHandle,
    ) -> V2Result<Self> {
        let reg = instance
            .registry()
            .ok_or_else(|| V2Error::other("instance registry unavailable"))?;
        let proxy = reg.build_inbound_proxy(proxy_any, proxy_env.clone(), instance.clone())?;

        let cancel = CancellationToken::new();
        let mux_server = Arc::new(InboundMuxServer::new(instance.clone(), cancel.child_token()));
        let mux_dispatcher: Arc<dyn Dispatcher> = Arc::clone(&mux_server) as _;

        let (uplink_counter, downlink_counter) = resolve_inbound_counters(&instance, &tag);
        let listen_addr = match &receiver_cfg.listen {
            Some(pb) => Address::from_proto(pb)?,
            None => Address::any_v4(),
        };

        let stream_settings = normalize_receiver_stream_config(receiver_cfg);
        let sock_mark = stream_settings
            .as_ref()
            .and_then(|s| s.socket_settings.as_ref())
            .map_or(0, |sock| sock.mark);
        let sniffing = effective_sniffing_config(receiver_cfg);
        let transport_env = proxy_env.narrow_to_transport("transport");

        let supported = proxy.supported_networks();
        let mut workers: Vec<Arc<dyn InboundWorker>> = Vec::new();

        let is_unix_path = is_unix_domain_listen_addr(&listen_addr);
        let is_unix = is_unix_path
            || (receiver_cfg.port_range.is_none()
                && (supported.contains(&Network::Unix)
                    || is_domainsocket_stream_config(stream_settings.as_ref())));

        if is_unix {
            if !supported.contains(&Network::Unix)
                && !(is_unix_path && supported.contains(&Network::Tcp))
            {
                return Err(V2Error::config(format!(
                    "inbound `{tag}` proxy does not support Unix domain socket listening"
                )));
            }
            workers.push(Arc::new(StreamWorker {
                network: Network::Unix,
                address: listen_addr,
                port: 0,
                tag: Arc::clone(&tag),
                proxy: Arc::clone(&proxy),
                stream_settings,
                recv_orig_dest: false,
                sock_mark,
                sniffing,
                uplink_counter,
                downlink_counter,
                mux_dispatcher,
                transport_env,
                instance,
                listener: tokio::sync::Mutex::new(None),
                cancel: cancel.child_token(),
            }));
        } else if let Some(pr) = &receiver_cfg.port_range {
            if pr.from > pr.to || pr.to > 65535 {
                return Err(V2Error::config(format!(
                    "invalid inbound port range {}..={}",
                    pr.from, pr.to
                )));
            }
            let ip_listen_addr = normalize_ip_listen_addr(listen_addr)?;
            for port_u32 in pr.from..=pr.to {
                let port = port_u32 as u16;
                if supported.contains(&Network::Tcp) {
                    workers.push(Arc::new(StreamWorker {
                        network: Network::Tcp,
                        address: ip_listen_addr.clone(),
                        port,
                        tag: Arc::clone(&tag),
                        proxy: Arc::clone(&proxy),
                        stream_settings: stream_settings.clone(),
                        recv_orig_dest: receiver_cfg.receive_original_destination,
                        sock_mark,
                        sniffing: sniffing.clone(),
                        uplink_counter: uplink_counter.clone(),
                        downlink_counter: downlink_counter.clone(),
                        mux_dispatcher: Arc::clone(&mux_dispatcher),
                        transport_env: transport_env.clone(),
                        instance: instance.clone(),
                        listener: tokio::sync::Mutex::new(None),
                        cancel: cancel.child_token(),
                    }));
                }
                if supported.contains(&Network::Udp) {
                    workers.push(Arc::new(UdpWorker {
                        address: ip_listen_addr.clone(),
                        port,
                        tag: Arc::clone(&tag),
                        proxy: Arc::clone(&proxy),
                        stream_settings: stream_settings.clone(),
                        sock_mark,
                        sniffing: sniffing.clone(),
                        uplink_counter: uplink_counter.clone(),
                        downlink_counter: downlink_counter.clone(),
                        mux_dispatcher: Arc::clone(&mux_dispatcher),
                        transport_env: transport_env.clone(),
                        instance: instance.clone(),
                        active_conns: Arc::new(DashMap::with_capacity(16)),
                        next_gen: Arc::new(AtomicU64::new(1)),
                        cleaner_running: Arc::new(AtomicBool::new(false)),
                        listener: tokio::sync::Mutex::new(None),
                        packet_conn_ready: Arc::new(Mutex::new(None)),
                        cancel: cancel.child_token(),
                    }));
                }
            }
        }

        Ok(Self {
            tag,
            proxy,
            workers,
            mux_server,
            cancel,
        })
    }

    pub fn inbound_proxy(&self) -> &Arc<dyn InboundProxy> {
        &self.proxy
    }
}

#[async_trait]
impl InboundHandler for AlwaysOnInboundHandler {
    fn tag(&self) -> &str {
        &self.tag
    }

    async fn start(&self) -> V2Result<()> {
        for w in &self.workers {
            w.start().await?;
        }
        Ok(())
    }

    async fn close(&self) -> V2Result<()> {
        self.cancel.cancel();
        self.mux_server.close();
        let mut first_err = None;
        for w in &self.workers {
            if let Err(e) = w.close().await {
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

    fn get_random_inbound_proxy(&self) -> Option<(Arc<dyn InboundProxy>, u16, u32)> {
        if self.workers.is_empty() {
            return None;
        }
        let idx = rand::thread_rng().gen_range(0..self.workers.len());
        let w = &self.workers[idx];
        Some((w.proxy(), w.port(), 9999))
    }
}

// ============================================================================
// Collision-Free $O(1)$ Port Pool & `DynamicInboundHandler`
// ============================================================================

/// RAII port guard that automatically returns the allocated port to `free_ports` when dropped.
pub struct AllocatedPortGuard {
    port: Option<u16>,
    pool: Arc<Mutex<Vec<u16>>>,
}

impl AllocatedPortGuard {
    #[inline]
    pub fn port(&self) -> u16 {
        self.port.expect("AllocatedPortGuard holds a valid port")
    }
}

impl Drop for AllocatedPortGuard {
    fn drop(&mut self) {
        if let Some(p) = self.port.take() {
            self.pool.lock().push(p);
        }
    }
}

#[derive(Clone)]
pub struct DynamicPortPool {
    free_ports: Arc<Mutex<Vec<u16>>>,
    concurrency: usize,
}

impl DynamicPortPool {
    /// Enforce `port_span >= 3 * concurrency` at startup to eliminate Go's 100% CPU infinite spin deadlock.
    pub fn new(range: RangeInclusive<u16>, concurrency: usize) -> V2Result<Self> {
        if concurrency == 0 {
            return Err(V2Error::config(
                "dynamic inbound concurrency must be at least 1",
            ));
        }
        if range.is_empty() || *range.start() == 0 {
            return Err(V2Error::config(
                "dynamic inbound port range must be non-empty and > 0",
            ));
        }
        let ports: Vec<u16> = range.collect();
        let min_required = concurrency.saturating_mul(3);
        if ports.len() < min_required {
            return Err(V2Error::config(format!(
                "dynamic inbound port span ({}) must be >= 3 * concurrency ({})",
                ports.len(),
                min_required
            )));
        }
        Ok(Self {
            free_ports: Arc::new(Mutex::new(ports)),
            concurrency,
        })
    }

    /// $O(1)$ collision-free uniform random sampling via `Vec::swap_remove`.
    pub fn allocate_one(&self) -> Option<AllocatedPortGuard> {
        let mut pool = self.free_ports.lock();
        if pool.is_empty() {
            return None;
        }
        let idx = rand::thread_rng().gen_range(0..pool.len());
        let port = pool.swap_remove(idx);
        Some(AllocatedPortGuard {
            port: Some(port),
            pool: Arc::clone(&self.free_ports),
        })
    }

    pub fn available_count(&self) -> usize {
        self.free_ports.lock().len()
    }

    pub fn concurrency(&self) -> usize {
        self.concurrency
    }
}

struct ActivePortBatch {
    workers: Vec<Arc<dyn InboundWorker>>,
    _guards: Vec<AllocatedPortGuard>,
}

impl ActivePortBatch {
    async fn close_all(mut self) {
        for w in self.workers.drain(..) {
            let _ = w.close().await;
        }
        // Dropping `self._guards` automatically returns all ports to `DynamicPortPool`!
    }
}

pub struct DynamicInboundHandler {
    tag: Arc<str>,
    pool: DynamicPortPool,
    refresh_minutes: u32,
    refresh_interval: Duration,
    listen_addr: Address,
    stream_settings: Option<StreamConfig>,
    recv_orig_dest: bool,
    sock_mark: u32,
    sniffing: Option<SniffingConfig>,
    proxy_settings: Any,
    proxy_env: ProxyEnv,
    instance: InstanceHandle,
    mux_server: Arc<InboundMuxServer>,
    active_state: Arc<RwLock<(Vec<Arc<dyn InboundWorker>>, Instant)>>,
    draining_batches: Arc<tokio::sync::Mutex<Vec<ActivePortBatch>>>,
    cancel: CancellationToken,
}

impl DynamicInboundHandler {
    pub fn build(
        tag: Arc<str>,
        receiver_cfg: &ReceiverConfig,
        proxy_any: &Any,
        proxy_env: ProxyEnv,
        instance: InstanceHandle,
    ) -> V2Result<Self> {
        let pr = receiver_cfg.port_range.as_ref().ok_or_else(|| {
            V2Error::config("dynamic inbound requires a valid port_range")
        })?;
        if pr.from == 0 || pr.from > pr.to || pr.to > 65535 {
            return Err(V2Error::config(format!(
                "invalid dynamic inbound port range {}..={}",
                pr.from, pr.to
            )));
        }

        let alloc = receiver_cfg.allocation_strategy.as_ref();
        let concurrency = alloc
            .and_then(|a| a.concurrency.as_ref())
            .map_or(3, |c| if c.value == 0 { 3 } else { c.value })
            as usize;
        let refresh_minutes = alloc
            .and_then(|a| a.refresh.as_ref())
            .map_or(5, |r| if r.value == 0 { 5 } else { r.value });

        let pool = DynamicPortPool::new((pr.from as u16)..=(pr.to as u16), concurrency)?;

        let listen_addr = match &receiver_cfg.listen {
            Some(pb) => normalize_ip_listen_addr(Address::from_proto(pb)?)?,
            None => Address::any_v4(),
        };
        let stream_settings = normalize_receiver_stream_config(receiver_cfg);
        let sock_mark = stream_settings
            .as_ref()
            .and_then(|s| s.socket_settings.as_ref())
            .map_or(0, |sock| sock.mark);
        let sniffing = effective_sniffing_config(receiver_cfg);
        let cancel = CancellationToken::new();
        let mux_server = Arc::new(InboundMuxServer::new(instance.clone(), cancel.child_token()));

        Ok(Self {
            tag,
            pool,
            refresh_minutes,
            refresh_interval: Duration::from_secs(u64::from(refresh_minutes) * 60),
            listen_addr,
            stream_settings,
            recv_orig_dest: receiver_cfg.receive_original_destination,
            sock_mark,
            sniffing,
            proxy_settings: proxy_any.clone(),
            proxy_env,
            instance,
            mux_server,
            active_state: Arc::new(RwLock::new((Vec::new(), Instant::now()))),
            draining_batches: Arc::new(tokio::sync::Mutex::new(Vec::new())),
            cancel,
        })
    }

    async fn refresh_once(&self) -> V2Result<()> {
        let reg = self
            .instance
            .registry()
            .ok_or_else(|| V2Error::other("instance registry unavailable"))?;
        let (uplink_counter, downlink_counter) = resolve_inbound_counters(&self.instance, &self.tag);
        let transport_env = self.proxy_env.narrow_to_transport("transport");
        let mux_dispatcher: Arc<dyn Dispatcher> = Arc::clone(&self.mux_server) as _;

        let mut batch_workers: Vec<Arc<dyn InboundWorker>> = Vec::new();
        let mut batch_guards: Vec<AllocatedPortGuard> = Vec::new();

        for _ in 0..self.pool.concurrency() {
            let Some(guard) = self.pool.allocate_one() else {
                break;
            };
            let port = guard.port();
            let proxy = match reg.build_inbound_proxy(
                &self.proxy_settings,
                self.proxy_env.clone(),
                self.instance.clone(),
            ) {
                Ok(p) => p,
                Err(_) => continue, // `guard` drops -> returns `port` to pool automatically!
            };

            let supported = proxy.supported_networks();
            let mut port_workers: Vec<Arc<dyn InboundWorker>> = Vec::new();
            let mut failed = false;

            if supported.contains(&Network::Tcp) {
                let w: Arc<dyn InboundWorker> = Arc::new(StreamWorker {
                    network: Network::Tcp,
                    address: self.listen_addr.clone(),
                    port,
                    tag: Arc::clone(&self.tag),
                    proxy: Arc::clone(&proxy),
                    stream_settings: self.stream_settings.clone(),
                    recv_orig_dest: self.recv_orig_dest,
                    sock_mark: self.sock_mark,
                    sniffing: self.sniffing.clone(),
                    uplink_counter: uplink_counter.clone(),
                    downlink_counter: downlink_counter.clone(),
                    mux_dispatcher: Arc::clone(&mux_dispatcher),
                    transport_env: transport_env.clone(),
                    instance: self.instance.clone(),
                    listener: tokio::sync::Mutex::new(None),
                    cancel: self.cancel.child_token(),
                });
                if w.start().await.is_err() {
                    failed = true;
                } else {
                    port_workers.push(w);
                }
            }

            if !failed && supported.contains(&Network::Udp) {
                let w: Arc<dyn InboundWorker> = Arc::new(UdpWorker {
                    address: self.listen_addr.clone(),
                    port,
                    tag: Arc::clone(&self.tag),
                    proxy: Arc::clone(&proxy),
                    stream_settings: self.stream_settings.clone(),
                    sock_mark: self.sock_mark,
                    sniffing: self.sniffing.clone(),
                    uplink_counter: uplink_counter.clone(),
                    downlink_counter: downlink_counter.clone(),
                    mux_dispatcher: Arc::clone(&mux_dispatcher),
                    transport_env: transport_env.clone(),
                    instance: self.instance.clone(),
                    active_conns: Arc::new(DashMap::with_capacity(16)),
                    next_gen: Arc::new(AtomicU64::new(1)),
                    cleaner_running: Arc::new(AtomicBool::new(false)),
                    listener: tokio::sync::Mutex::new(None),
                    packet_conn_ready: Arc::new(Mutex::new(None)),
                    cancel: self.cancel.child_token(),
                });
                if w.start().await.is_err() {
                    failed = true;
                } else {
                    port_workers.push(w);
                }
            }

            if failed {
                for pw in port_workers {
                    let _ = pw.close().await;
                }
                // `guard` drops right here -> port immediately returned to `free_ports`!
                continue;
            }

            batch_workers.extend(port_workers);
            batch_guards.push(guard);
        }

        {
            let mut st = self.active_state.write();
            *st = (batch_workers.clone(), Instant::now());
        }

        let batch = ActivePortBatch {
            workers: batch_workers,
            _guards: batch_guards,
        };
        let drain_delay = self.refresh_interval.saturating_mul(2);
        let cancel = self.cancel.child_token();
        let draining_list = Arc::clone(&self.draining_batches);

        // Register batch so `close()` can reclaim sockets immediately without waiting 2 * Refresh.
        draining_list.lock().await.push(batch);

        tokio::spawn(async move {
            tokio::select! {
                _ = cancel.cancelled() => {}
                _ = tokio::time::sleep(drain_delay) => {}
            }
            let oldest = {
                let mut g = draining_list.lock().await;
                if g.is_empty() {
                    None
                } else {
                    Some(g.remove(0))
                }
            };
            if let Some(b) = oldest {
                b.close_all().await;
            }
        });

        Ok(())
    }
}

#[async_trait]
impl InboundHandler for DynamicInboundHandler {
    fn tag(&self) -> &str {
        &self.tag
    }

    async fn start(self: &Self) -> V2Result<()> {
        self.refresh_once().await?;
        let interval = self.refresh_interval;
        let cancel = self.cancel.child_token();
        let tag = Arc::clone(&self.tag);
        let pool = self.pool.clone();
        let refresh_minutes = self.refresh_minutes;
        let listen_addr = self.listen_addr.clone();
        let stream_settings = self.stream_settings.clone();
        let recv_orig_dest = self.recv_orig_dest;
        let sock_mark = self.sock_mark;
        let sniffing = self.sniffing.clone();
        let proxy_settings = self.proxy_settings.clone();
        let proxy_env = self.proxy_env.clone();
        let instance = self.instance.clone();
        let mux_server = Arc::clone(&self.mux_server);
        let active_state = Arc::clone(&self.active_state);
        let draining_batches = Arc::clone(&self.draining_batches);
        let root_cancel = self.cancel.clone();

        tokio::spawn(async move {
            let helper = DynamicInboundHandler {
                tag,
                pool,
                refresh_minutes,
                refresh_interval: interval,
                listen_addr,
                stream_settings,
                recv_orig_dest,
                sock_mark,
                sniffing,
                proxy_settings,
                proxy_env,
                instance,
                mux_server,
                active_state,
                draining_batches,
                cancel: root_cancel,
            };
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    _ = tokio::time::sleep(interval) => {
                        let _ = helper.refresh_once().await;
                    }
                }
            }
        });
        Ok(())
    }

    async fn close(&self) -> V2Result<()> {
        self.cancel.cancel();
        self.mux_server.close();
        self.active_state.write().0.clear();
        let batches: Vec<ActivePortBatch> = {
            let mut g = self.draining_batches.lock().await;
            g.drain(..).collect()
        };
        for b in batches {
            b.close_all().await;
        }
        Ok(())
    }

    fn get_random_inbound_proxy(&self) -> Option<(Arc<dyn InboundProxy>, u16, u32)> {
        let g = self.active_state.read();
        let (workers, refreshed_at) = &*g;
        if workers.is_empty() {
            return None;
        }
        let idx = rand::thread_rng().gen_range(0..workers.len());
        let w = &workers[idx];
        let elapsed_mins = (refreshed_at.elapsed().as_secs() / 60) as u32;
        let expire = self.refresh_minutes.saturating_sub(elapsed_mins);
        Some((w.proxy(), w.port(), expire))
    }
}

// ============================================================================
// `DefaultInboundManager`
// ============================================================================

#[derive(Default)]
struct InboundManagerState {
    tagged: std::collections::HashMap<String, Arc<dyn InboundHandler>>,
    untagged: Vec<Arc<dyn InboundHandler>>,
}

pub struct DefaultInboundManager {
    _env: AppEnv,
    instance: InstanceHandle,
    running: AtomicBool,
    state: RwLock<InboundManagerState>,
}

impl DefaultInboundManager {
    pub fn new(env: AppEnv, instance: InstanceHandle) -> Self {
        Self {
            _env: env,
            instance,
            running: AtomicBool::new(false),
            state: RwLock::new(InboundManagerState::default()),
        }
    }

    pub fn build_handler(&self, cfg: &InboundHandlerConfig) -> V2Result<Arc<dyn InboundHandler>> {
        let receiver_cfg = match &cfg.receiver_settings {
            Some(any) => unpack_any::<ReceiverConfig>(any)?,
            None => ReceiverConfig::default(),
        };
        let proxy_any = cfg.proxy_settings.as_ref().ok_or_else(|| {
            V2Error::config(format!(
                "inbound handler `{}` missing proxy_settings",
                cfg.tag
            ))
        })?;
        let proxy_env = self
            .instance
            .proxy_environment(&format!("i{}", cfg.tag))
            .ok_or_else(|| V2Error::other("instance dropped while building inbound handler"))?;

        let tag: Arc<str> = Arc::from(cfg.tag.as_str());
        let strategy_type = receiver_cfg
            .allocation_strategy
            .as_ref()
            .and_then(|s| allocation_strategy::Type::try_from(s.r#type).ok())
            .unwrap_or(allocation_strategy::Type::Always);

        match strategy_type {
            allocation_strategy::Type::Always => Ok(Arc::new(AlwaysOnInboundHandler::build(
                tag,
                &receiver_cfg,
                proxy_any,
                proxy_env,
                self.instance.clone(),
            )?)),
            allocation_strategy::Type::Random => Ok(Arc::new(DynamicInboundHandler::build(
                tag,
                &receiver_cfg,
                proxy_any,
                proxy_env,
                self.instance.clone(),
            )?)),
            allocation_strategy::Type::External => Err(V2Error::Unsupported(
                "External inbound allocation strategy is not supported".into(),
            )),
        }
    }
}

#[async_trait]
impl Feature for DefaultInboundManager {
    fn name(&self) -> &'static str {
        "proxyman-inbound-manager"
    }

    async fn start(&self) -> V2Result<()> {
        self.running.store(true, Ordering::Release);
        let handlers: Vec<Arc<dyn InboundHandler>> = {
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
        let handlers: Vec<Arc<dyn InboundHandler>> = {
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
impl InboundManager for DefaultInboundManager {
    async fn get_handler(&self, tag: &str) -> Option<Arc<dyn InboundHandler>> {
        self.state.read().tagged.get(tag).cloned()
    }

    async fn add_handler(&self, handler: Arc<dyn InboundHandler>) -> V2Result<()> {
        let tag = handler.tag().to_owned();
        let replaced = {
            let mut g = self.state.write();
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
            return Err(V2Error::NotFound("inbound tag must not be empty".into()));
        }
        let removed = self.state.write().tagged.remove(tag);
        match removed {
            Some(h) => {
                let _ = h.close().await;
                Ok(())
            }
            None => Err(V2Error::NotFound(format!(
                "inbound handler `{tag}` not found"
            ))),
        }
    }

    async fn build_and_add_handler(&self, cfg: &InboundHandlerConfig) -> V2Result<()> {
        let handler = self.build_handler(cfg)?;
        self.add_handler(handler).await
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

    #[test]
    fn dynamic_port_pool_enforces_three_times_concurrency_and_raii_return() {
        // Span 8 < 3 * 3 = 9 must be rejected at startup (fixing Go's 100% CPU infinite spin).
        assert!(DynamicPortPool::new(10000..=10007, 3).is_err());

        // Span 9 == 3 * 3 succeeds.
        let pool = DynamicPortPool::new(10000..=10008, 3).expect("valid pool");
        assert_eq!(pool.available_count(), 9);

        let mut guards = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for _ in 0..9 {
            let g = pool.allocate_one().expect("port available");
            assert!((10000..=10008).contains(&g.port()));
            assert!(seen.insert(g.port()), "swap_remove must never collide");
            guards.push(g);
        }
        assert_eq!(pool.available_count(), 0);
        assert!(pool.allocate_one().is_none());

        // Simulate bind failure by dropping 2 guards early -> RAII returns them immediately!
        guards.pop();
        guards.pop();
        assert_eq!(pool.available_count(), 2);

        drop(guards);
        assert_eq!(pool.available_count(), 9);
    }

    #[tokio::test]
    async fn aba_safe_udp_session_table_protects_new_generation() {
        let map: DashMap<UdpConnKey, UdpSessionEntry> = DashMap::new();
        let key = UdpConnKey {
            src: "192.168.1.50:54321".parse().unwrap(),
            orig_dst: Some("8.8.8.8:53".parse().unwrap()),
        };

        // Insert generation 1 (idle since t=100).
        let (_rx1, tx1) = pipe(PipeOptions::udp_discarding(UdpWorker::PIPE_LIMIT_BYTES));
        map.insert(
            key,
            UdpSessionEntry {
                session_gen: 1,
                tx: tx1,
                last_seen_sec: Arc::new(AtomicI64::new(100)),
                cancel: CancellationToken::new(),
            },
        );

        // Cleaner runs at t=110 (> 8s idle) and evicts gen 1.
        let evicted = UdpWorker::evict_idle_sessions(&map, 110, UdpWorker::IDLE_TIMEOUT_SECS);
        assert_eq!(evicted, 1);
        assert!(map.is_empty());

        // Immediately after, a fresh packet reuses the same `(src, orig_dst)` with generation 2!
        let (rx2, tx2) = pipe(PipeOptions::udp_discarding(UdpWorker::PIPE_LIMIT_BYTES));
        map.insert(
            key,
            UdpSessionEntry {
                session_gen: 2,
                tx: tx2.clone(),
                last_seen_sec: Arc::new(AtomicI64::new(110)),
                cancel: CancellationToken::new(),
            },
        );

        // Delayed cleanup from old generation 1 finishes and attempts `remove_session_if_gen(..., 1)`:
        // MUST NOT delete generation 2!
        assert!(!UdpWorker::remove_session_if_gen(&map, &key, 1));
        assert!(map.contains_key(&key));

        // Verify non-blocking UDP push & 16KiB overflow discard on generation 2.
        try_push_udp_datagram(&tx2, IoBuffer::from_slice(b"hello-udp"));
        let mb = rx2.read_multi_buffer().await.unwrap().unwrap();
        assert_eq!(mb[0].as_slice(), b"hello-udp");

        // Now generation 2 exits normally -> removed cleanly.
        assert!(UdpWorker::remove_session_if_gen(&map, &key, 2));
        assert!(map.is_empty());
    }

    struct EchoInboundProxy {
        networks: &'static [Network],
    }

    #[async_trait]
    impl InboundProxy for EchoInboundProxy {
        fn supported_networks(&self) -> &'static [Network] {
            self.networks
        }

        async fn process(
            &self,
            _ctx: SessionContext,
            _network: Network,
            mut conn: BoxedTransportStream,
            _meta: ConnectionMeta,
            _dispatcher: Arc<dyn Dispatcher>,
        ) -> V2Result<()> {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let mut buf = [0u8; 256];
            let n = conn.read(&mut buf).await?;
            if n > 0 {
                conn.write_all(&buf[..n]).await?;
                conn.flush().await?;
            }
            Ok(())
        }
    }

    struct RecordingPacketConn {
        sent: Arc<Mutex<Vec<(Vec<u8>, Destination)>>>,
        sent_notify: Arc<Notify>,
    }

    #[async_trait]
    impl PacketConn for RecordingPacketConn {
        async fn send_to(&self, payload: &[u8], dest: &Destination) -> V2Result<usize> {
            self.sent.lock().push((payload.to_vec(), dest.clone()));
            self.sent_notify.notify_waiters();
            Ok(payload.len())
        }

        async fn recv_from(&self, _buf: &mut [u8]) -> V2Result<(usize, Destination)> {
            Err(V2Error::Unsupported("not used".into()))
        }

        fn local_addr(&self) -> Option<SocketAddr> {
            Some("127.0.0.1:9999".parse().unwrap())
        }
    }

    struct EarlyPacketUdpTransport {
        sent: Arc<Mutex<Vec<(Vec<u8>, Destination)>>>,
        sent_notify: Arc<Notify>,
    }

    struct NoopListener;

    #[async_trait]
    impl v2ray_core::TransportListener for NoopListener {
        async fn close(&self) -> V2Result<()> {
            Ok(())
        }
    }

    #[async_trait]
    impl v2ray_core::TransportPlugin for EarlyPacketUdpTransport {
        fn protocol_name(&self) -> &'static str {
            "udp"
        }

        async fn dial_stream(
            &self,
            _ctx: &SessionContext,
            _dest: Destination,
            _stream_config: Option<&StreamConfig>,
            _env: &TransportEnv,
            _instance: &InstanceHandle,
        ) -> V2Result<(BoxedTransportStream, ConnectionMeta)> {
            Err(V2Error::Unsupported("not used".into()))
        }

        async fn listen_stream(
            &self,
            _bind_addr: Destination,
            _stream_config: Option<&StreamConfig>,
            _env: &TransportEnv,
            _instance: &InstanceHandle,
            _on_conn: OnInboundConnection,
        ) -> V2Result<BoxedTransportListener> {
            Err(V2Error::Unsupported("not used".into()))
        }

        async fn listen_datagram(
            &self,
            _bind_addr: SocketAddr,
            _stream_config: Option<&StreamConfig>,
            _env: &TransportEnv,
            _instance: &InstanceHandle,
            on_packet: OnInboundDatagram,
        ) -> V2Result<(BoxedTransportListener, Arc<dyn PacketConn>)> {
            // Fire an early inbound datagram SYNCHRONOUSLY BEFORE returning `(listener, packet_conn)`!
            // With `REV-P0-09` fixed, this packet MUST NOT be dropped and its reply MUST reach `packet_conn`!
            on_packet(
                b"early-bird-udp".to_vec(),
                "127.0.0.1:45678".parse().unwrap(),
                None,
            );
            tokio::task::yield_now().await;
            let pc: Arc<dyn PacketConn> = Arc::new(RecordingPacketConn {
                sent: Arc::clone(&self.sent),
                sent_notify: Arc::clone(&self.sent_notify),
            });
            Ok((Box::new(NoopListener), pc))
        }
    }

    #[tokio::test]
    async fn udp_worker_early_packet_before_listen_datagram_returns_never_drops_reply() {
        let sent = Arc::new(Mutex::new(Vec::new()));
        let sent_notify = Arc::new(Notify::new());

        let mut reg = v2ray_core::ComponentRegistry::new();
        crate::register(&mut reg);
        reg.register_transport(
            Arc::new(EarlyPacketUdpTransport {
                sent: Arc::clone(&sent),
                sent_notify: Arc::clone(&sent_notify),
            }),
            &[],
        );
        reg.register_inbound_proxy("test.EchoUdpInbound", |_, _, _| {
            Ok(Arc::new(EchoInboundProxy {
                networks: &[Network::Udp],
            }))
        });

        let inst = v2ray_core::Instance::new(
            v2ray_proto::v2ray::core::Config::default(),
            Arc::new(reg),
        )
        .await
        .unwrap();
        let handle = inst.handle();

        let receiver_cfg = ReceiverConfig {
            listen: Some(Address::localhost_v4().to_proto()),
            port_range: Some(v2ray_proto::v2ray::core::common::net::PortRange {
                from: 19999,
                to: 19999,
            }),
            ..ReceiverConfig::default()
        };
        let proxy_any = Any {
            type_url: "test.EchoUdpInbound".to_owned(),
            value: Vec::new(),
        };
        let handler = AlwaysOnInboundHandler::build(
            Arc::from("udp-early"),
            &receiver_cfg,
            &proxy_any,
            handle.proxy_environment("iudp-early").unwrap(),
            handle.clone(),
        )
        .unwrap();

        handler.start().await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if !sent.lock().is_empty() {
                    break;
                }
                sent_notify.notified().await;
            }
        })
        .await
        .expect("early UDP packet reply must be delivered");

        let replies = sent.lock().clone();
        assert_eq!(replies.len(), 1);
        assert_eq!(replies[0].0, b"early-bird-udp");
        assert_eq!(
            replies[0].1.to_socket_addr(),
            Some("127.0.0.1:45678".parse().unwrap())
        );
        handler.close().await.unwrap();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn unix_domain_socket_inbound_binds_filesystem_and_abstract_without_explicit_stream_settings() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let mut reg = v2ray_core::ComponentRegistry::new();
        crate::register(&mut reg);
        v2ray_transport::register(&mut reg);
        reg.register_inbound_proxy("test.EchoUnixInbound", |_, _, _| {
            Ok(Arc::new(EchoInboundProxy {
                networks: &[Network::Tcp, Network::Unix],
            }))
        });

        let inst = v2ray_core::Instance::new(
            v2ray_proto::v2ray::core::Config::default(),
            Arc::new(reg),
        )
        .await
        .unwrap();
        let handle = inst.handle();

        // 1. Filesystem Unix socket (`/tmp/...`) with `stream_settings: None` and `port_range: None`
        let fs_sock_path = format!(
            "/tmp/v2core_proxyman_uds_test_{}_{}.sock",
            std::process::id(),
            rand::thread_rng().gen::<u32>()
        );
        let receiver_fs = ReceiverConfig {
            listen: Some(Address::parse(&fs_sock_path).to_proto()),
            port_range: None,
            stream_settings: None,
            ..ReceiverConfig::default()
        };
        let proxy_any = Any {
            type_url: "test.EchoUnixInbound".to_owned(),
            value: Vec::new(),
        };
        let handler_fs = AlwaysOnInboundHandler::build(
            Arc::from("uds-fs"),
            &receiver_fs,
            &proxy_any,
            handle.proxy_environment("iuds-fs").unwrap(),
            handle.clone(),
        )
        .unwrap();
        handler_fs.start().await.unwrap();

        let mut cli = tokio::net::UnixStream::connect(&fs_sock_path).await.unwrap();
        cli.write_all(b"unix-fs-ok").await.unwrap();
        let mut resp = [0u8; 10];
        cli.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"unix-fs-ok");
        handler_fs.close().await.unwrap();

        // 2. Linux abstract Unix socket (`@...`) with `stream_settings: None`
        let abs_name = format!(
            "@v2core_proxyman_abs_{}_{}",
            std::process::id(),
            rand::thread_rng().gen::<u32>()
        );
        let receiver_abs = ReceiverConfig {
            listen: Some(Address::parse(&abs_name).to_proto()),
            port_range: None,
            stream_settings: None,
            ..ReceiverConfig::default()
        };
        let handler_abs = AlwaysOnInboundHandler::build(
            Arc::from("uds-abs"),
            &receiver_abs,
            &proxy_any,
            handle.proxy_environment("iuds-abs").unwrap(),
            handle.clone(),
        )
        .unwrap();
        handler_abs.start().await.unwrap();

        let abs_dest = Destination::new(Network::Unix, Address::parse(&abs_name), 0);
        let (mut abs_cli, _) = v2ray_transport::internet::dial_stream(
            &SessionContext::new(),
            abs_dest,
            None,
            &TransportEnv::standalone(),
            &handle,
        )
        .await
        .unwrap();
        abs_cli.write_all(b"unix-abs-ok").await.unwrap();
        let mut abs_resp = [0u8; 11];
        abs_cli.read_exact(&mut abs_resp).await.unwrap();
        assert_eq!(&abs_resp, b"unix-abs-ok");
        handler_abs.close().await.unwrap();
    }
}
