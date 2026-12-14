use async_trait::async_trait;
use dashmap::DashMap;
use parking_lot::Mutex;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio_util::sync::CancellationToken;
use v2ray_common::mux::{mux_cool_destination, MUX_COOL_DOMAIN};
use v2ray_common::{
    link_pair, multi_buffer_from_slice, Address, Destination, IoBuffer, Link, LinkAsyncStream,
    MultiBuffer, Network, OutboundSessionInfo, PipeOptions, PipeReader, PipeWriter, SessionContext,
    V2Error, V2Result,
};
use v2ray_core::{Dialer, Dispatcher, Feature, InstanceHandle, OutboundProxy, PolicyManager};

// ============================================================================
// Mux.Cool (`v1.mux.cool:9527`) Wire Frame Codec
// Port (2B BE) BEFORE Address (`0x01` = IPv4, `0x02` = Domain, `0x03` = IPv6)
// ============================================================================

pub const SESSION_STATUS_NEW: u8 = 0x01;
pub const SESSION_STATUS_KEEP: u8 = 0x02;
pub const SESSION_STATUS_END: u8 = 0x03;
pub const SESSION_STATUS_KEEP_ALIVE: u8 = 0x04;

pub const OPTION_DATA: u8 = 0x01;
pub const OPTION_ERROR: u8 = 0x02;

const TARGET_NETWORK_TCP: u8 = 0x01;
const TARGET_NETWORK_UDP: u8 = 0x02;

const ADDR_TYPE_IPV4: u8 = 0x01;
const ADDR_TYPE_DOMAIN: u8 = 0x02;
const ADDR_TYPE_IPV6: u8 = 0x03;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameMetadata {
    pub session_id: u16,
    pub status: u8,
    pub option: u8,
    pub target: Option<Destination>,
}

impl FrameMetadata {
    pub fn encode(&self, out: &mut Vec<u8>) -> V2Result<()> {
        let len_pos = out.len();
        out.extend_from_slice(&[0, 0]); // placeholder for 2B metaLen
        let body_start = out.len();

        out.extend_from_slice(&self.session_id.to_be_bytes());
        out.push(self.status);
        out.push(self.option);

        if self.status == SESSION_STATUS_NEW {
            let target = self
                .target
                .as_ref()
                .ok_or_else(|| V2Error::protocol("mux SessionStatusNew requires target"))?;
            let net_byte = match target.network {
                Network::Tcp | Network::Unix => TARGET_NETWORK_TCP,
                Network::Udp => TARGET_NETWORK_UDP,
            };
            out.push(net_byte);
            // CRITICAL: Mux uses Port (2B BE) BEFORE Address!
            out.extend_from_slice(&target.port.to_be_bytes());
            match &target.address {
                Address::Ip(IpAddr::V4(v4)) => {
                    out.push(ADDR_TYPE_IPV4);
                    out.extend_from_slice(&v4.octets());
                }
                Address::Domain(domain) => {
                    let bytes = domain.as_bytes();
                    if bytes.len() > 255 {
                        return Err(V2Error::protocol("mux domain name exceeds 255 bytes"));
                    }
                    out.push(ADDR_TYPE_DOMAIN);
                    out.push(bytes.len() as u8);
                    out.extend_from_slice(bytes);
                }
                Address::Ip(IpAddr::V6(v6)) => {
                    out.push(ADDR_TYPE_IPV6);
                    out.extend_from_slice(&v6.octets());
                }
            }
        }

        let meta_len = out.len() - body_start;
        let len_bytes = (meta_len as u16).to_be_bytes();
        out[len_pos] = len_bytes[0];
        out[len_pos + 1] = len_bytes[1];
        Ok(())
    }

    pub async fn read_from<R: tokio::io::AsyncRead + Unpin>(
        reader: &mut R,
    ) -> V2Result<Option<Self>> {
        let mut len_buf = [0u8; 2];
        match reader.read_exact(&mut len_buf).await {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(e) => return Err(V2Error::Io(e)),
        }
        let meta_len = u16::from_be_bytes(len_buf) as usize;
        if !(4..=512).contains(&meta_len) {
            return Err(V2Error::protocol(format!(
                "invalid mux metadata length: {meta_len}"
            )));
        }
        let mut buf = vec![0u8; meta_len];
        reader.read_exact(&mut buf).await?;
        Self::decode_body(&buf).map(Some)
    }

    pub fn decode_body(buf: &[u8]) -> V2Result<Self> {
        if buf.len() < 4 {
            return Err(V2Error::protocol("mux metadata shorter than 4 bytes"));
        }
        let session_id = u16::from_be_bytes([buf[0], buf[1]]);
        let status = buf[2];
        let option = buf[3];
        let mut target = None;

        if status == SESSION_STATUS_NEW {
            if buf.len() < 8 {
                return Err(V2Error::protocol("mux New frame metadata shorter than 8 bytes"));
            }
            let network = match buf[4] {
                TARGET_NETWORK_TCP => Network::Tcp,
                TARGET_NETWORK_UDP => Network::Udp,
                n => {
                    return Err(V2Error::protocol(format!(
                        "unknown mux target network byte: 0x{n:02x}"
                    )))
                }
            };
            let port = u16::from_be_bytes([buf[5], buf[6]]);
            let addr_type = buf[7];
            let rest = &buf[8..];
            let address = match addr_type {
                ADDR_TYPE_IPV4 => {
                    if rest.len() < 4 {
                        return Err(V2Error::protocol("truncated mux IPv4 address"));
                    }
                    Address::Ip(IpAddr::V4(Ipv4Addr::new(
                        rest[0], rest[1], rest[2], rest[3],
                    )))
                }
                ADDR_TYPE_DOMAIN => {
                    if rest.is_empty() {
                        return Err(V2Error::protocol("truncated mux domain length"));
                    }
                    let dlen = rest[0] as usize;
                    if rest.len() < 1 + dlen {
                        return Err(V2Error::protocol("truncated mux domain bytes"));
                    }
                    let d = std::str::from_utf8(&rest[1..1 + dlen])
                        .map_err(|_| V2Error::protocol("invalid UTF-8 in mux domain"))?;
                    Address::parse(d)
                }
                ADDR_TYPE_IPV6 => {
                    if rest.len() < 16 {
                        return Err(V2Error::protocol("truncated mux IPv6 address"));
                    }
                    let mut oct = [0u8; 16];
                    oct.copy_from_slice(&rest[..16]);
                    Address::Ip(IpAddr::V6(Ipv6Addr::from(oct)))
                }
                other => {
                    return Err(V2Error::protocol(format!(
                        "unknown mux address type: 0x{other:02x}"
                    )))
                }
            };
            target = Some(Destination::new(network, address, port));
        }

        Ok(Self {
            session_id,
            status,
            option,
            target,
        })
    }
}

async fn write_mux_frame(
    trunk_tx: &PipeWriter,
    meta: &FrameMetadata,
    payload: Option<&[u8]>,
) -> V2Result<()> {
    let extra = payload.map_or(0, |p| 2 + p.len());
    let mut raw = Vec::with_capacity(32 + extra);
    meta.encode(&mut raw)?;
    if let Some(data) = payload {
        raw.extend_from_slice(&(data.len() as u16).to_be_bytes());
        raw.extend_from_slice(data);
    }
    trunk_tx
        .write_multi_buffer(multi_buffer_from_slice(&raw))
        .await
}

async fn read_data_chunk<R: tokio::io::AsyncRead + Unpin>(reader: &mut R) -> V2Result<Vec<u8>> {
    let mut sz_buf = [0u8; 2];
    reader.read_exact(&mut sz_buf).await?;
    let sz = u16::from_be_bytes(sz_buf) as usize;
    let mut payload = vec![0u8; sz];
    if sz > 0 {
        reader.read_exact(&mut payload).await?;
    }
    Ok(payload)
}

async fn relay_subsession_to_mux(
    session_id: u16,
    initial_target: Option<Destination>,
    is_udp: bool,
    sub_rx: PipeReader,
    trunk_tx: PipeWriter,
) {
    let mut first = initial_target.is_some();
    let mut target_opt = initial_target;
    let mut had_error = false;

    // For client-initiated sessions, wait up to 100ms for initial payload to coalesce into SessionStatusNew.
    if first {
        match tokio::time::timeout(Duration::from_millis(100), sub_rx.read_multi_buffer()).await {
            Ok(Ok(Some(mb))) => {
                first = false;
                let target = target_opt.take();
                if let Err(_) =
                    send_mb_chunks(session_id, SESSION_STATUS_NEW, target, is_udp, mb, &trunk_tx)
                        .await
                {
                    sub_rx.interrupt();
                    return;
                }
            }
            Ok(Ok(None)) => {
                // Immediate EOF: send New (no data) then End.
                let meta_new = FrameMetadata {
                    session_id,
                    status: SESSION_STATUS_NEW,
                    option: 0,
                    target: target_opt.take(),
                };
                let _ = write_mux_frame(&trunk_tx, &meta_new, None).await;
                let meta_end = FrameMetadata {
                    session_id,
                    status: SESSION_STATUS_END,
                    option: 0,
                    target: None,
                };
                let _ = write_mux_frame(&trunk_tx, &meta_end, None).await;
                return;
            }
            Ok(Err(_)) => {
                return;
            }
            Err(_) => {
                // 100ms elapsed with no initial data: emit header-only SessionStatusNew immediately.
                first = false;
                let meta_new = FrameMetadata {
                    session_id,
                    status: SESSION_STATUS_NEW,
                    option: 0,
                    target: target_opt.take(),
                };
                if write_mux_frame(&trunk_tx, &meta_new, None).await.is_err() {
                    sub_rx.interrupt();
                    return;
                }
            }
        }
    }

    loop {
        match sub_rx.read_multi_buffer().await {
            Ok(Some(mb)) => {
                let status = if first {
                    first = false;
                    SESSION_STATUS_NEW
                } else {
                    SESSION_STATUS_KEEP
                };
                if send_mb_chunks(session_id, status, target_opt.take(), is_udp, mb, &trunk_tx)
                    .await
                    .is_err()
                {
                    had_error = true;
                    sub_rx.interrupt();
                    break;
                }
            }
            Ok(None) => break,
            Err(_) => {
                had_error = true;
                break;
            }
        }
    }

    let end_meta = FrameMetadata {
        session_id,
        status: SESSION_STATUS_END,
        option: if had_error { OPTION_ERROR } else { 0 },
        target: None,
    };
    let _ = write_mux_frame(&trunk_tx, &end_meta, None).await;
}

async fn send_mb_chunks(
    session_id: u16,
    mut status: u8,
    mut target: Option<Destination>,
    is_udp: bool,
    mb: MultiBuffer,
    trunk_tx: &PipeWriter,
) -> V2Result<()> {
    if is_udp {
        for b in mb {
            if b.is_empty() {
                continue;
            }
            let meta = FrameMetadata {
                session_id,
                status,
                option: OPTION_DATA,
                target: target.take(),
            };
            status = SESSION_STATUS_KEEP;
            write_mux_frame(trunk_tx, &meta, Some(b.as_slice())).await?;
        }
    } else {
        for b in mb {
            for slice in b.as_slice().chunks(8 * 1024) {
                let meta = FrameMetadata {
                    session_id,
                    status,
                    option: OPTION_DATA,
                    target: target.take(),
                };
                status = SESSION_STATUS_KEEP;
                write_mux_frame(trunk_tx, &meta, Some(slice)).await?;
            }
        }
    }
    Ok(())
}

// ============================================================================
// Inbound `MuxServer` Interceptor (`v1.mux.cool:9527`)
// ============================================================================

pub struct MuxServer {
    instance: InstanceHandle,
    cancel: CancellationToken,
}

impl MuxServer {
    pub fn new(instance: InstanceHandle, cancel: CancellationToken) -> Self {
        Self { instance, cancel }
    }

    pub fn close(&self) {
        self.cancel.cancel();
    }
}

impl Feature for MuxServer {
    fn name(&self) -> &'static str {
        "proxyman-mux-server"
    }
}

#[async_trait]
impl Dispatcher for MuxServer {
    async fn dispatch(&self, ctx: SessionContext, dest: Destination) -> V2Result<Link> {
        let real_dispatcher = self
            .instance
            .get_feature::<dyn Dispatcher>()
            .ok_or_else(|| V2Error::MissingFeature("Dispatcher".into()))?;

        if dest.address.as_domain() != Some(MUX_COOL_DOMAIN) {
            return real_dispatcher.dispatch(ctx, dest).await;
        }

        let pipe_opts = self
            .instance
            .get_feature::<dyn PolicyManager>()
            .and_then(|pm| pm.for_level(ctx.user_level()).buffer_size)
            .filter(|&sz| sz > 0)
            .map(PipeOptions::with_size_limit)
            .unwrap_or_default();

        let (inbound_side, server_worker_side) = link_pair(pipe_opts);
        let cancel = self.cancel.child_token();
        tokio::spawn(run_mux_server_worker(
            ctx,
            real_dispatcher,
            server_worker_side,
            cancel,
        ));
        Ok(inbound_side)
    }
}

struct SubSessionEntry {
    tx: PipeWriter,
    rx_abort: PipeReader,
    target: Destination,
    uplink_done: AtomicBool,
    downlink_done: AtomicBool,
}

impl SubSessionEntry {
    fn new(tx: PipeWriter, rx_abort: PipeReader, target: Destination) -> Self {
        Self {
            tx,
            rx_abort,
            target,
            uplink_done: AtomicBool::new(false),
            downlink_done: AtomicBool::new(false),
        }
    }
}

fn finish_side_and_maybe_remove(
    sessions: &DashMap<u16, SubSessionEntry>,
    sid: u16,
    is_uplink: bool,
) {
    let should_remove = if let Some(entry) = sessions.get(&sid) {
        if is_uplink {
            entry.uplink_done.store(true, Ordering::Release);
            entry.downlink_done.load(Ordering::Acquire)
        } else {
            entry.downlink_done.store(true, Ordering::Release);
            entry.uplink_done.load(Ordering::Acquire)
        }
    } else {
        false
    };
    if should_remove {
        sessions.remove(&sid);
    }
}

async fn run_mux_server_worker(
    base_ctx: SessionContext,
    dispatcher: Arc<dyn Dispatcher>,
    trunk_link: Link,
    cancel: CancellationToken,
) {
    let sessions: Arc<DashMap<u16, SubSessionEntry>> = Arc::new(DashMap::new());
    let trunk_tx = trunk_link.writer.clone();
    let mut trunk_stream = LinkAsyncStream::new(trunk_link);

    loop {
        let meta_res = tokio::select! {
            _ = cancel.cancelled() => break,
            res = FrameMetadata::read_from(&mut trunk_stream) => res,
        };
        let meta = match meta_res {
            Ok(Some(m)) => m,
            Ok(None) | Err(_) => break,
        };

        let payload = if (meta.option & OPTION_DATA) != 0 {
            match read_data_chunk(&mut trunk_stream).await {
                Ok(p) => Some(p),
                Err(_) => break,
            }
        } else {
            None
        };

        match meta.status {
            SESSION_STATUS_KEEP_ALIVE => {}
            SESSION_STATUS_NEW => {
                let Some(target) = meta.target.clone() else {
                    break;
                };
                let mut sub_ctx = base_ctx.clone();
                sub_ctx.outbound = Some(OutboundSessionInfo::new(target.clone()));
                match dispatcher.dispatch(sub_ctx, target.clone()).await {
                    Ok(sub_link) => {
                        let sub_tx = sub_link.writer.clone();
                        let sub_rx = sub_link.reader.clone();
                        if let Some(p) = payload {
                            if !p.is_empty() {
                                let mut b = IoBuffer::from_slice(&p);
                                if target.network == Network::Udp {
                                    b.endpoint = Some(target.clone());
                                }
                                let mut mb = MultiBuffer::new();
                                mb.push(b);
                                let _ = sub_tx.write_multi_buffer(mb).await;
                            }
                        }
                        sessions.insert(
                            meta.session_id,
                            SubSessionEntry::new(sub_tx, sub_rx.clone(), target.clone()),
                        );
                        let sessions_c = Arc::clone(&sessions);
                        let trunk_tx_c = trunk_tx.clone();
                        let sid = meta.session_id;
                        let is_udp = target.network == Network::Udp;
                        tokio::spawn(async move {
                            relay_subsession_to_mux(sid, None, is_udp, sub_rx, trunk_tx_c).await;
                            finish_side_and_maybe_remove(&sessions_c, sid, false);
                        });
                    }
                    Err(_) => {
                        let end = FrameMetadata {
                            session_id: meta.session_id,
                            status: SESSION_STATUS_END,
                            option: OPTION_ERROR,
                            target: None,
                        };
                        let _ = write_mux_frame(&trunk_tx, &end, None).await;
                    }
                }
            }
            SESSION_STATUS_KEEP => {
                if let Some(p) = payload {
                    if let Some(entry) = sessions.get(&meta.session_id) {
                        if !p.is_empty() {
                            let mut b = IoBuffer::from_slice(&p);
                            if entry.target.network == Network::Udp {
                                b.endpoint = Some(entry.target.clone());
                            }
                            let mut mb = MultiBuffer::new();
                            mb.push(b);
                            if entry.tx.write_multi_buffer(mb).await.is_err() {
                                drop(entry);
                                if let Some((_, removed)) = sessions.remove(&meta.session_id) {
                                    removed.rx_abort.interrupt();
                                }
                                let end = FrameMetadata {
                                    session_id: meta.session_id,
                                    status: SESSION_STATUS_END,
                                    option: OPTION_ERROR,
                                    target: None,
                                };
                                let _ = write_mux_frame(&trunk_tx, &end, None).await;
                            }
                        }
                    } else {
                        let end = FrameMetadata {
                            session_id: meta.session_id,
                            status: SESSION_STATUS_END,
                            option: 0,
                            target: None,
                        };
                        let _ = write_mux_frame(&trunk_tx, &end, None).await;
                    }
                }
            }
            SESSION_STATUS_END => {
                if (meta.option & OPTION_ERROR) != 0 {
                    if let Some((_, entry)) = sessions.remove(&meta.session_id) {
                        entry.tx.interrupt();
                        entry.rx_abort.interrupt();
                    }
                } else {
                    if let Some(entry) = sessions.get(&meta.session_id) {
                        entry.tx.close();
                    }
                    finish_side_and_maybe_remove(&sessions, meta.session_id, true);
                }
            }
            _ => break,
        }
    }

    for item in sessions.iter() {
        item.value().tx.close();
    }
    sessions.clear();
}

// ============================================================================
// Outbound `MuxClientManager` (DAG-clean: holds `Arc<dyn OutboundProxy>` + `Arc<dyn Dialer>`)
// ============================================================================

pub struct MuxClientManager {
    pub enabled: bool,
    max_concurrency: u32,
    proxy: Arc<dyn OutboundProxy>,
    dialer: Arc<dyn Dialer>,
    workers: Mutex<Vec<Arc<MuxClientWorker>>>,
    cancel: CancellationToken,
}

impl MuxClientManager {
    pub fn new(
        enabled: bool,
        max_concurrency: u32,
        proxy: Arc<dyn OutboundProxy>,
        dialer: Arc<dyn Dialer>,
    ) -> Self {
        Self {
            enabled,
            max_concurrency: max_concurrency.max(1),
            proxy,
            dialer,
            workers: Mutex::new(Vec::new()),
            cancel: CancellationToken::new(),
        }
    }

    pub async fn dispatch(&self, ctx: SessionContext, link: Link) -> V2Result<()> {
        let target = ctx
            .outbound
            .as_ref()
            .map(|o| o.target.clone())
            .ok_or_else(|| V2Error::protocol("mux outbound dispatch missing target destination"))?;

        for _ in 0..16 {
            let worker = self.pick_or_create_worker(&ctx);
            if worker.try_dispatch(target.clone(), link.clone()) {
                return Ok(());
            }
        }
        link.writer.interrupt();
        link.reader.interrupt();
        Err(V2Error::protocol("unable to allocate available mux client worker"))
    }

    fn pick_or_create_worker(&self, template_ctx: &SessionContext) -> Arc<MuxClientWorker> {
        let mut g = self.workers.lock();
        g.retain(|w| !w.is_closed());
        if let Some(existing) = g.iter().find(|w| !w.is_full(self.max_concurrency)) {
            return Arc::clone(existing);
        }
        let created = MuxClientWorker::spawn(
            template_ctx,
            Arc::clone(&self.proxy),
            Arc::clone(&self.dialer),
            self.cancel.child_token(),
        );
        g.push(Arc::clone(&created));
        created
    }

    pub fn close(&self) {
        self.cancel.cancel();
        let mut g = self.workers.lock();
        for w in g.drain(..) {
            w.close();
        }
    }
}

struct MuxClientWorker {
    sessions: Arc<DashMap<u16, SubSessionEntry>>,
    next_id: AtomicU16,
    total_allocated: AtomicU32,
    closed: AtomicBool,
    trunk_tx: PipeWriter,
    cancel: CancellationToken,
}

impl MuxClientWorker {
    const MAX_TOTAL_CONNECTIONS: u32 = 128;

    fn spawn(
        template_ctx: &SessionContext,
        proxy: Arc<dyn OutboundProxy>,
        dialer: Arc<dyn Dialer>,
        cancel: CancellationToken,
    ) -> Arc<Self> {
        let (worker_side, proxy_side) = link_pair(PipeOptions::with_size_limit(64 * 1024));
        let sessions: Arc<DashMap<u16, SubSessionEntry>> = Arc::new(DashMap::new());
        let worker = Arc::new(Self {
            sessions: Arc::clone(&sessions),
            next_id: AtomicU16::new(1),
            total_allocated: AtomicU32::new(0),
            closed: AtomicBool::new(false),
            trunk_tx: worker_side.writer.clone(),
            cancel: cancel.clone(),
        });

        let mut trunk_ctx = SessionContext::new();
        trunk_ctx.sockopt = template_ctx.sockopt.clone();
        trunk_ctx.proxy_chain_depth = template_ctx.proxy_chain_depth;
        trunk_ctx.outbound = Some(OutboundSessionInfo::new(mux_cool_destination()));

        let worker_for_proxy = Arc::clone(&worker);
        tokio::spawn(async move {
            let _ = proxy
                .process(&mut trunk_ctx, proxy_side, dialer.as_ref())
                .await;
            worker_for_proxy.close();
        });

        let worker_for_rx = Arc::clone(&worker);
        tokio::spawn(async move {
            worker_for_rx.read_loop(worker_side).await;
            worker_for_rx.close();
        });

        worker
    }

    #[inline]
    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    fn is_full(&self, max_concurrency: u32) -> bool {
        if self.is_closed() {
            return true;
        }
        if self.total_allocated.load(Ordering::Relaxed) >= Self::MAX_TOTAL_CONNECTIONS {
            return true;
        }
        self.sessions.len() >= max_concurrency as usize
    }

    fn try_dispatch(&self, target: Destination, link: Link) -> bool {
        if self.is_closed() {
            return false;
        }
        let total = self.total_allocated.fetch_add(1, Ordering::AcqRel);
        if total >= Self::MAX_TOTAL_CONNECTIONS {
            return false;
        }
        let sid = self.next_id.fetch_add(1, Ordering::Relaxed);
        if sid == 0 {
            return false;
        }

        let is_udp = target.network == Network::Udp;
        self.sessions.insert(
            sid,
            SubSessionEntry::new(link.writer.clone(), link.reader.clone(), target.clone()),
        );

        let sessions_c = Arc::clone(&self.sessions);
        let trunk_tx = self.trunk_tx.clone();
        let sub_rx = link.reader;
        tokio::spawn(async move {
            relay_subsession_to_mux(sid, Some(target), is_udp, sub_rx, trunk_tx).await;
            finish_side_and_maybe_remove(&sessions_c, sid, true);
        });
        true
    }

    async fn read_loop(&self, worker_side: Link) {
        let mut stream = LinkAsyncStream::new(worker_side);
        loop {
            let meta_res = tokio::select! {
                _ = self.cancel.cancelled() => break,
                res = FrameMetadata::read_from(&mut stream) => res,
            };
            let meta = match meta_res {
                Ok(Some(m)) => m,
                Ok(None) | Err(_) => break,
            };
            let payload = if (meta.option & OPTION_DATA) != 0 {
                match read_data_chunk(&mut stream).await {
                    Ok(p) => Some(p),
                    Err(_) => break,
                }
            } else {
                None
            };

            match meta.status {
                SESSION_STATUS_KEEP_ALIVE | SESSION_STATUS_NEW => {}
                SESSION_STATUS_KEEP => {
                    if let Some(p) = payload {
                        if let Some(entry) = self.sessions.get(&meta.session_id) {
                            if !p.is_empty() {
                                let mut b = IoBuffer::from_slice(&p);
                                if entry.target.network == Network::Udp {
                                    b.endpoint = Some(entry.target.clone());
                                }
                                let mut mb = MultiBuffer::new();
                                mb.push(b);
                                if entry.tx.write_multi_buffer(mb).await.is_err() {
                                    drop(entry);
                                    if let Some((_, removed)) =
                                        self.sessions.remove(&meta.session_id)
                                    {
                                        removed.rx_abort.interrupt();
                                    }
                                    let end = FrameMetadata {
                                        session_id: meta.session_id,
                                        status: SESSION_STATUS_END,
                                        option: 0,
                                        target: None,
                                    };
                                    let _ = write_mux_frame(&self.trunk_tx, &end, None).await;
                                }
                            }
                        } else {
                            let end = FrameMetadata {
                                session_id: meta.session_id,
                                status: SESSION_STATUS_END,
                                option: 0,
                                target: None,
                            };
                            let _ = write_mux_frame(&self.trunk_tx, &end, None).await;
                        }
                    }
                }
                SESSION_STATUS_END => {
                    if (meta.option & OPTION_ERROR) != 0 {
                        if let Some((_, entry)) = self.sessions.remove(&meta.session_id) {
                            entry.tx.interrupt();
                            entry.rx_abort.interrupt();
                        }
                    } else {
                        if let Some(entry) = self.sessions.get(&meta.session_id) {
                            entry.tx.close();
                        }
                        finish_side_and_maybe_remove(&self.sessions, meta.session_id, false);
                    }
                }
                _ => break,
            }
        }
    }

    fn close(&self) {
        if !self.closed.swap(true, Ordering::AcqRel) {
            self.cancel.cancel();
            self.trunk_tx.close();
            for item in self.sessions.iter() {
                item.value().tx.close();
            }
            self.sessions.clear();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use v2ray_common::multi_buffer_to_vec;
    use v2ray_core::{ComponentRegistry, Instance, TransportStream};
    use v2ray_proto::v2ray::core::Config as MasterConfig;

    struct LoopbackTrunkProxy {
        mux_server: Arc<MuxServer>,
    }

    #[async_trait]
    impl OutboundProxy for LoopbackTrunkProxy {
        async fn process(
            &self,
            ctx: &mut SessionContext,
            client_trunk_link: Link,
            _dialer: &dyn Dialer,
        ) -> V2Result<()> {
            let dest = ctx.outbound.as_ref().unwrap().target.clone();
            let server_link = self.mux_server.dispatch(ctx.clone(), dest).await?;

            // Bridge client trunk <-> MuxServer trunk bidirectionally.
            let c2s = tokio::spawn(async move {
                while let Ok(Some(mb)) = client_trunk_link.reader.read_multi_buffer().await {
                    if server_link.writer.write_multi_buffer(mb).await.is_err() {
                        break;
                    }
                }
                server_link.writer.close();
            });
            let s2c = tokio::spawn(async move {
                while let Ok(Some(mb)) = server_link.reader.read_multi_buffer().await {
                    if client_trunk_link.writer.write_multi_buffer(mb).await.is_err() {
                        break;
                    }
                }
                client_trunk_link.writer.close();
            });
            let _ = tokio::join!(c2s, s2c);
            Ok(())
        }
    }

    struct EchoRealDispatcher;

    impl Feature for EchoRealDispatcher {
        fn name(&self) -> &'static str {
            "echo-real-disp"
        }
    }

    #[async_trait]
    impl Dispatcher for EchoRealDispatcher {
        async fn dispatch(&self, _ctx: SessionContext, dest: Destination) -> V2Result<Link> {
            let (caller_side, backend_side) = link_pair(PipeOptions::default());
            tokio::spawn(async move {
                let prefix = format!("{}:{}=", dest.address, dest.port);
                while let Ok(Some(mb)) = backend_side.reader.read_multi_buffer().await {
                    let mut out = prefix.as_bytes().to_vec();
                    out.extend_from_slice(&multi_buffer_to_vec(&mb));
                    let _ = backend_side
                        .writer
                        .write_multi_buffer(multi_buffer_from_slice(&out))
                        .await;
                }
                backend_side.writer.close();
            });
            Ok(caller_side)
        }
    }

    struct NoopDialer;

    #[async_trait]
    impl Dialer for NoopDialer {
        async fn dial(
            &self,
            _ctx: &SessionContext,
            _dest: Destination,
        ) -> V2Result<(Box<dyn TransportStream>, v2ray_common::ConnectionMeta)> {
            Err(V2Error::Unsupported("not used".into()))
        }
    }

    #[tokio::test]
    async fn mux_frame_metadata_and_end_to_end_client_server_multiplexing() {
        // 1. FrameMetadata Port-before-Address wire layout check
        let target = Destination::tcp(Address::Domain(Arc::from("mux.v2ray.test")), 8443);
        let meta = FrameMetadata {
            session_id: 0x0102,
            status: SESSION_STATUS_NEW,
            option: OPTION_DATA,
            target: Some(target.clone()),
        };

        let mut raw = Vec::new();
        meta.encode(&mut raw).unwrap();
        assert_eq!(&raw[7..9], &8443u16.to_be_bytes());
        assert_eq!(raw[9], ADDR_TYPE_DOMAIN);

        let mut slice = raw.as_slice();
        let decoded = FrameMetadata::read_from(&mut slice).await.unwrap().unwrap();
        assert_eq!(decoded, meta);

        // 2. End-to-end concurrent sub-sessions over a single `v1.mux.cool:9527` trunk!
        let inst = Instance::new(MasterConfig::default(), Arc::new(ComponentRegistry::new()))
            .await
            .unwrap();
        let handle = inst.handle();
        let echo_disp = Arc::new(EchoRealDispatcher);
        handle
            .add_feature::<dyn Dispatcher>(Arc::clone(&echo_disp) as _, echo_disp)
            .unwrap();

        let mux_srv = Arc::new(MuxServer::new(handle, CancellationToken::new()));
        let mux_cli = Arc::new(MuxClientManager::new(
            true,
            8,
            Arc::new(LoopbackTrunkProxy {
                mux_server: Arc::clone(&mux_srv),
            }),
            Arc::new(NoopDialer),
        ));

        let mut tasks = Vec::new();
        for idx in 0..4u16 {
            let cli = Arc::clone(&mux_cli);
            tasks.push(tokio::spawn(async move {
                let dst = Destination::tcp(
                    Address::Domain(Arc::from(format!("s{idx}.example.org"))),
                    8000 + idx,
                );
                let mut ctx = SessionContext::new();
                ctx.outbound = Some(OutboundSessionInfo::new(dst));
                let (app_side, mux_side) = link_pair(PipeOptions::default());
                cli.dispatch(ctx, mux_side).await.unwrap();

                let msg = format!("hello-{idx}");
                app_side
                    .writer
                    .write_multi_buffer(multi_buffer_from_slice(msg.as_bytes()))
                    .await
                    .unwrap();
                app_side.writer.close();

                let mut got = Vec::new();
                while let Ok(Some(mb)) = app_side.reader.read_multi_buffer().await {
                    got.extend_from_slice(&multi_buffer_to_vec(&mb));
                }
                assert_eq!(
                    String::from_utf8(got).unwrap(),
                    format!("s{idx}.example.org:{}=hello-{idx}", 8000 + idx)
                );
            }));
        }

        for t in tasks {
            t.await.unwrap();
        }
        mux_cli.close();
        mux_srv.close();
    }
}
