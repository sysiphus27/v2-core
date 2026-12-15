use async_trait::async_trait;
use bytes::{BufMut, BytesMut};
use dashmap::DashMap;
use parking_lot::Mutex;
use prost::Message;
use prost_types::Any;
use rand::Rng;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::AsyncReadExt;
use tokio_util::sync::CancellationToken;
use v2ray_common::{
    multi_buffer_from_slice, pipe, Address, Destination, InboundSessionInfo, Link, LinkAsyncStream,
    Network, OutboundSessionInfo, PipeOptions, PipeWriter, SessionContext, V2Error, V2Result,
};
use v2ray_core::{
    AppEnv, ComponentRegistry, Dispatcher, Feature, FeatureSlotTag, InstanceHandle,
    OutboundHandler, OutboundManager,
};
use v2ray_proto::unpack_any;
use v2ray_proto::v2ray::core::app::reverse::{
    control::State as ControlState, BridgeConfig, Config as ReverseProtoConfig, Control,
    PortalConfig,
};

/// Internal reverse control-channel domain (`udp:reverse.internal.v2fly.org:0`).
pub const REVERSE_INTERNAL_DOMAIN: &str = "reverse.internal.v2fly.org";
/// Maximum total connections served per `PortalWorker` before emitting `Control { state: Drain }`.
pub const REVERSE_DRAIN_THRESHOLD: u32 = 256;
/// Heartbeat & Bridge worker monitor period (`2s`).
pub const REVERSE_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(2);
/// Idle worker expiration timeout matching Go `common/mux/client.go` (`16s`).
pub const REVERSE_IDLE_TIMEOUT: Duration = Duration::from_secs(16);

pub trait ReverseServiceSlot: Feature {}

impl FeatureSlotTag for dyn ReverseServiceSlot {
    const SLOT_NAME: &'static str = "v2ray.core.app.reverse.Service";
}

#[inline]
pub fn reverse_control_destination() -> Destination {
    Destination::new(
        Network::Udp,
        Address::Domain(Arc::from(REVERSE_INTERNAL_DOMAIN)),
        0,
    )
}

#[inline]
pub fn is_reverse_control_destination(dest: &Destination) -> bool {
    dest.address
        .as_domain()
        .is_some_and(|d| d.eq_ignore_ascii_case(REVERSE_INTERNAL_DOMAIN))
}

/// Build a `reverse.Control` heartbeat message with `0..=63` random padding bytes
/// (`app/reverse/config.go:FillInRandom` + `portal.go:243-255`).
/// Switches state to `ControlState::Drain` when `total_connections > 256`.
pub fn build_heartbeat_control(total_connections: u32) -> (Control, bool) {
    let mut rng = rand::thread_rng();
    let pad_len: usize = rng.gen_range(0..64);
    let mut random = vec![0u8; pad_len];
    rng.fill(&mut random[..]);

    let should_drain = total_connections > REVERSE_DRAIN_THRESHOLD;
    let state = if should_drain {
        ControlState::Drain as i32
    } else {
        ControlState::Active as i32
    };
    (Control { state, random }, should_drain)
}

// ============================================================================
// Wire-Exact Mux.Cool Framing (`[2B MetaLen][2B ID][1B Status][1B Opt]`, Port BEFORE Address)
// ============================================================================

const MUX_STATUS_NEW: u8 = 0x01;
const MUX_STATUS_KEEP: u8 = 0x02;
const MUX_STATUS_END: u8 = 0x03;
const MUX_STATUS_PING: u8 = 0x04;

const MUX_OPT_DATA: u8 = 0x01;
const MUX_OPT_ERROR: u8 = 0x02;
const MUX_MAX_TCP_CHUNK: usize = 8192;
const MUX_MAX_UDP_CHUNK: usize = 65535;

#[derive(Debug, Clone)]
struct MuxFrame {
    session_id: u16,
    status: u8,
    option: u8,
    target: Option<Destination>,
    payload: Vec<u8>,
}

fn encode_mux_frame(frame: &MuxFrame, out: &mut BytesMut) -> V2Result<()> {
    let mut meta = BytesMut::with_capacity(64);
    meta.put_u16(frame.session_id);
    meta.put_u8(frame.status);
    meta.put_u8(frame.option);

    if frame.status == MUX_STATUS_NEW {
        let dest = frame
            .target
            .as_ref()
            .ok_or_else(|| V2Error::protocol("Mux SessionStatusNew missing target"))?;
        let net_byte = match dest.network {
            Network::Tcp | Network::Unix => 0x01u8,
            Network::Udp => 0x02u8,
        };
        meta.put_u8(net_byte);
        // CRITICAL Mux.Cool wire order: Port (2B BE) BEFORE Address!
        meta.put_u16(dest.port);
        match &dest.address {
            Address::Ip(IpAddr::V4(v4)) => {
                meta.put_u8(0x01);
                meta.put_slice(&v4.octets());
            }
            Address::Domain(d) => {
                let b = d.as_bytes();
                if b.len() > 255 {
                    return Err(V2Error::protocol("Mux target domain exceeds 255 bytes"));
                }
                meta.put_u8(0x02);
                meta.put_u8(b.len() as u8);
                meta.put_slice(b);
            }
            Address::Ip(IpAddr::V6(v6)) => {
                meta.put_u8(0x03);
                meta.put_slice(&v6.octets());
            }
        }
    }

    out.put_u16(meta.len() as u16);
    out.extend_from_slice(&meta);
    if (frame.option & MUX_OPT_DATA) != 0 {
        out.put_u16(frame.payload.len() as u16);
        out.extend_from_slice(&frame.payload);
    }
    Ok(())
}

async fn read_mux_frame<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut R,
) -> V2Result<Option<MuxFrame>> {
    let mut len_buf = [0u8; 2];
    match reader.read(&mut len_buf[..1]).await? {
        0 => return Ok(None),
        _ => {
            reader.read_exact(&mut len_buf[1..2]).await?;
        }
    }
    let meta_len = u16::from_be_bytes(len_buf) as usize;
    if !(4..=512).contains(&meta_len) {
        return Err(V2Error::protocol(format!(
            "invalid Mux metadata length {meta_len}"
        )));
    }
    let mut meta = vec![0u8; meta_len];
    reader.read_exact(&mut meta).await?;

    let session_id = u16::from_be_bytes([meta[0], meta[1]]);
    let status = meta[2];
    let option = meta[3];
    let mut target = None;

    if status == MUX_STATUS_NEW && meta_len > 4 {
        if meta_len < 8 {
            return Err(V2Error::protocol("truncated Mux New target metadata"));
        }
        let network = if meta[4] == 0x02 {
            Network::Udp
        } else {
            Network::Tcp
        };
        let port = u16::from_be_bytes([meta[5], meta[6]]);
        let addr_type = meta[7];
        let address = match addr_type {
            0x01 => {
                if meta_len < 12 {
                    return Err(V2Error::protocol("truncated Mux IPv4 address"));
                }
                let octets: [u8; 4] = meta[8..12].try_into().unwrap();
                Address::Ip(IpAddr::V4(Ipv4Addr::from(octets)))
            }
            0x02 => {
                if meta_len < 9 {
                    return Err(V2Error::protocol("truncated Mux domain length"));
                }
                let dlen = meta[8] as usize;
                if meta_len < 9 + dlen {
                    return Err(V2Error::protocol("truncated Mux domain bytes"));
                }
                let s = std::str::from_utf8(&meta[9..9 + dlen])
                    .map_err(|_| V2Error::protocol("invalid UTF-8 in Mux domain"))?;
                Address::Domain(Arc::from(s))
            }
            0x03 => {
                if meta_len < 24 {
                    return Err(V2Error::protocol("truncated Mux IPv6 address"));
                }
                let octets: [u8; 16] = meta[8..24].try_into().unwrap();
                Address::Ip(IpAddr::V6(Ipv6Addr::from(octets)))
            }
            other => {
                return Err(V2Error::protocol(format!(
                    "unknown Mux address type {other:#x}"
                )))
            }
        };
        target = Some(Destination::new(network, address, port));
    }

    let payload = if (option & MUX_OPT_DATA) != 0 {
        let mut dlen_buf = [0u8; 2];
        reader.read_exact(&mut dlen_buf).await?;
        let dlen = u16::from_be_bytes(dlen_buf) as usize;
        let mut data = vec![0u8; dlen];
        reader.read_exact(&mut data).await?;
        data
    } else {
        Vec::new()
    };

    Ok(Some(MuxFrame {
        session_id,
        status,
        option,
        target,
        payload,
    }))
}

/// Client-side Mux multiplexer mounted by `Portal` onto an incoming `Bridge` tunnel `Link`.
pub struct ReverseMuxClient {
    tx: tokio::sync::mpsc::Sender<BytesMut>,
    sessions: Arc<DashMap<u16, PipeWriter>>,
    next_id: AtomicU64,
    total_conns: AtomicU32,
    closed: Arc<AtomicBool>,
    cancel: CancellationToken,
    last_activity: Arc<Mutex<Instant>>,
}

impl ReverseMuxClient {
    pub fn spawn(tunnel_link: Link) -> Arc<Self> {
        Self::spawn_with_idle_timeout(tunnel_link, REVERSE_IDLE_TIMEOUT)
    }

    pub fn spawn_with_idle_timeout(tunnel_link: Link, idle_timeout: Duration) -> Arc<Self> {
        let (tx, mut rx) = tokio::sync::mpsc::channel::<BytesMut>(256);
        let sessions: Arc<DashMap<u16, PipeWriter>> = Arc::new(DashMap::new());
        let closed = Arc::new(AtomicBool::new(false));
        let cancel = CancellationToken::new();
        let last_activity = Arc::new(Mutex::new(Instant::now()));

        let Link {
            reader: tunnel_r,
            writer: tunnel_w,
        } = tunnel_link;
        let (_, dummy_w) = pipe(PipeOptions::with_size_limit(1));
        let mut rd = LinkAsyncStream::new(Link {
            reader: tunnel_r,
            writer: dummy_w,
        });

        let closed_w = Arc::clone(&closed);
        let cancel_w = cancel.clone();
        let act_w = Arc::clone(&last_activity);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = cancel_w.cancelled() => break,
                    maybe_buf = rx.recv() => {
                        let Some(buf) = maybe_buf else { break };
                        *act_w.lock() = Instant::now();
                        if tunnel_w
                            .write_multi_buffer(multi_buffer_from_slice(&buf))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                }
            }
            closed_w.store(true, Ordering::Release);
            cancel_w.cancel();
            tunnel_w.close();
        });

        let sessions_r = Arc::clone(&sessions);
        let tx_rst = tx.clone();
        let closed_r = Arc::clone(&closed);
        let cancel_r = cancel.clone();
        let act_r = Arc::clone(&last_activity);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = cancel_r.cancelled() => break,
                    res = read_mux_frame(&mut rd) => {
                        let Ok(Some(frame)) = res else { break };
                        *act_r.lock() = Instant::now();
                        match frame.status {
                            MUX_STATUS_KEEP => {
                                if let Some(writer) = sessions_r.get(&frame.session_id).map(|w| w.clone()) {
                                    if !frame.payload.is_empty() {
                                        let _ = writer
                                            .write_multi_buffer(multi_buffer_from_slice(&frame.payload))
                                            .await;
                                    }
                                } else {
                                    let mut rst = BytesMut::new();
                                    let _ = encode_mux_frame(
                                        &MuxFrame {
                                            session_id: frame.session_id,
                                            status: MUX_STATUS_END,
                                            option: MUX_OPT_ERROR,
                                            target: None,
                                            payload: Vec::new(),
                                        },
                                        &mut rst,
                                    );
                                    let _ = tx_rst.try_send(rst);
                                }
                            }
                            MUX_STATUS_END => {
                                if let Some((_, writer)) = sessions_r.remove(&frame.session_id) {
                                    if !frame.payload.is_empty() {
                                        let _ = writer
                                            .write_multi_buffer(multi_buffer_from_slice(&frame.payload))
                                            .await;
                                    }
                                    if (frame.option & MUX_OPT_ERROR) != 0 {
                                        writer.interrupt();
                                    } else {
                                        writer.close();
                                    }
                                }
                            }
                            MUX_STATUS_PING => {}
                            _ => {}
                        }
                    }
                }
            }
            closed_r.store(true, Ordering::Release);
            cancel_r.cancel();
            for entry in sessions_r.iter() {
                entry.value().close();
            }
            sessions_r.clear();
        });

        // 16s idle reaper closing unused reverse mux workers (`REV-P1-11`).
        let sessions_idle = Arc::clone(&sessions);
        let closed_idle = Arc::clone(&closed);
        let cancel_idle = cancel.clone();
        let act_idle = Arc::clone(&last_activity);
        tokio::spawn(async move {
            let check_every = (idle_timeout / 4).clamp(Duration::from_millis(20), Duration::from_secs(2));
            let mut ticker = tokio::time::interval(check_every);
            loop {
                tokio::select! {
                    _ = cancel_idle.cancelled() => break,
                    _ = ticker.tick() => {
                        if sessions_idle.is_empty() && act_idle.lock().elapsed() >= idle_timeout {
                            closed_idle.store(true, Ordering::Release);
                            cancel_idle.cancel();
                            break;
                        }
                    }
                }
            }
        });

        Arc::new(Self {
            tx,
            sessions,
            next_id: AtomicU64::new(0),
            total_conns: AtomicU32::new(0),
            closed,
            cancel,
            last_activity,
        })
    }

    #[inline]
    pub fn active_connections(&self) -> u32 {
        self.sessions.len() as u32
    }

    #[inline]
    pub fn total_connections(&self) -> u32 {
        self.total_conns.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    pub fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.cancel.cancel();
        for entry in self.sessions.iter() {
            entry.value().interrupt();
        }
        self.sessions.clear();
    }

    /// Collision-free `u16` session ID allocator reserving `id = 1` for the reverse control channel
    /// and allocating data sessions across `2..=65535` without ever colliding with an active session.
    fn allocate_and_insert_session(&self, is_control: bool, writer: PipeWriter) -> V2Result<u16> {
        if is_control {
            if let dashmap::mapref::entry::Entry::Vacant(v) = self.sessions.entry(1) {
                v.insert(writer);
                return Ok(1);
            }
        }
        for _ in 0..65534 {
            let seq = self.next_id.fetch_add(1, Ordering::Relaxed);
            let candidate = ((seq % 65534) + 2) as u16;
            if let dashmap::mapref::entry::Entry::Vacant(v) = self.sessions.entry(candidate) {
                v.insert(writer);
                return Ok(candidate);
            }
        }
        Err(V2Error::other("reverse mux session ID space exhausted"))
    }

    pub async fn open_subsession(&self, target: Destination, visitor_link: Link) -> V2Result<()> {
        if self.is_closed() {
            return Err(V2Error::PipeClosed);
        }
        let is_control = is_reverse_control_destination(&target);
        let id = self.allocate_and_insert_session(is_control, visitor_link.writer)?;
        self.total_conns.fetch_add(1, Ordering::Relaxed);
        *self.last_activity.lock() = Instant::now();

        let mut open_buf = BytesMut::new();
        encode_mux_frame(
            &MuxFrame {
                session_id: id,
                status: MUX_STATUS_NEW,
                option: 0,
                target: Some(target.clone()),
                payload: Vec::new(),
            },
            &mut open_buf,
        )?;
        if self.tx.send(open_buf).await.is_err() {
            self.sessions.remove(&id);
            return Err(V2Error::PipeClosed);
        }

        let tx_up = self.tx.clone();
        let sessions_ref = Arc::clone(&self.sessions);
        let cancel_up = self.cancel.clone();
        let act_up = Arc::clone(&self.last_activity);
        let reader = visitor_link.reader;
        let is_udp = target.network == Network::Udp;

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = cancel_up.cancelled() => {
                        sessions_ref.remove(&id);
                        return;
                    }
                    read_res = reader.read_multi_buffer() => {
                        let Ok(Some(mb)) = read_res else { break };
                        *act_up.lock() = Instant::now();
                        for chunk in mb {
                            let data = chunk.as_slice();
                            let max_step = if is_udp { MUX_MAX_UDP_CHUNK } else { MUX_MAX_TCP_CHUNK };
                            for slice in data.chunks(max_step) {
                                let mut fbuf = BytesMut::new();
                                if encode_mux_frame(
                                    &MuxFrame {
                                        session_id: id,
                                        status: MUX_STATUS_KEEP,
                                        option: MUX_OPT_DATA,
                                        target: None,
                                        payload: slice.to_vec(),
                                    },
                                    &mut fbuf,
                                )
                                .is_err()
                                {
                                    break;
                                }
                                if tx_up.send(fbuf).await.is_err() {
                                    sessions_ref.remove(&id);
                                    return;
                                }
                            }
                        }
                    }
                }
            }
            let mut end_buf = BytesMut::new();
            let _ = encode_mux_frame(
                &MuxFrame {
                    session_id: id,
                    status: MUX_STATUS_END,
                    option: 0,
                    target: None,
                    payload: Vec::new(),
                },
                &mut end_buf,
            );
            if tx_up.send(end_buf).await.is_err() {
                if let Some((_, w)) = sessions_ref.remove(&id) {
                    w.close();
                }
            }
        });

        Ok(())
    }
}

/// Server-side Mux demultiplexer mounted by `BridgeWorker` onto an outbound tunnel `Link`.
struct BridgeWorker {
    state: Arc<AtomicI32>,
    active_conns: Arc<AtomicU32>,
    closed: Arc<AtomicBool>,
    cancel: CancellationToken,
    sessions: Arc<DashMap<u16, PipeWriter>>,
}

impl BridgeWorker {
    fn spawn(tag: Arc<str>, tunnel_link: Link, dispatcher: Arc<dyn Dispatcher>) -> Arc<Self> {
        let state = Arc::new(AtomicI32::new(ControlState::Active as i32));
        let active_conns = Arc::new(AtomicU32::new(0));
        let closed = Arc::new(AtomicBool::new(false));
        let cancel = CancellationToken::new();
        let last_activity = Arc::new(Mutex::new(Instant::now()));

        let Link {
            reader: tunnel_r,
            writer: tunnel_w,
        } = tunnel_link;
        let (_, dummy_w) = pipe(PipeOptions::with_size_limit(1));
        let mut rd = LinkAsyncStream::new(Link {
            reader: tunnel_r,
            writer: dummy_w,
        });
        let (tx, mut rx) = tokio::sync::mpsc::channel::<BytesMut>(256);

        let closed_w = Arc::clone(&closed);
        let cancel_w = cancel.clone();
        let act_w = Arc::clone(&last_activity);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = cancel_w.cancelled() => break,
                    maybe_buf = rx.recv() => {
                        let Some(buf) = maybe_buf else { break };
                        *act_w.lock() = Instant::now();
                        if tunnel_w
                            .write_multi_buffer(multi_buffer_from_slice(&buf))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                }
            }
            closed_w.store(true, Ordering::Release);
            cancel_w.cancel();
            tunnel_w.close();
        });

        let sessions: Arc<DashMap<u16, PipeWriter>> = Arc::new(DashMap::new());
        let sessions_main = Arc::clone(&sessions);
        let state_r = Arc::clone(&state);
        let active_r = Arc::clone(&active_conns);
        let closed_r = Arc::clone(&closed);
        let cancel_r = cancel.clone();
        let act_r = Arc::clone(&last_activity);

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = cancel_r.cancelled() => break,
                    res = read_mux_frame(&mut rd) => {
                        let Ok(Some(frame)) = res else { break };
                        *act_r.lock() = Instant::now();
                        match frame.status {
                            MUX_STATUS_NEW => {
                                let Some(dest) = frame.target else {
                                    continue;
                                };
                                let id = frame.session_id;
                                if is_reverse_control_destination(&dest) {
                                    let (ctrl_r, ctrl_w) = pipe(PipeOptions::with_size_limit(16 * 1024));
                                    sessions_main.insert(id, ctrl_w);
                                    if !frame.payload.is_empty() {
                                        if let Ok(ctl) = Control::decode(frame.payload.as_slice()) {
                                            state_r.store(ctl.state, Ordering::Release);
                                        }
                                    }
                                    let st_clone = Arc::clone(&state_r);
                                    let cancel_ctrl = cancel_r.clone();
                                    tokio::spawn(async move {
                                        loop {
                                            tokio::select! {
                                                _ = cancel_ctrl.cancelled() => break,
                                                read_res = ctrl_r.read_multi_buffer() => {
                                                    let Ok(Some(mb)) = read_res else { break };
                                                    for b in mb {
                                                        if let Ok(ctl) = Control::decode(b.as_slice()) {
                                                            st_clone.store(ctl.state, Ordering::Release);
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    });
                                    continue;
                                }

                                let is_udp = dest.network == Network::Udp;
                                let (sub_r, sub_w) = pipe(PipeOptions::default());
                                sessions_main.insert(id, sub_w.clone());
                                if !frame.payload.is_empty() {
                                    let _ = sub_w
                                        .write_multi_buffer(multi_buffer_from_slice(&frame.payload))
                                        .await;
                                }

                                let mut sess_ctx = SessionContext::new();
                                sess_ctx.inbound = Some(InboundSessionInfo::new(Arc::clone(&tag)));
                                sess_ctx.outbound = Some(OutboundSessionInfo::new(dest.clone()));

                                let disp = Arc::clone(&dispatcher);
                                let tx_down = tx.clone();
                                let sessions_map = Arc::clone(&sessions_main);
                                let active_ctr = Arc::clone(&active_r);
                                let cancel_sub = cancel_r.clone();

                                active_ctr.fetch_add(1, Ordering::Relaxed);
                                tokio::spawn(async move {
                                    match disp.dispatch(sess_ctx, dest).await {
                                        Ok(target_link) => {
                                            let target_w = target_link.writer;
                                            let c_up = cancel_sub.clone();
                                            let uplink_pump = async move {
                                                loop {
                                                    tokio::select! {
                                                        _ = c_up.cancelled() => break,
                                                        r = sub_r.read_multi_buffer() => {
                                                            let Ok(Some(mb)) = r else { break };
                                                            if target_w.write_multi_buffer(mb).await.is_err() {
                                                                break;
                                                            }
                                                        }
                                                    }
                                                }
                                                target_w.close();
                                            };

                                            let reader = target_link.reader;
                                            let c_dn = cancel_sub.clone();
                                            let max_step = if is_udp { MUX_MAX_UDP_CHUNK } else { MUX_MAX_TCP_CHUNK };
                                            let downlink_pump = async move {
                                                loop {
                                                    tokio::select! {
                                                        _ = c_dn.cancelled() => break,
                                                        r = reader.read_multi_buffer() => {
                                                            let Ok(Some(mb)) = r else { break };
                                                            for chunk in mb {
                                                                for slice in chunk.as_slice().chunks(max_step) {
                                                                    let mut fbuf = BytesMut::new();
                                                                    if encode_mux_frame(
                                                                        &MuxFrame {
                                                                            session_id: id,
                                                                            status: MUX_STATUS_KEEP,
                                                                            option: MUX_OPT_DATA,
                                                                            target: None,
                                                                            payload: slice.to_vec(),
                                                                        },
                                                                        &mut fbuf,
                                                                    )
                                                                    .is_ok()
                                                                        && tx_down.send(fbuf).await.is_err()
                                                                    {
                                                                        break;
                                                                    }
                                                                }
                                                            }
                                                        }
                                                    }
                                                }
                                                sessions_map.remove(&id);
                                                let mut end_buf = BytesMut::new();
                                                let _ = encode_mux_frame(
                                                    &MuxFrame {
                                                        session_id: id,
                                                        status: MUX_STATUS_END,
                                                        option: 0,
                                                        target: None,
                                                        payload: Vec::new(),
                                                    },
                                                    &mut end_buf,
                                                );
                                                let _ = tx_down.send(end_buf).await;
                                            };

                                            tokio::join!(uplink_pump, downlink_pump);
                                        }
                                        Err(_) => {
                                            sessions_map.remove(&id);
                                            sub_r.interrupt();
                                            let mut err_buf = BytesMut::new();
                                            let _ = encode_mux_frame(
                                                &MuxFrame {
                                                    session_id: id,
                                                    status: MUX_STATUS_END,
                                                    option: MUX_OPT_ERROR,
                                                    target: None,
                                                    payload: Vec::new(),
                                                },
                                                &mut err_buf,
                                            );
                                            let _ = tx_down.send(err_buf).await;
                                        }
                                    }
                                    active_ctr.fetch_sub(1, Ordering::Relaxed);
                                });
                            }
                            MUX_STATUS_KEEP => {
                                if let Some(writer) = sessions_main.get(&frame.session_id).map(|w| w.clone()) {
                                    if !frame.payload.is_empty() {
                                        let _ = writer
                                            .write_multi_buffer(multi_buffer_from_slice(&frame.payload))
                                            .await;
                                    }
                                } else {
                                    let mut rst = BytesMut::new();
                                    let _ = encode_mux_frame(
                                        &MuxFrame {
                                            session_id: frame.session_id,
                                            status: MUX_STATUS_END,
                                            option: MUX_OPT_ERROR,
                                            target: None,
                                            payload: Vec::new(),
                                        },
                                        &mut rst,
                                    );
                                    let _ = tx.try_send(rst);
                                }
                            }
                            MUX_STATUS_END => {
                                if let Some((_, writer)) = sessions_main.remove(&frame.session_id) {
                                    if !frame.payload.is_empty() {
                                        let _ = writer
                                            .write_multi_buffer(multi_buffer_from_slice(&frame.payload))
                                            .await;
                                    }
                                    if (frame.option & MUX_OPT_ERROR) != 0 {
                                        writer.interrupt();
                                    } else {
                                        writer.close();
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
            closed_r.store(true, Ordering::Release);
            cancel_r.cancel();
            for entry in sessions_main.iter() {
                entry.value().close();
            }
            sessions_main.clear();
        });

        // 16s idle reaper closing unused bridge workers (`REV-P1-11`).
        let sessions_idle = Arc::clone(&sessions);
        let closed_idle = Arc::clone(&closed);
        let cancel_idle = cancel.clone();
        let act_idle = Arc::clone(&last_activity);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(2));
            loop {
                tokio::select! {
                    _ = cancel_idle.cancelled() => break,
                    _ = ticker.tick() => {
                        if sessions_idle.is_empty() && act_idle.lock().elapsed() >= REVERSE_IDLE_TIMEOUT {
                            closed_idle.store(true, Ordering::Release);
                            cancel_idle.cancel();
                            break;
                        }
                    }
                }
            }
        });

        Arc::new(Self {
            state,
            active_conns,
            closed,
            cancel,
            sessions,
        })
    }

    fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.cancel.cancel();
        for entry in self.sessions.iter() {
            entry.value().interrupt();
        }
        self.sessions.clear();
    }

    #[inline]
    fn is_active(&self) -> bool {
        !self.closed.load(Ordering::Acquire)
            && self.state.load(Ordering::Acquire) == (ControlState::Active as i32)
    }

    #[inline]
    fn connections(&self) -> u32 {
        self.active_conns.load(Ordering::Relaxed)
    }
}

/// Bridge side of Reverse Proxy (`app/reverse/bridge.go`).
pub struct Bridge {
    tag: Arc<str>,
    domain: Arc<str>,
    dispatcher: Arc<dyn Dispatcher>,
    workers: Mutex<Vec<Arc<BridgeWorker>>>,
    cancel: CancellationToken,
}

impl Bridge {
    pub fn new(cfg: &BridgeConfig, dispatcher: Arc<dyn Dispatcher>) -> V2Result<Arc<Self>> {
        if cfg.tag.is_empty() {
            return Err(V2Error::config("reverse bridge tag is empty"));
        }
        if cfg.domain.is_empty() {
            return Err(V2Error::config("reverse bridge domain is empty"));
        }
        Ok(Arc::new(Self {
            tag: Arc::from(cfg.tag.as_str()),
            domain: Arc::from(cfg.domain.as_str()),
            dispatcher,
            workers: Mutex::new(Vec::new()),
            cancel: CancellationToken::new(),
        }))
    }

    pub async fn monitor_once(&self) {
        let need_new = {
            let mut g = self.workers.lock();
            g.retain(|w| !w.closed.load(Ordering::Acquire));
            let mut active_workers = 0u32;
            let mut total_conns = 0u32;
            for w in g.iter() {
                if w.is_active() {
                    active_workers += 1;
                    total_conns += w.connections();
                }
            }
            active_workers == 0 || (total_conns / active_workers) > 16
        };

        if need_new {
            let mut ctx = SessionContext::with_inbound_tag(Arc::clone(&self.tag));
            let dest = Destination::tcp(Address::Domain(Arc::clone(&self.domain)), 0);
            ctx.outbound = Some(OutboundSessionInfo::new(dest.clone()));
            if let Ok(link) = self.dispatcher.dispatch(ctx, dest).await {
                let worker = BridgeWorker::spawn(
                    Arc::clone(&self.tag),
                    link,
                    Arc::clone(&self.dispatcher),
                );
                self.workers.lock().push(worker);
            }
        }
    }

    pub fn start(self: &Arc<Self>) {
        let bg = Arc::clone(self);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(REVERSE_HEARTBEAT_INTERVAL);
            loop {
                tokio::select! {
                    _ = bg.cancel.cancelled() => break,
                    _ = ticker.tick() => {
                        bg.monitor_once().await;
                    }
                }
            }
        });
    }

    pub fn close(&self) {
        self.cancel.cancel();
        let workers: Vec<Arc<BridgeWorker>> = self.workers.lock().drain(..).collect();
        for w in workers {
            w.close();
        }
    }
}

struct PortalWorker {
    client: Arc<ReverseMuxClient>,
    draining: Arc<AtomicBool>,
    cancel: CancellationToken,
}

impl PortalWorker {
    async fn start(client: Arc<ReverseMuxClient>) -> V2Result<Arc<Self>> {
        let (up_r, up_w) = pipe(PipeOptions::with_size_limit(16 * 1024));
        let (down_r, down_w) = pipe(PipeOptions::with_size_limit(16 * 1024));
        client
            .open_subsession(
                reverse_control_destination(),
                Link {
                    reader: up_r,
                    writer: down_w,
                },
            )
            .await?;

        let draining = Arc::new(AtomicBool::new(false));
        let cancel = CancellationToken::new();

        let client_hb = Arc::clone(&client);
        let draining_hb = Arc::clone(&draining);
        let cancel_hb = cancel.clone();

        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(REVERSE_HEARTBEAT_INTERVAL);
            loop {
                tokio::select! {
                    _ = cancel_hb.cancelled() => break,
                    _ = ticker.tick() => {
                        if client_hb.is_closed() || draining_hb.load(Ordering::Acquire) {
                            break;
                        }
                        let (ctl, should_drain) = build_heartbeat_control(client_hb.total_connections());
                        if should_drain {
                            draining_hb.store(true, Ordering::Release);
                        }
                        let encoded = ctl.encode_to_vec();
                        let _ = up_w.write_multi_buffer(multi_buffer_from_slice(&encoded)).await;
                        if should_drain {
                            up_w.close();
                            down_r.interrupt();
                            break;
                        }
                    }
                }
            }
        });

        Ok(Arc::new(Self {
            client,
            draining,
            cancel,
        }))
    }
}

/// Portal side of Reverse Proxy (`app/reverse/portal.go`).
pub struct Portal {
    tag: String,
    domain: String,
    workers: Mutex<Vec<Arc<PortalWorker>>>,
}

impl Portal {
    pub fn new(cfg: &PortalConfig) -> V2Result<Arc<Self>> {
        if cfg.tag.is_empty() {
            return Err(V2Error::config("reverse portal tag is empty"));
        }
        if cfg.domain.is_empty() {
            return Err(V2Error::config("reverse portal domain is empty"));
        }
        Ok(Arc::new(Self {
            tag: cfg.tag.clone(),
            domain: cfg.domain.clone(),
            workers: Mutex::new(Vec::new()),
        }))
    }

    fn pick_worker(&self) -> V2Result<Arc<ReverseMuxClient>> {
        let mut g = self.workers.lock();
        g.retain(|w| !w.client.is_closed());
        if g.is_empty() {
            return Err(V2Error::NotFound(
                "no active reverse Bridge tunnel connected to Portal".into(),
            ));
        }

        let mut best: Option<&Arc<PortalWorker>> = None;
        for w in g.iter() {
            if w.draining.load(Ordering::Acquire) {
                continue;
            }
            match best {
                None => best = Some(w),
                Some(cur) if w.client.active_connections() < cur.client.active_connections() => {
                    best = Some(w);
                }
                _ => {}
            }
        }
        if best.is_none() {
            for w in g.iter() {
                match best {
                    None => best = Some(w),
                    Some(cur)
                        if w.client.active_connections() < cur.client.active_connections() =>
                    {
                        best = Some(w);
                    }
                    _ => {}
                }
            }
        }

        best.map(|w| Arc::clone(&w.client))
            .ok_or_else(|| V2Error::NotFound("no reverse mux worker available".into()))
    }

    pub async fn handle_connection(&self, ctx: SessionContext, link: Link) -> V2Result<()> {
        let target = ctx
            .outbound
            .as_ref()
            .map(|o| o.target.clone())
            .ok_or_else(|| V2Error::protocol("reverse portal missing outbound target metadata"))?;

        if target
            .address
            .as_domain()
            .is_some_and(|d| d.eq_ignore_ascii_case(&self.domain))
        {
            let client = ReverseMuxClient::spawn(link);
            let worker = PortalWorker::start(client).await?;
            self.workers.lock().push(worker);
            return Ok(());
        }

        let client = self.pick_worker()?;
        client.open_subsession(target, link).await
    }

    pub fn close_all(&self) {
        let mut g = self.workers.lock();
        for w in g.drain(..) {
            w.cancel.cancel();
            w.client.close();
        }
    }
}

struct PortalVirtualOutbound {
    portal: Arc<Portal>,
}

#[async_trait]
impl OutboundHandler for PortalVirtualOutbound {
    fn tag(&self) -> &str {
        &self.portal.tag
    }

    async fn start(&self) -> V2Result<()> {
        Ok(())
    }

    async fn close(&self) -> V2Result<()> {
        self.portal.close_all();
        Ok(())
    }

    async fn dispatch(&self, ctx: SessionContext, link: Link) -> V2Result<()> {
        if let Err(e) = self.portal.handle_connection(ctx, link.clone()).await {
            link.writer.interrupt();
            return Err(e);
        }
        Ok(())
    }
}

/// Combined Reverse Proxy service managing configured `Bridge`s and `Portal`s (`v2ray.core.app.reverse.Config`).
pub struct ReverseService {
    cfg: ReverseProtoConfig,
    handle: InstanceHandle,
    bridges: Mutex<Vec<Arc<Bridge>>>,
    portals: Mutex<Vec<Arc<Portal>>>,
}

impl ReverseService {
    pub fn new(cfg: ReverseProtoConfig, handle: InstanceHandle) -> Self {
        Self {
            cfg,
            handle,
            bridges: Mutex::new(Vec::new()),
            portals: Mutex::new(Vec::new()),
        }
    }
}

impl ReverseServiceSlot for ReverseService {}

#[async_trait]
impl Feature for ReverseService {
    fn name(&self) -> &'static str {
        "app-reverse"
    }

    async fn start(&self) -> V2Result<()> {
        if !self.cfg.portal_config.is_empty() {
            let om = self
                .handle
                .get_feature::<dyn OutboundManager>()
                .ok_or_else(|| V2Error::MissingFeature("OutboundManager".into()))?;
            for p_cfg in &self.cfg.portal_config {
                let portal = Portal::new(p_cfg)?;
                om.add_handler(Arc::new(PortalVirtualOutbound {
                    portal: Arc::clone(&portal),
                }))
                .await?;
                self.portals.lock().push(portal);
            }
        }

        if !self.cfg.bridge_config.is_empty() {
            let disp = self
                .handle
                .get_feature::<dyn Dispatcher>()
                .ok_or_else(|| V2Error::MissingFeature("Dispatcher".into()))?;
            for b_cfg in &self.cfg.bridge_config {
                let bridge = Bridge::new(b_cfg, Arc::clone(&disp))?;
                bridge.start();
                self.bridges.lock().push(bridge);
            }
        }

        Ok(())
    }

    async fn close(&self) -> V2Result<()> {
        let bridges: Vec<Arc<Bridge>> = self.bridges.lock().drain(..).collect();
        for b in bridges {
            b.close();
        }
        let portals: Vec<Arc<Portal>> = self.portals.lock().drain(..).collect();
        if let Some(om) = self.handle.get_feature::<dyn OutboundManager>() {
            for p in portals {
                p.close_all();
                let _ = om.remove_handler(&p.tag).await;
            }
        }
        Ok(())
    }
}

pub fn register(reg: &mut ComponentRegistry) {
    reg.register_app(
        "v2ray.core.app.reverse.Config",
        |any: &Any, _env: AppEnv, handle: InstanceHandle| -> V2Result<()> {
            let cfg: ReverseProtoConfig = unpack_any(any)?;
            let svc = Arc::new(ReverseService::new(cfg, handle.clone()));
            handle.add_feature::<dyn ReverseServiceSlot>(Arc::clone(&svc) as _, svc)
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use v2ray_common::link_pair;

    #[test]
    fn test_reverse_control_frame_padding_and_drain_threshold() {
        assert_eq!(
            reverse_control_destination().to_string(),
            "udp:reverse.internal.v2fly.org:0"
        );

        for _ in 0..32 {
            let (active_ctl, drain) = build_heartbeat_control(256);
            assert!(!drain);
            assert_eq!(active_ctl.state, ControlState::Active as i32);
            assert!(active_ctl.random.len() < 64);
        }

        let (drain_ctl, drain) = build_heartbeat_control(257);
        assert!(drain);
        assert_eq!(drain_ctl.state, ControlState::Drain as i32);
        assert!(drain_ctl.random.len() < 64);
    }

    struct EchoAndTunnelDispatcher {
        portal: Arc<Portal>,
    }

    #[async_trait]
    impl Feature for EchoAndTunnelDispatcher {
        fn name(&self) -> &'static str {
            "test-disp"
        }
    }

    #[async_trait]
    impl Dispatcher for EchoAndTunnelDispatcher {
        async fn dispatch(&self, ctx: SessionContext, dest: Destination) -> V2Result<Link> {
            let (caller_side, remote_side) = link_pair(PipeOptions::default());
            if dest.address.as_domain() == Some("private.reverse.test") {
                let portal = Arc::clone(&self.portal);
                let mut p_ctx = ctx;
                p_ctx.outbound = Some(OutboundSessionInfo::new(dest));
                tokio::spawn(async move {
                    let _ = portal.handle_connection(p_ctx, remote_side).await;
                });
            } else {
                // Local echo target behind Bridge!
                tokio::spawn(async move {
                    while let Ok(Some(mb)) = remote_side.reader.read_multi_buffer().await {
                        if remote_side.writer.write_multi_buffer(mb).await.is_err() {
                            break;
                        }
                    }
                    remote_side.writer.close();
                });
            }
            Ok(caller_side)
        }
    }

    #[tokio::test]
    async fn test_reverse_bridge_and_portal_end_to_end_mux_tunnel() {
        let portal = Portal::new(&PortalConfig {
            tag: "portal".into(),
            domain: "private.reverse.test".into(),
        })
        .unwrap();
        let disp: Arc<dyn Dispatcher> = Arc::new(EchoAndTunnelDispatcher {
            portal: Arc::clone(&portal),
        });
        let bridge = Bridge::new(
            &BridgeConfig {
                tag: "bridge".into(),
                domain: "private.reverse.test".into(),
            },
            disp,
        )
        .unwrap();

        // Establish reverse tunnel from Bridge -> Portal:
        bridge.monitor_once().await;
        tokio::time::sleep(Duration::from_millis(30)).await;

        // Now send external visitor traffic into Portal targeting internal service `10.0.0.5:8080`:
        let (visitor_client, visitor_portal) = link_pair(PipeOptions::default());
        let mut ext_ctx = SessionContext::new();
        ext_ctx.outbound = Some(OutboundSessionInfo::new(Destination::tcp(
            Address::parse("10.0.0.5"),
            8080,
        )));
        portal
            .handle_connection(ext_ctx, visitor_portal)
            .await
            .unwrap();

        visitor_client
            .writer
            .write_multi_buffer(multi_buffer_from_slice(b"reverse-ping-payload"))
            .await
            .unwrap();
        visitor_client.writer.close();

        let echoed = visitor_client
            .reader
            .read_multi_buffer()
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            v2ray_common::multi_buffer_to_vec(&echoed),
            b"reverse-ping-payload"
        );

        bridge.close();
        portal.close_all();
    }

    #[tokio::test]
    async fn test_rev_p1_11_collision_free_ids_idle_timeout_and_large_udp() {
        // 1. Idle timeout automatically closes unused ReverseMuxClient
        let (a, _b) = link_pair(PipeOptions::default());
        let idle_client = ReverseMuxClient::spawn_with_idle_timeout(a, Duration::from_millis(80));
        assert!(!idle_client.is_closed());
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(idle_client.is_closed());

        // 2. Session ID allocator reserves id=1 for control and never collides with active sessions across wraparound
        let (c_side, _s_side) = link_pair(PipeOptions::default());
        let client = ReverseMuxClient::spawn(c_side);
        let (_, w_ctrl) = pipe(PipeOptions::default());
        let ctrl_id = client.allocate_and_insert_session(true, w_ctrl).unwrap();
        assert_eq!(ctrl_id, 1);
        // Simulate counter near 65534 wraparound
        client.next_id.store(65533, Ordering::Relaxed);
        let (_, w1) = pipe(PipeOptions::default());
        let (_, w2) = pipe(PipeOptions::default());
        let id1 = client.allocate_and_insert_session(false, w1).unwrap();
        let id2 = client.allocate_and_insert_session(false, w2).unwrap();
        assert_ne!(id1, 1);
        assert_ne!(id2, 1);
        assert_ne!(id1, id2);
        client.close();

        // 3. Large UDP datagram (4096B > 2048B) is preserved intact through Reverse Bridge/Portal
        let portal = Portal::new(&PortalConfig {
            tag: "portal-udp".into(),
            domain: "private.reverse.test".into(),
        })
        .unwrap();
        let disp: Arc<dyn Dispatcher> = Arc::new(EchoAndTunnelDispatcher {
            portal: Arc::clone(&portal),
        });
        let bridge = Bridge::new(
            &BridgeConfig {
                tag: "bridge-udp".into(),
                domain: "private.reverse.test".into(),
            },
            disp,
        )
        .unwrap();
        bridge.monitor_once().await;
        tokio::time::sleep(Duration::from_millis(30)).await;

        let (visitor_client, visitor_portal) = link_pair(PipeOptions::default());
        let mut ext_ctx = SessionContext::new();
        ext_ctx.outbound = Some(OutboundSessionInfo::new(Destination::udp(
            Address::parse("10.0.0.5"),
            5353,
        )));
        portal
            .handle_connection(ext_ctx, visitor_portal)
            .await
            .unwrap();

        let big_udp = vec![0xABu8; 4096];
        visitor_client
            .writer
            .write_multi_buffer(multi_buffer_from_slice(&big_udp))
            .await
            .unwrap();
        visitor_client.writer.close();

        let echoed = tokio::time::timeout(
            Duration::from_secs(2),
            visitor_client.reader.read_multi_buffer(),
        )
        .await
        .unwrap()
        .unwrap()
        .unwrap();
        assert_eq!(v2ray_common::multi_buffer_to_vec(&echoed), big_udp);

        bridge.close();
        portal.close_all();
    }
}
