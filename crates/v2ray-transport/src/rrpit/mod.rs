use crate::{internet, sockopt, tcp};
use async_trait::async_trait;
use bytes::{BufMut, BytesMut};
use dashmap::DashMap;
use raptorq::{Decoder, Encoder, EncodingPacket, ObjectTransmissionInformation};
use std::collections::{BTreeMap, HashSet};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use v2ray_common::{ConnectionMeta, Destination, Network, SessionContext, V2Error, V2Result};
use v2ray_core::{
    BoxedTransportListener, BoxedTransportStream, InstanceHandle, OnInboundConnection,
    TransientLifecycle, TransportEnv, TransportPlugin,
};
use v2ray_proto::unpack_any;
use v2ray_proto::v2ray::core::transport::internet::{
    rrpit::transport::{Config as RrpitConfig, DtlsudpChannel},
    StreamConfig,
};

pub struct RrpitTransport;

// ============================================================================
// 1. Pure-Rust RFC 6330 RaptorQ Fountain Code FEC Lane Codec
// ============================================================================

/// Wire header per RaptorQ shard datagram (18 bytes):
/// `[magic=0x52, 0x51 ("RQ") | lane_id: u64 BE | transfer_len: u32 BE | symbol_size: u16 BE | pkt_len: u16 BE | EncodingPacket...]`
pub const RRPIT_FEC_HEADER_LEN: usize = 18;
const RRPIT_MAGIC: [u8; 2] = [0x52, 0x51];

#[derive(Debug, Clone)]
pub struct FecShardWire {
    pub lane_id: u64,
    pub transfer_len: u32,
    pub symbol_size: u16,
    pub packet_bytes: Vec<u8>,
}

impl FecShardWire {
    pub fn serialize(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(RRPIT_FEC_HEADER_LEN + self.packet_bytes.len());
        out.extend_from_slice(&RRPIT_MAGIC);
        out.put_u64(self.lane_id);
        out.put_u32(self.transfer_len);
        out.put_u16(self.symbol_size);
        out.put_u16(self.packet_bytes.len() as u16);
        out.extend_from_slice(&self.packet_bytes);
        out
    }

    pub fn deserialize(raw: &[u8]) -> Option<Self> {
        if raw.len() < RRPIT_FEC_HEADER_LEN || raw[0..2] != RRPIT_MAGIC {
            return None;
        }
        let lane_id = u64::from_be_bytes(raw[2..10].try_into().ok()?);
        let transfer_len = u32::from_be_bytes(raw[10..14].try_into().ok()?);
        let symbol_size = u16::from_be_bytes([raw[14], raw[15]]);
        let pkt_len = u16::from_be_bytes([raw[16], raw[17]]) as usize;
        if transfer_len == 0
            || symbol_size == 0
            || raw.len() < RRPIT_FEC_HEADER_LEN + pkt_len
        {
            return None;
        }
        Some(Self {
            lane_id,
            transfer_len,
            symbol_size,
            packet_bytes: raw[RRPIT_FEC_HEADER_LEN..RRPIT_FEC_HEADER_LEN + pkt_len].to_vec(),
        })
    }
}

/// Encode an arbitrary message into RFC 6330 RaptorQ systematic source shards + repair shards!
pub fn encode_raptorq_lane(
    lane_id: u64,
    payload: &[u8],
    symbol_size: u16,
    repair_ratio: f32,
) -> Vec<Vec<u8>> {
    if payload.is_empty() {
        return Vec::new();
    }
    // RaptorQ requires `symbol_size` aligned to 8 bytes (and >= 8)
    let aligned_sym = ((symbol_size.clamp(64, 1280) + 7) & !7).max(8);
    let transfer_len = payload.len() as u64;
    let config = ObjectTransmissionInformation::with_defaults(transfer_len, aligned_sym);
    let encoder = Encoder::new(payload, config);

    let source_blocks = ((payload.len() + aligned_sym as usize - 1) / aligned_sym as usize).max(1);
    let repair_packets_per_block =
        ((source_blocks as f32 * repair_ratio.clamp(0.0, 2.0)).ceil() as u32).max(2);

    encoder
        .get_encoded_packets(repair_packets_per_block)
        .into_iter()
        .map(|pkt| {
            let packet_bytes = pkt.serialize();
            FecShardWire {
                lane_id,
                transfer_len: payload.len() as u32,
                symbol_size: aligned_sym,
                packet_bytes,
            }
            .serialize()
        })
        .collect()
}

/// Ordered multi-lane RFC 6330 RaptorQ receiver reconstructing striped FEC blocks with zero retransmission!
pub struct RaptorqLaneReassembler {
    next_deliver_lane: u64,
    completed_lanes: HashSet<u64>,
    active_decoders: BTreeMap<u64, Decoder>,
    ready_ordered: BTreeMap<u64, Vec<u8>>,
    max_buffered_lanes: usize,
}

impl RaptorqLaneReassembler {
    pub fn new(max_buffered_lanes: usize) -> Self {
        Self {
            next_deliver_lane: 0,
            completed_lanes: HashSet::new(),
            active_decoders: BTreeMap::new(),
            ready_ordered: BTreeMap::new(),
            max_buffered_lanes: max_buffered_lanes.max(32),
        }
    }

    /// Feed a single serialized `FecShardWire` packet; returns 0 or more contiguous reconstructed lane payloads!
    pub fn ingest_shard(&mut self, wire_pkt: &[u8]) -> Vec<Vec<u8>> {
        let Some(shard) = FecShardWire::deserialize(wire_pkt) else {
            return Vec::new();
        };
        if shard.lane_id < self.next_deliver_lane || self.completed_lanes.contains(&shard.lane_id) {
            return Vec::new();
        }
        if shard.lane_id > self.next_deliver_lane + self.max_buffered_lanes as u64 {
            return Vec::new();
        }

        let enc_pkt = EncodingPacket::deserialize(&shard.packet_bytes);
        let decoder = self.active_decoders.entry(shard.lane_id).or_insert_with(|| {
            let oti = ObjectTransmissionInformation::with_defaults(
                u64::from(shard.transfer_len),
                shard.symbol_size,
            );
            Decoder::new(oti)
        });

        if let Some(mut recovered) = decoder.decode(enc_pkt) {
            recovered.truncate(shard.transfer_len as usize);
            self.active_decoders.remove(&shard.lane_id);
            self.completed_lanes.insert(shard.lane_id);
            self.ready_ordered.insert(shard.lane_id, recovered);
        }

        let mut delivered = Vec::new();
        while let Some(data) = self.ready_ordered.remove(&self.next_deliver_lane) {
            self.completed_lanes.remove(&self.next_deliver_lane);
            self.next_deliver_lane = self.next_deliver_lane.wrapping_add(1);
            delivered.push(data);
        }
        delivered
    }
}

// ============================================================================
// 2. Pure-Rust Lightweight `smux` v1/v2 Stream Multiplexer
// ============================================================================

/// Exact `xtaci/smux` 8-byte little-endian frame header:
/// `[ver: u8 (1 or 2) | cmd: u8 (SYN=0, FIN=1, PSH=2, NOP=3, UPD=4) | len: u16 LE | sid: u32 LE | payload]`
pub const SMUX_HEADER_LEN: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SmuxCmd {
    Syn = 0,
    Fin = 1,
    Psh = 2,
    Nop = 3,
    Upd = 4,
}

impl SmuxCmd {
    pub fn from_byte(b: u8) -> Option<Self> {
        match b {
            0 => Some(Self::Syn),
            1 => Some(Self::Fin),
            2 => Some(Self::Psh),
            3 => Some(Self::Nop),
            4 => Some(Self::Upd),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SmuxFrame {
    pub version: u8,
    pub cmd: SmuxCmd,
    pub stream_id: u32,
    pub payload: Vec<u8>,
}

impl SmuxFrame {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(SMUX_HEADER_LEN + self.payload.len());
        out.push(self.version);
        out.push(self.cmd as u8);
        out.extend_from_slice(&(self.payload.len() as u16).to_le_bytes());
        out.extend_from_slice(&self.stream_id.to_le_bytes());
        out.extend_from_slice(&self.payload);
        out
    }

    pub fn try_decode(src: &mut BytesMut) -> io::Result<Option<Self>> {
        if src.len() < SMUX_HEADER_LEN {
            return Ok(None);
        }
        let version = src[0];
        if version != 1 && version != 2 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported smux version {version}"),
            ));
        }
        let cmd = SmuxCmd::from_byte(src[1]).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unknown smux command {}", src[1]),
            )
        })?;
        let len = u16::from_le_bytes([src[2], src[3]]) as usize;
        let stream_id = u32::from_le_bytes([src[4], src[5], src[6], src[7]]);
        if src.len() < SMUX_HEADER_LEN + len {
            return Ok(None);
        }
        let _ = src.split_to(SMUX_HEADER_LEN);
        let payload = src.split_to(len).to_vec();
        Ok(Some(Self {
            version,
            cmd,
            stream_id,
            payload,
        }))
    }
}

/// Multiplexed `AsyncRead + AsyncWrite` stream inside an `rrpit` Smux session.
pub struct SmuxStream {
    version: u8,
    stream_id: u32,
    frame_tx: mpsc::Sender<SmuxFrame>,
    data_rx: mpsc::Receiver<Vec<u8>>,
    rx_buf: BytesMut,
    max_frame_size: usize,
    eof: bool,
    sent_fin: bool,
}

impl Drop for SmuxStream {
    fn drop(&mut self) {
        if !self.sent_fin {
            let _ = self.frame_tx.try_send(SmuxFrame {
                version: self.version,
                cmd: SmuxCmd::Fin,
                stream_id: self.stream_id,
                payload: Vec::new(),
            });
        }
    }
}

impl AsyncRead for SmuxStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        loop {
            if !this.rx_buf.is_empty() {
                let take = buf.remaining().min(this.rx_buf.len());
                let chunk = this.rx_buf.split_to(take);
                buf.put_slice(&chunk);
                return Poll::Ready(Ok(()));
            }
            if this.eof {
                return Poll::Ready(Ok(()));
            }
            match this.data_rx.poll_recv(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    this.eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(chunk)) => {
                    if chunk.is_empty() {
                        this.eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    this.rx_buf.extend_from_slice(&chunk);
                }
            }
        }
    }
}

impl AsyncWrite for SmuxStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.sent_fin {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "smux stream already closed",
            )));
        }
        let take = buf.len().min(self.max_frame_size);
        let frame = SmuxFrame {
            version: self.version,
            cmd: SmuxCmd::Psh,
            stream_id: self.stream_id,
            payload: buf[..take].to_vec(),
        };
        match self.frame_tx.try_send(frame) {
            Ok(()) => Poll::Ready(Ok(take)),
            Err(mpsc::error::TrySendError::Closed(_)) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "smux multiplexer closed",
            ))),
            Err(mpsc::error::TrySendError::Full(_)) => {
                let w = cx.waker().clone();
                tokio::spawn(async move {
                    tokio::task::yield_now().await;
                    w.wake();
                });
                Poll::Pending
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.sent_fin {
            self.sent_fin = true;
            let _ = self.frame_tx.try_send(SmuxFrame {
                version: self.version,
                cmd: SmuxCmd::Fin,
                stream_id: self.stream_id,
                payload: Vec::new(),
            });
        }
        Poll::Ready(Ok(()))
    }
}

// ============================================================================
// 3. `RrpitMuxSession` & `RrpitTransport` (Multi-Channel RaptorQ + Smux v1/v2)
// ============================================================================

struct RrpitMuxSession {
    smux_version: u8,
    max_frame_size: usize,
    next_client_sid: AtomicU32, // client uses odd stream IDs: 1, 3, 5, ...
    streams: Arc<DashMap<u32, mpsc::Sender<Vec<u8>>>>,
    frame_tx: mpsc::Sender<SmuxFrame>,
    cancel: CancellationToken,
}

impl RrpitMuxSession {
    fn spawn(
        smux_version: u8,
        symbol_size: u16,
        repair_ratio: f32,
        max_frame_size: usize,
        send_fec_shard: Arc<dyn Fn(Vec<u8>) + Send + Sync + 'static>,
        on_inbound_stream: Option<(OnInboundConnection, ConnectionMeta)>,
        parent_cancel: CancellationToken,
    ) -> (Arc<Self>, mpsc::Sender<Vec<u8>>) {
        let streams: Arc<DashMap<u32, mpsc::Sender<Vec<u8>>>> = Arc::new(DashMap::new());
        let (frame_tx, mut frame_rx) = mpsc::channel::<SmuxFrame>(512);
        let (shard_in_tx, mut shard_in_rx) = mpsc::channel::<Vec<u8>>(1024);
        let cancel = parent_cancel.child_token();

        // Outbound SmuxFrame -> RaptorQ FEC Lane encoder -> physical channels
        let tx_cancel = cancel.clone();
        let next_lane_id = Arc::new(AtomicU64::new(0));
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = tx_cancel.cancelled() => break,
                    maybe_frame = frame_rx.recv() => {
                        let Some(first) = maybe_frame else { break; };
                        let mut aggregated = first.encode();
                        // Coalesce immediately queued interactive smux frames into one FEC lane
                        while aggregated.len() < 16384 {
                            let Ok(more) = frame_rx.try_recv() else { break; };
                            aggregated.extend_from_slice(&more.encode());
                        }
                        let lane_id = next_lane_id.fetch_add(1, Ordering::Relaxed);
                        for shard in encode_raptorq_lane(lane_id, &aggregated, symbol_size, repair_ratio) {
                            (send_fec_shard)(shard);
                        }
                    }
                }
            }
        });

        // Inbound RaptorQ FEC shards -> Lane reassembler -> SmuxFrame demultiplexer
        let rx_cancel = cancel.clone();
        let streams_rx = Arc::clone(&streams);
        let frame_tx_for_srv = frame_tx.clone();
        tokio::spawn(async move {
            let mut reassembler = RaptorqLaneReassembler::new(128);
            let mut smux_buf = BytesMut::with_capacity(16384);

            loop {
                tokio::select! {
                    _ = rx_cancel.cancelled() => break,
                    maybe_shard = shard_in_rx.recv() => {
                        let Some(shard) = maybe_shard else { break; };
                        for lane_bytes in reassembler.ingest_shard(&shard) {
                            smux_buf.extend_from_slice(&lane_bytes);
                            while let Ok(Some(frame)) = SmuxFrame::try_decode(&mut smux_buf) {
                                match frame.cmd {
                                    SmuxCmd::Syn => {
                                        if let Some((ref cb, ref base_meta)) = on_inbound_stream {
                                            if !streams_rx.contains_key(&frame.stream_id) {
                                                let (d_tx, d_rx) = mpsc::channel::<Vec<u8>>(256);
                                                streams_rx.insert(frame.stream_id, d_tx);
                                                // In smux v2, reply initial window UPD (`consumed=0, window=262144`)
                                                if frame.version == 2 {
                                                    let mut upd = Vec::with_capacity(8);
                                                    upd.extend_from_slice(&0u32.to_le_bytes());
                                                    upd.extend_from_slice(&262_144u32.to_le_bytes());
                                                    let _ = frame_tx_for_srv.try_send(SmuxFrame {
                                                        version: 2,
                                                        cmd: SmuxCmd::Upd,
                                                        stream_id: frame.stream_id,
                                                        payload: upd,
                                                    });
                                                }
                                                let s = SmuxStream {
                                                    version: frame.version,
                                                    stream_id: frame.stream_id,
                                                    frame_tx: frame_tx_for_srv.clone(),
                                                    data_rx: d_rx,
                                                    rx_buf: BytesMut::new(),
                                                    max_frame_size,
                                                    eof: false,
                                                    sent_fin: false,
                                                };
                                                cb(Box::new(s), base_meta.clone());
                                            }
                                        }
                                    }
                                    SmuxCmd::Psh => {
                                        if let Some(tx) = streams_rx.get(&frame.stream_id) {
                                            if !frame.payload.is_empty() {
                                                let _ = tx.send(frame.payload).await;
                                            }
                                        }
                                    }
                                    SmuxCmd::Fin => {
                                        if let Some((_, tx)) = streams_rx.remove(&frame.stream_id) {
                                            let _ = tx.send(Vec::new()).await;
                                        }
                                    }
                                    SmuxCmd::Nop | SmuxCmd::Upd => {}
                                }
                            }
                        }
                    }
                }
            }
        });

        (
            Arc::new(Self {
                smux_version,
                max_frame_size,
                next_client_sid: AtomicU32::new(1),
                streams,
                frame_tx,
                cancel,
            }),
            shard_in_tx,
        )
    }

    async fn open_client_stream(&self) -> V2Result<SmuxStream> {
        let sid = self.next_client_sid.fetch_add(2, Ordering::Relaxed);
        let (d_tx, d_rx) = mpsc::channel::<Vec<u8>>(256);
        self.streams.insert(sid, d_tx);

        self.frame_tx
            .send(SmuxFrame {
                version: self.smux_version,
                cmd: SmuxCmd::Syn,
                stream_id: sid,
                payload: Vec::new(),
            })
            .await
            .map_err(|_| V2Error::PipeClosed)?;

        Ok(SmuxStream {
            version: self.smux_version,
            stream_id: sid,
            frame_tx: self.frame_tx.clone(),
            data_rx: d_rx,
            rx_buf: BytesMut::new(),
            max_frame_size: self.max_frame_size,
            eof: false,
            sent_fin: false,
        })
    }
}

struct RrpitClientPool {
    sessions: DashMap<SocketAddr, Arc<RrpitMuxSession>>,
    dial_lock: tokio::sync::Mutex<()>,
}

#[async_trait]
impl TransientLifecycle for RrpitClientPool {
    fn as_any(&self) -> &(dyn std::any::Any + Send + Sync) {
        self
    }

    async fn close_transient(&self) -> V2Result<()> {
        for entry in self.sessions.iter() {
            entry.value().cancel.cancel();
        }
        self.sessions.clear();
        Ok(())
    }
}

fn extract_rrpit_config(stream_config: Option<&StreamConfig>) -> V2Result<RrpitConfig> {
    Ok(
        internet::extract_transport_settings::<RrpitConfig>(stream_config, &["rrpit"])?
            .unwrap_or_default(),
    )
}

fn resolve_rrpit_tuning(cfg: &RrpitConfig) -> (u8, u16, f32, usize) {
    let smux_ver = cfg
        .adaptor
        .as_ref()
        .map(|a| a.smux_version)
        .filter(|&v| v == 1 || v == 2)
        .unwrap_or(2) as u8;
    let max_frame = cfg
        .adaptor
        .as_ref()
        .map(|a| a.max_frame_size)
        .filter(|&s| s > 0)
        .unwrap_or(8192) as usize;
    let shard_size = cfg
        .lane
        .as_ref()
        .map(|l| l.shard_size)
        .filter(|&s| s >= 64)
        .unwrap_or(512) as u16;
    let repair_ratio = cfg
        .session
        .as_ref()
        .and_then(|s| s.reconstruction.as_ref())
        .map(|r| r.initial_repair_shard_ratio)
        .filter(|&r| r > 0.0)
        .unwrap_or(0.35);
    (smux_ver, shard_size, repair_ratio, max_frame)
}

fn resolve_channel_endpoints(cfg: &RrpitConfig, fallback_target: SocketAddr) -> Vec<SocketAddr> {
    let mut targets = Vec::new();
    for ch in &cfg.channels {
        if let Some(any) = &ch.channel {
            if let Ok(dtls_ch) = unpack_any::<DtlsudpChannel>(any) {
                if dtls_ch.port > 0 {
                    let ip_opt = match dtls_ch.ip.len() {
                        4 => Some(IpAddr::V4(Ipv4Addr::new(
                            dtls_ch.ip[0],
                            dtls_ch.ip[1],
                            dtls_ch.ip[2],
                            dtls_ch.ip[3],
                        ))),
                        16 => {
                            let arr: [u8; 16] = dtls_ch.ip.as_slice().try_into().unwrap();
                            Some(IpAddr::V6(Ipv6Addr::from(arr)))
                        }
                        _ => dtls_ch.ip_addr.parse::<IpAddr>().ok(),
                    };
                    if let Some(ip) = ip_opt {
                        targets.push(SocketAddr::new(ip, dtls_ch.port as u16));
                    }
                }
            }
        }
    }
    if targets.is_empty() {
        targets.push(fallback_target);
    }
    targets
}

#[async_trait]
impl TransportPlugin for RrpitTransport {
    fn protocol_name(&self) -> &'static str {
        "rrpit"
    }

    async fn dial_stream(
        &self,
        ctx: &SessionContext,
        dest: Destination,
        stream_config: Option<&StreamConfig>,
        env: &TransportEnv,
        instance: &InstanceHandle,
    ) -> V2Result<(BoxedTransportStream, ConnectionMeta)> {
        let cfg = extract_rrpit_config(stream_config)?;
        let (smux_ver, shard_size, repair_ratio, max_frame) = resolve_rrpit_tuning(&cfg);

        let udp_dest = Destination::new(Network::Udp, dest.address.clone(), dest.port);
        let addrs = sockopt::resolve_destination_addrs(&udp_dest, instance).await?;
        let primary_target = *addrs
            .first()
            .ok_or_else(|| V2Error::NotFound(format!("unable to resolve `{udp_dest}`")))?;

        let pool = env
            .transient_storage()
            .get_or_insert_lifecycle("rrpit-client-pool", || {
                Arc::new(RrpitClientPool {
                    sessions: DashMap::new(),
                    dial_lock: tokio::sync::Mutex::new(()),
                })
            });

        if let Some(existing) = pool.sessions.get(&primary_target) {
            let sess = Arc::clone(existing.value());
            drop(existing);
            if let Ok(stream) = sess.open_client_stream().await {
                let meta = ConnectionMeta {
                    remote_addr: Some(primary_target),
                    ..Default::default()
                };
                return Ok((Box::new(stream), meta));
            }
            pool.sessions.remove(&primary_target);
        }

        let _guard = pool.dial_lock.lock().await;
        if let Some(existing) = pool.sessions.get(&primary_target) {
            let sess = Arc::clone(existing.value());
            drop(existing);
            if let Ok(stream) = sess.open_client_stream().await {
                let meta = ConnectionMeta {
                    remote_addr: Some(primary_target),
                    ..Default::default()
                };
                return Ok((Box::new(stream), meta));
            }
            pool.sessions.remove(&primary_target);
        }

        let channel_targets = resolve_channel_endpoints(&cfg, primary_target);
        let sock_cfg = stream_config.and_then(|sc| sc.socket_settings.as_ref());

        // Open striped physical UDP sockets (one per configured channel!)
        let mut sockets = Vec::with_capacity(channel_targets.len());
        for target in &channel_targets {
            let local_bind = if target.is_ipv6() {
                SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
            } else {
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
            };
            let s = Arc::new(sockopt::bind_udp_with_sockopt(
                local_bind,
                false,
                sock_cfg,
                ctx.sockopt.mark,
            )?);
            s.connect(*target).await?;
            sockets.push(s);
        }

        let local_addr = sockets.first().and_then(|s| s.local_addr().ok());
        let stripe_idx = AtomicU64::new(0);
        let tx_sockets = sockets.clone();
        let send_shard: Arc<dyn Fn(Vec<u8>) + Send + Sync> = Arc::new(move |shard| {
            let idx = (stripe_idx.fetch_add(1, Ordering::Relaxed) as usize) % tx_sockets.len();
            let s = Arc::clone(&tx_sockets[idx]);
            if s.try_send(&shard).is_err() {
                tokio::spawn(async move {
                    let _ = s.send(&shard).await;
                });
            }
        });

        let (mux_sess, shard_in_tx) = RrpitMuxSession::spawn(
            smux_ver,
            shard_size,
            repair_ratio,
            max_frame,
            send_shard,
            None,
            env.instance_cancel().clone(),
        );

        for sock in sockets {
            let in_tx = shard_in_tx.clone();
            let cancel = mux_sess.cancel.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65536];
                loop {
                    tokio::select! {
                        _ = cancel.cancelled() => break,
                        res = sock.recv(&mut buf) => {
                            let Ok(n) = res else { break; };
                            if in_tx.send(buf[..n].to_vec()).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }

        let stream = mux_sess.open_client_stream().await?;
        pool.sessions.insert(primary_target, mux_sess);

        let meta = ConnectionMeta {
            local_addr,
            remote_addr: Some(primary_target),
            ..Default::default()
        };
        Ok((Box::new(stream), meta))
    }

    async fn listen_stream(
        &self,
        bind_addr: Destination,
        stream_config: Option<&StreamConfig>,
        env: &TransportEnv,
        _instance: &InstanceHandle,
        on_conn: OnInboundConnection,
    ) -> V2Result<BoxedTransportListener> {
        let cfg = extract_rrpit_config(stream_config)?;
        let (smux_ver, shard_size, repair_ratio, max_frame) = resolve_rrpit_tuning(&cfg);
        let sock_cfg = stream_config.and_then(|sc| sc.socket_settings.as_ref());

        let sa = tcp::bind_destination_to_socket_addr(&bind_addr);
        let udp = Arc::new(sockopt::bind_udp_with_sockopt(sa, true, sock_cfg, 0)?);
        let local_addr = udp.local_addr().ok();

        let cancel = env.instance_cancel().child_token();
        let loop_cancel = cancel.clone();
        let peer_sessions: Arc<DashMap<SocketAddr, mpsc::Sender<Vec<u8>>>> =
            Arc::new(DashMap::new());

        tokio::spawn(async move {
            let mut buf = vec![0u8; 65536];
            loop {
                tokio::select! {
                    _ = loop_cancel.cancelled() => break,
                    res = udp.recv_from(&mut buf) => {
                        let Ok((n, peer_addr)) = res else { continue; };
                        let pkt = buf[..n].to_vec();

                        if let Some(existing) = peer_sessions.get(&peer_addr) {
                            if existing.try_send(pkt).is_ok() {
                                continue;
                            }
                            drop(existing);
                            peer_sessions.remove(&peer_addr);
                            continue;
                        }

                        if FecShardWire::deserialize(&pkt).is_none() {
                            continue;
                        }

                        let tx_udp = Arc::clone(&udp);
                        let send_shard: Arc<dyn Fn(Vec<u8>) + Send + Sync> = Arc::new(move |shard| {
                            let u = Arc::clone(&tx_udp);
                            if u.try_send_to(&shard, peer_addr).is_err() {
                                tokio::spawn(async move {
                                    let _ = u.send_to(&shard, peer_addr).await;
                                });
                            }
                        });

                        let meta = ConnectionMeta {
                            local_addr,
                            remote_addr: Some(peer_addr),
                            ..Default::default()
                        };
                        let (_sess, shard_tx) = RrpitMuxSession::spawn(
                            smux_ver,
                            shard_size,
                            repair_ratio,
                            max_frame,
                            send_shard,
                            Some((Arc::clone(&on_conn), meta)),
                            loop_cancel.clone(),
                        );
                        let _ = shard_tx.try_send(pkt);
                        peer_sessions.insert(peer_addr, shard_tx);
                    }
                }
            }
        });

        Ok(Box::new(internet::SimpleCancelListener {
            local_addr,
            cancel,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use v2ray_common::Address;
    use v2ray_proto::pack_any;
    use v2ray_proto::v2ray::core::transport::internet::{
        rrpit::transport::{AdaptorSetting, LaneSetting},
        TransportConfig,
    };

    #[test]
    fn test_raptorq_fountain_fec_recovers_under_30_percent_packet_loss() {
        let original: Vec<u8> = (0..4096).map(|i| ((i * 13 + 7) % 256) as u8).collect();
        let shards = encode_raptorq_lane(0, &original, 256, 0.6);
        assert!(shards.len() >= 20);

        let mut reassembler = RaptorqLaneReassembler::new(32);
        let mut recovered = None;

        // Drop every 3rd packet (~33% loss!) and feed remaining packets out-of-order!
        for (idx, shard) in shards.iter().enumerate().rev() {
            if idx % 3 == 0 {
                continue; // Simulated UDP packet loss!
            }
            let out = reassembler.ingest_shard(shard);
            if !out.is_empty() {
                recovered = Some(out[0].clone());
                break;
            }
        }

        assert_eq!(
            recovered.expect("RaptorQ FEC must recover payload without retransmission!"),
            original
        );
    }

    #[test]
    fn test_smux_v1_v2_frame_codec_roundtrip() {
        let f1 = SmuxFrame {
            version: 2,
            cmd: SmuxCmd::Psh,
            stream_id: 7,
            payload: b"smux-payload".to_vec(),
        };
        let mut wire = BytesMut::from(f1.encode().as_slice());
        assert_eq!(wire.len(), 8 + 12);
        let decoded = SmuxFrame::try_decode(&mut wire).unwrap().unwrap();
        assert_eq!(decoded, f1);
        assert!(wire.is_empty());
    }

    #[tokio::test]
    async fn test_rrpit_raptorq_smux_multiplexed_loopback() {
        let mut reg = v2ray_core::ComponentRegistry::new();
        crate::register(&mut reg);
        let inst = v2ray_core::Instance::new(Default::default(), Arc::new(reg))
            .await
            .unwrap();
        let env = TransportEnv::standalone();

        let rrpit_cfg = RrpitConfig {
            lane: Some(LaneSetting {
                shard_size: 256,
                ..Default::default()
            }),
            adaptor: Some(AdaptorSetting {
                smux_version: 2,
                max_frame_size: 4096,
                ..Default::default()
            }),
            ..Default::default()
        };
        let sc = StreamConfig {
            protocol_name: "rrpit".into(),
            transport_settings: vec![TransportConfig {
                protocol_name: "rrpit".into(),
                settings: Some(pack_any(&rrpit_cfg)),
                ..Default::default()
            }],
            ..Default::default()
        };

        let listener = internet::listen_stream(
            Destination::tcp(Address::localhost_v4(), 0),
            Some(&sc),
            &env,
            &inst.handle(),
            Arc::new(|mut stream, _meta| {
                tokio::spawn(async move {
                    let mut buf = [0u8; 14];
                    stream.read_exact(&mut buf).await.unwrap();
                    stream.write_all(&buf).await.unwrap();
                    stream.shutdown().await.unwrap();
                });
            }),
        )
        .await
        .unwrap();

        let addr = listener.local_addr().unwrap();
        let dest = Destination::from_socket_addr(Network::Tcp, addr);

        // Multiplex 2 concurrent Smux v2 streams over the same RaptorQ FEC session!
        for msg in [b"rrpit-stream-1", b"rrpit-stream-2"] {
            let (mut client, _) = internet::dial_stream(
                &SessionContext::new(),
                dest.clone(),
                Some(&sc),
                &env,
                &inst.handle(),
            )
            .await
            .unwrap();
            client.write_all(msg).await.unwrap();
            let mut reply = [0u8; 14];
            client.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, msg);
        }

        listener.close().await.unwrap();
    }
}
