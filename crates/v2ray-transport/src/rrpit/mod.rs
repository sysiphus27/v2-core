pub mod lane;
pub mod smux;
pub mod wire;

use crate::{dtls, internet, sockopt, tagged, tcp};
use async_trait::async_trait;
use dashmap::DashMap;
use parking_lot::{Mutex, RwLock};
use rand::RngCore;
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use v2ray_common::{ConnectionMeta, Destination, Network, SessionContext, V2Error, V2Result};
use v2ray_core::{
    BoxedTransportListener, BoxedTransportStream, InstanceHandle, OnInboundConnection,
    TransientLifecycle, TransportEnv, TransportListener, TransportPlugin,
};
use v2ray_proto::unpack_any;
use v2ray_proto::v2ray::core::transport::internet::{
    dtls::{Config as DtlsConfig, DtlsCipherSuite, DtlsMode},
    rrpit::transport::{
        Config as RrpitConfig, DtlsudpChannel, SessionClassSetting, SessionReconstructionSetting,
    },
    StreamConfig,
};

pub use lane::{
    decode_reconstruction_messages, encode_reconstruction_symbol, validate_shard_size,
    RaptorqLaneReassembler, TransferLaneTx, DEFAULT_LANE_SHARD_SIZE, DEFAULT_MAX_BUFFERED_LANES,
    DEFAULT_MAX_DATA_SHARDS_PER_LANE, RECONSTRUCTION_LENGTH_FIELD_SIZE,
    SEEN_CHUNKS_COMPLETION_SENTINEL,
};
pub use smux::{
    SmuxCmd, SmuxFrame, SmuxPeerWindow, SmuxStream, SMUX_DEFAULT_MAX_STREAM_BUFFER,
    SMUX_DEFAULT_VERSION, SMUX_HEADER_LEN, SMUX_INITIAL_PEER_WINDOW, SMUX_UPD_PAYLOAD_LEN,
};
pub use wire::{
    decode_adaptor_frame, decode_adaptor_message, decode_transport_session_identity,
    encode_adaptor_batch, encode_adaptor_frame, encode_transport_session_identity,
    is_control_packet_kind, is_data_packet_kind, max_smux_payload_for_shard_size,
    unwrap_channel_frame, wrap_channel_frame, AdaptorFrame, ChannelControlRecord,
    PacketToStreamState, RrpitControlMessage, RrpitDataPacket, RrpitSessionPacket,
    ADAPTOR_BATCH_MARKER, ADAPTOR_HEADER_SIZE, PACKET_KIND_BACKGROUND_STREAM_CONTROL,
    PACKET_KIND_BACKGROUND_STREAM_DATA, PACKET_KIND_INTERACTIVE_STREAM_CONTROL,
    PACKET_KIND_INTERACTIVE_STREAM_DATA, TRANSPORT_IDENTITY_LEN, TRANSPORT_IDENTITY_MAGIC,
    TRANSPORT_IDENTITY_VERSION,
};

pub struct RrpitTransport;

const DEFAULT_TICK_INTERVAL: Duration = Duration::from_millis(10);
const DEFAULT_KEEPALIVE_CONTROL_TICKS: u64 = 32;
const DEFAULT_SMUX_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);
const RRPIT_SESSION_CLASS_ATTR: &str = "rrpitSessionClass";

// ============================================================================
// 1. Shared Multi-Channel Manager (`rrpitChannelManager/manager.go`)
// ============================================================================

struct ChannelRxStats {
    /// Peer's TX `channel_id` learned from inbound control packet `current_channel_id` (`0` = unknown).
    peer_channel_id: u64,
    total_rx: u64,
    last_seq: u64,
}

struct ManagedChannel {
    tx_channel_id: u64,
    weight: u32,
    next_tx_seq: AtomicU64,
    sender: dtls::DtlsPacketSender,
    rx_stats: Mutex<ChannelRxStats>,
}

/// Striped multi-lane DTLS packet router & control flooder (exact Go `rrpitChannelManager` parity):
/// - Allocates local TX channel IDs using `odd_channel_ids` AS CONFIGURED (`1,3,5...` or `2,4,6...`).
/// - Tracks per-channel RX stats (`total_rx`, `last_seq`) and learns peer's TX `channel_id` from
///   inbound `ControlMessage.current_channel_id`.
/// - Floods every `ControlMessage` across ALL active TX channels, stamping each TX channel's OWN
///   `tx_channel_id` into `current_channel_id` and populating `channel_controls` for every learned RX channel!
struct RrpitChannelManager {
    channels: RwLock<Vec<Arc<ManagedChannel>>>,
    stripe_cursor: AtomicU64,
    next_channel_id: AtomicU64,
    /// Optional test loopback hook bypassing DTLS sockets (carries `(tx_channel_id, wire_frame)`).
    override_send: Option<(u64, AtomicU64, Arc<dyn Fn(Vec<u8>) + Send + Sync + 'static>)>,
    override_rx_stats: Mutex<ChannelRxStats>,
}

impl RrpitChannelManager {
    fn new(
        odd_channel_ids: bool,
        send_override: Option<Arc<dyn Fn(Vec<u8>) + Send + Sync + 'static>>,
    ) -> Self {
        let first_cid = if odd_channel_ids { 1 } else { 2 };
        let override_send = send_override.map(|f| (first_cid, AtomicU64::new(0), f));
        Self {
            channels: RwLock::new(Vec::new()),
            stripe_cursor: AtomicU64::new(0),
            next_channel_id: AtomicU64::new(first_cid),
            override_send,
            override_rx_stats: Mutex::new(ChannelRxStats {
                peer_channel_id: 0,
                total_rx: 0,
                last_seq: 0,
            }),
        }
    }

    fn attach(&self, sender: dtls::DtlsPacketSender, weight: u32) -> Arc<ManagedChannel> {
        let tx_cid = self.next_channel_id.fetch_add(2, Ordering::Relaxed);
        let entry = Arc::new(ManagedChannel {
            tx_channel_id: tx_cid,
            weight: weight.max(1),
            next_tx_seq: AtomicU64::new(0),
            sender,
            rx_stats: Mutex::new(ChannelRxStats {
                peer_channel_id: 0,
                total_rx: 0,
                last_seq: 0,
            }),
        });
        let mut list = self.channels.write();
        list.retain(|c| !c.sender.is_closed());
        list.push(Arc::clone(&entry));
        entry
    }

    fn has_active_channels(&self) -> bool {
        if self.override_send.is_some() {
            return true;
        }
        self.channels.read().iter().any(|c| !c.sender.is_closed())
    }

    fn record_rx_packet(&self, ch: Option<&Arc<ManagedChannel>>, ch_seq: u64) {
        let stats_lock = match ch {
            Some(c) => &c.rx_stats,
            None => &self.override_rx_stats,
        };
        let mut s = stats_lock.lock();
        s.total_rx = s.total_rx.wrapping_add(1);
        if s.total_rx == 1 || ch_seq > s.last_seq {
            s.last_seq = ch_seq;
        }
    }

    fn learn_peer_channel_id(&self, ch: Option<&Arc<ManagedChannel>>, peer_cid: u64) {
        if peer_cid == 0 {
            return;
        }
        let Some(ch) = ch else {
            let mut s = self.override_rx_stats.lock();
            if s.peer_channel_id == 0 {
                s.peer_channel_id = peer_cid;
            }
            return;
        };

        // Ensure no other active channel already owns this peer_cid
        let list = self.channels.read();
        let dup = list.iter().any(|other| {
            !Arc::ptr_eq(other, ch) && other.rx_stats.lock().peer_channel_id == peer_cid
        });
        if dup {
            return;
        }
        let mut s = ch.rx_stats.lock();
        if s.peer_channel_id == 0 {
            s.peer_channel_id = peer_cid;
        }
    }

    fn build_channel_controls(&self) -> Vec<ChannelControlRecord> {
        let mut out = Vec::new();
        if self.override_send.is_some() {
            let s = self.override_rx_stats.lock();
            if s.peer_channel_id != 0 {
                out.push(ChannelControlRecord {
                    channel_id: s.peer_channel_id,
                    total_packet_received: s.total_rx,
                    last_sequence_number_received: s.last_seq,
                });
            }
            return out;
        }
        for ch in self.channels.read().iter() {
            if ch.sender.is_closed() {
                continue;
            }
            let s = ch.rx_stats.lock();
            if s.peer_channel_id != 0 {
                out.push(ChannelControlRecord {
                    channel_id: s.peer_channel_id,
                    total_packet_received: s.total_rx,
                    last_sequence_number_received: s.last_seq,
                });
            }
        }
        out
    }

    fn send_data_packet(&self, pkt: &RrpitDataPacket) {
        let session_bytes = RrpitSessionPacket::Data(pkt.clone()).serialize();
        if let Some((_, ref seq_counter, ref f)) = self.override_send {
            let seq = seq_counter.fetch_add(1, Ordering::Relaxed);
            f(wrap_channel_frame(seq, &session_bytes));
            return;
        }

        let channels = self.channels.read();
        let active: Vec<&Arc<ManagedChannel>> =
            channels.iter().filter(|c| !c.sender.is_closed()).collect();
        if active.is_empty() {
            return;
        }
        let total_weight: u64 = active.iter().map(|c| u64::from(c.weight)).sum();
        let tick = self.stripe_cursor.fetch_add(1, Ordering::Relaxed) % total_weight.max(1);
        let mut acc = 0u64;
        let mut chosen = active[0];
        for ch in &active {
            acc += u64::from(ch.weight);
            if tick < acc {
                chosen = ch;
                break;
            }
        }
        let seq = chosen.next_tx_seq.fetch_add(1, Ordering::Relaxed);
        let wire = wrap_channel_frame(seq, &session_bytes);
        // Never kill an active lane on `TrySendError::Full`; RaptorQ FEC recovers excess drops!
        let _ = chosen.sender.try_send(wire);
    }

    /// Flood `base_ctrl` across ALL attached active TX channels, stamping each TX channel's OWN
    /// `tx_channel_id` into `current_channel_id` and populating `channel_controls`!
    fn flood_control_message(&self, base_ctrl: &RrpitControlMessage) {
        let shared_controls = self.build_channel_controls();

        if let Some((tx_cid, ref seq_counter, ref f)) = self.override_send {
            let mut stamped = base_ctrl.clone();
            stamped.current_channel_id = tx_cid;
            stamped.channel_controls = shared_controls;
            let bytes = RrpitSessionPacket::Control(stamped).serialize();
            let seq = seq_counter.fetch_add(1, Ordering::Relaxed);
            f(wrap_channel_frame(seq, &bytes));
            return;
        }

        let channels = self.channels.read();
        for ch in channels.iter() {
            if ch.sender.is_closed() {
                continue;
            }
            let mut stamped = base_ctrl.clone();
            stamped.current_channel_id = ch.tx_channel_id;
            stamped.channel_controls = shared_controls.clone();
            let bytes = RrpitSessionPacket::Control(stamped).serialize();
            let seq = ch.next_tx_seq.fetch_add(1, Ordering::Relaxed);
            let wire = wrap_channel_frame(seq, &bytes);
            let _ = ch.sender.try_send(wire);
        }
    }

    fn close_all(&self) {
        for ch in self.channels.read().iter() {
            ch.sender.close();
        }
    }
}

// ============================================================================
// 2. Per-Traffic-Class Bidirectional Stream Session (Interactive / Background)
// ============================================================================

struct StreamEntry {
    data_tx: mpsc::Sender<Vec<u8>>,
    peer_window: Arc<SmuxPeerWindow>,
}

#[derive(Clone)]
struct StreamClassTuning {
    data_kind: u8,
    control_kind: u8,
    smux_version: u8,
    max_frame_size: usize,
    max_stream_buffer: u32,
    keep_alive_disabled: bool,
    keep_alive_interval: Duration,
    aggregation_max_frames: usize,
    aggregation_min_queue_frames: usize,
    shard_size: u16,
    max_data_shards_per_lane: u32,
    remote_max_data_shards_per_lane: u32,
    max_buffered_lanes: usize,
    initial_repair_ratio: f32,
    secondary_repair_ratio: f32,
    secondary_repair_min_burst: u32,
    tick_interval: Duration,
    keepalive_control_ticks: u64,
}

struct RrpitStreamSession {
    smux_version: u8,
    max_frame_size: usize,
    max_stream_buffer: u32,
    /// Client allocates odd stream IDs starting at 3 (`3, 5, 7, ...`, matching `xtaci/smux`).
    next_client_sid: AtomicU32,
    streams: Arc<DashMap<u32, StreamEntry>>,
    frame_tx: mpsc::Sender<SmuxFrame>,
    data_in_tx: mpsc::Sender<RrpitDataPacket>,
    ctrl_in_tx: mpsc::Sender<RrpitControlMessage>,
    cancel: CancellationToken,
}

impl RrpitStreamSession {
    fn spawn(
        tuning: StreamClassTuning,
        session_instance_id: [u8; 16],
        channel_manager: Arc<RrpitChannelManager>,
        on_inbound_stream: Option<(OnInboundConnection, ConnectionMeta)>,
        parent_cancel: CancellationToken,
    ) -> Arc<Self> {
        let cancel = parent_cancel.child_token();
        let streams: Arc<DashMap<u32, StreamEntry>> = Arc::new(DashMap::new());
        let (frame_tx, mut frame_rx) = mpsc::channel::<SmuxFrame>(1024);
        let (data_in_tx, mut data_in_rx) = mpsc::channel::<RrpitDataPacket>(2048);
        let (ctrl_in_tx, mut ctrl_in_rx) = mpsc::channel::<RrpitControlMessage>(256);

        // Shared Layer 4 `packetToStream` state between TX and RX so streams opened locally
        // (`locally_known_streams`) immediately allow peer replies without waiting for a peer SYN.
        let pts_state = Arc::new(Mutex::new(PacketToStreamState::new(tuning.shard_size)));

        // Shared RX reassembler feedback snapshot so the tick loop floods control updates & keepalives.
        let rx_feedback = Arc::new(Mutex::new((
            -1i64,      /* lane_ack_to */
            Vec::<u16>::new(), /* lane_seen_chunks */
        )));

        // ---- 1. TX + Tick + Control Flooding Task ----
        let tx_cancel = cancel.clone();
        let cm_tx = Arc::clone(&channel_manager);
        let pts_tx = Arc::clone(&pts_state);
        let fb_tx = Arc::clone(&rx_feedback);
        let t_tx = tuning.clone();

        tokio::spawn(async move {
            let mut next_lane_id: u64 = 0;
            let mut unacked_lanes: BTreeMap<u64, TransferLaneTx> = BTreeMap::new();
            let mut tick_count: u64 = 0;
            let mut last_ctrl_sent_tick: u64 = 0;
            let mut last_ctrl_state: Option<(i64, Vec<u16>)> = None;

            let mut tick_timer = tokio::time::interval(t_tx.tick_interval.max(Duration::from_millis(5)));
            tick_timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            loop {
                tokio::select! {
                    _ = tx_cancel.cancelled() => break,
                    maybe_ctrl = ctrl_in_rx.recv() => {
                        let Some(ctrl) = maybe_ctrl else { break; };
                        if ctrl.lane_ack_to >= 0 {
                            let ack_to = ctrl.lane_ack_to as u64;
                            unacked_lanes.retain(|&lid, _| lid > ack_to);
                        }
                        let base_lid = (ctrl.lane_ack_to + 1).max(0) as u64;
                        for (idx, &seen) in ctrl.lane_seen_chunks.iter().enumerate() {
                            let lid = base_lid + idx as u64;
                            let Some(tx_lane) = unacked_lanes.get_mut(&lid) else {
                                continue;
                            };
                            if seen == SEEN_CHUNKS_COMPLETION_SENTINEL {
                                tx_lane.peer_reconstructed = true;
                                tx_lane.peer_seen_chunks = seen;
                                continue;
                            }
                            if seen > tx_lane.peer_seen_chunks {
                                tx_lane.peer_seen_chunks = seen;
                            }
                            if tx_lane.finalized && !tx_lane.peer_reconstructed {
                                let target = tx_lane.total_data_shards.saturating_add(1);
                                let seen_u32 = u32::from(tx_lane.peer_seen_chunks);
                                if seen_u32 < target {
                                    let missing = target - seen_u32;
                                    let ratio = if t_tx.secondary_repair_ratio > 0.0 {
                                        t_tx.secondary_repair_ratio
                                    } else {
                                        0.5
                                    };
                                    let burst = ((missing as f32 * ratio).ceil() as u32)
                                        .max(t_tx.secondary_repair_min_burst.max(2))
                                        .min(16);
                                    for repair in tx_lane.generate_repair_packets(burst) {
                                        cm_tx.send_data_packet(&repair);
                                    }
                                }
                            }
                        }
                    }
                    _ = tick_timer.tick() => {
                        tick_count = tick_count.wrapping_add(1);

                        // Finalize any open streaming lane that has data shards so the peer learns
                        // `total_data_shards = K` and receives initial repair symbols!
                        let open_lid = unacked_lanes
                            .values()
                            .rev()
                            .find(|l| !l.finalized && l.data_shard_count() > 0)
                            .map(|l| l.lane_id);
                        if let Some(lid) = open_lid {
                            if let Some(lane) = unacked_lanes.get_mut(&lid) {
                                lane.finalize();
                                let k = lane.total_data_shards;
                                let init_cnt = if t_tx.initial_repair_ratio > 0.0 {
                                    ((k as f32 * t_tx.initial_repair_ratio.clamp(0.0, 2.0)).ceil() as u32).max(1)
                                } else {
                                    // Always send at least 1 repair symbol to communicate `total_data_shards = K`
                                    1
                                };
                                for repair in lane.generate_repair_packets(init_cnt) {
                                    cm_tx.send_data_packet(&repair);
                                }
                            }
                        } else if tick_count % 8 == 0 {
                            // Periodic opportunistic repair for oldest unacked incomplete lane
                            if let Some(oldest) = unacked_lanes
                                .values_mut()
                                .find(|l| l.finalized && !l.peer_reconstructed)
                            {
                                for repair in oldest.generate_repair_packets(1) {
                                    cm_tx.send_data_packet(&repair);
                                }
                            }
                        }

                        // Flood control messages on change OR every keepalive interval (~32 ticks)
                        if cm_tx.has_active_channels() {
                            let cur_fb = fb_tx.lock().clone();
                            let changed = last_ctrl_state.as_ref() != Some(&cur_fb);
                            let keepalive_due = tick_count.saturating_sub(last_ctrl_sent_tick)
                                >= t_tx.keepalive_control_ticks;
                            if changed || keepalive_due || last_ctrl_state.is_none() {
                                let ctrl = RrpitControlMessage {
                                    packet_kind: t_tx.control_kind,
                                    session_instance_id,
                                    current_channel_id: 0, // stamped per TX channel by flooder!
                                    lane_ack_to: cur_fb.0,
                                    lane_seen_chunks: cur_fb.1.clone(),
                                    channel_controls: Vec::new(), // populated by flooder!
                                };
                                cm_tx.flood_control_message(&ctrl);
                                last_ctrl_state = Some(cur_fb);
                                last_ctrl_sent_tick = tick_count;
                            }
                        }
                    }
                    maybe_frame = frame_rx.recv() => {
                        let Some(first) = maybe_frame else { break; };
                        let mut queued = vec![first];
                        while queued.len() < 32 {
                            let Ok(more) = frame_rx.try_recv() else { break; };
                            queued.push(more);
                        }

                        let messages = {
                            let mut pts = pts_tx.lock();
                            match pts.encode_outbound_frames(
                                &queued,
                                t_tx.aggregation_max_frames,
                                t_tx.aggregation_min_queue_frames,
                            ) {
                                Ok(m) => m,
                                Err(_) => continue,
                            }
                        };

                        for msg in messages {
                            // Find latest appendable lane or create a new one
                            let target_lid = unacked_lanes
                                .values()
                                .rev()
                                .next()
                                .filter(|l| l.is_appendable())
                                .map(|l| l.lane_id);

                            let lid = match target_lid {
                                Some(id) => id,
                                None => {
                                    while unacked_lanes.len() >= t_tx.max_buffered_lanes.max(32) {
                                        if let Some(&oldest) = unacked_lanes.keys().next() {
                                            unacked_lanes.remove(&oldest);
                                        } else {
                                            break;
                                        }
                                    }
                                    let id = next_lane_id;
                                    next_lane_id = next_lane_id.wrapping_add(1);
                                    unacked_lanes.insert(
                                        id,
                                        TransferLaneTx::new(
                                            t_tx.data_kind,
                                            id,
                                            t_tx.shard_size,
                                            t_tx.max_data_shards_per_lane,
                                        ),
                                    );
                                    id
                                }
                            };

                            if let Some(lane) = unacked_lanes.get_mut(&lid) {
                                if let Some(src_pkt) = lane.add_data(&msg) {
                                    cm_tx.send_data_packet(&src_pkt);
                                }
                                // Finalize immediately when full (`max_data_shards_per_lane`)
                                if lane.data_shard_count() >= t_tx.max_data_shards_per_lane {
                                    lane.finalize();
                                    let k = lane.total_data_shards;
                                    let init_cnt = if t_tx.initial_repair_ratio > 0.0 {
                                        ((k as f32 * t_tx.initial_repair_ratio.clamp(0.0, 2.0)).ceil() as u32).max(1)
                                    } else {
                                        0
                                    };
                                    for repair in lane.generate_repair_packets(init_cnt) {
                                        cm_tx.send_data_packet(&repair);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        });

        // ---- 2. Smux NOP Keepalive Task (both v1 & v2, default every 10s unless disabled) ----
        if !tuning.keep_alive_disabled && !tuning.keep_alive_interval.is_zero() {
            let ka_cancel = cancel.clone();
            let ka_tx = frame_tx.clone();
            let ka_ver = tuning.smux_version;
            let ka_interval = tuning.keep_alive_interval;
            tokio::spawn(async move {
                let mut ticker = tokio::time::interval(ka_interval);
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                // Consume initial immediate tick
                ticker.tick().await;
                loop {
                    tokio::select! {
                        _ = ka_cancel.cancelled() => break,
                        _ = ticker.tick() => {
                            if ka_tx.try_send(SmuxFrame::nop(ka_ver)).is_err()
                                && ka_tx.is_closed()
                            {
                                break;
                            }
                        }
                    }
                }
            });
        }

        // ---- 3. RX Task: TransferLane (RaptorQ Al=1) -> discrete messages -> packetToStream -> Smux ----
        let rx_cancel = cancel.clone();
        let streams_rx = Arc::clone(&streams);
        let frame_tx_for_srv = frame_tx.clone();
        let pts_rx = Arc::clone(&pts_state);
        let fb_rx = Arc::clone(&rx_feedback);
        let t_rx = tuning.clone();

        tokio::spawn(async move {
            let mut reassembler = RaptorqLaneReassembler::new(
                t_rx.shard_size,
                t_rx.max_buffered_lanes,
                t_rx.remote_max_data_shards_per_lane,
            );

            loop {
                tokio::select! {
                    _ = rx_cancel.cancelled() => break,
                    maybe_data = data_in_rx.recv() => {
                        let Some(data_pkt) = maybe_data else { break; };
                        let discrete_messages = reassembler.ingest_packet(data_pkt);

                        // Update shared control feedback snapshot for TX control flooder
                        {
                            let mut fb = fb_rx.lock();
                            fb.0 = reassembler.lane_ack_to();
                            fb.1 = reassembler.build_lane_seen_chunks();
                        }

                        for msg in discrete_messages {
                            let ordered_frames = {
                                let mut pts = pts_rx.lock();
                                match pts.ingest_message(&msg) {
                                    Ok(f) => f,
                                    Err(_) => continue,
                                }
                            };
                            for frame in ordered_frames {
                                match frame.cmd {
                                    SmuxCmd::Syn => {
                                        if let Some((ref cb, ref base_meta)) = on_inbound_stream {
                                            if !streams_rx.contains_key(&frame.stream_id) {
                                                let (d_tx, d_rx) = mpsc::channel::<Vec<u8>>(512);
                                                let peer_window = SmuxPeerWindow::new();
                                                streams_rx.insert(
                                                    frame.stream_id,
                                                    StreamEntry {
                                                        data_tx: d_tx,
                                                        peer_window: Arc::clone(&peer_window),
                                                    },
                                                );
                                                let s = SmuxStream::new(
                                                    frame.version,
                                                    frame.stream_id,
                                                    frame_tx_for_srv.clone(),
                                                    d_rx,
                                                    t_rx.max_frame_size,
                                                    t_rx.max_stream_buffer,
                                                    peer_window,
                                                );
                                                cb(Box::new(s), base_meta.clone());
                                            }
                                        }
                                    }
                                    SmuxCmd::Psh => {
                                        if let Some(entry) = streams_rx.get(&frame.stream_id) {
                                            if !frame.payload.is_empty() {
                                                let tx = entry.data_tx.clone();
                                                drop(entry);
                                                let _ = tx.send(frame.payload).await;
                                            }
                                        }
                                    }
                                    SmuxCmd::Fin => {
                                        if let Some((_, entry)) = streams_rx.remove(&frame.stream_id) {
                                            entry.peer_window.mark_closed();
                                            let _ = entry.data_tx.send(Vec::new()).await;
                                        }
                                    }
                                    SmuxCmd::Upd => {
                                        if let Some((consumed, window)) = frame.parse_upd_payload() {
                                            if let Some(entry) = streams_rx.get(&frame.stream_id) {
                                                entry.peer_window.update(consumed, window);
                                            }
                                        }
                                    }
                                    SmuxCmd::Nop => {}
                                }
                            }
                        }
                    }
                }
            }
        });

        Arc::new(Self {
            smux_version: tuning.smux_version,
            max_frame_size: tuning.max_frame_size,
            max_stream_buffer: tuning.max_stream_buffer,
            next_client_sid: AtomicU32::new(3),
            streams,
            frame_tx,
            data_in_tx,
            ctrl_in_tx,
            cancel,
        })
    }

    async fn open_client_stream(&self) -> V2Result<SmuxStream> {
        let sid = self.next_client_sid.fetch_add(2, Ordering::Relaxed);
        let (d_tx, d_rx) = mpsc::channel::<Vec<u8>>(512);
        let peer_window = SmuxPeerWindow::new();
        self.streams.insert(
            sid,
            StreamEntry {
                data_tx: d_tx,
                peer_window: Arc::clone(&peer_window),
            },
        );

        self.frame_tx
            .send(SmuxFrame {
                version: self.smux_version,
                cmd: SmuxCmd::Syn,
                stream_id: sid,
                payload: Vec::new(),
            })
            .await
            .map_err(|_| V2Error::PipeClosed)?;

        Ok(SmuxStream::new(
            self.smux_version,
            sid,
            self.frame_tx.clone(),
            d_rx,
            self.max_frame_size,
            self.max_stream_buffer,
            peer_window,
        ))
    }

    fn is_closed(&self) -> bool {
        self.cancel.is_cancelled() || self.frame_tx.is_closed()
    }
}

// ============================================================================
// 3. Full Dual-Session Manager (Interactive + Background + ChannelManager)
// ============================================================================

struct RrpitTransportSession {
    interactive: Arc<RrpitStreamSession>,
    background: Arc<RrpitStreamSession>,
    channel_manager: Arc<RrpitChannelManager>,
    cancel: CancellationToken,
}

impl RrpitTransportSession {
    fn spawn(
        interactive_tuning: StreamClassTuning,
        background_tuning: StreamClassTuning,
        odd_channel_ids: bool,
        send_override: Option<Arc<dyn Fn(Vec<u8>) + Send + Sync + 'static>>,
        on_inbound_stream: Option<(OnInboundConnection, ConnectionMeta)>,
        parent_cancel: CancellationToken,
    ) -> Arc<Self> {
        let cancel = parent_cancel.child_token();
        let channel_manager = Arc::new(RrpitChannelManager::new(odd_channel_ids, send_override));

        let mut instance_id = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut instance_id);

        let interactive = RrpitStreamSession::spawn(
            interactive_tuning,
            instance_id,
            Arc::clone(&channel_manager),
            on_inbound_stream.clone(),
            cancel.clone(),
        );
        let background = RrpitStreamSession::spawn(
            background_tuning,
            instance_id,
            Arc::clone(&channel_manager),
            on_inbound_stream,
            cancel.clone(),
        );

        Arc::new(Self {
            interactive,
            background,
            channel_manager,
            cancel,
        })
    }

    fn dispatch_wire_frame(&self, ch: Option<&Arc<ManagedChannel>>, wire_frame: &[u8]) {
        let Some((ch_seq, payload)) = unwrap_channel_frame(wire_frame) else {
            return;
        };
        self.channel_manager.record_rx_packet(ch, ch_seq);

        let Some(sess_pkt) = RrpitSessionPacket::deserialize(payload) else {
            return;
        };
        match sess_pkt {
            RrpitSessionPacket::Data(data_pkt) => match data_pkt.packet_kind {
                PACKET_KIND_INTERACTIVE_STREAM_DATA => {
                    let _ = self.interactive.data_in_tx.try_send(data_pkt);
                }
                PACKET_KIND_BACKGROUND_STREAM_DATA => {
                    let _ = self.background.data_in_tx.try_send(data_pkt);
                }
                _ => {}
            },
            RrpitSessionPacket::Control(mut ctrl) => {
                // Learn peer's TX channel_id on this physical channel!
                self.channel_manager
                    .learn_peer_channel_id(ch, ctrl.current_channel_id);
                // Strip channel-level metadata before handing lane control to mono-session
                // (matching Go `rrpitChannelManager/manager.go:316-324`).
                ctrl.current_channel_id = 0;
                ctrl.channel_controls.clear();
                match ctrl.packet_kind {
                    PACKET_KIND_INTERACTIVE_STREAM_CONTROL => {
                        let _ = self.interactive.ctrl_in_tx.try_send(ctrl);
                    }
                    PACKET_KIND_BACKGROUND_STREAM_CONTROL => {
                        let _ = self.background.ctrl_in_tx.try_send(ctrl);
                    }
                    _ => {}
                }
            }
        }
    }

    fn attach_dtls_channel(self: &Arc<Self>, ch: dtls::DtlsPacketChannel, weight: u32) {
        let (sender, mut rx, _id, _local, _remote) = ch.split();
        let managed = self.channel_manager.attach(sender, weight);
        let sess = Arc::clone(self);
        let cancel = self.cancel.clone();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    maybe_wire = rx.recv() => {
                        let Some(wire_frame) = maybe_wire else { break; };
                        sess.dispatch_wire_frame(Some(&managed), &wire_frame);
                    }
                }
            }
        });
    }

    async fn open_client_stream(&self, background: bool) -> V2Result<SmuxStream> {
        if background {
            self.background.open_client_stream().await
        } else {
            self.interactive.open_client_stream().await
        }
    }

    fn is_closed(&self) -> bool {
        self.cancel.is_cancelled() || self.interactive.is_closed() || self.background.is_closed()
    }

    fn close(&self) {
        self.cancel.cancel();
        self.channel_manager.close_all();
    }
}

// ============================================================================
// 4. Config Resolution, Client Pool, Listener & `TransportPlugin` Impl
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct RrpitPoolKey {
    target: SocketAddr,
    config_hash: [u8; 32],
    sock_mark: u32,
    proxy_tag: Option<String>,
}

struct RrpitClientPool {
    sessions: DashMap<RrpitPoolKey, Arc<RrpitTransportSession>>,
    dial_lock: tokio::sync::Mutex<()>,
}

#[async_trait]
impl TransientLifecycle for RrpitClientPool {
    fn as_any(&self) -> &(dyn std::any::Any + Send + Sync) {
        self
    }

    async fn close_transient(&self) -> V2Result<()> {
        for entry in self.sessions.iter() {
            entry.value().close();
        }
        self.sessions.clear();
        Ok(())
    }
}

struct CompositeRrpitListener {
    local_addr: Option<SocketAddr>,
    listeners: Vec<BoxedTransportListener>,
    cancel: CancellationToken,
}

#[async_trait]
impl TransportListener for CompositeRrpitListener {
    fn local_addr(&self) -> Option<SocketAddr> {
        self.local_addr
    }

    async fn close(&self) -> V2Result<()> {
        self.cancel.cancel();
        for ln in &self.listeners {
            let _ = ln.close().await;
        }
        Ok(())
    }
}

impl Drop for CompositeRrpitListener {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

fn extract_rrpit_config(stream_config: Option<&StreamConfig>) -> V2Result<RrpitConfig> {
    Ok(
        internet::extract_transport_settings::<RrpitConfig>(stream_config, &["rrpit"])?
            .unwrap_or_default(),
    )
}

#[derive(Clone)]
struct RrpitResolvedTuning {
    interactive: StreamClassTuning,
    background: StreamClassTuning,
    odd_channel_ids: bool,
}

fn apply_reconstruction_override(
    base: &mut StreamClassTuning,
    rec: &SessionReconstructionSetting,
) {
    if rec.initial_repair_shard_ratio > 0.0 {
        base.initial_repair_ratio = rec.initial_repair_shard_ratio;
    }
    if rec.secondary_repair_shard_ratio > 0.0 {
        base.secondary_repair_ratio = rec.secondary_repair_shard_ratio;
    }
    if rec.secondary_repair_min_burst > 0 {
        base.secondary_repair_min_burst = rec.secondary_repair_min_burst as u32;
    }
}

fn apply_class_override(base: &mut StreamClassTuning, class: &SessionClassSetting) {
    if class.max_data_shards_per_lane > 0 {
        base.max_data_shards_per_lane = class.max_data_shards_per_lane as u32;
    }
    if class.max_buffered_lanes > 0 {
        base.max_buffered_lanes = class.max_buffered_lanes as usize;
    }
    if class.remote_max_data_shards_per_lane > 0 {
        base.remote_max_data_shards_per_lane = class.remote_max_data_shards_per_lane as u32;
    }
    if let Some(ref rec) = class.reconstruction {
        apply_reconstruction_override(base, rec);
    }
}

fn resolve_rrpit_tuning(cfg: &RrpitConfig) -> RrpitResolvedTuning {
    // Delta 13: default smux_version when 0 MUST be 1 (matching Go `smux.DefaultConfig()`!).
    let smux_version = cfg
        .adaptor
        .as_ref()
        .map(|a| a.smux_version)
        .filter(|&v| v == 1 || v == 2)
        .unwrap_or(i32::from(SMUX_DEFAULT_VERSION)) as u8;

    // Delta 8: default shard_size = 1200, valid range 3..=65535 (NO 1088 clamp or alignment!).
    let shard_size = cfg
        .lane
        .as_ref()
        .map(|l| l.shard_size)
        .filter(|&s| s >= 3 && s <= i32::from(u16::MAX))
        .map_or(DEFAULT_LANE_SHARD_SIZE, |s| s as u16);

    // Delta 12: clamp max_frame_size to `shard_size - 18` so every smux frame fits cleanly
    // inside a single shard (`2B len + 8B seq + 8B smux_hdr + payload <= shard_size`)!
    let max_smux_payload = max_smux_payload_for_shard_size(shard_size).max(1);
    let configured_max_frame = cfg
        .adaptor
        .as_ref()
        .map(|a| a.max_frame_size)
        .filter(|&s| s > 0)
        .map(|s| s as usize);
    let max_frame_size = configured_max_frame
        .map_or(max_smux_payload, |s| s.min(max_smux_payload))
        .max(1);

    let max_stream_buffer = cfg
        .adaptor
        .as_ref()
        .map(|a| a.max_stream_buffer)
        .filter(|&s| s > 0)
        .map_or(SMUX_DEFAULT_MAX_STREAM_BUFFER, |s| s as u32);
    let keep_alive_disabled = cfg
        .adaptor
        .as_ref()
        .is_some_and(|a| a.keep_alive_disabled);
    let keep_alive_interval = cfg
        .adaptor
        .as_ref()
        .map(|a| a.keep_alive_interval)
        .filter(|&ns| ns > 0)
        .map_or(DEFAULT_SMUX_KEEPALIVE_INTERVAL, |ns| {
            Duration::from_nanos(ns as u64)
        });

    let agg_max = cfg
        .adaptor
        .as_ref()
        .map(|a| a.aggregation_max_frames)
        .filter(|&v| v > 1)
        .map_or(0, |v| (v as usize).min(255));
    let agg_min = cfg
        .adaptor
        .as_ref()
        .map(|a| a.aggregation_min_queue_frames)
        .filter(|&v| v >= 2)
        .map_or(if agg_max > 1 { 2 } else { 0 }, |v| v as usize);

    let max_data_shards_per_lane = cfg
        .lane
        .as_ref()
        .map(|l| l.max_data_shards_per_lane)
        .filter(|&n| n > 0)
        .map_or(DEFAULT_MAX_DATA_SHARDS_PER_LANE, |n| n as u32);
    let remote_max_data_shards_per_lane = cfg
        .lane
        .as_ref()
        .map(|l| l.remote_max_data_shards_per_lane)
        .filter(|&n| n > 0)
        .map_or(0u32, |n| n as u32);
    let max_buffered_lanes = cfg
        .lane
        .as_ref()
        .map(|l| l.max_buffered_lanes)
        .filter(|&n| n > 0)
        .map_or(DEFAULT_MAX_BUFFERED_LANES, |n| n as usize);

    let tick_interval = cfg
        .session_mgr
        .as_ref()
        .map(|m| m.timestamp_interval)
        .filter(|&ns| ns > 0)
        .map_or(DEFAULT_TICK_INTERVAL, |ns| Duration::from_nanos(ns as u64));
    let keepalive_control_ticks = cfg
        .session_mgr
        .as_ref()
        .map(|m| m.manager_hosted_control_keepalive_interval_ticks)
        .filter(|&t| t > 0)
        .map_or(DEFAULT_KEEPALIVE_CONTROL_TICKS, |t| t as u64);

    let mut base = StreamClassTuning {
        data_kind: PACKET_KIND_INTERACTIVE_STREAM_DATA,
        control_kind: PACKET_KIND_INTERACTIVE_STREAM_CONTROL,
        smux_version,
        max_frame_size,
        max_stream_buffer,
        keep_alive_disabled,
        keep_alive_interval,
        aggregation_max_frames: 0,
        aggregation_min_queue_frames: 0,
        shard_size,
        max_data_shards_per_lane,
        remote_max_data_shards_per_lane,
        max_buffered_lanes,
        initial_repair_ratio: 0.0,
        secondary_repair_ratio: 0.5,
        secondary_repair_min_burst: 2,
        tick_interval,
        keepalive_control_ticks,
    };

    if let Some(ref rec) = cfg.session.as_ref().and_then(|s| s.reconstruction.as_ref()) {
        apply_reconstruction_override(&mut base, rec);
    }

    let mut interactive = base.clone();
    interactive.data_kind = PACKET_KIND_INTERACTIVE_STREAM_DATA;
    interactive.control_kind = PACKET_KIND_INTERACTIVE_STREAM_CONTROL;
    interactive.aggregation_max_frames = agg_max;
    interactive.aggregation_min_queue_frames = agg_min;
    if let Some(ref ic) = cfg.interactive_session {
        apply_class_override(&mut interactive, ic);
    }

    let mut background = base;
    background.data_kind = PACKET_KIND_BACKGROUND_STREAM_DATA;
    background.control_kind = PACKET_KIND_BACKGROUND_STREAM_CONTROL;
    if let Some(ref bc) = cfg.background_session {
        apply_class_override(&mut background, bc);
    }

    let odd_channel_ids = cfg.session.as_ref().is_some_and(|s| s.odd_channel_ids);

    RrpitResolvedTuning {
        interactive,
        background,
        odd_channel_ids,
    }
}

#[derive(Clone)]
struct ResolvedRrpitChannel {
    addr: SocketAddr,
    weight: u32,
    dtls_cfg: DtlsConfig,
}

fn resolve_rrpit_channels(
    cfg: &RrpitConfig,
    fallback_addr: SocketAddr,
) -> Vec<ResolvedRrpitChannel> {
    let mut channels = Vec::new();
    for ch in &cfg.channels {
        let Some(any) = &ch.channel else {
            continue;
        };
        let Ok(dtls_ch) = unpack_any::<DtlsudpChannel>(any) else {
            continue;
        };
        let ip = match dtls_ch.ip.len() {
            4 => IpAddr::V4(Ipv4Addr::new(
                dtls_ch.ip[0],
                dtls_ch.ip[1],
                dtls_ch.ip[2],
                dtls_ch.ip[3],
            )),
            16 => {
                let arr: [u8; 16] = dtls_ch.ip.as_slice().try_into().unwrap();
                IpAddr::V6(Ipv6Addr::from(arr))
            }
            _ => dtls_ch
                .ip_addr
                .parse::<IpAddr>()
                .unwrap_or_else(|_| fallback_addr.ip()),
        };
        let port = if dtls_ch.port > 0 {
            dtls_ch.port as u16
        } else {
            fallback_addr.port()
        };
        let weight = ch.setting.as_ref().map_or(1u32, |s| s.weight.max(1) as u32);
        let mtu = ch
            .setting
            .as_ref()
            .map(|s| s.mtu)
            .filter(|&m| m >= 256)
            .unwrap_or(1200);
        // Delta 1: empty password MUST remain `b""` (NEVER substitute a default string!)
        let psk = dtls_ch.password.as_bytes().to_vec();
        let replay = if dtls_ch.replay_protection_window > 0 {
            dtls_ch.replay_protection_window
        } else {
            128
        };
        // Delta 1: default DTLS cipher_suite when unset (`0`) = `0` (`0xC037` ECDHE-PSK-AES128-CBC-SHA256)!
        let cipher_suite = dtls_ch.cipher_suite;
        channels.push(ResolvedRrpitChannel {
            addr: SocketAddr::new(ip, port),
            weight,
            dtls_cfg: DtlsConfig {
                mode: DtlsMode::Psk as i32,
                psk,
                mtu,
                replay_protection_window: replay,
                cipher_suite,
            },
        });
    }
    if channels.is_empty() {
        channels.push(ResolvedRrpitChannel {
            addr: fallback_addr,
            weight: 1,
            dtls_cfg: DtlsConfig {
                mode: DtlsMode::Psk as i32,
                psk: Vec::new(),
                mtu: 1200,
                replay_protection_window: 128,
                cipher_suite: DtlsCipherSuite::EcdhePskAes128CbcSha256 as i32,
            },
        });
    }
    channels
}

#[async_trait]
impl TransportPlugin for RrpitTransport {
    fn protocol_name(&self) -> &'static str {
        "rrpit"
    }

    fn handles_own_security(&self) -> bool {
        true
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
        let tuning = resolve_rrpit_tuning(&cfg);
        let is_background = ctx
            .content
            .attributes
            .get(RRPIT_SESSION_CLASS_ATTR)
            .map(String::as_str)
            == Some("background");

        let udp_dest = Destination::new(Network::Udp, dest.address.clone(), dest.port);
        let addrs = sockopt::resolve_destination_addrs_with_ctx(ctx, &udp_dest, instance).await?;
        let primary_target = *addrs
            .first()
            .ok_or_else(|| V2Error::NotFound(format!("unable to resolve `{udp_dest}`")))?;

        let pool_key = RrpitPoolKey {
            target: primary_target,
            config_hash: internet::stream_config_pool_hash(stream_config),
            sock_mark: ctx.sockopt.mark,
            proxy_tag: tagged::get_transport_layer_proxy_tag(ctx).map(ToOwned::to_owned),
        };

        let pool = env
            .transient_storage()
            .get_or_insert_lifecycle("rrpit-client-pool", || {
                Arc::new(RrpitClientPool {
                    sessions: DashMap::new(),
                    dial_lock: tokio::sync::Mutex::new(()),
                })
            });

        if let Some(existing) = pool.sessions.get(&pool_key) {
            let sess = Arc::clone(existing.value());
            drop(existing);
            if !sess.is_closed() {
                if let Ok(stream) = sess.open_client_stream(is_background).await {
                    let meta = ConnectionMeta {
                        remote_addr: Some(primary_target),
                        ..Default::default()
                    };
                    return Ok((Box::new(stream), meta));
                }
            }
            pool.sessions
                .remove_if(&pool_key, |_, cur| Arc::ptr_eq(cur, &sess));
        }

        let _guard = pool.dial_lock.lock().await;
        if let Some(existing) = pool.sessions.get(&pool_key) {
            let sess = Arc::clone(existing.value());
            drop(existing);
            if !sess.is_closed() {
                if let Ok(stream) = sess.open_client_stream(is_background).await {
                    let meta = ConnectionMeta {
                        remote_addr: Some(primary_target),
                        ..Default::default()
                    };
                    return Ok((Box::new(stream), meta));
                }
            }
            pool.sessions
                .remove_if(&pool_key, |_, cur| Arc::ptr_eq(cur, &sess));
        }

        let channel_specs = resolve_rrpit_channels(&cfg, primary_target);
        let sock_cfg = stream_config.and_then(|sc| sc.socket_settings.as_ref());

        // Generate 16-byte transport session ID encoded into each DTLS channel's PSK identity
        let mut session_id = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut session_id);
        let identity = encode_transport_session_identity(&session_id);

        let mut dialed_channels = Vec::with_capacity(channel_specs.len());
        let mut local_addr = None;
        for spec in &channel_specs {
            let ch_dest = Destination::from_socket_addr(Network::Udp, spec.addr);
            let ch = dtls::dial_dtls_packet_channel(
                ctx,
                ch_dest,
                &spec.dtls_cfg,
                identity.clone(),
                sock_cfg,
                env,
                instance,
            )
            .await?;
            if local_addr.is_none() {
                local_addr = ch.local_addr();
            }
            dialed_channels.push((ch, spec.weight));
        }

        let mux_sess = RrpitTransportSession::spawn(
            tuning.interactive,
            tuning.background,
            tuning.odd_channel_ids,
            None,
            None,
            env.instance_cancel().clone(),
        );
        for (ch, weight) in dialed_channels {
            mux_sess.attach_dtls_channel(ch, weight);
        }

        let stream = mux_sess.open_client_stream(is_background).await?;
        pool.sessions.insert(pool_key.clone(), Arc::clone(&mux_sess));

        let pool_weak = Arc::downgrade(&pool);
        let sess_weak = Arc::downgrade(&mux_sess);
        let cancel_watch = mux_sess.cancel.clone();
        tokio::spawn(async move {
            cancel_watch.cancelled().await;
            if let Some(p) = pool_weak.upgrade() {
                p.sessions
                    .remove_if(&pool_key, |_, cur| Weak::ptr_eq(&Arc::downgrade(cur), &sess_weak));
            }
        });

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
        let tuning = Arc::new(resolve_rrpit_tuning(&cfg));
        let sock_cfg = stream_config.and_then(|sc| sc.socket_settings.as_ref());

        let fallback_sa = tcp::bind_destination_to_socket_addr(&bind_addr);
        let channel_specs = resolve_rrpit_channels(&cfg, fallback_sa);
        let cancel = env.instance_cancel().child_token();

        // Multi-lane server session table keyed by authenticated 16-byte `session_id` carried
        // inside each DTLS channel's ClientKeyExchange PSK identity (`"RRPT\x01" || session_id[16]`).
        let sessions: Arc<DashMap<[u8; 16], Arc<RrpitTransportSession>>> = Arc::new(DashMap::new());
        let mut sub_listeners: Vec<BoxedTransportListener> =
            Vec::with_capacity(channel_specs.len());
        let mut primary_local_addr = None;

        for spec in channel_specs {
            let sessions_c = Arc::clone(&sessions);
            let tuning_c = Arc::clone(&tuning);
            let on_conn_c = Arc::clone(&on_conn);
            let parent_cancel = cancel.clone();
            let weight = spec.weight;

            let dtls_ln = dtls::listen_dtls_packet_channels(
                spec.addr,
                &spec.dtls_cfg,
                sock_cfg,
                env,
                Arc::new(move |ch: dtls::DtlsPacketChannel| {
                    let Some(session_id) = decode_transport_session_identity(ch.client_identity())
                    else {
                        return;
                    };
                    let meta = ConnectionMeta {
                        local_addr: ch.local_addr(),
                        remote_addr: Some(ch.remote_addr()),
                        ..Default::default()
                    };
                    let sess = if let Some(existing) = sessions_c.get(&session_id) {
                        let s = Arc::clone(existing.value());
                        drop(existing);
                        if !s.is_closed() {
                            s
                        } else {
                            // Delta 7: Do NOT invert `odd_channel_ids` on server!
                            let created = RrpitTransportSession::spawn(
                                tuning_c.interactive.clone(),
                                tuning_c.background.clone(),
                                tuning_c.odd_channel_ids,
                                None,
                                Some((Arc::clone(&on_conn_c), meta)),
                                parent_cancel.clone(),
                            );
                            sessions_c.insert(session_id, Arc::clone(&created));
                            created
                        }
                    } else {
                        // Delta 7: Do NOT invert `odd_channel_ids` on server!
                        let created = RrpitTransportSession::spawn(
                            tuning_c.interactive.clone(),
                            tuning_c.background.clone(),
                            tuning_c.odd_channel_ids,
                            None,
                            Some((Arc::clone(&on_conn_c), meta)),
                            parent_cancel.clone(),
                        );
                        sessions_c.insert(session_id, Arc::clone(&created));
                        created
                    };
                    sess.attach_dtls_channel(ch, weight);
                }),
            )
            .await?;

            if primary_local_addr.is_none() {
                primary_local_addr = dtls_ln.local_addr();
            }
            sub_listeners.push(dtls_ln);
        }

        Ok(Box::new(CompositeRrpitListener {
            local_addr: primary_local_addr,
            listeners: sub_listeners,
            cancel,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::BytesMut;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use v2ray_common::Address;
    use v2ray_proto::pack_any;
    use v2ray_proto::v2ray::core::transport::internet::{
        rrpit::transport::{
            AdaptorSetting, Channel, ChannelSetting, LaneSetting, SessionSetting,
        },
        TransportConfig,
    };

    #[test]
    fn test_rrpit_defaults_go_parity() {
        let cfg = RrpitConfig::default();
        let tuning = resolve_rrpit_tuning(&cfg);
        // Delta 13: default smux_version = 1
        assert_eq!(tuning.interactive.smux_version, 1);
        assert_eq!(tuning.background.smux_version, 1);
        // Delta 8: default shard_size = 1200 (NO 1088 clamp!)
        assert_eq!(tuning.interactive.shard_size, 1200);
        // Delta 12: max_smux_payload = 1200 - 18 = 1182
        assert_eq!(tuning.interactive.max_frame_size, 1182);
        // Delta 1: empty password stays b"", default cipher suite = 0 (0xC037)
        let chs = resolve_rrpit_channels(&cfg, "127.0.0.1:4433".parse().unwrap());
        assert_eq!(chs.len(), 1);
        assert!(chs[0].dtls_cfg.psk.is_empty());
        assert_eq!(
            chs[0].dtls_cfg.cipher_suite,
            DtlsCipherSuite::EcdhePskAes128CbcSha256 as i32
        );
        // Non-multiple-of-8 shard size (e.g. 1203) is preserved without rounding!
        let odd_cfg = RrpitConfig {
            lane: Some(LaneSetting {
                shard_size: 1203,
                ..Default::default()
            }),
            adaptor: Some(AdaptorSetting {
                max_frame_size: 4096, // must clamp to 1203 - 18 = 1185!
                ..Default::default()
            }),
            ..Default::default()
        };
        let odd_tuning = resolve_rrpit_tuning(&odd_cfg);
        assert_eq!(odd_tuning.interactive.shard_size, 1203);
        assert_eq!(odd_tuning.interactive.max_frame_size, 1185);
    }

    #[test]
    fn test_rrpit_go_aligned_channel_data_and_control_wire_codec() {
        let sid = [0xABu8; 16];
        let id_bytes = encode_transport_session_identity(&sid);
        assert_eq!(id_bytes.len(), 21);
        assert_eq!(&id_bytes[0..5], b"RRPT\x01");
        assert_eq!(decode_transport_session_identity(&id_bytes), Some(sid));
        assert!(decode_transport_session_identity(b"BAD!").is_none());

        let data_pkt = RrpitSessionPacket::Data(RrpitDataPacket {
            packet_kind: PACKET_KIND_INTERACTIVE_STREAM_DATA,
            lane_id: 42,
            total_data_shards: 0, // streaming source shard!
            seq: 3,
            data: b"raptorq-shard-payload".to_vec(),
        });
        let raw_data = data_pkt.serialize();
        let framed = wrap_channel_frame(99, &raw_data);
        let (seq, inner) = unwrap_channel_frame(&framed).unwrap();
        assert_eq!(seq, 99);
        assert_eq!(RrpitSessionPacket::deserialize(inner).unwrap(), data_pkt);

        // Background control packet
        let ctrl_pkt = RrpitSessionPacket::Control(RrpitControlMessage {
            packet_kind: PACKET_KIND_BACKGROUND_STREAM_CONTROL,
            session_instance_id: [0x55u8; 16],
            current_channel_id: 3,
            lane_ack_to: 11,
            lane_seen_chunks: vec![SEEN_CHUNKS_COMPLETION_SENTINEL, 4, 0],
            channel_controls: vec![ChannelControlRecord {
                channel_id: 1,
                total_packet_received: 500,
                last_sequence_number_received: 512,
            }],
        });
        let raw_ctrl = ctrl_pkt.serialize();
        assert_eq!(RrpitSessionPacket::deserialize(&raw_ctrl).unwrap(), ctrl_pkt);
    }

    #[test]
    fn test_packet_to_stream_single_batch_and_per_stream_reordering() {
        let mut tx = PacketToStreamState::new(1200);
        let mut rx = PacketToStreamState::new(1200);

        // Stream 3: SYN (seq 0), PSH "hello" (seq 1), PSH " world" (seq 2)
        let f_syn = SmuxFrame {
            version: 1,
            cmd: SmuxCmd::Syn,
            stream_id: 3,
            payload: vec![],
        };
        let f_p1 = SmuxFrame {
            version: 1,
            cmd: SmuxCmd::Psh,
            stream_id: 3,
            payload: b"hello".to_vec(),
        };
        let f_p2 = SmuxFrame {
            version: 1,
            cmd: SmuxCmd::Psh,
            stream_id: 3,
            payload: b" world".to_vec(),
        };
        // Stream 0: NOP (seq 0)
        let f_nop = SmuxFrame::nop(1);

        // Encode single messages
        let m_syn = tx.encode_outbound(&f_syn).unwrap();
        let m_p1 = tx.encode_outbound(&f_p1).unwrap();
        let m_p2 = tx.encode_outbound(&f_p2).unwrap();
        let m_nop = tx.encode_outbound(&f_nop).unwrap();

        // Verify exact wire layout: [stream_frame_seq: u64 BE][smux_frame]
        assert_eq!(&m_syn[..8], &0u64.to_be_bytes());
        assert_eq!(&m_p1[..8], &1u64.to_be_bytes());
        assert_eq!(&m_p2[..8], &2u64.to_be_bytes());
        assert_eq!(&m_nop[..8], &0u64.to_be_bytes());

        // Deliver OUT OF ORDER to RX: p2, p1, nop, syn!
        // p2 and p1 must wait until SYN (seq 0) arrives; NOP (sid 0) delivers immediately!
        assert!(rx.ingest_message(&m_p2).unwrap().is_empty());
        assert!(rx.ingest_message(&m_p1).unwrap().is_empty());
        assert_eq!(rx.ingest_message(&m_nop).unwrap(), vec![f_nop.clone()]);
        let delivered = rx.ingest_message(&m_syn).unwrap();
        assert_eq!(delivered, vec![f_syn, f_p1, f_p2]);

        // Test batched encoding (`0xFFFF_FFFF_FFFF_FFFF || count || (len || seq || smux) * count`)
        let f_b1 = SmuxFrame {
            version: 1,
            cmd: SmuxCmd::Psh,
            stream_id: 3,
            payload: b"batch-1".to_vec(),
        };
        let f_b2 = SmuxFrame {
            version: 1,
            cmd: SmuxCmd::Psh,
            stream_id: 3,
            payload: b"batch-2".to_vec(),
        };
        let batched = tx
            .encode_outbound_frames(&[f_b1.clone(), f_b2.clone()], 4, 2)
            .unwrap();
        assert_eq!(batched.len(), 1);
        assert_eq!(&batched[0][..8], &ADAPTOR_BATCH_MARKER.to_be_bytes());
        assert_eq!(batched[0][8], 2);
        let decoded_batch = rx.ingest_message(&batched[0]).unwrap();
        assert_eq!(decoded_batch, vec![f_b1, f_b2]);
    }

    #[test]
    fn test_raptorq_al1_repair_offset_0_streaming_completion_and_dead_lane_skip() {
        // Use non-multiple-of-8 shard size (259B) to verify Al=1 works for arbitrary shard sizes!
        let shard_size = 259u16;
        let messages: Vec<Vec<u8>> = (0..12)
            .map(|i| format!("discrete-msg-{i:02}-payload").into_bytes())
            .collect();

        let (tx_lane, shards) = TransferLaneTx::build_from_messages(
            PACKET_KIND_INTERACTIVE_STREAM_DATA,
            0,
            &messages,
            shard_size,
            0.6,
        )
        .unwrap();

        // Verify streaming source shards carry `total_data_shards == 0` and first repair has
        // `total_data_shards == 12` and `seq == 12` (start_repair_offset = 0)!
        assert_eq!(tx_lane.total_data_shards, 12);
        for i in 0..12 {
            assert_eq!(shards[i].total_data_shards, 0);
            assert_eq!(shards[i].seq, i as u32);
        }
        assert_eq!(shards[12].total_data_shards, 12);
        assert_eq!(shards[12].seq, 12);
        assert_eq!(shards[12].data.len(), usize::from(shard_size));

        // Drop every 3rd packet (~33% loss) and feed remaining packets in reverse order!
        let mut reassembler = RaptorqLaneReassembler::new(shard_size, 32, 0);
        let mut recovered = Vec::new();
        for (idx, shard) in shards.iter().enumerate().rev() {
            if idx % 3 == 0 {
                continue;
            }
            let out = reassembler.ingest_packet(shard.clone());
            if !out.is_empty() {
                recovered = out;
                break;
            }
        }
        assert_eq!(recovered, messages);
        assert_eq!(reassembler.lane_ack_to(), 0);

        // Test streaming lane completion (total_data_shards == 0 with remote_max_data_shards = 4)
        let mut stream_rx = RaptorqLaneReassembler::new(shard_size, 32, 4);
        let mut lane_tx = TransferLaneTx::new(PACKET_KIND_INTERACTIVE_STREAM_DATA, 0, shard_size, 4);
        let mut expected_stream_msgs = Vec::new();
        let mut got_stream_msgs = Vec::new();
        for i in 0..4 {
            let m = format!("stream-shard-{i}").into_bytes();
            expected_stream_msgs.push(m.clone());
            let pkt = lane_tx.add_data(&m).unwrap();
            assert_eq!(pkt.total_data_shards, 0);
            got_stream_msgs.extend(stream_rx.ingest_packet(pkt));
        }
        // Must complete WITHOUT any repair packet arriving!
        assert_eq!(got_stream_msgs, expected_stream_msgs);
        assert_eq!(stream_rx.lane_ack_to(), 0);

        // Verify dead unrecoverable lane (lane 1 completely dropped) gets skipped cleanly
        let mut got_after_skip = Vec::new();
        for lid in 2..=34u64 {
            let msg = vec![format!("lane-{lid}").into_bytes()];
            let (_, pkts) = TransferLaneTx::build_from_messages(
                PACKET_KIND_INTERACTIVE_STREAM_DATA,
                lid,
                &msg,
                shard_size,
                0.2,
            )
            .unwrap();
            for pkt in pkts {
                got_after_skip.extend(reassembler.ingest_packet(pkt));
            }
        }
        assert_eq!(got_after_skip.len(), 33);
        assert_eq!(got_after_skip.first().unwrap(), b"lane-2");
        assert_eq!(got_after_skip.last().unwrap(), b"lane-34");
        assert_eq!(reassembler.lane_ack_to(), 34);
    }

    #[test]
    fn test_smux_v1_v2_frame_codec_and_upd_roundtrip() {
        for ver in [1u8, 2u8] {
            let f = SmuxFrame {
                version: ver,
                cmd: SmuxCmd::Psh,
                stream_id: 7,
                payload: b"smux-payload".to_vec(),
            };
            let mut wire = BytesMut::from(f.encode().as_slice());
            assert_eq!(wire.len(), 8 + 12);
            let decoded = SmuxFrame::try_decode(&mut wire).unwrap().unwrap();
            assert_eq!(decoded, f);
            assert!(wire.is_empty());
        }

        let upd = SmuxFrame::upd(5, 32768, 65536);
        let mut raw = BytesMut::from(upd.encode().as_slice());
        let dec = SmuxFrame::try_decode(&mut raw).unwrap().unwrap();
        assert_eq!(dec.version, 2);
        assert_eq!(dec.cmd, SmuxCmd::Upd);
        assert_eq!(dec.stream_id, 5);
        assert_eq!(dec.parse_upd_payload(), Some((32768, 65536)));
    }

    #[tokio::test]
    async fn test_rrpit_over_dtls_loopback_v1_and_v2_and_background_stream() {
        let mut reg = v2ray_core::ComponentRegistry::new();
        crate::register(&mut reg);
        let inst = v2ray_core::Instance::new(Default::default(), Arc::new(reg))
            .await
            .unwrap();
        let env = TransportEnv::standalone();

        // Test BOTH default smux_version=0 (-> v1!) with default DTLS 0xC037 + empty password
        // AND smux_version=2 with UPD flow control + Interactive + Background independent streams!
        for smux_ver in [0i32, 2i32] {
            let rrpit_cfg = RrpitConfig {
                lane: Some(LaneSetting {
                    shard_size: 1200,
                    ..Default::default()
                }),
                adaptor: Some(AdaptorSetting {
                    smux_version: smux_ver,
                    max_frame_size: 4096, // automatically clamped to 1182!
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
                        let mut buf = [0u8; 16];
                        if stream.read_exact(&mut buf).await.is_ok() {
                            let _ = stream.write_all(&buf).await;
                            let _ = stream.shutdown().await;
                        }
                    });
                }),
            )
            .await
            .unwrap();

            let addr = listener.local_addr().unwrap();
            let dest = Destination::from_socket_addr(Network::Tcp, addr);

            // 1. Interactive stream (kinds 1/2)
            let (mut c1, _) = internet::dial_stream(
                &SessionContext::new(),
                dest.clone(),
                Some(&sc),
                &env,
                &inst.handle(),
            )
            .await
            .unwrap();
            c1.write_all(b"interactive-0001").await.unwrap();
            let mut r1 = [0u8; 16];
            tokio::time::timeout(Duration::from_secs(5), c1.read_exact(&mut r1))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&r1, b"interactive-0001");

            // 2. Background stream (kinds 3/4) multiplexed over the EXACT same DTLS session!
            let mut bg_ctx = SessionContext::new();
            bg_ctx
                .content
                .attributes
                .insert(RRPIT_SESSION_CLASS_ATTR.into(), "background".into());
            let (mut c2, _) = internet::dial_stream(
                &bg_ctx,
                dest.clone(),
                Some(&sc),
                &env,
                &inst.handle(),
            )
            .await
            .unwrap();
            c2.write_all(b"background--0002").await.unwrap();
            let mut r2 = [0u8; 16];
            tokio::time::timeout(Duration::from_secs(5), c2.read_exact(&mut r2))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&r2, b"background--0002");

            listener.close().await.unwrap();
        }
    }

    #[tokio::test]
    async fn test_rrpit_multi_lane_dtls_striping_control_flooding_and_secondary_repair() {
        let mut reg = v2ray_core::ComponentRegistry::new();
        crate::register(&mut reg);
        let inst = v2ray_core::Instance::new(Default::default(), Arc::new(reg))
            .await
            .unwrap();
        let env = TransportEnv::standalone();

        // 1. 2 distinct UDP DTLS channels (0xC037 default + 0xCCAB ChaCha20-Poly1305)
        let p0 = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let port0 = p0.local_addr().unwrap().port();
        let p1 = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let port1 = p1.local_addr().unwrap().port();
        drop(p0);
        drop(p1);

        let multi_lane_cfg = RrpitConfig {
            channels: vec![
                Channel {
                    channel: Some(pack_any(&DtlsudpChannel {
                        ip_addr: "127.0.0.1".into(),
                        port: u32::from(port0),
                        password: "lane0-ecdhe-cbc-secret".into(),
                        cipher_suite: DtlsCipherSuite::EcdhePskAes128CbcSha256 as i32,
                        replay_protection_window: 128,
                        ..Default::default()
                    })),
                    setting: Some(ChannelSetting {
                        weight: 2,
                        mtu: 1200,
                        ..Default::default()
                    }),
                },
                Channel {
                    channel: Some(pack_any(&DtlsudpChannel {
                        ip_addr: "127.0.0.1".into(),
                        port: u32::from(port1),
                        password: "lane1-chacha20-secret".into(),
                        cipher_suite: DtlsCipherSuite::PskChacha20Poly1305Sha256 as i32,
                        replay_protection_window: 128,
                        ..Default::default()
                    })),
                    setting: Some(ChannelSetting {
                        weight: 1,
                        mtu: 1200,
                        ..Default::default()
                    }),
                },
            ],
            lane: Some(LaneSetting {
                shard_size: 1200,
                max_buffered_lanes: 64,
                ..Default::default()
            }),
            session: Some(SessionSetting {
                odd_channel_ids: true,
                ..Default::default()
            }),
            adaptor: Some(AdaptorSetting {
                smux_version: 2,
                max_frame_size: 1182,
                ..Default::default()
            }),
            ..Default::default()
        };

        let sc = StreamConfig {
            protocol_name: "rrpit".into(),
            transport_settings: vec![TransportConfig {
                protocol_name: "rrpit".into(),
                settings: Some(pack_any(&multi_lane_cfg)),
                ..Default::default()
            }],
            ..Default::default()
        };

        let listener = internet::listen_stream(
            Destination::tcp(Address::localhost_v4(), port0),
            Some(&sc),
            &env,
            &inst.handle(),
            Arc::new(|mut stream, _meta| {
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    stream.read_exact(&mut buf).await.unwrap();
                    stream.write_all(&buf).await.unwrap();
                    stream.shutdown().await.unwrap();
                });
            }),
        )
        .await
        .unwrap();

        let (mut client, _) = internet::dial_stream(
            &SessionContext::new(),
            Destination::tcp(Address::localhost_v4(), port0),
            Some(&sc),
            &env,
            &inst.handle(),
        )
        .await
        .unwrap();

        let payload: Vec<u8> = (0..8192).map(|i| ((i * 19 + 5) % 251) as u8).collect();
        client.write_all(&payload).await.unwrap();
        let mut reply = vec![0u8; 8192];
        tokio::time::timeout(Duration::from_secs(5), client.read_exact(&mut reply))
            .await
            .expect("multi-lane encrypted DTLS + RaptorQ + packetToStream + smux v2 must complete")
            .unwrap();
        assert_eq!(reply, payload);
        listener.close().await.unwrap();

        // 2. Test live secondary repair triggered by ControlMessage under 33% data packet loss!
        let cancel = CancellationToken::new();
        let (c2s_tx, mut c2s_rx) = mpsc::channel::<Vec<u8>>(2048);
        let (s2c_tx, mut s2c_rx) = mpsc::channel::<Vec<u8>>(2048);

        let loss_cfg = RrpitConfig {
            lane: Some(LaneSetting {
                shard_size: 300,
                max_data_shards_per_lane: 8,
                max_buffered_lanes: 64,
                ..Default::default()
            }),
            session: Some(SessionSetting {
                odd_channel_ids: true,
                reconstruction: Some(SessionReconstructionSetting {
                    initial_repair_shard_ratio: 0.25,
                    secondary_repair_shard_ratio: 0.8,
                    secondary_repair_min_burst: 3,
                    ..Default::default()
                }),
                ..Default::default()
            }),
            adaptor: Some(AdaptorSetting {
                smux_version: 2,
                ..Default::default()
            }),
            ..Default::default()
        };
        let loss_tuning = resolve_rrpit_tuning(&loss_cfg);

        let (srv_stream_tx, mut srv_stream_rx) = mpsc::channel::<BoxedTransportStream>(4);
        let srv_sess = RrpitTransportSession::spawn(
            loss_tuning.interactive.clone(),
            loss_tuning.background.clone(),
            false,
            Some(Arc::new(move |pkt| {
                let _ = s2c_tx.try_send(pkt);
            })),
            Some((
                Arc::new(move |s, _| {
                    let _ = srv_stream_tx.try_send(s);
                }),
                ConnectionMeta::default(),
            )),
            cancel.clone(),
        );
        let cli_sess = RrpitTransportSession::spawn(
            loss_tuning.interactive,
            loss_tuning.background,
            true,
            Some(Arc::new(move |pkt| {
                let _ = c2s_tx.try_send(pkt);
            })),
            None,
            cancel.clone(),
        );

        let srv_c = Arc::clone(&srv_sess);
        tokio::spawn(async move {
            let mut n = 0u32;
            while let Some(pkt) = c2s_rx.recv().await {
                let is_data = unwrap_channel_frame(&pkt)
                    .and_then(|(_, b)| b.first().copied())
                    .is_some_and(is_data_packet_kind);
                if is_data {
                    n += 1;
                    if n % 3 == 0 {
                        continue; // 33% data loss!
                    }
                }
                srv_c.dispatch_wire_frame(None, &pkt);
            }
        });
        let cli_c = Arc::clone(&cli_sess);
        tokio::spawn(async move {
            let mut n = 0u32;
            while let Some(pkt) = s2c_rx.recv().await {
                let is_data = unwrap_channel_frame(&pkt)
                    .and_then(|(_, b)| b.first().copied())
                    .is_some_and(is_data_packet_kind);
                if is_data {
                    n += 1;
                    if n % 3 == 0 {
                        continue; // 33% data loss!
                    }
                }
                cli_c.dispatch_wire_frame(None, &pkt);
            }
        });

        let mut c_stream = cli_sess.open_client_stream(false).await.unwrap();
        let big: Vec<u8> = (0..4096).map(|i| ((i * 7 + 13) % 253) as u8).collect();
        c_stream.write_all(&big).await.unwrap();

        let mut s_stream = tokio::time::timeout(Duration::from_secs(5), srv_stream_rx.recv())
            .await
            .expect("server must accept smux stream under 33% loss")
            .unwrap();
        let mut s_got = vec![0u8; big.len()];
        tokio::time::timeout(Duration::from_secs(5), s_stream.read_exact(&mut s_got))
            .await
            .expect("RaptorQ Al=1 + ControlMessage secondary repair must recover 33% loss")
            .unwrap();
        assert_eq!(s_got, big);

        s_stream.write_all(&s_got).await.unwrap();
        let mut c_got = vec![0u8; big.len()];
        tokio::time::timeout(Duration::from_secs(5), c_stream.read_exact(&mut c_got))
            .await
            .expect("reverse direction secondary repair must recover 33% loss")
            .unwrap();
        assert_eq!(c_got, big);

        cancel.cancel();
    }

    #[test]
    fn test_rrpit_control_flooding_per_channel_id_and_learned_stats() {
        // Verify odd_channel_ids = true -> 1, 3 and odd_channel_ids = false -> 2, 4
        let cm_odd = RrpitChannelManager::new(true, None);
        let (s1, mut rx1) = dtls::DtlsPacketSender::new_mock();
        let (s2, mut rx2) = dtls::DtlsPacketSender::new_mock();
        let ch1 = cm_odd.attach(s1, 1);
        let ch2 = cm_odd.attach(s2, 1);
        assert_eq!(ch1.tx_channel_id, 1);
        assert_eq!(ch2.tx_channel_id, 3);

        let cm_even = RrpitChannelManager::new(false, None);
        let (e1, _erx1) = dtls::DtlsPacketSender::new_mock();
        let (e2, _erx2) = dtls::DtlsPacketSender::new_mock();
        assert_eq!(cm_even.attach(e1, 1).tx_channel_id, 2);
        assert_eq!(cm_even.attach(e2, 1).tx_channel_id, 4);

        // Simulate receiving packets from peer's TX channels 2 and 4 on ch1 and ch2
        cm_odd.record_rx_packet(Some(&ch1), 10);
        cm_odd.record_rx_packet(Some(&ch1), 15);
        cm_odd.learn_peer_channel_id(Some(&ch1), 2);
        cm_odd.record_rx_packet(Some(&ch2), 7);
        cm_odd.learn_peer_channel_id(Some(&ch2), 4);

        // Flood a control packet -> MUST arrive on BOTH ch1 and ch2, stamped with EACH channel's
        // OWN `tx_channel_id` (1 vs 3) AND carrying learned peer stats for BOTH (2 and 4)!
        let base_ctrl = RrpitControlMessage {
            packet_kind: PACKET_KIND_INTERACTIVE_STREAM_CONTROL,
            session_instance_id: [0x9Au8; 16],
            current_channel_id: 0,
            lane_ack_to: 5,
            lane_seen_chunks: vec![SEEN_CHUNKS_COMPLETION_SENTINEL, 2],
            channel_controls: Vec::new(),
        };
        cm_odd.flood_control_message(&base_ctrl);

        let raw1 = rx1.try_recv().expect("ch1 must receive flooded control");
        let raw2 = rx2.try_recv().expect("ch2 must receive flooded control");

        let (seq1, body1) = unwrap_channel_frame(&raw1).unwrap();
        let (seq2, body2) = unwrap_channel_frame(&raw2).unwrap();
        assert_eq!(seq1, 0);
        assert_eq!(seq2, 0);

        let RrpitSessionPacket::Control(c1) = RrpitSessionPacket::deserialize(body1).unwrap()
        else {
            panic!("expected control on ch1");
        };
        let RrpitSessionPacket::Control(c2) = RrpitSessionPacket::deserialize(body2).unwrap()
        else {
            panic!("expected control on ch2");
        };

        assert_eq!(c1.current_channel_id, 1);
        assert_eq!(c2.current_channel_id, 3);
        assert_eq!(c1.lane_ack_to, 5);
        assert_eq!(c2.lane_ack_to, 5);
        assert_eq!(c1.channel_controls.len(), 2);
        assert_eq!(c2.channel_controls.len(), 2);
        assert_eq!(
            c1.channel_controls[0],
            ChannelControlRecord {
                channel_id: 2,
                total_packet_received: 2,
                last_sequence_number_received: 15,
            }
        );
        assert_eq!(
            c1.channel_controls[1],
            ChannelControlRecord {
                channel_id: 4,
                total_packet_received: 1,
                last_sequence_number_received: 7,
            }
        );
    }

    #[tokio::test]
    async fn test_rrpit_smux_v2_upd_flow_control_exceeds_initial_window() {
        // Transfer 300 KiB (> SMUX_INITIAL_PEER_WINDOW = 262144) over a single smux v2 stream
        // with max_stream_buffer = 65536 so UPD window updates MUST unblock the sender!
        let cancel = CancellationToken::new();
        let (c2s_tx, mut c2s_rx) = mpsc::channel::<Vec<u8>>(4096);
        let (s2c_tx, mut s2c_rx) = mpsc::channel::<Vec<u8>>(4096);

        let cfg = RrpitConfig {
            lane: Some(LaneSetting {
                shard_size: 1200,
                max_data_shards_per_lane: 16,
                remote_max_data_shards_per_lane: 16,
                max_buffered_lanes: 64,
            }),
            adaptor: Some(AdaptorSetting {
                smux_version: 2,
                max_stream_buffer: 65_536,
                ..Default::default()
            }),
            ..Default::default()
        };
        let tuning = resolve_rrpit_tuning(&cfg);

        let (srv_stream_tx, mut srv_stream_rx) = mpsc::channel::<BoxedTransportStream>(4);
        let srv_sess = RrpitTransportSession::spawn(
            tuning.interactive.clone(),
            tuning.background.clone(),
            false,
            Some(Arc::new(move |pkt| {
                let _ = s2c_tx.try_send(pkt);
            })),
            Some((
                Arc::new(move |s, _| {
                    let _ = srv_stream_tx.try_send(s);
                }),
                ConnectionMeta::default(),
            )),
            cancel.clone(),
        );
        let cli_sess = RrpitTransportSession::spawn(
            tuning.interactive,
            tuning.background,
            true,
            Some(Arc::new(move |pkt| {
                let _ = c2s_tx.try_send(pkt);
            })),
            None,
            cancel.clone(),
        );

        let srv_c = Arc::clone(&srv_sess);
        tokio::spawn(async move {
            while let Some(pkt) = c2s_rx.recv().await {
                srv_c.dispatch_wire_frame(None, &pkt);
            }
        });
        let cli_c = Arc::clone(&cli_sess);
        tokio::spawn(async move {
            while let Some(pkt) = s2c_rx.recv().await {
                cli_c.dispatch_wire_frame(None, &pkt);
            }
        });

        let total_len = 300 * 1024usize;
        let payload: Vec<u8> = (0..total_len).map(|i| ((i * 29 + 11) % 251) as u8).collect();
        let expected = payload.clone();

        let mut c_stream = cli_sess.open_client_stream(false).await.unwrap();
        let writer = tokio::spawn(async move {
            c_stream.write_all(&payload).await.unwrap();
            c_stream.shutdown().await.unwrap();
        });

        let mut s_stream = tokio::time::timeout(Duration::from_secs(5), srv_stream_rx.recv())
            .await
            .unwrap()
            .unwrap();
        let mut received = vec![0u8; total_len];
        tokio::time::timeout(Duration::from_secs(10), s_stream.read_exact(&mut received))
            .await
            .expect("smux v2 UPD flow control must unblock transfer beyond 256 KiB")
            .unwrap();
        writer.await.unwrap();
        assert_eq!(received, expected);

        cancel.cancel();
    }
}
