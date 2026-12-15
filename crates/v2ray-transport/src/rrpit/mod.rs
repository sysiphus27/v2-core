use crate::{dtls, internet, sockopt, tagged, tcp};
use async_trait::async_trait;
use bytes::{BufMut, BytesMut};
use dashmap::DashMap;
use parking_lot::RwLock;
use rand::RngCore;
use raptorq::{Decoder, Encoder, EncodingPacket, ObjectTransmissionInformation, PayloadId};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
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
    rrpit::transport::{Config as RrpitConfig, DtlsudpChannel},
    StreamConfig,
};

pub struct RrpitTransport;

// ============================================================================
// 1. Go-Aligned RRPIT Identity, Materialized Channel, Session & Control Framing
// ============================================================================

/// Exact Go `rrpitTransport/runtime.go:38-44` DTLS PSK client identity framing:
/// `["R", "R", "P", "T" | version=1u8 | session_id: [u8; 16]]` (21 bytes).
pub const TRANSPORT_IDENTITY_MAGIC: [u8; 4] = *b"RRPT";
pub const TRANSPORT_IDENTITY_VERSION: u8 = 1;
pub const TRANSPORT_IDENTITY_LEN: usize = 4 + 1 + 16;

pub fn encode_transport_session_identity(session_id: &[u8; 16]) -> Vec<u8> {
    let mut out = Vec::with_capacity(TRANSPORT_IDENTITY_LEN);
    out.extend_from_slice(&TRANSPORT_IDENTITY_MAGIC);
    out.push(TRANSPORT_IDENTITY_VERSION);
    out.extend_from_slice(session_id);
    out
}

pub fn decode_transport_session_identity(identity: &[u8]) -> Option<[u8; 16]> {
    if identity.len() != TRANSPORT_IDENTITY_LEN
        || identity[0..4] != TRANSPORT_IDENTITY_MAGIC
        || identity[4] != TRANSPORT_IDENTITY_VERSION
    {
        return None;
    }
    let mut id = [0u8; 16];
    id.copy_from_slice(&identity[5..21]);
    Some(id)
}

/// Exact Go `rriptMonoDirectionSession/format.go:4-17` packet kind discriminators.
pub const PACKET_KIND_INTERACTIVE_STREAM_DATA: u8 = 1;
pub const PACKET_KIND_INTERACTIVE_STREAM_CONTROL: u8 = 2;
pub const PACKET_KIND_BACKGROUND_STREAM_DATA: u8 = 3;
pub const PACKET_KIND_BACKGROUND_STREAM_CONTROL: u8 = 4;

/// Exact Go `rrpitTransferLane/lane.go:21` lane completion sentinel.
pub const SEEN_CHUNKS_COMPLETION_SENTINEL: u16 = u16::MAX;
pub const RECONSTRUCTION_LENGTH_FIELD_SIZE: usize = 2;
const CHANNEL_SEQ_FIELD_LEN: usize = 8;

/// Go `rrpitTransferChannel/packet.go:8-12` per-channel feedback record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChannelControlRecord {
    pub channel_id: u64,
    pub total_packet_received: u64,
    pub last_sequence_number_received: u64,
}

/// Go `rriptMonoDirectionSession/monoSession.go:179-183` + `rrpitTransferLane/packet.go:10-19`:
/// `[packet_kind: u8 | lane_id: u64 BE | total_data_shards: u32 BE | seq: u32 BE | len: u16 BE | data...]`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RrpitDataPacket {
    pub packet_kind: u8,
    pub lane_id: u64,
    pub total_data_shards: u32,
    pub seq: u32,
    pub data: Vec<u8>,
}

/// Go `rriptMonoDirectionSession/controlMessages.go:10-34`:
/// `[packet_kind: u8 | instance_id: 16B | current_channel_id: u64 BE | lane_ack_to: i64 BE
///   | len_lane_ctrl: u16 BE | seen_chunks: u16 BE * len_lane_ctrl
///   | len_chan_ctrl: u16 BE | (chan_id: u64 BE, total_recv: u64 BE, last_seq: u64 BE) * len_chan_ctrl]`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RrpitControlMessage {
    pub packet_kind: u8,
    pub session_instance_id: [u8; 16],
    pub current_channel_id: u64,
    pub lane_ack_to: i64,
    pub lane_seen_chunks: Vec<u16>,
    pub channel_controls: Vec<ChannelControlRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RrpitSessionPacket {
    Data(RrpitDataPacket),
    Control(RrpitControlMessage),
}

impl RrpitSessionPacket {
    pub fn serialize(&self) -> Vec<u8> {
        match self {
            Self::Data(d) => {
                let mut out = Vec::with_capacity(1 + 8 + 4 + 4 + 2 + d.data.len());
                out.push(d.packet_kind);
                out.put_u64(d.lane_id);
                out.put_u32(d.total_data_shards);
                out.put_u32(d.seq);
                out.put_u16(d.data.len() as u16);
                out.extend_from_slice(&d.data);
                out
            }
            Self::Control(c) => {
                let cap = 1
                    + 16
                    + 8
                    + 8
                    + 2
                    + c.lane_seen_chunks.len() * 2
                    + 2
                    + c.channel_controls.len() * 24;
                let mut out = Vec::with_capacity(cap);
                out.push(c.packet_kind);
                out.extend_from_slice(&c.session_instance_id);
                out.put_u64(c.current_channel_id);
                out.put_i64(c.lane_ack_to);
                out.put_u16(c.lane_seen_chunks.len() as u16);
                for &seen in &c.lane_seen_chunks {
                    out.put_u16(seen);
                }
                out.put_u16(c.channel_controls.len() as u16);
                for cc in &c.channel_controls {
                    out.put_u64(cc.channel_id);
                    out.put_u64(cc.total_packet_received);
                    out.put_u64(cc.last_sequence_number_received);
                }
                out
            }
        }
    }

    pub fn deserialize(raw: &[u8]) -> Option<Self> {
        let kind = *raw.first()?;
        match kind {
            PACKET_KIND_INTERACTIVE_STREAM_DATA | PACKET_KIND_BACKGROUND_STREAM_DATA => {
                if raw.len() < 19 {
                    return None;
                }
                let lane_id = u64::from_be_bytes(raw[1..9].try_into().ok()?);
                let total_data_shards = u32::from_be_bytes(raw[9..13].try_into().ok()?);
                let seq = u32::from_be_bytes(raw[13..17].try_into().ok()?);
                let data_len = u16::from_be_bytes([raw[17], raw[18]]) as usize;
                if raw.len() < 19 + data_len {
                    return None;
                }
                Some(Self::Data(RrpitDataPacket {
                    packet_kind: kind,
                    lane_id,
                    total_data_shards,
                    seq,
                    data: raw[19..19 + data_len].to_vec(),
                }))
            }
            PACKET_KIND_INTERACTIVE_STREAM_CONTROL | PACKET_KIND_BACKGROUND_STREAM_CONTROL => {
                if raw.len() < 1 + 16 + 8 + 8 + 2 {
                    return None;
                }
                let mut session_instance_id = [0u8; 16];
                session_instance_id.copy_from_slice(&raw[1..17]);
                let current_channel_id = u64::from_be_bytes(raw[17..25].try_into().ok()?);
                let lane_ack_to = i64::from_be_bytes(raw[25..33].try_into().ok()?);
                let lane_cnt = u16::from_be_bytes([raw[33], raw[34]]) as usize;
                let mut off = 35;
                if raw.len() < off + lane_cnt * 2 + 2 {
                    return None;
                }
                let mut lane_seen_chunks = Vec::with_capacity(lane_cnt);
                for _ in 0..lane_cnt {
                    lane_seen_chunks.push(u16::from_be_bytes([raw[off], raw[off + 1]]));
                    off += 2;
                }
                let chan_cnt = u16::from_be_bytes([raw[off], raw[off + 1]]) as usize;
                off += 2;
                if raw.len() < off + chan_cnt * 24 {
                    return None;
                }
                let mut channel_controls = Vec::with_capacity(chan_cnt);
                for _ in 0..chan_cnt {
                    let channel_id = u64::from_be_bytes(raw[off..off + 8].try_into().ok()?);
                    let total_packet_received =
                        u64::from_be_bytes(raw[off + 8..off + 16].try_into().ok()?);
                    let last_sequence_number_received =
                        u64::from_be_bytes(raw[off + 16..off + 24].try_into().ok()?);
                    off += 24;
                    channel_controls.push(ChannelControlRecord {
                        channel_id,
                        total_packet_received,
                        last_sequence_number_received,
                    });
                }
                Some(Self::Control(RrpitControlMessage {
                    packet_kind: kind,
                    session_instance_id,
                    current_channel_id,
                    lane_ack_to,
                    lane_seen_chunks,
                    channel_controls,
                }))
            }
            _ => None,
        }
    }
}

/// Wrap a serialized `RrpitSessionPacket` with the 8-byte BE `channel_seq` header (`mchannel.go:80-85`).
pub fn wrap_channel_frame(channel_seq: u64, session_packet: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(CHANNEL_SEQ_FIELD_LEN + session_packet.len());
    out.put_u64(channel_seq);
    out.extend_from_slice(session_packet);
    out
}

/// Unwrap the 8-byte BE `channel_seq` header from a materialized channel frame (`mchannel.go:38-41`).
pub fn unwrap_channel_frame(frame: &[u8]) -> Option<(u64, &[u8])> {
    if frame.len() <= CHANNEL_SEQ_FIELD_LEN {
        return None;
    }
    let seq = u64::from_be_bytes(frame[0..CHANNEL_SEQ_FIELD_LEN].try_into().ok()?);
    Some((seq, &frame[CHANNEL_SEQ_FIELD_LEN..]))
}

// ============================================================================
// 2. Pure-Rust RFC 6330 RaptorQ Transfer Lane Codec (Go `ReconstructionData` Aligned)
// ============================================================================

#[inline]
pub fn align_raptorq_shard_size(shard_size: u16) -> u16 {
    // Ensure multiple of 8 (RFC 6330 alignment=8) and fits DTLS MTU safely
    ((shard_size.clamp(64, 1088) + 7) & !7).max(64)
}

fn encode_reconstruction_symbol(shard_size: usize, raw_data: &[u8]) -> Vec<u8> {
    let mut sym = vec![0u8; shard_size];
    let copy_len = raw_data.len().min(shard_size.saturating_sub(RECONSTRUCTION_LENGTH_FIELD_SIZE));
    sym[0..2].copy_from_slice(&(copy_len as u16).to_be_bytes());
    sym[2..2 + copy_len].copy_from_slice(&raw_data[..copy_len]);
    sym
}

fn decode_reconstruction_payload(
    shard_size: usize,
    total_data_shards: u32,
    payload: &[u8],
) -> Option<Vec<u8>> {
    let expected_len = (total_data_shards as usize).checked_mul(shard_size)?;
    if payload.len() < expected_len {
        return None;
    }
    let mut combined = Vec::with_capacity(expected_len);
    for idx in 0..total_data_shards as usize {
        let off = idx * shard_size;
        let sym = &payload[off..off + shard_size];
        let len = u16::from_be_bytes([sym[0], sym[1]]) as usize;
        if len > shard_size.saturating_sub(RECONSTRUCTION_LENGTH_FIELD_SIZE) {
            return None;
        }
        combined.extend_from_slice(&sym[2..2 + len]);
    }
    Some(combined)
}

/// Finalized TX RaptorQ lane retaining its encoder for secondary repair bursts upon `ControlMessage`.
pub struct TransferLaneTxState {
    pub lane_id: u64,
    pub shard_size: u16,
    pub total_data_shards: u32,
    pub next_repair_seq: u32,
    encoder: Encoder,
}

impl TransferLaneTxState {
    /// Build a finalized TX lane from `payload`, producing its systematic source `RrpitDataPacket`s
    /// plus initial RFC 6330 RaptorQ repair packets (`initial_repair_ratio`).
    pub fn build_with_initial_packets(
        lane_id: u64,
        payload: &[u8],
        shard_size: u16,
        initial_repair_ratio: f32,
    ) -> (Self, Vec<RrpitDataPacket>) {
        let aligned_shard = align_raptorq_shard_size(shard_size);
        let max_data_per_shard = (aligned_shard as usize) - RECONSTRUCTION_LENGTH_FIELD_SIZE;

        let chunks: Vec<&[u8]> = if payload.is_empty() {
            Vec::new()
        } else {
            payload.chunks(max_data_per_shard).collect()
        };
        let total_data_shards = chunks.len().max(1) as u32;
        let transfer_len = (total_data_shards as u64) * u64::from(aligned_shard);

        let mut padded_block = Vec::with_capacity(transfer_len as usize);
        let mut packets = Vec::new();
        for (i, chunk) in chunks.iter().enumerate() {
            padded_block.extend_from_slice(&encode_reconstruction_symbol(
                aligned_shard as usize,
                chunk,
            ));
            packets.push(RrpitDataPacket {
                packet_kind: PACKET_KIND_INTERACTIVE_STREAM_DATA,
                lane_id,
                total_data_shards,
                seq: i as u32,
                data: chunk.to_vec(),
            });
        }
        if chunks.is_empty() {
            padded_block.extend_from_slice(&encode_reconstruction_symbol(
                aligned_shard as usize,
                &[],
            ));
        }

        let oti = ObjectTransmissionInformation::new(transfer_len, aligned_shard, 1, 1, 8);
        let encoder = Encoder::new(&padded_block, oti);

        let mut state = Self {
            lane_id,
            shard_size: aligned_shard,
            total_data_shards,
            next_repair_seq: total_data_shards,
            encoder,
        };

        let repair_count =
            ((total_data_shards as f32 * initial_repair_ratio.clamp(0.0, 2.0)).ceil() as u32)
                .max(2);
        packets.extend(state.generate_repair_packets(repair_count));
        (state, packets)
    }

    /// Generate `count` fresh RFC 6330 RaptorQ repair packets starting at `self.next_repair_seq`.
    pub fn generate_repair_packets(&mut self, count: u32) -> Vec<RrpitDataPacket> {
        let mut out = Vec::with_capacity(count as usize);
        let Some(block_enc) = self.encoder.get_block_encoders().first() else {
            return out;
        };
        let repair_pkts = block_enc.repair_packets(self.next_repair_seq, count);
        self.next_repair_seq = self.next_repair_seq.saturating_add(repair_pkts.len() as u32);
        for pkt in repair_pkts {
            let esi = pkt.payload_id().encoding_symbol_id();
            out.push(RrpitDataPacket {
                packet_kind: PACKET_KIND_INTERACTIVE_STREAM_DATA,
                lane_id: self.lane_id,
                total_data_shards: self.total_data_shards,
                seq: esi,
                data: pkt.data().to_vec(),
            });
        }
        out
    }
}

struct RxLaneState {
    shard_size: u16,
    total_data_shards: u32,
    source_shards: BTreeMap<u32, Vec<u8>>,
    repair_shards: BTreeMap<u32, Vec<u8>>,
    decoder: Option<Decoder>,
    completed: bool,
}

impl RxLaneState {
    fn new(shard_size: u16) -> Self {
        Self {
            shard_size,
            total_data_shards: 0,
            source_shards: BTreeMap::new(),
            repair_shards: BTreeMap::new(),
            decoder: None,
            completed: false,
        }
    }

    fn seen_chunks_count(&self) -> u16 {
        if self.completed {
            return SEEN_CHUNKS_COMPLETION_SENTINEL;
        }
        let total = self.source_shards.len() + self.repair_shards.len();
        total.min((SEEN_CHUNKS_COMPLETION_SENTINEL - 1) as usize) as u16
    }

    fn ensure_decoder(&mut self) {
        if self.decoder.is_some() || self.total_data_shards == 0 {
            return;
        }
        let transfer_len = (self.total_data_shards as u64) * u64::from(self.shard_size);
        let oti = ObjectTransmissionInformation::new(transfer_len, self.shard_size, 1, 1, 8);
        let mut dec = Decoder::new(oti);
        for (&seq, raw) in &self.source_shards {
            let sym = encode_reconstruction_symbol(self.shard_size as usize, raw);
            let _ = dec.decode(EncodingPacket::new(PayloadId::new(0, seq), sym));
        }
        for (&seq, sym) in &self.repair_shards {
            let _ = dec.decode(EncodingPacket::new(PayloadId::new(0, seq), sym.clone()));
        }
        self.decoder = Some(dec);
    }

    fn ingest(&mut self, pkt: RrpitDataPacket) -> Option<Vec<u8>> {
        if self.completed {
            return None;
        }
        if pkt.total_data_shards > 0 && self.total_data_shards == 0 {
            self.total_data_shards = pkt.total_data_shards;
        }
        let is_repair = self.total_data_shards > 0 && pkt.seq >= self.total_data_shards;

        if is_repair {
            if pkt.data.len() != self.shard_size as usize {
                return None;
            }
            if self.repair_shards.contains_key(&pkt.seq) {
                return None;
            }
            let sym = pkt.data;
            self.repair_shards.insert(pkt.seq, sym.clone());
            self.ensure_decoder();
            if let Some(dec) = self.decoder.as_mut() {
                if let Some(reconstructed) =
                    dec.decode(EncodingPacket::new(PayloadId::new(0, pkt.seq), sym))
                {
                    if let Some(plain) = decode_reconstruction_payload(
                        self.shard_size as usize,
                        self.total_data_shards,
                        &reconstructed,
                    ) {
                        self.completed = true;
                        self.decoder = None;
                        return Some(plain);
                    }
                }
            }
            return None;
        }

        // Source data shard
        if pkt.data.len() + RECONSTRUCTION_LENGTH_FIELD_SIZE > self.shard_size as usize {
            return None;
        }
        if self.source_shards.contains_key(&pkt.seq) {
            return None;
        }
        let raw_copy = pkt.data.clone();
        self.source_shards.insert(pkt.seq, pkt.data);

        // Fast path: all K systematic source shards received with 0% loss -> zero FEC matrix math!
        if self.total_data_shards > 0
            && self.source_shards.len() == self.total_data_shards as usize
        {
            let mut combined = Vec::new();
            for seq in 0..self.total_data_shards {
                if let Some(chunk) = self.source_shards.get(&seq) {
                    combined.extend_from_slice(chunk);
                } else {
                    return None;
                }
            }
            self.completed = true;
            self.decoder = None;
            return Some(combined);
        }

        // Mixed source + repair path: if we already have repair shards, run RaptorQ decoder!
        if !self.repair_shards.is_empty() && self.total_data_shards > 0 {
            let had_dec = self.decoder.is_some();
            self.ensure_decoder();
            if had_dec {
                if let Some(dec) = self.decoder.as_mut() {
                    let sym = encode_reconstruction_symbol(self.shard_size as usize, &raw_copy);
                    if let Some(reconstructed) =
                        dec.decode(EncodingPacket::new(PayloadId::new(0, pkt.seq), sym))
                    {
                        if let Some(plain) = decode_reconstruction_payload(
                            self.shard_size as usize,
                            self.total_data_shards,
                            &reconstructed,
                        ) {
                            self.completed = true;
                            self.decoder = None;
                            return Some(plain);
                        }
                    }
                }
            } else if self.source_shards.len() + self.repair_shards.len()
                >= self.total_data_shards as usize
            {
                // Freshly built decoder may already have enough symbols; replay one check if needed
                let transfer_len = (self.total_data_shards as u64) * u64::from(self.shard_size);
                let oti = ObjectTransmissionInformation::new(transfer_len, self.shard_size, 1, 1, 8);
                let mut dec = Decoder::new(oti);
                let mut recovered = None;
                for (&seq, raw) in &self.source_shards {
                    let sym = encode_reconstruction_symbol(self.shard_size as usize, raw);
                    if let Some(r) = dec.decode(EncodingPacket::new(PayloadId::new(0, seq), sym)) {
                        recovered = Some(r);
                        break;
                    }
                }
                if recovered.is_none() {
                    for (&seq, sym) in &self.repair_shards {
                        if let Some(r) =
                            dec.decode(EncodingPacket::new(PayloadId::new(0, seq), sym.clone()))
                        {
                            recovered = Some(r);
                            break;
                        }
                    }
                }
                if let Some(reconstructed) = recovered {
                    if let Some(plain) = decode_reconstruction_payload(
                        self.shard_size as usize,
                        self.total_data_shards,
                        &reconstructed,
                    ) {
                        self.completed = true;
                        self.decoder = None;
                        return Some(plain);
                    }
                }
                self.decoder = Some(dec);
            }
        }

        None
    }
}

/// Ordered multi-lane RFC 6330 RaptorQ receiver with control feedback generation and unrecoverable
/// dead-lane skip protection!
pub struct RaptorqLaneReassembler {
    shard_size: u16,
    next_deliver_lane: u64,
    completed_lanes: HashSet<u64>,
    active_lanes: BTreeMap<u64, RxLaneState>,
    ready_ordered: BTreeMap<u64, Vec<u8>>,
    max_buffered_lanes: usize,
    highest_seen_lane: u64,
}

impl RaptorqLaneReassembler {
    pub fn new(shard_size: u16, max_buffered_lanes: usize) -> Self {
        Self {
            shard_size: align_raptorq_shard_size(shard_size),
            next_deliver_lane: 0,
            completed_lanes: HashSet::new(),
            active_lanes: BTreeMap::new(),
            ready_ordered: BTreeMap::new(),
            max_buffered_lanes: max_buffered_lanes.max(32),
            highest_seen_lane: 0,
        }
    }

    pub fn lane_ack_to(&self) -> i64 {
        (self.next_deliver_lane as i64) - 1
    }

    /// Build Go-aligned `lane_seen_chunks` status vector starting at `next_deliver_lane`.
    pub fn build_lane_seen_chunks(&self) -> Vec<u16> {
        let mut out = Vec::new();
        let max_lane = self
            .active_lanes
            .keys()
            .next_back()
            .copied()
            .into_iter()
            .chain(self.ready_ordered.keys().next_back().copied())
            .max();
        let Some(end_lane) = max_lane else {
            return out;
        };
        let limit = (end_lane.saturating_sub(self.next_deliver_lane) + 1)
            .min(self.max_buffered_lanes as u64);
        for offset in 0..limit {
            let lid = self.next_deliver_lane + offset;
            if self.completed_lanes.contains(&lid) || self.ready_ordered.contains_key(&lid) {
                out.push(SEEN_CHUNKS_COMPLETION_SENTINEL);
            } else if let Some(lane) = self.active_lanes.get(&lid) {
                out.push(lane.seen_chunks_count());
            } else {
                out.push(0);
            }
        }
        out
    }

    /// Feed a single `RrpitDataPacket`; returns 0 or more contiguous reconstructed lane payloads.
    /// Automatically advances past permanently unrecoverable dead lanes if newer completed lanes
    /// exceed `max_buffered_lanes` (preventing permanent head-of-line deadlock!).
    pub fn ingest_packet(&mut self, pkt: RrpitDataPacket) -> Vec<Vec<u8>> {
        let lane_id = pkt.lane_id;
        if lane_id > self.highest_seen_lane {
            self.highest_seen_lane = lane_id;
        }
        if lane_id < self.next_deliver_lane || self.completed_lanes.contains(&lane_id) {
            return Vec::new();
        }

        // Lane-skip safety: if a dead unrecoverable lane has blocked delivery for more than
        // `max_buffered_lanes` newer lanes, advance `next_deliver_lane` past the dead lane!
        let mut delivered = Vec::new();
        while lane_id >= self.next_deliver_lane + self.max_buffered_lanes as u64 {
            self.active_lanes.remove(&self.next_deliver_lane);
            self.completed_lanes.remove(&self.next_deliver_lane);
            if let Some(data) = self.ready_ordered.remove(&self.next_deliver_lane) {
                delivered.push(data);
            }
            self.next_deliver_lane = self.next_deliver_lane.wrapping_add(1);
            while let Some(data) = self.ready_ordered.remove(&self.next_deliver_lane) {
                self.completed_lanes.remove(&self.next_deliver_lane);
                self.next_deliver_lane = self.next_deliver_lane.wrapping_add(1);
                delivered.push(data);
            }
        }

        let shard_size = self.shard_size;
        let state = self
            .active_lanes
            .entry(lane_id)
            .or_insert_with(|| RxLaneState::new(shard_size));

        if let Some(recovered) = state.ingest(pkt) {
            self.active_lanes.remove(&lane_id);
            self.completed_lanes.insert(lane_id);
            self.ready_ordered.insert(lane_id, recovered);
        }

        while let Some(data) = self.ready_ordered.remove(&self.next_deliver_lane) {
            self.completed_lanes.remove(&self.next_deliver_lane);
            self.next_deliver_lane = self.next_deliver_lane.wrapping_add(1);
            delivered.push(data);
        }
        delivered
    }
}

// ============================================================================
// 3. Pure-Rust Lightweight `smux` v1/v2 Stream Multiplexer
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
// 4. Multi-Lane DTLS Channel Router + `RrpitMuxSession` + `RrpitTransport`
// ============================================================================

struct AttachedChannel {
    weight: u32,
    next_seq: AtomicU64,
    sender: dtls::DtlsPacketSender,
}

/// Striped multi-lane DTLS packet router supporting dynamic channel attachment (on server as
/// multiple DTLS lanes arrive for the same 16-byte `session_id`) and weighted striping!
struct RrpitChannelRouter {
    channels: RwLock<Vec<Arc<AttachedChannel>>>,
    stripe_cursor: AtomicU64,
    next_channel_id: AtomicU64,
}

impl RrpitChannelRouter {
    fn new(odd_channel_ids: bool) -> Self {
        Self {
            channels: RwLock::new(Vec::new()),
            stripe_cursor: AtomicU64::new(0),
            next_channel_id: AtomicU64::new(if odd_channel_ids { 1 } else { 2 }),
        }
    }

    fn attach(&self, sender: dtls::DtlsPacketSender, weight: u32) -> u64 {
        let cid = self.next_channel_id.fetch_add(2, Ordering::Relaxed);
        let entry = Arc::new(AttachedChannel {
            weight: weight.max(1),
            next_seq: AtomicU64::new(0),
            sender,
        });
        let mut list = self.channels.write();
        list.retain(|c| !c.sender.is_closed());
        list.push(entry);
        cid
    }

    fn send_session_packet(&self, session_bytes: &[u8]) {
        let channels = self.channels.read();
        let active: Vec<&Arc<AttachedChannel>> =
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
        let seq = chosen.next_seq.fetch_add(1, Ordering::Relaxed);
        let wire = wrap_channel_frame(seq, session_bytes);
        // Never kill an active lane on `TrySendError::Full`; drop only the excess shard (FEC recovers!)
        let _ = chosen.sender.try_send(wire);
    }

    fn close_all(&self) {
        for ch in self.channels.read().iter() {
            ch.sender.close();
        }
    }
}

struct InboundChannelPacket {
    channel_id: u64,
    wire_frame: Vec<u8>,
}

struct RrpitMuxSession {
    smux_version: u8,
    max_frame_size: usize,
    next_client_sid: AtomicU32, // client uses odd stream IDs: 1, 3, 5, ...
    streams: Arc<DashMap<u32, mpsc::Sender<Vec<u8>>>>,
    frame_tx: mpsc::Sender<SmuxFrame>,
    pkt_in_tx: mpsc::Sender<InboundChannelPacket>,
    router: Arc<RrpitChannelRouter>,
    cancel: CancellationToken,
}

impl RrpitMuxSession {
    #[allow(clippy::too_many_arguments)]
    fn spawn(
        smux_version: u8,
        shard_size: u16,
        repair_ratio: f32,
        secondary_repair_ratio: f32,
        max_frame_size: usize,
        max_buffered_lanes: usize,
        odd_channel_ids: bool,
        send_override: Option<Arc<dyn Fn(Vec<u8>) + Send + Sync + 'static>>,
        on_inbound_stream: Option<(OnInboundConnection, ConnectionMeta)>,
        parent_cancel: CancellationToken,
    ) -> Arc<Self> {
        let aligned_shard = align_raptorq_shard_size(shard_size);
        let streams: Arc<DashMap<u32, mpsc::Sender<Vec<u8>>>> = Arc::new(DashMap::new());
        let (frame_tx, mut frame_rx) = mpsc::channel::<SmuxFrame>(512);
        let (pkt_in_tx, mut pkt_in_rx) = mpsc::channel::<InboundChannelPacket>(2048);
        let (remote_ctrl_tx, mut remote_ctrl_rx) = mpsc::channel::<RrpitControlMessage>(256);
        let cancel = parent_cancel.child_token();
        let router = Arc::new(RrpitChannelRouter::new(odd_channel_ids));

        let mut instance_id = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut instance_id);

        let router_tx = Arc::clone(&router);
        let send_override_tx = send_override.clone();
        let send_session_pkt = Arc::new(move |pkt: &RrpitSessionPacket| {
            let bytes = pkt.serialize();
            if let Some(ref ov) = send_override_tx {
                ov(wrap_channel_frame(0, &bytes));
            } else {
                router_tx.send_session_packet(&bytes);
            }
        });

        // 1. Outbound TX task: SmuxFrame -> RaptorQ TransferLaneTxState -> striped DTLS lanes
        //    + handles incoming `ControlMessage` to prune ACKed lanes & emit secondary repair bursts!
        let tx_cancel = cancel.clone();
        let send_tx = Arc::clone(&send_session_pkt);
        let sec_ratio = secondary_repair_ratio.clamp(0.1, 2.0);
        tokio::spawn(async move {
            let mut next_lane_id: u64 = 0;
            let mut unacked_lanes: BTreeMap<u64, TransferLaneTxState> = BTreeMap::new();

            loop {
                tokio::select! {
                    _ = tx_cancel.cancelled() => break,
                    maybe_ctrl = remote_ctrl_rx.recv() => {
                        let Some(ctrl) = maybe_ctrl else { break; };
                        if ctrl.lane_ack_to >= 0 {
                            let ack_to = ctrl.lane_ack_to as u64;
                            unacked_lanes.retain(|&lid, _| lid > ack_to);
                        }
                        // Secondary repair bursts for any incomplete lane reported by peer
                        let base_lid = (ctrl.lane_ack_to + 1).max(0) as u64;
                        for (idx, &seen) in ctrl.lane_seen_chunks.iter().enumerate() {
                            if seen == SEEN_CHUNKS_COMPLETION_SENTINEL {
                                continue;
                            }
                            let lid = base_lid + idx as u64;
                            if let Some(tx_lane) = unacked_lanes.get_mut(&lid) {
                                if u32::from(seen) < tx_lane.total_data_shards {
                                    let missing = tx_lane.total_data_shards - u32::from(seen);
                                    let burst = ((missing as f32 * (1.0 + sec_ratio)).ceil() as u32)
                                        .clamp(2, 16);
                                    for repair in tx_lane.generate_repair_packets(burst) {
                                        (send_tx)(&RrpitSessionPacket::Data(repair));
                                    }
                                }
                            }
                        }
                    }
                    maybe_frame = frame_rx.recv() => {
                        let Some(first) = maybe_frame else { break; };
                        let mut aggregated = first.encode();
                        while aggregated.len() < 16384 {
                            let Ok(more) = frame_rx.try_recv() else { break; };
                            aggregated.extend_from_slice(&more.encode());
                        }
                        let lane_id = next_lane_id;
                        next_lane_id = next_lane_id.wrapping_add(1);
                        let (tx_lane, initial_pkts) = TransferLaneTxState::build_with_initial_packets(
                            lane_id,
                            &aggregated,
                            aligned_shard,
                            repair_ratio,
                        );
                        unacked_lanes.insert(lane_id, tx_lane);
                        while unacked_lanes.len() > max_buffered_lanes.max(32) {
                            if let Some(&oldest) = unacked_lanes.keys().next() {
                                unacked_lanes.remove(&oldest);
                            } else {
                                break;
                            }
                        }
                        for pkt in initial_pkts {
                            (send_tx)(&RrpitSessionPacket::Data(pkt));
                        }
                    }
                }
            }
        });

        // 2. Inbound RX task: Channel frames -> RaptorQ reassembler -> SmuxFrame demultiplexer
        //    + periodic `ControlMessage` feedback back to sender!
        let rx_cancel = cancel.clone();
        let streams_rx = Arc::clone(&streams);
        let frame_tx_for_srv = frame_tx.clone();
        let send_ctrl = Arc::clone(&send_session_pkt);
        tokio::spawn(async move {
            let mut reassembler = RaptorqLaneReassembler::new(aligned_shard, max_buffered_lanes);
            let mut smux_buf = BytesMut::with_capacity(16384);
            let mut chan_stats: HashMap<u64, ChannelControlRecord> = HashMap::new();
            let mut last_channel_id: u64 = 0;
            let mut rx_dirty = false;

            let mut ctrl_tick = tokio::time::interval(Duration::from_millis(25));
            ctrl_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            loop {
                tokio::select! {
                    _ = rx_cancel.cancelled() => break,
                    _ = ctrl_tick.tick() => {
                        if rx_dirty || !reassembler.active_lanes.is_empty() {
                            rx_dirty = false;
                            let ctrl = RrpitControlMessage {
                                packet_kind: PACKET_KIND_INTERACTIVE_STREAM_CONTROL,
                                session_instance_id: instance_id,
                                current_channel_id: last_channel_id,
                                lane_ack_to: reassembler.lane_ack_to(),
                                lane_seen_chunks: reassembler.build_lane_seen_chunks(),
                                channel_controls: chan_stats.values().copied().collect(),
                            };
                            (send_ctrl)(&RrpitSessionPacket::Control(ctrl));
                        }
                    }
                    maybe_pkt = pkt_in_rx.recv() => {
                        let Some(inbound) = maybe_pkt else { break; };
                        let Some((ch_seq, payload)) = unwrap_channel_frame(&inbound.wire_frame) else {
                            continue;
                        };
                        last_channel_id = inbound.channel_id;
                        let stat = chan_stats.entry(inbound.channel_id).or_insert(ChannelControlRecord {
                            channel_id: inbound.channel_id,
                            total_packet_received: 0,
                            last_sequence_number_received: 0,
                        });
                        stat.total_packet_received = stat.total_packet_received.wrapping_add(1);
                        if ch_seq > stat.last_sequence_number_received {
                            stat.last_sequence_number_received = ch_seq;
                        }

                        let Some(sess_pkt) = RrpitSessionPacket::deserialize(payload) else {
                            continue;
                        };
                        match sess_pkt {
                            RrpitSessionPacket::Control(ctrl) => {
                                let _ = remote_ctrl_tx.try_send(ctrl);
                            }
                            RrpitSessionPacket::Data(data_pkt) => {
                                rx_dirty = true;
                                for lane_bytes in reassembler.ingest_packet(data_pkt) {
                                    smux_buf.extend_from_slice(&lane_bytes);
                                    while let Ok(Some(frame)) = SmuxFrame::try_decode(&mut smux_buf) {
                                        match frame.cmd {
                                            SmuxCmd::Syn => {
                                                if let Some((ref cb, ref base_meta)) = on_inbound_stream {
                                                    if !streams_rx.contains_key(&frame.stream_id) {
                                                        let (d_tx, d_rx) = mpsc::channel::<Vec<u8>>(256);
                                                        streams_rx.insert(frame.stream_id, d_tx);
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
                }
            }
        });

        Arc::new(Self {
            smux_version,
            max_frame_size,
            next_client_sid: AtomicU32::new(1),
            streams,
            frame_tx,
            pkt_in_tx,
            router,
            cancel,
        })
    }

    fn attach_dtls_channel(self: &Arc<Self>, ch: dtls::DtlsPacketChannel, weight: u32) {
        let (sender, mut rx, _id, _local, _remote) = ch.split();
        let channel_id = self.router.attach(sender, weight);
        let in_tx = self.pkt_in_tx.clone();
        let cancel = self.cancel.clone();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    maybe_wire = rx.recv() => {
                        let Some(wire_frame) = maybe_wire else { break; };
                        // CRITICAL: NEVER kill an active DTLS lane on `TrySendError::Full`!
                        // Drop only the overflow packet (RaptorQ FEC recovers transparently)
                        // and ONLY terminate when the session receiver is actually `Closed`!
                        match in_tx.try_send(InboundChannelPacket {
                            channel_id,
                            wire_frame,
                        }) {
                            Ok(()) => {}
                            Err(mpsc::error::TrySendError::Full(_)) => {}
                            Err(mpsc::error::TrySendError::Closed(_)) => break,
                        }
                    }
                }
            }
        });
    }

    fn is_closed(&self) -> bool {
        self.cancel.is_cancelled() || self.frame_tx.is_closed()
    }

    fn close(&self) {
        self.cancel.cancel();
        self.router.close_all();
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

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct RrpitPoolKey {
    target: SocketAddr,
    config_hash: [u8; 32],
    sock_mark: u32,
    proxy_tag: Option<String>,
}

struct RrpitClientPool {
    sessions: DashMap<RrpitPoolKey, Arc<RrpitMuxSession>>,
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

struct RrpitTuning {
    smux_ver: u8,
    shard_size: u16,
    repair_ratio: f32,
    secondary_repair_ratio: f32,
    max_frame: usize,
    max_buffered_lanes: usize,
    odd_channel_ids: bool,
}

fn resolve_rrpit_tuning(cfg: &RrpitConfig) -> RrpitTuning {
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
    let max_buffered_lanes = cfg
        .lane
        .as_ref()
        .map(|l| l.max_buffered_lanes)
        .filter(|&n| n > 0)
        .unwrap_or(64) as usize;
    let repair_ratio = cfg
        .session
        .as_ref()
        .and_then(|s| s.reconstruction.as_ref())
        .map(|r| r.initial_repair_shard_ratio)
        .filter(|&r| r > 0.0)
        .unwrap_or(0.35);
    let secondary_repair_ratio = cfg
        .session
        .as_ref()
        .and_then(|s| s.reconstruction.as_ref())
        .map(|r| r.secondary_repair_shard_ratio)
        .filter(|&r| r > 0.0)
        .unwrap_or(0.5);
    let odd_channel_ids = cfg.session.as_ref().is_some_and(|s| s.odd_channel_ids);
    RrpitTuning {
        smux_ver,
        shard_size,
        repair_ratio,
        secondary_repair_ratio,
        max_frame,
        max_buffered_lanes,
        odd_channel_ids,
    }
}

#[derive(Clone)]
struct ResolvedRrpitChannel {
    addr: SocketAddr,
    weight: u32,
    dtls_cfg: DtlsConfig,
}

const DEFAULT_RRPIT_DTLS_PSK: &[u8] = b"v2ray-rrpit-default";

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
        let psk = if dtls_ch.password.is_empty() {
            DEFAULT_RRPIT_DTLS_PSK.to_vec()
        } else {
            dtls_ch.password.as_bytes().to_vec()
        };
        let replay = if dtls_ch.replay_protection_window > 0 {
            dtls_ch.replay_protection_window
        } else {
            128
        };
        let cipher_suite = if dtls_ch.cipher_suite != 0 {
            dtls_ch.cipher_suite
        } else {
            DtlsCipherSuite::PskAes128GcmSha256 as i32
        };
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
                psk: DEFAULT_RRPIT_DTLS_PSK.to_vec(),
                mtu: 1200,
                replay_protection_window: 128,
                cipher_suite: DtlsCipherSuite::PskAes128GcmSha256 as i32,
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
                if let Ok(stream) = sess.open_client_stream().await {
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
                if let Ok(stream) = sess.open_client_stream().await {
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

        // Dial ALL configured encrypted DTLS 1.2 PSK lanes!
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

        let mux_sess = RrpitMuxSession::spawn(
            tuning.smux_ver,
            tuning.shard_size,
            tuning.repair_ratio,
            tuning.secondary_repair_ratio,
            tuning.max_frame,
            tuning.max_buffered_lanes,
            tuning.odd_channel_ids,
            None,
            None,
            env.instance_cancel().clone(),
        );
        for (ch, weight) in dialed_channels {
            mux_sess.attach_dtls_channel(ch, weight);
        }

        let stream = mux_sess.open_client_stream().await?;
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
        // inside each DTLS channel's PSK identity (`"RRPT" || 1 || session_id[16]`)!
        let sessions: Arc<DashMap<[u8; 16], Arc<RrpitMuxSession>>> = Arc::new(DashMap::new());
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
                            let created = RrpitMuxSession::spawn(
                                tuning_c.smux_ver,
                                tuning_c.shard_size,
                                tuning_c.repair_ratio,
                                tuning_c.secondary_repair_ratio,
                                tuning_c.max_frame,
                                tuning_c.max_buffered_lanes,
                                !tuning_c.odd_channel_ids,
                                None,
                                Some((Arc::clone(&on_conn_c), meta)),
                                parent_cancel.clone(),
                            );
                            sessions_c.insert(session_id, Arc::clone(&created));
                            created
                        }
                    } else {
                        let created = RrpitMuxSession::spawn(
                            tuning_c.smux_ver,
                            tuning_c.shard_size,
                            tuning_c.repair_ratio,
                            tuning_c.secondary_repair_ratio,
                            tuning_c.max_frame,
                            tuning_c.max_buffered_lanes,
                            !tuning_c.odd_channel_ids,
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
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use v2ray_common::Address;
    use v2ray_proto::pack_any;
    use v2ray_proto::v2ray::core::transport::internet::{
        rrpit::transport::{AdaptorSetting, Channel, ChannelSetting, LaneSetting},
        TransportConfig,
    };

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
            total_data_shards: 8,
            seq: 3,
            data: b"raptorq-shard-payload".to_vec(),
        });
        let raw_data = data_pkt.serialize();
        let framed = wrap_channel_frame(99, &raw_data);
        let (seq, inner) = unwrap_channel_frame(&framed).unwrap();
        assert_eq!(seq, 99);
        assert_eq!(RrpitSessionPacket::deserialize(inner).unwrap(), data_pkt);

        let ctrl_pkt = RrpitSessionPacket::Control(RrpitControlMessage {
            packet_kind: PACKET_KIND_INTERACTIVE_STREAM_CONTROL,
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
    fn test_raptorq_fountain_fec_recovers_under_30_percent_packet_loss_and_skips_dead_lane() {
        let original: Vec<u8> = (0..4096).map(|i| ((i * 13 + 7) % 256) as u8).collect();
        let (_tx_lane, shards) =
            TransferLaneTxState::build_with_initial_packets(0, &original, 256, 0.6);
        assert!(shards.len() >= 20);

        let mut reassembler = RaptorqLaneReassembler::new(256, 32);
        let mut recovered = None;

        // Drop every 3rd packet (~33% loss!) and feed remaining packets out-of-order!
        for (idx, shard) in shards.iter().enumerate().rev() {
            if idx % 3 == 0 {
                continue; // Simulated UDP/DTLS packet loss!
            }
            let out = reassembler.ingest_packet(shard.clone());
            if !out.is_empty() {
                recovered = Some(out[0].clone());
                break;
            }
        }

        assert_eq!(
            recovered.expect("RaptorQ FEC must recover payload without retransmission!"),
            original
        );
        assert_eq!(reassembler.lane_ack_to(), 0);

        // Verify dead unrecoverable lane (lane 1 completely dropped!) gets skipped cleanly once
        // newer lanes exceed `max_buffered_lanes` (32) instead of deadlocking forever!
        let mut got_after_skip = Vec::new();
        for lid in 2..=34u64 {
            let msg = format!("lane-{lid}");
            let (_, pkts) =
                TransferLaneTxState::build_with_initial_packets(lid, msg.as_bytes(), 256, 0.2);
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

        // Multiplex 2 streams over the same encrypted DTLS + RaptorQ FEC session!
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

    #[tokio::test]
    async fn test_rrpit_multi_lane_dtls_encrypted_striping_and_secondary_repair_loss_recovery() {
        let mut reg = v2ray_core::ComponentRegistry::new();
        crate::register(&mut reg);
        let inst = v2ray_core::Instance::new(Default::default(), Arc::new(reg))
            .await
            .unwrap();
        let env = TransportEnv::standalone();

        // 1. Allocate 2 distinct UDP ports for 2 separate encrypted DTLS lanes
        //    (Lane 0: AES-128-GCM, Lane 1: ChaCha20-Poly1305)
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
                        password: "lane0-aes-gcm-secret".into(),
                        cipher_suite: DtlsCipherSuite::PskAes128GcmSha256 as i32,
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
                shard_size: 256,
                max_buffered_lanes: 64,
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
            .expect("multi-lane encrypted DTLS + RaptorQ loopback must complete")
            .unwrap();
        assert_eq!(reply, payload);
        listener.close().await.unwrap();

        // 2. Test live secondary repair triggered by ControlMessage under heavy (35%) packet loss!
        let cancel = CancellationToken::new();
        let (c2s_tx, mut c2s_rx) = mpsc::channel::<Vec<u8>>(1024);
        let (s2c_tx, mut s2c_rx) = mpsc::channel::<Vec<u8>>(1024);

        let (srv_stream_tx, mut srv_stream_rx) = mpsc::channel::<BoxedTransportStream>(4);
        let srv_sess = RrpitMuxSession::spawn(
            2,
            256,
            0.25, // low initial repair so secondary repair via ControlMessage MUST trigger under 35% loss!
            0.8,
            4096,
            64,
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
        let cli_sess = RrpitMuxSession::spawn(
            2,
            256,
            0.25,
            0.8,
            4096,
            64,
            true,
            Some(Arc::new(move |pkt| {
                let _ = c2s_tx.try_send(pkt);
            })),
            None,
            cancel.clone(),
        );

        let srv_in = srv_sess.pkt_in_tx.clone();
        let cli_in = cli_sess.pkt_in_tx.clone();
        // Drop ~35% of DATA packets on C2S and S2C while passing CONTROL feedback!
        tokio::spawn(async move {
            let mut n = 0u32;
            while let Some(pkt) = c2s_rx.recv().await {
                let is_data = unwrap_channel_frame(&pkt)
                    .and_then(|(_, b)| b.first().copied())
                    == Some(PACKET_KIND_INTERACTIVE_STREAM_DATA);
                if is_data {
                    n += 1;
                    if n % 3 == 0 {
                        continue; // 33% loss!
                    }
                }
                let _ = srv_in.try_send(InboundChannelPacket {
                    channel_id: 1,
                    wire_frame: pkt,
                });
            }
        });
        tokio::spawn(async move {
            let mut n = 0u32;
            while let Some(pkt) = s2c_rx.recv().await {
                let is_data = unwrap_channel_frame(&pkt)
                    .and_then(|(_, b)| b.first().copied())
                    == Some(PACKET_KIND_INTERACTIVE_STREAM_DATA);
                if is_data {
                    n += 1;
                    if n % 3 == 0 {
                        continue; // 33% loss!
                    }
                }
                let _ = cli_in.try_send(InboundChannelPacket {
                    channel_id: 2,
                    wire_frame: pkt,
                });
            }
        });

        let mut c_stream = cli_sess.open_client_stream().await.unwrap();
        let big: Vec<u8> = (0..4096).map(|i| ((i * 7 + 13) % 253) as u8).collect();
        c_stream.write_all(&big).await.unwrap();

        let mut s_stream = tokio::time::timeout(Duration::from_secs(5), srv_stream_rx.recv())
            .await
            .expect("server must accept smux stream under 33% loss")
            .unwrap();
        let mut s_got = vec![0u8; big.len()];
        tokio::time::timeout(Duration::from_secs(5), s_stream.read_exact(&mut s_got))
            .await
            .expect("RaptorQ + ControlMessage secondary repair must recover 33% loss")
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
}
