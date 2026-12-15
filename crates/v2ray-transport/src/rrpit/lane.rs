use raptorq::{Decoder, Encoder, EncodingPacket, ObjectTransmissionInformation, PayloadId};
use std::collections::{BTreeMap, HashSet};

use super::wire::RrpitDataPacket;

/// Exact Go `rrpitTransferLane/lane.go:21` lane completion sentinel.
pub const SEEN_CHUNKS_COMPLETION_SENTINEL: u16 = u16::MAX;
pub const RECONSTRUCTION_LENGTH_FIELD_SIZE: usize = 2;

/// Exact Go `rriptMonoDirectionSession/monoSession.go:191-193` defaults.
pub const DEFAULT_LANE_SHARD_SIZE: u16 = 1200;
pub const DEFAULT_MAX_DATA_SHARDS_PER_LANE: u32 = 32;
pub const DEFAULT_MAX_BUFFERED_LANES: usize = 64;

/// Validate shard size per Go `rrpitTransferLane/lane.go:339-347`: `3..=65535` (NO 1088 clamp,
/// NO multiple-of-8 alignment rounding!).
#[inline]
pub fn validate_shard_size(shard_size: u16) -> u16 {
    if usize::from(shard_size) > RECONSTRUCTION_LENGTH_FIELD_SIZE {
        shard_size
    } else {
        DEFAULT_LANE_SHARD_SIZE
    }
}

/// Pack a single discrete message into a RaptorQ source symbol of exact length `T = shard_size`:
/// `[len: u16 BE][msg_bytes][0x00 padding to T]`.
/// Enforces `1 <= msg.len() <= shard_size - 2` (NEVER `len == 0`!).
pub fn encode_reconstruction_symbol(shard_size: usize, msg: &[u8]) -> Option<Vec<u8>> {
    if msg.is_empty() || msg.len() + RECONSTRUCTION_LENGTH_FIELD_SIZE > shard_size {
        return None;
    }
    let mut sym = vec![0u8; shard_size];
    sym[0..2].copy_from_slice(&(msg.len() as u16).to_be_bytes());
    sym[2..2 + msg.len()].copy_from_slice(msg);
    Some(sym)
}

/// Unpack a RaptorQ-reconstructed `K * T` byte block into `K` discrete messages `[msg_0, ..., msg_{K-1}]`.
pub fn decode_reconstruction_messages(
    shard_size: usize,
    total_data_shards: u32,
    payload: &[u8],
) -> Option<Vec<Vec<u8>>> {
    let k = total_data_shards as usize;
    let expected_len = k.checked_mul(shard_size)?;
    if payload.len() < expected_len || k == 0 {
        return None;
    }
    let max_msg = shard_size.checked_sub(RECONSTRUCTION_LENGTH_FIELD_SIZE)?;
    let mut msgs = Vec::with_capacity(k);
    for idx in 0..k {
        let off = idx * shard_size;
        let sym = &payload[off..off + shard_size];
        let len = usize::from(u16::from_be_bytes([sym[0], sym[1]]));
        if len == 0 || len > max_msg {
            return None;
        }
        msgs.push(sym[2..2 + len].to_vec());
    }
    Some(msgs)
}

#[inline]
fn build_raptorq_oti(total_data_shards: u32, shard_size: u16) -> ObjectTransmissionInformation {
    let transfer_len = u64::from(total_data_shards) * u64::from(shard_size);
    // CRITICAL Go `xssnick/raptorq` parity: alignment Al = 1!
    ObjectTransmissionInformation::new(transfer_len, shard_size, 1, 1, 1)
}

/// Streaming + finalized TX transfer lane (`rrpitTransferLane.TransferLaneTx`).
/// - Accepts discrete messages via `add_data()`, emitting streaming source packets with
///   `total_data_shards == 0` immediately.
/// - On finalization (full lane or tick), builds RFC 6330 RaptorQ encoder with `Al = 1` and
///   generates repair packets starting at `start_repair_offset = 0` (`seq = K, K+1, ...`)
///   carrying `total_data_shards == K`.
pub struct TransferLaneTx {
    pub packet_kind: u8,
    pub lane_id: u64,
    pub shard_size: u16,
    pub max_data_shards: u32,
    pub total_data_shards: u32,
    pub finalized: bool,
    /// Repair symbol offset passed to `SourceBlockEncoder::repair_packets(offset, count)`.
    /// MUST start at `0` so first repair ESI is `K` (matching Go `xssnick/raptorq`)!
    pub next_repair_offset: u32,
    pub repair_packets_sent: u32,
    pub peer_seen_chunks: u16,
    pub peer_reconstructed: bool,
    seen_shards: Vec<Vec<u8>>,
    encoder: Option<Encoder>,
}

impl TransferLaneTx {
    pub fn new(packet_kind: u8, lane_id: u64, shard_size: u16, max_data_shards: u32) -> Self {
        Self {
            packet_kind,
            lane_id,
            shard_size: validate_shard_size(shard_size),
            max_data_shards: max_data_shards.max(1),
            total_data_shards: 0,
            finalized: false,
            next_repair_offset: 0,
            repair_packets_sent: 0,
            peer_seen_chunks: 0,
            peer_reconstructed: false,
            seen_shards: Vec::new(),
            encoder: None,
        }
    }

    pub fn data_shard_count(&self) -> u32 {
        self.seen_shards.len() as u32
    }

    pub fn is_appendable(&self) -> bool {
        !self.finalized && (self.seen_shards.len() as u32) < self.max_data_shards
    }

    /// Add one discrete Layer 4 message to this open lane, returning the streaming source
    /// `RrpitDataPacket` (`total_data_shards == 0`).
    pub fn add_data(&mut self, msg: &[u8]) -> Option<RrpitDataPacket> {
        if !self.is_appendable() {
            return None;
        }
        if msg.is_empty()
            || msg.len() + RECONSTRUCTION_LENGTH_FIELD_SIZE > usize::from(self.shard_size)
        {
            return None;
        }
        let seq = self.seen_shards.len() as u32;
        self.seen_shards.push(msg.to_vec());
        Some(RrpitDataPacket {
            packet_kind: self.packet_kind,
            lane_id: self.lane_id,
            total_data_shards: 0, // streaming source shard carries 0!
            seq,
            data: msg.to_vec(),
        })
    }

    pub fn finalize(&mut self) {
        if self.finalized || self.seen_shards.is_empty() {
            return;
        }
        self.finalized = true;
        self.total_data_shards = self.seen_shards.len() as u32;
    }

    fn ensure_encoder(&mut self) -> Option<&Encoder> {
        if self.seen_shards.is_empty() {
            return None;
        }
        if !self.finalized {
            self.finalize();
        }
        if self.encoder.is_none() {
            let k = self.total_data_shards;
            let t = usize::from(self.shard_size);
            let mut block = Vec::with_capacity((k as usize) * t);
            for msg in &self.seen_shards {
                let sym = encode_reconstruction_symbol(t, msg)?;
                block.extend_from_slice(&sym);
            }
            let oti = build_raptorq_oti(k, self.shard_size);
            self.encoder = Some(Encoder::new(&block, oti));
        }
        self.encoder.as_ref()
    }

    /// Generate `count` fresh RFC 6330 RaptorQ repair packets starting at `self.next_repair_offset`
    /// (`0 -> seq = K, K+1, ...`), carrying `total_data_shards == K`.
    pub fn generate_repair_packets(&mut self, count: u32) -> Vec<RrpitDataPacket> {
        if count == 0 || self.seen_shards.is_empty() {
            return Vec::new();
        }
        let packet_kind = self.packet_kind;
        let lane_id = self.lane_id;
        let start_offset = self.next_repair_offset;
        if self.ensure_encoder().is_none() {
            return Vec::new();
        }
        let total_data_shards = self.total_data_shards;
        let Some(block_enc) = self
            .encoder
            .as_ref()
            .and_then(|enc| enc.get_block_encoders().first())
        else {
            return Vec::new();
        };
        let repair_pkts = block_enc.repair_packets(start_offset, count);
        let generated = repair_pkts.len() as u32;
        let mut out = Vec::with_capacity(repair_pkts.len());
        for pkt in repair_pkts {
            let esi = pkt.payload_id().encoding_symbol_id();
            out.push(RrpitDataPacket {
                packet_kind,
                lane_id,
                total_data_shards,
                seq: esi,
                data: pkt.data().to_vec(),
            });
        }
        self.next_repair_offset = self.next_repair_offset.saturating_add(generated);
        self.repair_packets_sent = self.repair_packets_sent.saturating_add(generated);
        out
    }

    /// Convenience helper for tests/batch construction: populate a lane with discrete messages,
    /// finalize it, and emit its streaming source packets (`total_data_shards=0`) + initial repairs.
    pub fn build_from_messages(
        packet_kind: u8,
        lane_id: u64,
        messages: &[Vec<u8>],
        shard_size: u16,
        initial_repair_ratio: f32,
    ) -> Option<(Self, Vec<RrpitDataPacket>)> {
        if messages.is_empty() {
            return None;
        }
        let mut lane = Self::new(packet_kind, lane_id, shard_size, messages.len() as u32);
        let mut pkts = Vec::new();
        for msg in messages {
            pkts.push(lane.add_data(msg)?);
        }
        lane.finalize();
        let repair_count = if initial_repair_ratio > 0.0 {
            ((lane.total_data_shards as f32 * initial_repair_ratio.clamp(0.0, 2.0)).ceil() as u32)
                .max(1)
        } else {
            1
        };
        pkts.extend(lane.generate_repair_packets(repair_count));
        Some((lane, pkts))
    }
}

struct RxLaneState {
    shard_size: u16,
    remote_max_data_shards: u32,
    total_data_shards: u32,
    source_shards: BTreeMap<u32, Vec<u8>>,
    repair_shards: BTreeMap<u32, Vec<u8>>,
    decoder: Option<Decoder>,
    completed: bool,
}

impl RxLaneState {
    fn new(shard_size: u16, remote_max_data_shards: u32) -> Self {
        Self {
            shard_size,
            remote_max_data_shards,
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

    fn has_all_source_shards(&self, k: u32) -> bool {
        k > 0
            && self.source_shards.len() >= k as usize
            && (0..k).all(|seq| self.source_shards.contains_key(&seq))
    }

    fn collect_all_source_messages(&self, k: u32) -> Vec<Vec<u8>> {
        (0..k)
            .map(|seq| self.source_shards[&seq].clone())
            .collect()
    }

    /// Attempt to decode using all cached source + repair shards (lazy `Decoder` with `Al = 1`).
    fn feed_and_try_decode(&mut self, new_packet: Option<(u32, Vec<u8>)>) -> Option<Vec<Vec<u8>>> {
        if self.total_data_shards == 0 {
            return None;
        }
        let k = self.total_data_shards;
        let t = usize::from(self.shard_size);

        if self.decoder.is_none() {
            let oti = build_raptorq_oti(k, self.shard_size);
            let mut dec = Decoder::new(oti);
            let mut decoded_block = None;
            for (&seq, raw) in &self.source_shards {
                if seq < k {
                    if let Some(sym) = encode_reconstruction_symbol(t, raw) {
                        if let Some(block) = dec.decode(EncodingPacket::new(PayloadId::new(0, seq), sym)) {
                            decoded_block = Some(block);
                            break;
                        }
                    }
                }
            }
            if decoded_block.is_none() {
                for (&seq, sym) in &self.repair_shards {
                    if seq >= k {
                        if let Some(block) =
                            dec.decode(EncodingPacket::new(PayloadId::new(0, seq), sym.clone()))
                        {
                            decoded_block = Some(block);
                            break;
                        }
                    }
                }
            }
            if let Some(block) = decoded_block {
                if let Some(msgs) = decode_reconstruction_messages(t, k, &block) {
                    self.completed = true;
                    self.decoder = None;
                    return Some(msgs);
                }
            }
            self.decoder = Some(dec);
            return None;
        }

        if let (Some(dec), Some((seq, sym))) = (self.decoder.as_mut(), new_packet) {
            if let Some(block) = dec.decode(EncodingPacket::new(PayloadId::new(0, seq), sym)) {
                if let Some(msgs) = decode_reconstruction_messages(t, k, &block) {
                    self.completed = true;
                    self.decoder = None;
                    return Some(msgs);
                }
            }
        }
        None
    }

    /// Ingest a single `RrpitDataPacket`. Returns `Some(discrete_messages)` once the lane is
    /// complete (either all `K` systematic source shards or RaptorQ reconstruction).
    fn ingest(&mut self, pkt: RrpitDataPacket) -> Option<Vec<Vec<u8>>> {
        if self.completed || pkt.data.is_empty() {
            return None;
        }
        if pkt.total_data_shards > 0 {
            if self.total_data_shards == 0 {
                self.total_data_shards = pkt.total_data_shards;
            } else if self.total_data_shards != pkt.total_data_shards {
                return None;
            }
        }

        let is_repair = self.total_data_shards > 0 && pkt.seq >= self.total_data_shards;
        let t = usize::from(self.shard_size);

        if is_repair {
            if pkt.data.len() != t {
                return None;
            }
            // Fast path: if all K source shards arrived earlier with total_data_shards==0,
            // complete immediately with zero matrix math!
            if self.has_all_source_shards(self.total_data_shards) {
                let msgs = self.collect_all_source_messages(self.total_data_shards);
                self.completed = true;
                self.decoder = None;
                return Some(msgs);
            }
            if self.repair_shards.contains_key(&pkt.seq) {
                return None;
            }
            let sym = pkt.data;
            self.repair_shards.insert(pkt.seq, sym.clone());
            return self.feed_and_try_decode(Some((pkt.seq, sym)));
        }

        // Source data shard (total_data_shards == 0 or seq < total_data_shards)
        if pkt.data.len() + RECONSTRUCTION_LENGTH_FIELD_SIZE > t {
            return None;
        }
        if self.source_shards.contains_key(&pkt.seq) {
            return None;
        }
        let raw_copy = pkt.data.clone();
        self.source_shards.insert(pkt.seq, pkt.data);

        // Streaming lane completion (Go `rrpitTransferLane/lane.go:100-103`):
        // When `total_data_shards == 0` and all `0..remote_max_data_shards` unique source shards
        // have arrived, mark the lane complete immediately without waiting for a repair packet!
        if self.total_data_shards == 0
            && self.remote_max_data_shards > 0
            && self.has_all_source_shards(self.remote_max_data_shards)
        {
            self.total_data_shards = self.remote_max_data_shards;
            let msgs = self.collect_all_source_messages(self.total_data_shards);
            self.completed = true;
            self.decoder = None;
            return Some(msgs);
        }

        // Fast path: all K systematic source shards present
        if self.total_data_shards > 0 && self.has_all_source_shards(self.total_data_shards) {
            let msgs = self.collect_all_source_messages(self.total_data_shards);
            self.completed = true;
            self.decoder = None;
            return Some(msgs);
        }

        // Mixed source + repair path
        if !self.repair_shards.is_empty() && self.total_data_shards > 0 {
            let sym = encode_reconstruction_symbol(t, &raw_copy)?;
            return self.feed_and_try_decode(Some((pkt.seq, sym)));
        }

        None
    }
}

/// Ordered multi-lane RFC 6330 RaptorQ receiver delivering discrete Layer 4 messages in strict
/// lane & shard order, with control feedback generation (`lane_ack_to`, `lane_seen_chunks`) and
/// dead-lane skip protection!
pub struct RaptorqLaneReassembler {
    shard_size: u16,
    remote_max_data_shards: u32,
    next_deliver_lane: u64,
    completed_lanes: HashSet<u64>,
    active_lanes: BTreeMap<u64, RxLaneState>,
    ready_ordered: BTreeMap<u64, Vec<Vec<u8>>>,
    max_buffered_lanes: usize,
    highest_seen_lane: u64,
}

impl RaptorqLaneReassembler {
    pub fn new(
        shard_size: u16,
        max_buffered_lanes: usize,
        remote_max_data_shards: u32,
    ) -> Self {
        Self {
            shard_size: validate_shard_size(shard_size),
            remote_max_data_shards,
            next_deliver_lane: 0,
            completed_lanes: HashSet::new(),
            active_lanes: BTreeMap::new(),
            ready_ordered: BTreeMap::new(),
            max_buffered_lanes: max_buffered_lanes.max(32),
            highest_seen_lane: 0,
        }
    }

    pub fn has_active_lanes(&self) -> bool {
        !self.active_lanes.is_empty()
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

    /// Feed a single `RrpitDataPacket`; returns 0 or more discrete Layer 4 messages ready to be
    /// delivered in strict lane and shard order.
    pub fn ingest_packet(&mut self, pkt: RrpitDataPacket) -> Vec<Vec<u8>> {
        let lane_id = pkt.lane_id;
        if lane_id > self.highest_seen_lane {
            self.highest_seen_lane = lane_id;
        }
        if lane_id < self.next_deliver_lane || self.completed_lanes.contains(&lane_id) {
            return Vec::new();
        }

        let mut delivered = Vec::new();
        // Dead-lane skip safety: prevent permanent head-of-line deadlock if an oldest lane is
        // completely unrecoverable and newer lanes exceed `max_buffered_lanes`.
        while lane_id >= self.next_deliver_lane + self.max_buffered_lanes as u64 {
            self.active_lanes.remove(&self.next_deliver_lane);
            self.completed_lanes.remove(&self.next_deliver_lane);
            if let Some(msgs) = self.ready_ordered.remove(&self.next_deliver_lane) {
                delivered.extend(msgs);
            }
            self.next_deliver_lane = self.next_deliver_lane.wrapping_add(1);
            while let Some(msgs) = self.ready_ordered.remove(&self.next_deliver_lane) {
                self.completed_lanes.remove(&self.next_deliver_lane);
                self.next_deliver_lane = self.next_deliver_lane.wrapping_add(1);
                delivered.extend(msgs);
            }
        }

        let shard_size = self.shard_size;
        let remote_max = self.remote_max_data_shards;
        let state = self
            .active_lanes
            .entry(lane_id)
            .or_insert_with(|| RxLaneState::new(shard_size, remote_max));

        if let Some(recovered_msgs) = state.ingest(pkt) {
            self.active_lanes.remove(&lane_id);
            self.completed_lanes.insert(lane_id);
            self.ready_ordered.insert(lane_id, recovered_msgs);
        }

        while let Some(msgs) = self.ready_ordered.remove(&self.next_deliver_lane) {
            self.completed_lanes.remove(&self.next_deliver_lane);
            self.next_deliver_lane = self.next_deliver_lane.wrapping_add(1);
            delivered.extend(msgs);
        }
        delivered
    }
}
