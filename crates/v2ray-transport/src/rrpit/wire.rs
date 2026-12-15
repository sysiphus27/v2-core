use bytes::BufMut;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

use super::smux::{SmuxCmd, SmuxFrame, SMUX_HEADER_LEN, SMUX_UPD_PAYLOAD_LEN};

// ============================================================================
// Layer 0: DTLS PSK Client Identity (`rrpitTransport/runtime.go:38-44, 959-987`)
// ============================================================================

/// Exact Go `rrpitTransport/runtime.go` DTLS PSK client identity framing:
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

// ============================================================================
// Layer 1: Materialized Channel Framing (`mchannel.go:11, 30-46, 80-85`)
// ============================================================================

pub const CHANNEL_SEQ_FIELD_LEN: usize = 8;

/// Wrap a serialized `RrpitSessionPacket` with the 8-byte BE `channel_seq` header.
pub fn wrap_channel_frame(channel_seq: u64, session_packet: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(CHANNEL_SEQ_FIELD_LEN + session_packet.len());
    out.put_u64(channel_seq);
    out.extend_from_slice(session_packet);
    out
}

/// Unwrap the 8-byte BE `channel_seq` header from a materialized channel frame.
pub fn unwrap_channel_frame(frame: &[u8]) -> Option<(u64, &[u8])> {
    if frame.len() <= CHANNEL_SEQ_FIELD_LEN {
        return None;
    }
    let seq = u64::from_be_bytes(frame[0..CHANNEL_SEQ_FIELD_LEN].try_into().ok()?);
    Some((seq, &frame[CHANNEL_SEQ_FIELD_LEN..]))
}

// ============================================================================
// Layer 2: MonoSession Data & Control Packets (`format.go`, `controlMessages.go`)
// ============================================================================

/// Exact Go `rriptMonoDirectionSession/format.go:4-17` packet kind discriminators.
pub const PACKET_KIND_INTERACTIVE_STREAM_DATA: u8 = 1;
pub const PACKET_KIND_INTERACTIVE_STREAM_CONTROL: u8 = 2;
pub const PACKET_KIND_BACKGROUND_STREAM_DATA: u8 = 3;
pub const PACKET_KIND_BACKGROUND_STREAM_CONTROL: u8 = 4;

#[inline]
pub fn is_data_packet_kind(kind: u8) -> bool {
    matches!(
        kind,
        PACKET_KIND_INTERACTIVE_STREAM_DATA | PACKET_KIND_BACKGROUND_STREAM_DATA
    )
}

#[inline]
pub fn is_control_packet_kind(kind: u8) -> bool {
    matches!(
        kind,
        PACKET_KIND_INTERACTIVE_STREAM_CONTROL | PACKET_KIND_BACKGROUND_STREAM_CONTROL
    )
}

/// Go `rrpitTransferChannel/packet.go:8-12` per-channel feedback record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChannelControlRecord {
    pub channel_id: u64,
    pub total_packet_received: u64,
    pub last_sequence_number_received: u64,
}

/// Go `rriptMonoDirectionSession/monoSession.go:179-183` + `rrpitTransferLane/packet.go:10-19`:
/// `[packet_kind: u8 | lane_id: u64 BE | total_data_shards: u32 BE | seq: u32 BE | len: u16 BE | data...]`
/// - Source shards carry `total_data_shards == 0`, `1 <= len <= shard_size - 2`.
/// - Repair shards carry `total_data_shards == K`, `seq >= K`, `len == shard_size`.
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
                if data_len == 0 || raw.len() < 19 + data_len {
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

// ============================================================================
// Layer 4: `packetToStream` Framing, Batching & Per-Stream Reordering
// Exact Go port of `transport/internet/rrpit/packetToStream/tostream.go`!
// ============================================================================

pub const ADAPTOR_HEADER_SIZE: usize = 8;
pub const ADAPTOR_BATCH_MARKER: u64 = u64::MAX; // 0xFFFF_FFFF_FFFF_FFFF
pub const ADAPTOR_BATCH_MARKER_SIZE: usize = 8;
pub const ADAPTOR_BATCH_COUNT_SIZE: usize = 1;
pub const ADAPTOR_BATCH_FRAME_LEN_SIZE: usize = 2;
pub const ADAPTOR_BATCH_MAX_FRAME_COUNT: usize = 255;

/// Compute the maximum `smux` payload bytes that fit inside a single RRPIT shard of `shard_size`
/// bytes:
/// - `max_message_size = shard_size - 2` (2B ReconstructionData length prefix)
/// - `max_serialized_smux_frame = max_message_size - 8 = shard_size - 10` (8B stream_frame_seq)
/// - `max_smux_payload = max_serialized_smux_frame - 8 = shard_size - 18` (8B smux header)
/// For default `shard_size = 1200`: `max_smux_payload = 1182`, `max_serialized_smux_frame = 1190`.
pub fn max_smux_payload_for_shard_size(shard_size: u16) -> usize {
    (shard_size as usize).saturating_sub(2 + ADAPTOR_HEADER_SIZE + SMUX_HEADER_LEN)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdaptorFrame {
    pub stream_frame_seq: u64,
    pub frame: SmuxFrame,
}

/// Encode a single Layer 4 `packetToStream` frame: `[stream_frame_seq: u64 BE][smux_frame_bytes]`.
pub fn encode_adaptor_frame(stream_frame_seq: u64, smux_frame_bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(ADAPTOR_HEADER_SIZE + smux_frame_bytes.len());
    out.put_u64(stream_frame_seq);
    out.extend_from_slice(smux_frame_bytes);
    out
}

/// Encode a batched Layer 4 `packetToStream` message (2..=255 child frames):
/// `[0xFFFF_FFFF_FFFF_FFFF: u64 BE][count: u8]([child_len: u16 BE][seq: u64 BE][smux_frame_bytes]) * count`
pub fn encode_adaptor_batch(frames: &[(u64, Vec<u8>)]) -> Result<Vec<u8>, &'static str> {
    if frames.len() < 2 || frames.len() > ADAPTOR_BATCH_MAX_FRAME_COUNT {
        return Err("batch frame count outside 2..=255");
    }
    let mut total = ADAPTOR_BATCH_MARKER_SIZE + ADAPTOR_BATCH_COUNT_SIZE;
    for (_, raw) in frames {
        let child_len = ADAPTOR_HEADER_SIZE + raw.len();
        if child_len > usize::from(u16::MAX) {
            return Err("batch child exceeds u16::MAX");
        }
        total += ADAPTOR_BATCH_FRAME_LEN_SIZE + child_len;
    }
    let mut out = Vec::with_capacity(total);
    out.put_u64(ADAPTOR_BATCH_MARKER);
    out.push(frames.len() as u8);
    for (seq, raw) in frames {
        let child_len = (ADAPTOR_HEADER_SIZE + raw.len()) as u16;
        out.put_u16(child_len);
        out.put_u64(*seq);
        out.extend_from_slice(raw);
    }
    Ok(out)
}

/// Decode a single Layer 4 `packetToStream` frame (validating the enclosed `smux` frame).
pub fn decode_adaptor_frame(data: &[u8]) -> Result<AdaptorFrame, &'static str> {
    if data.len() < ADAPTOR_HEADER_SIZE + SMUX_HEADER_LEN {
        return Err("adaptor frame too short");
    }
    let stream_frame_seq = u64::from_be_bytes(data[0..8].try_into().unwrap());
    let smux_bytes = &data[8..];
    let frame = decode_exact_smux_frame(smux_bytes)?;
    Ok(AdaptorFrame {
        stream_frame_seq,
        frame,
    })
}

/// Decode a Layer 4 `packetToStream` discrete message (either single frame or `0xFFFF_FFFF_FFFF_FFFF` batch).
pub fn decode_adaptor_message(data: &[u8]) -> Result<Vec<AdaptorFrame>, &'static str> {
    if data.len() < ADAPTOR_BATCH_MARKER_SIZE
        || u64::from_be_bytes(data[0..8].try_into().unwrap()) != ADAPTOR_BATCH_MARKER
    {
        return Ok(vec![decode_adaptor_frame(data)?]);
    }

    if data.len() < ADAPTOR_BATCH_MARKER_SIZE + ADAPTOR_BATCH_COUNT_SIZE {
        return Err("adaptor batch header too short");
    }
    let count = usize::from(data[ADAPTOR_BATCH_MARKER_SIZE]);
    if count < 2 {
        return Err("adaptor batch count must be >= 2");
    }
    let mut frames = Vec::with_capacity(count);
    let mut off = ADAPTOR_BATCH_MARKER_SIZE + ADAPTOR_BATCH_COUNT_SIZE;
    for _ in 0..count {
        if data.len().saturating_sub(off) < ADAPTOR_BATCH_FRAME_LEN_SIZE {
            return Err("adaptor batch child length truncated");
        }
        let child_len = usize::from(u16::from_be_bytes([data[off], data[off + 1]]));
        off += ADAPTOR_BATCH_FRAME_LEN_SIZE;
        if child_len == 0 || data.len().saturating_sub(off) < child_len {
            return Err("adaptor batch child exceeds message bounds");
        }
        frames.push(decode_adaptor_frame(&data[off..off + child_len])?);
        off += child_len;
    }
    if off != data.len() {
        return Err("adaptor batch has trailing bytes");
    }
    Ok(frames)
}

fn decode_exact_smux_frame(raw: &[u8]) -> Result<SmuxFrame, &'static str> {
    if raw.len() < SMUX_HEADER_LEN {
        return Err("smux frame too short");
    }
    let version = raw[0];
    if version != 1 && version != 2 {
        return Err("unsupported smux version");
    }
    let cmd = SmuxCmd::from_byte(raw[1]).ok_or("unknown smux command")?;
    let length = usize::from(u16::from_le_bytes([raw[2], raw[3]]));
    let stream_id = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
    if raw.len() != SMUX_HEADER_LEN + length {
        return Err("smux frame length mismatch");
    }
    match cmd {
        SmuxCmd::Syn | SmuxCmd::Fin => {
            if length != 0 || stream_id == 0 {
                return Err("invalid smux SYN/FIN frame");
            }
        }
        SmuxCmd::Psh => {
            if stream_id == 0 {
                return Err("smux PSH requires non-zero stream_id");
            }
        }
        SmuxCmd::Nop => {
            if length != 0 || stream_id != 0 {
                return Err("smux NOP must have zero stream_id and empty payload");
            }
        }
        SmuxCmd::Upd => {
            if version != 2 || length != SMUX_UPD_PAYLOAD_LEN || stream_id == 0 {
                return Err("invalid smux UPD frame");
            }
        }
    }
    Ok(SmuxFrame {
        version,
        cmd,
        stream_id,
        payload: raw[SMUX_HEADER_LEN..].to_vec(),
    })
}

/// Stateful Layer 4 `packetToStream` encoder (assigns monotonic per-stream `stream_frame_seq`
/// starting at `0`) and inbound per-stream reorderer (`tostream.go:252-282, 601-660`).
pub struct PacketToStreamState {
    next_send_seq: HashMap<u32, u64>,
    next_expected_seq: HashMap<u32, u64>,
    ready_by_stream: HashMap<u32, BTreeMap<u64, SmuxFrame>>,
    active_streams: VecDeque<u32>,
    active_set: HashSet<u32>,
    locally_known_streams: HashSet<u32>,
    remote_syn_established: HashSet<u32>,
    max_message_bytes: usize,
}

impl PacketToStreamState {
    pub fn new(shard_size: u16) -> Self {
        Self {
            next_send_seq: HashMap::new(),
            next_expected_seq: HashMap::new(),
            ready_by_stream: HashMap::new(),
            active_streams: VecDeque::new(),
            active_set: HashSet::new(),
            locally_known_streams: HashSet::new(),
            remote_syn_established: HashSet::new(),
            max_message_bytes: (shard_size as usize).saturating_sub(2),
        }
    }

    /// Assign the next per-stream sequence number and encode a single `SmuxFrame` into a Layer 4
    /// message (`[stream_frame_seq: u64 BE][smux_bytes]`).
    pub fn encode_outbound(&mut self, frame: &SmuxFrame) -> Result<Vec<u8>, &'static str> {
        let smux_bytes = frame.encode();
        if ADAPTOR_HEADER_SIZE + smux_bytes.len() > self.max_message_bytes {
            return Err("encoded smux frame exceeds shard message budget");
        }
        let seq = self.alloc_send_seq(frame.stream_id)?;
        Ok(encode_adaptor_frame(seq, &smux_bytes))
    }

    /// Encode one or more queued `SmuxFrame`s into Layer 4 discrete messages, optionally batching
    /// up to `aggregation_max_frames` frames per shard when `aggregation_max_frames > 1` and at
    /// least `aggregation_min_queue_frames` frames are available.
    pub fn encode_outbound_frames(
        &mut self,
        frames: &[SmuxFrame],
        aggregation_max_frames: usize,
        aggregation_min_queue_frames: usize,
    ) -> Result<Vec<Vec<u8>>, &'static str> {
        let mut prepared: Vec<(u64, Vec<u8>)> = Vec::with_capacity(frames.len());
        for f in frames {
            let smux_bytes = f.encode();
            if ADAPTOR_HEADER_SIZE + smux_bytes.len() > self.max_message_bytes {
                return Err("encoded smux frame exceeds shard message budget");
            }
            let seq = self.alloc_send_seq(f.stream_id)?;
            prepared.push((seq, smux_bytes));
        }

        let mut messages = Vec::new();
        let mut idx = 0usize;
        let agg_enabled = aggregation_max_frames > 1 && aggregation_min_queue_frames >= 2;
        while idx < prepared.len() {
            let remaining = prepared.len() - idx;
            if agg_enabled && remaining >= aggregation_min_queue_frames {
                let limit = remaining.min(aggregation_max_frames).min(ADAPTOR_BATCH_MAX_FRAME_COUNT);
                let mut msg_bytes = ADAPTOR_BATCH_MARKER_SIZE + ADAPTOR_BATCH_COUNT_SIZE;
                let mut count = 0usize;
                while count < limit {
                    let child_len = ADAPTOR_HEADER_SIZE + prepared[idx + count].1.len();
                    if child_len > usize::from(u16::MAX)
                        || msg_bytes + ADAPTOR_BATCH_FRAME_LEN_SIZE + child_len
                            > self.max_message_bytes
                    {
                        break;
                    }
                    msg_bytes += ADAPTOR_BATCH_FRAME_LEN_SIZE + child_len;
                    count += 1;
                }
                if count >= 2 {
                    messages.push(encode_adaptor_batch(&prepared[idx..idx + count])?);
                    idx += count;
                    continue;
                }
            }
            let (seq, ref raw) = prepared[idx];
            messages.push(encode_adaptor_frame(seq, raw));
            idx += 1;
        }
        Ok(messages)
    }

    fn alloc_send_seq(&mut self, stream_id: u32) -> Result<u64, &'static str> {
        let entry = self.next_send_seq.entry(stream_id).or_insert(0);
        let seq = *entry;
        if seq == ADAPTOR_BATCH_MARKER {
            return Err("stream sequence exhausted");
        }
        *entry = seq + 1;
        if stream_id != 0 {
            self.locally_known_streams.insert(stream_id);
        }
        Ok(seq)
    }

    /// Ingest a discrete Layer 4 message from a reconstructed RaptorQ shard, buffering out-of-order
    /// frames per `stream_id` and returning all contiguous in-order `SmuxFrame`s ready for `smux`.
    pub fn ingest_message(&mut self, data: &[u8]) -> Result<Vec<SmuxFrame>, &'static str> {
        let decoded = decode_adaptor_message(data)?;
        for af in decoded {
            let sid = af.frame.stream_id;
            let expected = *self.next_expected_seq.get(&sid).unwrap_or(&0);
            if af.stream_frame_seq < expected {
                continue;
            }
            let stream_map = self.ready_by_stream.entry(sid).or_default();
            stream_map.entry(af.stream_frame_seq).or_insert(af.frame);
            if self.active_set.insert(sid) {
                self.active_streams.push_back(sid);
            }
        }
        Ok(self.drain_ready_frames())
    }

    fn is_deliverable(&self, sid: u32, frame: &SmuxFrame) -> bool {
        if sid == 0 || frame.cmd == SmuxCmd::Syn {
            return true;
        }
        self.locally_known_streams.contains(&sid) || self.remote_syn_established.contains(&sid)
    }

    fn drain_ready_frames(&mut self) -> Vec<SmuxFrame> {
        let mut out = Vec::new();
        loop {
            let scans = self.active_streams.len();
            if scans == 0 {
                break;
            }
            let mut progressed = false;
            for _ in 0..scans {
                let Some(sid) = self.active_streams.pop_front() else {
                    break;
                };
                let expected = *self.next_expected_seq.get(&sid).unwrap_or(&0);
                let can_deliver = self
                    .ready_by_stream
                    .get(&sid)
                    .and_then(|m| m.get(&expected))
                    .is_some_and(|f| self.is_deliverable(sid, f));

                if can_deliver {
                    let frame = self
                        .ready_by_stream
                        .get_mut(&sid)
                        .unwrap()
                        .remove(&expected)
                        .unwrap();
                    self.next_expected_seq.insert(sid, expected + 1);
                    if frame.cmd == SmuxCmd::Syn {
                        self.remote_syn_established.insert(sid);
                    }
                    out.push(frame);
                    progressed = true;

                    let empty = self
                        .ready_by_stream
                        .get(&sid)
                        .is_none_or(BTreeMap::is_empty);
                    if empty {
                        self.ready_by_stream.remove(&sid);
                        self.active_set.remove(&sid);
                    } else {
                        self.active_streams.push_back(sid);
                    }
                } else {
                    self.active_streams.push_back(sid);
                }
            }
            if !progressed {
                break;
            }
        }
        out
    }
}
