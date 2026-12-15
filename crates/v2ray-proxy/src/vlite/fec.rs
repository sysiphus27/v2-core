//! Layer 5: Dynamic Reed-Solomon Forward Error Correction (`enable_fec`).
//!
//! Wire-exact pure-Rust port of:
//! - `xiaokangwang/VLite/transport/udp/errorCorrection/assembly/{asby,tx,rx}.go`
//! - `xiaokangwang/VLite/transport/udp/errorCorrection/reconstruction/reedSolomon/{default,rs}.go`
//!
//! Wire format inside DTLS:
//! - Pass-through (`Seq == 0`): `[Seq=0: u32 BE][Id=0: u16 BE][payload]` (6-byte header, NO `Len`)
//! - Data shard (`Seq >= 1`, `0 <= Id < K`):
//!   `[Seq: u32 BE][Id: u16 BE][Len: i16 BE (> 0)][payload (Len bytes)]`
//!   (Delivered immediately on RX with zero head-of-line delay; stored as `[Len_be][payload]` for RS.)
//! - Parity shard (`Seq >= 1`, `K <= Id < K + M`):
//!   `[Seq: u32 BE][Id: u16 BE][-K: i16 BE (<= 0)][parity_bytes (max_shard_len bytes)]`

use reed_solomon_erasure::galois_8::ReedSolomon;
use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};
use v2ray_common::{V2Error, V2Result};

/// Exact 80-entry `defaultParitySum.ParityLookupTable` from Go VLite
/// (`transport/udp/errorCorrection/reconstruction/reedSolomon/default.go`).
pub const PARITY_LOOKUP_TABLE: [usize; 80] = [
    4, 7, 8, 9, 11, 12, 13, 14, 15, 16,
    16, 17, 17, 18, 19, 19, 20, 20, 21, 21,
    22, 22, 23, 23, 24, 24, 25, 25, 26, 26,
    27, 27, 27, 27, 28, 28, 28, 28, 29, 29,
    29, 29, 30, 30, 30, 30, 31, 31, 31, 31,
    32, 32, 32, 32, 32, 32, 32, 32, 33, 33,
    33, 33, 33, 33, 33, 33, 34, 34, 34, 34,
    34, 34, 34, 34, 35, 35, 35, 35, 35, 35,
];

/// Maximum data shards accumulated in one FEC chunk (matches `asby.go:25`).
pub const MAX_DATA_SHARDS_PER_CHUNK: usize = 40;

/// TX epoch flush interval in milliseconds (matches `asby.go:27`).
pub const TX_EPOCH_DURATION: Duration = Duration::from_millis(35);

/// TX parity pacing ring buffer length (matches `asby.go:23`).
const TX_RING_BUFFER_SIZE: usize = 30;

/// Soft packet budget per 35ms TX epoch (matches `asby.go:26`).
const TX_SOFT_PACKET_LIMIT_PER_EPOCH: usize = 40;

/// Maximum age of an RX chunk in the reassembly buffer (matches `asby.go:21`).
const RX_MAX_AGE: Duration = Duration::from_secs(9);

/// Upper bound on concurrent pending RX chunks to prevent memory exhaustion.
const RX_MAX_CHUNKS: usize = 512;

/// Look up the parity shard count `M` for `k` data shards (`1 <= k <= 80`).
#[inline]
pub fn parity_shards_for(k: usize) -> Option<usize> {
    if k == 0 || k > PARITY_LOOKUP_TABLE.len() {
        None
    } else {
        Some(PARITY_LOOKUP_TABLE[k - 1])
    }
}

fn pack_wire_frame(seq: u32, id: u16, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(6 + body.len());
    out.extend_from_slice(&seq.to_be_bytes());
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(body);
    out
}

/// Encode a single chunk of `data_shards` (`[Len_be][payload]` each) and produce all `M` parity
/// wire bodies (`[-K_be][parity_bytes]`), matching Go `reedSolomon/rs.go:194-232`.
fn encode_chunk_parities(data_wrapped: &[Vec<u8>]) -> V2Result<Vec<(u16, Vec<u8>)>> {
    let k = data_wrapped.len();
    let m = parity_shards_for(k)
        .ok_or_else(|| V2Error::protocol(format!("invalid FEC data shard count k={k}")))?;

    let max_size = data_wrapped.iter().map(Vec::len).max().unwrap_or(0);
    let mut shards: Vec<Vec<u8>> = Vec::with_capacity(k + m);
    for d in data_wrapped {
        let mut padded = Vec::with_capacity(max_size);
        padded.extend_from_slice(d);
        padded.resize(max_size, 0);
        shards.push(padded);
    }
    for _ in 0..m {
        shards.push(vec![0u8; max_size]);
    }

    let rs = ReedSolomon::new(k, m)
        .map_err(|e| V2Error::protocol(format!("Reed-Solomon init failed ({k},{m}): {e}")))?;
    rs.encode(&mut shards)
        .map_err(|e| V2Error::protocol(format!("Reed-Solomon encode failed: {e}")))?;

    let neg_k_be = (-(k as i16)).to_be_bytes();
    let mut parities = Vec::with_capacity(m);
    for (idx, parity) in shards.into_iter().skip(k).enumerate() {
        let id = (k + idx) as u16;
        let mut body = Vec::with_capacity(2 + parity.len());
        body.extend_from_slice(&neg_k_be);
        body.extend_from_slice(&parity);
        parities.push((id, body));
    }
    Ok(parities)
}

// ============================================================================
// TX Chunker (exact Go `PacketAssembly::Tx` state machine)
// ============================================================================

struct TxChunkSlot {
    seq: u32,
    data_wrapped: Vec<Vec<u8>>,
    pending_parities: VecDeque<(u16, Vec<u8>)>,
    enabled: bool,
    initial_send_epoch_seq: u64,
    initial_remain_shards: usize,
}

impl TxChunkSlot {
    fn empty() -> Self {
        Self {
            seq: 0,
            data_wrapped: Vec::new(),
            pending_parities: VecDeque::new(),
            enabled: false,
            initial_send_epoch_seq: 0,
            initial_remain_shards: 0,
        }
    }
}

/// Sans-IO Layer 5 FEC TX chunker & parity pacer.
pub struct FecTxChunker {
    next_seq: u32,
    current_slot: usize,
    ring: Vec<TxChunkSlot>,
    epoch_seq: u64,
    packets_sent_this_epoch: usize,
}

impl Default for FecTxChunker {
    fn default() -> Self {
        Self::new()
    }
}

impl FecTxChunker {
    pub fn new() -> Self {
        let mut ring = Vec::with_capacity(TX_RING_BUFFER_SIZE);
        for _ in 0..TX_RING_BUFFER_SIZE {
            ring.push(TxChunkSlot::empty());
        }
        Self {
            next_seq: 1,
            current_slot: 0,
            ring,
            epoch_seq: 0,
            packets_sent_this_epoch: 0,
        }
    }

    /// Encode a raw pass-through packet with `Seq == 0` (no FEC overhead or buffering).
    pub fn encode_passthrough(payload: &[u8]) -> Vec<u8> {
        pack_wire_frame(0, 0, payload)
    }

    /// Submit an application packet (from Layer 6 `FilteredConn`) for immediate emission + FEC.
    ///
    /// Always returns the wrapped data shard immediately (zero head-of-line delay), plus the
    /// first parity shard if the chunk just reached `MAX_DATA_SHARDS_PER_CHUNK` (40).
    pub fn push_data(&mut self, payload: &[u8]) -> V2Result<Vec<Vec<u8>>> {
        if payload.len() > i16::MAX as usize {
            return Err(V2Error::protocol("FEC data payload exceeds i16::MAX"));
        }
        let mut wrapped = Vec::with_capacity(2 + payload.len());
        wrapped.extend_from_slice(&(payload.len() as i16).to_be_bytes());
        wrapped.extend_from_slice(payload);

        let slot = &mut self.ring[self.current_slot];
        let id = slot.data_wrapped.len() as u16;
        let seq = self.next_seq;
        slot.seq = seq;
        slot.initial_send_epoch_seq = self.epoch_seq;
        slot.initial_remain_shards = 0;
        slot.data_wrapped.push(wrapped.clone());

        let mut out = Vec::with_capacity(2);
        out.push(pack_wire_frame(seq, id, &wrapped));
        self.packets_sent_this_epoch += 1;

        if self.ring[self.current_slot].data_wrapped.len() >= MAX_DATA_SHARDS_PER_CHUNK {
            if let Some(first_parity) = self.finish_current_seq()? {
                out.push(first_parity);
            }
        }
        Ok(out)
    }

    /// Advance one 35ms TX epoch: closes the active chunk (if non-empty) and emits paced parity
    /// shards from the ring buffer up to `TX_SOFT_PACKET_LIMIT_PER_EPOCH`.
    pub fn on_epoch_tick(&mut self) -> V2Result<Vec<Vec<u8>>> {
        let mut out = Vec::new();
        if !self.ring[self.current_slot].data_wrapped.is_empty() {
            if let Some(first_parity) = self.finish_current_seq()? {
                out.push(first_parity);
            }
        }

        let quota = TX_SOFT_PACKET_LIMIT_PER_EPOCH.saturating_sub(self.packets_sent_this_epoch);
        if quota > 0 {
            let mut guidance = self.select_packets_to_send(quota);
            let mut more = true;
            while more {
                more = false;
                for i in 0..TX_RING_BUFFER_SIZE {
                    if guidance[i] > 0 {
                        guidance[i] -= 1;
                        if let Some(pkt) = self.pop_parity_for_slot(i) {
                            out.push(pkt);
                            more = true;
                        }
                    }
                }
            }
        }

        self.epoch_seq = self.epoch_seq.wrapping_add(1);
        self.packets_sent_this_epoch = 0;
        Ok(out)
    }

    fn finish_current_seq(&mut self) -> V2Result<Option<Vec<u8>>> {
        let seq = self.next_seq;
        let parities = encode_chunk_parities(&self.ring[self.current_slot].data_wrapped)?;
        let mut queue = VecDeque::from(parities);

        let first = queue.pop_front().map(|(id, body)| pack_wire_frame(seq, id, &body));
        let remain = queue.len();
        let slot = &mut self.ring[self.current_slot];
        slot.pending_parities = queue;
        slot.enabled = remain > 0;
        slot.initial_remain_shards = remain;
        slot.data_wrapped.clear();

        if first.is_some() {
            self.packets_sent_this_epoch += 1;
        }

        self.current_slot = (self.current_slot + 1) % TX_RING_BUFFER_SIZE;
        self.ring[self.current_slot] = TxChunkSlot::empty();
        self.next_seq = self.next_seq.wrapping_add(1);
        if self.next_seq == 0 {
            self.next_seq = 1;
        }
        Ok(first)
    }

    fn pop_parity_for_slot(&mut self, slot_idx: usize) -> Option<Vec<u8>> {
        let slot = &mut self.ring[slot_idx];
        if !slot.enabled {
            return None;
        }
        let (id, body) = slot.pending_parities.pop_front()?;
        let seq = slot.seq;
        slot.enabled = !slot.pending_parities.is_empty();
        Some(pack_wire_frame(seq, id, &body))
    }

    fn select_packets_to_send(&self, quota: usize) -> [usize; TX_RING_BUFFER_SIZE] {
        let mut unlocks = [0usize; TX_RING_BUFFER_SIZE];
        let mut total_unlocks = 0usize;

        for (i, slot) in self.ring.iter().enumerate() {
            if !slot.enabled {
                continue;
            }
            let remain = slot.pending_parities.len();
            let total = slot.initial_remain_shards;
            let sent = total.saturating_sub(remain);
            let epochs_spent = self.epoch_seq.saturating_sub(slot.initial_send_epoch_seq);
            let progress = (epochs_spent as f64) / (TX_RING_BUFFER_SIZE as f64);
            let released = (progress * (total as f64)).round() as usize;
            let diff = released.saturating_sub(sent).min(remain);
            unlocks[i] = diff;
            total_unlocks += diff;
        }

        if total_unlocks <= quota || quota == 0 {
            return unlocks;
        }

        let scale = (total_unlocks / quota).max(1) as f64;
        for u in &mut unlocks {
            *u = ((*u as f64) / scale).round() as usize;
        }
        unlocks
    }
}

// ============================================================================
// RX Reassembler (exact Go `PacketAssembly::Rx` + `RSErrorCorrectionFacility`)
// ============================================================================

struct RxChunk {
    created_at: Instant,
    done_all: bool,
    total_data_shards: Option<usize>,
    data_received: usize,
    parity_received: usize,
    delivered: Vec<bool>,
    shards: Vec<Option<Vec<u8>>>,
}

impl RxChunk {
    fn new(now: Instant) -> Self {
        Self {
            created_at: now,
            done_all: false,
            total_data_shards: None,
            data_received: 0,
            parity_received: 0,
            delivered: vec![false; MAX_DATA_SHARDS_PER_CHUNK],
            shards: Vec::new(),
        }
    }
}

/// Sans-IO Layer 5 FEC RX reassembler & Reed-Solomon erasure decoder.
pub struct FecRxReassembler {
    chunks: HashMap<u32, RxChunk>,
    order: VecDeque<u32>,
}

impl Default for FecRxReassembler {
    fn default() -> Self {
        Self::new()
    }
}

impl FecRxReassembler {
    pub fn new() -> Self {
        Self {
            chunks: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    fn evict_expired(&mut self, now: Instant) {
        while let Some(&front_seq) = self.order.front() {
            let expired = self
                .chunks
                .get(&front_seq)
                .is_none_or(|c| now.saturating_duration_since(c.created_at) >= RX_MAX_AGE);
            if expired || self.chunks.len() > RX_MAX_CHUNKS {
                self.order.pop_front();
                self.chunks.remove(&front_seq);
            } else {
                break;
            }
        }
    }

    /// Ingest one FEC datagram received from DTLS.
    ///
    /// Returns zero, one, or more decoded Layer 6 packets:
    /// - `Seq == 0`: immediate pass-through (`vec![payload]`)
    /// - `Seq >= 1` data shard: immediate delivery of this packet, PLUS any reconstructed missing
    ///   data shards if this shard completes the `K`-of-`(K+M)` threshold!
    /// - `Seq >= 1` parity shard: delivers all reconstructed missing data shards once `>= K`
    ///   shards have arrived!
    pub fn push_packet(&mut self, raw: &[u8], now: Instant) -> V2Result<Vec<Vec<u8>>> {
        if raw.len() < 6 {
            return Err(V2Error::protocol("truncated VLite FEC wire header"));
        }
        let seq = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]);
        let id = u16::from_be_bytes([raw[4], raw[5]]) as usize;
        let body = &raw[6..];

        if seq == 0 {
            return Ok(vec![body.to_vec()]);
        }

        if body.len() < 2 {
            return Err(V2Error::protocol("truncated VLite FEC RSMessageHeader"));
        }
        let len_i16 = i16::from_be_bytes([body[0], body[1]]);
        let payload = &body[2..];

        self.evict_expired(now);
        if !self.chunks.contains_key(&seq) {
            if self.chunks.len() >= RX_MAX_CHUNKS {
                if let Some(old) = self.order.pop_front() {
                    self.chunks.remove(&old);
                }
            }
            self.order.push_back(seq);
            self.chunks.insert(seq, RxChunk::new(now));
        }

        let chunk = self.chunks.get_mut(&seq).expect("chunk inserted");
        if chunk.done_all {
            return Ok(Vec::new());
        }

        // Prevent malicious oversized shard index allocations
        if id >= 120 {
            return Err(V2Error::protocol("VLite FEC shard id out of bounds"));
        }
        if chunk.shards.len() <= id {
            chunk.shards.resize(id + 1, None);
        }

        let mut delivered_now = Vec::new();

        if len_i16 <= 0 {
            // Parity shard: Len = -K
            let k = (-len_i16) as usize;
            let Some(m) = parity_shards_for(k) else {
                return Err(V2Error::protocol(format!("invalid FEC parity K={k}")));
            };
            if id < k || id >= k + m {
                return Err(V2Error::protocol(format!(
                    "FEC parity shard id={id} out of range for K={k}, M={m}"
                )));
            }
            chunk.total_data_shards = Some(k);
            if chunk.shards[id].is_none() {
                chunk.shards[id] = Some(payload.to_vec());
                chunk.parity_received += 1;
            }
        } else {
            // Data shard: deliver immediately if not already delivered
            let expected_len = len_i16 as usize;
            if payload.len() < expected_len {
                return Err(V2Error::protocol("truncated VLite FEC data shard payload"));
            }
            if id >= chunk.delivered.len() {
                chunk.delivered.resize(id + 1, false);
            }
            if !chunk.delivered[id] {
                chunk.delivered[id] = true;
                delivered_now.push(payload[..expected_len].to_vec());
            }
            if chunk.shards[id].is_none() {
                // Store INCLUDING the 2-byte `Len` header, exact match to Go `rs.go:97`!
                chunk.shards[id] = Some(body.to_vec());
                chunk.data_received += 1;
            }
        }

        if let Some(k) = chunk.total_data_shards {
            if chunk.data_received + chunk.parity_received >= k {
                if chunk.data_received >= k {
                    // All original data shards already arrived; no RS math needed!
                    chunk.done_all = true;
                    return Ok(delivered_now);
                }

                let m = parity_shards_for(k).expect("validated k");
                let total = k + m;
                if chunk.shards.len() < total {
                    chunk.shards.resize(total, None);
                }
                let max_size = chunk
                    .shards
                    .iter()
                    .flatten()
                    .map(Vec::len)
                    .max()
                    .unwrap_or(0);
                if max_size < 2 {
                    return Ok(delivered_now);
                }
                for s in chunk.shards.iter_mut().flatten() {
                    if s.len() < max_size {
                        s.resize(max_size, 0);
                    }
                }

                let rs = ReedSolomon::new(k, m).map_err(|e| {
                    V2Error::protocol(format!("Reed-Solomon rx init failed ({k},{m}): {e}"))
                })?;
                if rs.reconstruct_data(&mut chunk.shards[..total]).is_ok() {
                    if chunk.delivered.len() < k {
                        chunk.delivered.resize(k, false);
                    }
                    for i in 0..k {
                        if !chunk.delivered[i] {
                            if let Some(ref recovered) = chunk.shards[i] {
                                if recovered.len() >= 2 {
                                    let rec_len =
                                        i16::from_be_bytes([recovered[0], recovered[1]]);
                                    if rec_len > 0 && (rec_len as usize) + 2 <= recovered.len() {
                                        chunk.delivered[i] = true;
                                        delivered_now
                                            .push(recovered[2..2 + (rec_len as usize)].to_vec());
                                    }
                                }
                            }
                        }
                    }
                    chunk.done_all = true;
                }
            }
        }

        Ok(delivered_now)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reed_solomon_encoding_matches_go_vlite_golden_vector() {
        let mut tx = FecTxChunker::new();
        let out0 = tx.push_data(b"hello-shard-0").unwrap();
        let out1 = tx.push_data(b"world-shard-1-longer-payload").unwrap();
        assert_eq!(out0.len(), 1);
        assert_eq!(out1.len(), 1);

        // Strip 6-byte wire header `[Seq=1][Id=0/1]` to compare against Go `rsf.AddData`
        assert_eq!(
            hex::encode(&out0[0][6..]),
            "000d68656c6c6f2d73686172642d30"
        );
        assert_eq!(
            hex::encode(&out1[0][6..]),
            "001c776f726c642d73686172642d312d6c6f6e6765722d7061796c6f6164"
        );

        // Trigger 35ms epoch tick -> emits first parity shard (id=2, seq=1)
        let parities = tx.on_epoch_tick().unwrap();
        assert!(!parities.is_empty());
        assert_eq!(u32::from_be_bytes(parities[0][0..4].try_into().unwrap()), 1);
        assert_eq!(u16::from_be_bytes(parities[0][4..6].try_into().unwrap()), 2);
        assert_eq!(
            hex::encode(&parities[0][6..]),
            "fffe002f5671506c792d73686172642d325ad8dedccecae45ae0c2f2d8dec2c8"
        );
    }

    #[test]
    fn fec_recovers_multiple_lost_data_shards_and_supports_seq0_passthrough() {
        let now = Instant::now();
        let mut tx = FecTxChunker::new();
        let mut rx = FecRxReassembler::new();

        // Seq == 0 pass-through
        let passthrough = FecTxChunker::encode_passthrough(b"raw-no-fec-packet");
        assert_eq!(&passthrough[..6], &[0, 0, 0, 0, 0, 0]);
        assert_eq!(
            rx.push_packet(&passthrough, now).unwrap(),
            vec![b"raw-no-fec-packet".to_vec()]
        );

        // Send 5 data packets of different lengths
        let payloads: Vec<Vec<u8>> = (0..5)
            .map(|i| format!("vlite-fec-packet-{i}-{}", "x".repeat(i * 17)).into_bytes())
            .collect();

        let mut data_frames = Vec::new();
        for p in &payloads {
            data_frames.extend(tx.push_data(p).unwrap());
        }
        assert_eq!(data_frames.len(), 5);

        // Flush chunk + advance enough epochs to collect parity shards
        let mut parity_frames = Vec::new();
        for _ in 0..10 {
            parity_frames.extend(tx.on_epoch_tick().unwrap());
        }
        assert!(parity_frames.len() >= 3);

        // Drop data shards 1 and 3 (40% loss!), deliver data shards 0, 2, 4 immediately
        let mut received = Vec::new();
        for &idx in &[0usize, 2, 4] {
            let got = rx.push_packet(&data_frames[idx], now).unwrap();
            assert_eq!(got, vec![payloads[idx].clone()]);
            received.extend(got);
        }

        // Feed 1 parity shard -> still 4 < 5, nothing recovered yet
        assert!(rx.push_packet(&parity_frames[0], now).unwrap().is_empty());

        // Feed 2nd parity shard -> 5 total shards arrived -> immediately recovers shards 1 AND 3!
        let recovered = rx.push_packet(&parity_frames[1], now).unwrap();
        assert_eq!(recovered.len(), 2);
        assert!(recovered.contains(&payloads[1]));
        assert!(recovered.contains(&payloads[3]));

        // Late redundant parity shard or duplicate data shard must produce nothing
        assert!(rx.push_packet(&parity_frames[2], now).unwrap().is_empty());
        assert!(rx.push_packet(&data_frames[1], now).unwrap().is_empty());
    }
}
