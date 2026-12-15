//! VLite High-Loss UDP Tunnel Proxy (`proxy/vlite/{inbound,outbound}`), gated behind
//! `#[cfg(feature = "protocol-vlite")]`.
//!
//! Pure-Rust implementation featuring:
//! - **`PacketArmor`**: Password-derived BLAKE2s header obfuscation, constant-time keyed
//!   `Blake2sMac16` authentication, and uniform handshake masking padding
//!   (`handshake_masking_padding_size`) to eliminate DPI header signatures.
//! - **`PacketScrambler`**: Per-datagram keyed ChaCha20 whitening (`scramble_packet`) across
//!   outer tunnel frames (including FEC shard metadata).
//! - **Reed-Solomon Forward Error Correction (`enable_fec`)**: `GF(2^8)` erasure coding via
//!   `reed-solomon-erasure` (`K = 4` data shards + `M = 2` parity shards, recovering up to
//!   33% arbitrary packet loss per FEC block with zero head-of-line batching delay).
//! - **Session Stabilization & Epoch Key Renegotiation** (`enable_stabilization`,
//!   `enable_renegotiation`) with 1024-packet sliding-window anti-replay protection.

use crate::common::{
    parse_socks_address_port, write_socks_address_port, InboundUdpRelay, PacketAddrLinkAdapter,
    SlidingReplayWindow1024,
};
use async_trait::async_trait;
use blake2::digest::consts::U16;
use blake2::digest::Mac as _;
use blake2::{Blake2s256, Blake2sMac, Digest as _};
use chacha20::cipher::{KeyIvInit, StreamCipher};
use chacha20::ChaCha20;
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit as _};
use hkdf::Hkdf;
use parking_lot::Mutex;
use prost_types::Any;
use rand::{Rng, RngCore};
use reed_solomon_erasure::galois_8::ReedSolomon;
use sha2::Sha256;
use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Mutex as AsyncMutex;
use tokio_util::sync::CancellationToken;
use v2ray_common::{
    ActivityTimer, Address, ConnectionMeta, Destination, InboundSessionInfo, IoBuffer, Link,
    MultiBuffer, Network, SessionContext, V2Error, V2Result,
};
use v2ray_core::{
    BoxedPacketConn, BoxedTransportStream, ComponentRegistry, Dialer, Dispatcher, InboundProxy,
    InstanceHandle, OutboundProxy, PolicyManager, ProxyEnv, SessionPolicy,
};
use v2ray_proto::unpack_any;
use v2ray_proto::v2ray::core::net::packetaddr::PacketAddrType;
use v2ray_proto::v2ray::core::proxy::vlite::inbound::UdpProtocolConfig as InboundUdpProtocolConfig;
use v2ray_proto::v2ray::core::proxy::vlite::outbound::UdpProtocolConfig as OutboundUdpProtocolConfig;

type Blake2sMac16 = Blake2sMac<U16>;

/// Default FEC configuration: 4 data shards + 2 parity shards (recovers any 2 lost packets out of 6).
pub const VLITE_FEC_DATA_SHARDS: usize = 4;
pub const VLITE_FEC_PARITY_SHARDS: usize = 2;
pub const VLITE_FEC_TOTAL_SHARDS: usize = VLITE_FEC_DATA_SHARDS + VLITE_FEC_PARITY_SHARDS;

const VLITE_SALT_LEN: usize = 8;
const VLITE_ARMOR_HDR_LEN: usize = 16;
const VLITE_MAC_LEN: usize = 16;
const VLITE_OUTER_OVERHEAD: usize = VLITE_SALT_LEN + VLITE_ARMOR_HDR_LEN + VLITE_MAC_LEN;
const VLITE_MAGIC_WORD: u16 = 0x564c; // "VL" before BLAKE2s mask
const VLITE_MAX_PACKET_SIZE: usize = 65_535;
const VLITE_MAX_PENDING_FEC_GROUPS: usize = 128;
const VLITE_MAX_COMPLETED_FEC_GROUPS: usize = 256;
const VLITE_RENEGOTIATE_INTERVAL_PKTS: u64 = 4_096;
const VLITE_DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(600);

const FLAG_FEC_SHARD: u8 = 0x01;
const FLAG_STABILIZED: u8 = 0x02;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum VlitePacketType {
    HandshakeInit = 0x01,
    HandshakeAck = 0x02,
    Data = 0x03,
    Renegotiate = 0x04,
    Keepalive = 0x05,
}

impl VlitePacketType {
    fn from_u8(v: u8) -> Option<Self> {
        match v {
            0x01 => Some(Self::HandshakeInit),
            0x02 => Some(Self::HandshakeAck),
            0x03 => Some(Self::Data),
            0x04 => Some(Self::Renegotiate),
            0x05 => Some(Self::Keepalive),
            _ => None,
        }
    }

    fn is_handshake(self) -> bool {
        matches!(
            self,
            Self::HandshakeInit | Self::HandshakeAck | Self::Renegotiate
        )
    }
}

/// Domain-separated cryptographic key schedule derived from the VLite password via BLAKE3.
#[derive(Clone)]
pub struct VliteKeySchedule {
    armor_key: [u8; 32],
    mac_key: [u8; 32],
    scramble_key: [u8; 32],
    base_aead_key: [u8; 32],
}

impl VliteKeySchedule {
    pub fn from_password(password: &str) -> Self {
        let pw = password.as_bytes();
        Self {
            armor_key: blake3::derive_key("v2ray.vlite.packet-armor.mask.v1", pw),
            mac_key: blake3::derive_key("v2ray.vlite.packet-armor.mac.v1", pw),
            scramble_key: blake3::derive_key("v2ray.vlite.packet-scrambler.v1", pw),
            base_aead_key: blake3::derive_key("v2ray.vlite.payload-aead.v1", pw),
        }
    }

    pub fn epoch_cipher(&self, session_id: u32, epoch: u32) -> ChaCha20Poly1305 {
        if epoch == 0 {
            let mut info = [0u8; 8];
            info[..4].copy_from_slice(&session_id.to_be_bytes());
            let hk = Hkdf::<Sha256>::new(Some(&info), &self.base_aead_key);
            let mut key = [0u8; 32];
            hk.expand(b"vlite-epoch-0", &mut key)
                .expect("32B HKDF expand");
            ChaCha20Poly1305::new((&key).into())
        } else {
            let mut salt = [0u8; 8];
            salt[..4].copy_from_slice(&session_id.to_be_bytes());
            salt[4..8].copy_from_slice(&epoch.to_be_bytes());
            let hk = Hkdf::<Sha256>::new(Some(&salt), &self.base_aead_key);
            let mut key = [0u8; 32];
            hk.expand(b"vlite-renegotiated-epoch", &mut key)
                .expect("32B HKDF expand");
            ChaCha20Poly1305::new((&key).into())
        }
    }
}

/// Decoded outer `PacketArmor` frame header + body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArmoredFrame {
    pub pkt_type: VlitePacketType,
    pub flags: u8,
    pub session_id: u32,
    pub epoch: u16,
    pub seq_or_group: u32,
    pub body: Vec<u8>,
}

/// `PacketArmor` + optional `PacketScrambler` wire codec.
///
/// Outer packet layout before optional ChaCha20 scrambling:
/// ```text
/// +---------------+------------------------+--------------------+-------------+-----------------+
/// | Salt (8B rnd) | MaskedHeader (16B)     | Blake2sMac16 (16B) | Body (N B)  | HandshakePad    |
/// +---------------+------------------------+--------------------+-------------+-----------------+
/// ```
/// Where unmasked `Header (16B)` is:
/// `[magic=0x564c (2B BE)][pkt_type (1B)][flags (1B)][session_id (4B BE)][seq_or_group (4B BE)][epoch (2B BE)][body_len (2B BE)]`.
#[derive(Clone)]
pub struct PacketArmorCodec {
    keys: VliteKeySchedule,
    scramble_packet: bool,
    handshake_padding_to: usize,
}

impl PacketArmorCodec {
    pub fn new(password: &str, scramble_packet: bool, handshake_masking_padding_size: u32) -> Self {
        Self {
            keys: VliteKeySchedule::from_password(password),
            scramble_packet,
            handshake_padding_to: (handshake_masking_padding_size as usize).min(1400),
        }
    }

    pub fn keys(&self) -> &VliteKeySchedule {
        &self.keys
    }

    fn header_mask(&self, salt: &[u8; VLITE_SALT_LEN]) -> [u8; VLITE_ARMOR_HDR_LEN] {
        let mut h = Blake2s256::new();
        h.update(self.keys.armor_key);
        h.update(salt);
        let digest = h.finalize();
        let mut out = [0u8; VLITE_ARMOR_HDR_LEN];
        out.copy_from_slice(&digest[..VLITE_ARMOR_HDR_LEN]);
        out
    }

    fn compute_mac(&self, salt: &[u8; VLITE_SALT_LEN], raw_hdr: &[u8; 16], body: &[u8]) -> [u8; 16] {
        let mut mac = <Blake2sMac16 as blake2::digest::Mac>::new_from_slice(&self.keys.mac_key)
            .expect("32B Blake2sMac16 key");
        mac.update(salt);
        mac.update(raw_hdr);
        mac.update(body);
        mac.finalize().into_bytes().into()
    }

    fn apply_scrambler(&self, salt: &[u8; VLITE_SALT_LEN], buf: &mut [u8]) {
        if !self.scramble_packet || buf.is_empty() {
            return;
        }
        let mut nonce = [0u8; 12];
        nonce[..8].copy_from_slice(salt);
        nonce[8..12].copy_from_slice(&[0xa5, 0x5a, 0xc3, 0x3c]);
        let mut cipher = ChaCha20::new((&self.keys.scramble_key).into(), (&nonce).into());
        cipher.apply_keystream(buf);
    }

    pub fn seal_frame(&self, frame: &ArmoredFrame) -> V2Result<Vec<u8>> {
        if frame.body.len() > u16::MAX as usize {
            return Err(V2Error::protocol("VLite armored body exceeds 65535 bytes"));
        }
        let mut rng = rand::thread_rng();
        let mut salt = [0u8; VLITE_SALT_LEN];
        rng.fill_bytes(&mut salt);

        let mut raw_hdr = [0u8; VLITE_ARMOR_HDR_LEN];
        raw_hdr[0..2].copy_from_slice(&VLITE_MAGIC_WORD.to_be_bytes());
        raw_hdr[2] = frame.pkt_type as u8;
        raw_hdr[3] = frame.flags;
        raw_hdr[4..8].copy_from_slice(&frame.session_id.to_be_bytes());
        raw_hdr[8..12].copy_from_slice(&frame.seq_or_group.to_be_bytes());
        raw_hdr[12..14].copy_from_slice(&frame.epoch.to_be_bytes());
        raw_hdr[14..16].copy_from_slice(&(frame.body.len() as u16).to_be_bytes());

        let tag = self.compute_mac(&salt, &raw_hdr, &frame.body);
        let mask = self.header_mask(&salt);
        let mut masked_hdr = raw_hdr;
        for (b, m) in masked_hdr.iter_mut().zip(mask.iter()) {
            *b ^= *m;
        }

        let base_len = VLITE_OUTER_OVERHEAD + frame.body.len();
        let target_len = if frame.pkt_type.is_handshake() && self.handshake_padding_to > base_len {
            self.handshake_padding_to
        } else {
            base_len
        };

        let mut out = Vec::with_capacity(target_len);
        out.extend_from_slice(&salt);
        out.extend_from_slice(&masked_hdr);
        out.extend_from_slice(&tag);
        out.extend_from_slice(&frame.body);
        if target_len > base_len {
            let pad_len = target_len - base_len;
            let start = out.len();
            out.resize(start + pad_len, 0);
            rng.fill_bytes(&mut out[start..]);
        }

        // Scramble everything after the 8-byte random salt so salt remains recoverable on rx.
        self.apply_scrambler(&salt, &mut out[VLITE_SALT_LEN..]);
        Ok(out)
    }

    pub fn open_frame(&self, packet: &[u8]) -> V2Result<ArmoredFrame> {
        if packet.len() < VLITE_OUTER_OVERHEAD {
            return Err(V2Error::protocol("truncated VLite PacketArmor datagram"));
        }
        let mut salt = [0u8; VLITE_SALT_LEN];
        salt.copy_from_slice(&packet[..VLITE_SALT_LEN]);

        let mut work = packet[VLITE_SALT_LEN..].to_vec();
        self.apply_scrambler(&salt, &mut work);

        let mask = self.header_mask(&salt);
        let mut raw_hdr = [0u8; VLITE_ARMOR_HDR_LEN];
        raw_hdr.copy_from_slice(&work[..VLITE_ARMOR_HDR_LEN]);
        for (b, m) in raw_hdr.iter_mut().zip(mask.iter()) {
            *b ^= *m;
        }

        let magic = u16::from_be_bytes([raw_hdr[0], raw_hdr[1]]);
        if magic != VLITE_MAGIC_WORD {
            return Err(V2Error::crypto("VLite PacketArmor header magic mismatch"));
        }
        let pkt_type = VlitePacketType::from_u8(raw_hdr[2])
            .ok_or_else(|| V2Error::protocol("invalid VLite packet type"))?;
        let flags = raw_hdr[3];
        let session_id = u32::from_be_bytes([raw_hdr[4], raw_hdr[5], raw_hdr[6], raw_hdr[7]]);
        let seq_or_group = u32::from_be_bytes([raw_hdr[8], raw_hdr[9], raw_hdr[10], raw_hdr[11]]);
        let epoch = u16::from_be_bytes([raw_hdr[12], raw_hdr[13]]);
        let body_len = u16::from_be_bytes([raw_hdr[14], raw_hdr[15]]) as usize;

        let body_offset = VLITE_ARMOR_HDR_LEN + VLITE_MAC_LEN;
        if work.len() < body_offset + body_len {
            return Err(V2Error::protocol("truncated VLite PacketArmor body"));
        }
        let wire_tag = &work[VLITE_ARMOR_HDR_LEN..body_offset];
        let body_slice = &work[body_offset..body_offset + body_len];
        let expected_tag = self.compute_mac(&salt, &raw_hdr, body_slice);
        if !bool::from(wire_tag.ct_eq(&expected_tag)) {
            return Err(V2Error::crypto("VLite PacketArmor MAC verification failed"));
        }

        Ok(ArmoredFrame {
            pkt_type,
            flags,
            session_id,
            epoch,
            seq_or_group,
            body: body_slice.to_vec(),
        })
    }
}

// ============================================================================
// Reed-Solomon GF(2^8) Forward Error Correction (`K` data + `M` parity shards)
// ============================================================================

/// Encodes each encrypted tunnel payload across `K` data shards + `M` parity shards immediately
/// (zero batching latency) and reconstructs the original payload from any `K` arriving shards.
pub struct VliteFecEngine {
    rs: ReedSolomon,
    data_shards: usize,
    parity_shards: usize,
}

impl VliteFecEngine {
    pub fn new(data_shards: usize, parity_shards: usize) -> V2Result<Self> {
        let rs = ReedSolomon::new(data_shards, parity_shards)
            .map_err(|e| V2Error::config(format!("invalid VLite Reed-Solomon config: {e}")))?;
        Ok(Self {
            rs,
            data_shards,
            parity_shards,
        })
    }

    pub fn default_4_2() -> Self {
        Self::new(VLITE_FEC_DATA_SHARDS, VLITE_FEC_PARITY_SHARDS)
            .expect("4+2 Reed-Solomon shards valid")
    }

    #[inline]
    pub fn total_shards(&self) -> usize {
        self.data_shards + self.parity_shards
    }

    /// Split `ciphertext` into `data_shards + parity_shards` wire shard bodies.
    ///
    /// Wire shard body layout:
    /// `[shard_idx: u8][data_shards: u8][parity_shards: u8][orig_len: u16 BE][crc32: u32 BE][shard_bytes...]`
    pub fn encode_shards(&self, ciphertext: &[u8]) -> V2Result<Vec<Vec<u8>>> {
        if ciphertext.len() > u16::MAX as usize {
            return Err(V2Error::protocol("FEC payload exceeds 65535 bytes"));
        }
        let orig_len = ciphertext.len();
        let shard_len = orig_len.div_ceil(self.data_shards).max(1);
        let total = self.total_shards();
        let mut shards = vec![vec![0u8; shard_len]; total];

        for i in 0..self.data_shards {
            let start = i * shard_len;
            if start < orig_len {
                let end = (start + shard_len).min(orig_len);
                shards[i][..end - start].copy_from_slice(&ciphertext[start..end]);
            }
        }

        self.rs
            .encode(&mut shards)
            .map_err(|e| V2Error::protocol(format!("Reed-Solomon encode error: {e}")))?;

        let mut out = Vec::with_capacity(total);
        for (idx, shard) in shards.into_iter().enumerate() {
            let crc = crc32fast::hash(&shard);
            let mut body = Vec::with_capacity(9 + shard.len());
            body.push(idx as u8);
            body.push(self.data_shards as u8);
            body.push(self.parity_shards as u8);
            body.extend_from_slice(&(orig_len as u16).to_be_bytes());
            body.extend_from_slice(&crc.to_be_bytes());
            body.extend_from_slice(&shard);
            out.push(body);
        }
        Ok(out)
    }
}

struct PendingFecGroup {
    orig_len: usize,
    shard_len: usize,
    received_count: usize,
    shards: Vec<Option<Vec<u8>>>,
}

/// Bounded FEC group reassembler & erasure decoder.
pub struct VliteFecAssembler {
    engine: VliteFecEngine,
    pending: HashMap<u32, PendingFecGroup>,
    pending_order: VecDeque<u32>,
    completed: HashSet<u32>,
    completed_order: VecDeque<u32>,
}

impl Default for VliteFecAssembler {
    fn default() -> Self {
        Self::new(VliteFecEngine::default_4_2())
    }
}

impl VliteFecAssembler {
    pub fn new(engine: VliteFecEngine) -> Self {
        Self {
            engine,
            pending: HashMap::new(),
            pending_order: VecDeque::new(),
            completed: HashSet::new(),
            completed_order: VecDeque::new(),
        }
    }

    /// Ingest a single FEC shard body for `group_id`.
    /// Returns `Ok(Some(reconstructed_ciphertext))` once `data_shards` valid shards arrive,
    /// or `Ok(None)` if waiting for more shards or if `group_id` was already delivered.
    pub fn push_shard(&mut self, group_id: u32, body: &[u8]) -> V2Result<Option<Vec<u8>>> {
        if self.completed.contains(&group_id) {
            return Ok(None);
        }
        if body.len() < 10 {
            return Err(V2Error::protocol("truncated VLite FEC shard header"));
        }
        let shard_idx = body[0] as usize;
        let data_shards = body[1] as usize;
        let parity_shards = body[2] as usize;
        let orig_len = u16::from_be_bytes([body[3], body[4]]) as usize;
        let expected_crc = u32::from_be_bytes([body[5], body[6], body[7], body[8]]);
        let shard_data = &body[9..];

        if data_shards != self.engine.data_shards
            || parity_shards != self.engine.parity_shards
            || shard_idx >= self.engine.total_shards()
        {
            return Err(V2Error::protocol("mismatched VLite FEC shard parameters"));
        }
        if crc32fast::hash(shard_data) != expected_crc {
            // Corrupted shard: discard as erasure without poisoning the group!
            return Ok(None);
        }

        let total_shards = self.engine.total_shards();
        let shard_len = shard_data.len();
        if !self.pending.contains_key(&group_id) {
            while self.pending_order.len() >= VLITE_MAX_PENDING_FEC_GROUPS {
                if let Some(evicted) = self.pending_order.pop_front() {
                    self.pending.remove(&evicted);
                }
            }
            self.pending_order.push_back(group_id);
            self.pending.insert(
                group_id,
                PendingFecGroup {
                    orig_len,
                    shard_len,
                    received_count: 0,
                    shards: vec![None; total_shards],
                },
            );
        }

        let group = self.pending.get_mut(&group_id).expect("inserted above");
        if group.shard_len != shard_len || group.orig_len != orig_len {
            return Err(V2Error::protocol("inconsistent shard dimensions in FEC group"));
        }
        if group.shards[shard_idx].is_none() {
            group.shards[shard_idx] = Some(shard_data.to_vec());
            group.received_count += 1;
        }

        if group.received_count < self.engine.data_shards {
            return Ok(None);
        }

        let mut finished = self.pending.remove(&group_id).expect("present");
        self.engine
            .rs
            .reconstruct(&mut finished.shards)
            .map_err(|e| V2Error::protocol(format!("Reed-Solomon reconstruct failed: {e}")))?;

        let mut assembled = Vec::with_capacity(finished.shard_len * self.engine.data_shards);
        for i in 0..self.engine.data_shards {
            let s = finished.shards[i]
                .as_ref()
                .ok_or_else(|| V2Error::protocol("missing data shard after RS reconstruct"))?;
            assembled.extend_from_slice(s);
        }
        if finished.orig_len > assembled.len() {
            return Err(V2Error::protocol("invalid FEC original payload length"));
        }
        assembled.truncate(finished.orig_len);

        while self.completed_order.len() >= VLITE_MAX_COMPLETED_FEC_GROUPS {
            if let Some(old) = self.completed_order.pop_front() {
                self.completed.remove(&old);
            }
        }
        self.completed.insert(group_id);
        self.completed_order.push_back(group_id);

        Ok(Some(assembled))
    }
}

// ============================================================================
// Authenticated Inner Payload Tunnel Session (AEAD + Anti-Replay + Renegotiation)
// ============================================================================

/// Encodes/decodes inner proxied UDP `(Destination, payload)` inside ChaCha20-Poly1305 AEAD frames:
/// Plaintext: `[SOCKS5 Addr + Port][UDP Payload]`
/// Ciphertext: `[seq: u64 BE][ChaCha20Poly1305(nonce=[epoch_4B | seq_8B], aad=[session_id | epoch], plain)]`.
pub struct VliteSessionCrypto {
    codec: PacketArmorCodec,
    session_id: u32,
    enable_fec: bool,
    enable_stabilization: bool,
    enable_renegotiation: bool,
    tx_seq: AtomicU64,
    tx_group: AtomicU32,
    tx_epoch: AtomicU32,
    fec_encoder: VliteFecEngine,
    rx_state: Mutex<VliteRxState>,
}

struct VliteRxState {
    replay_windows: HashMap<u16, SlidingReplayWindow1024>,
    fec_assembler: VliteFecAssembler,
    last_seen: Instant,
}

impl VliteSessionCrypto {
    pub fn new(
        codec: PacketArmorCodec,
        session_id: u32,
        enable_fec: bool,
        enable_stabilization: bool,
        enable_renegotiation: bool,
    ) -> Self {
        Self {
            codec,
            session_id,
            enable_fec,
            enable_stabilization,
            enable_renegotiation,
            tx_seq: AtomicU64::new(1),
            tx_group: AtomicU32::new(1),
            tx_epoch: AtomicU32::new(0),
            fec_encoder: VliteFecEngine::default_4_2(),
            rx_state: Mutex::new(VliteRxState {
                replay_windows: HashMap::new(),
                fec_assembler: VliteFecAssembler::default(),
                last_seen: Instant::now(),
            }),
        }
    }

    #[inline]
    pub fn session_id(&self) -> u32 {
        self.session_id
    }

    #[inline]
    pub fn current_epoch(&self) -> u16 {
        (self.tx_epoch.load(Ordering::Relaxed) & 0xffff) as u16
    }

    fn base_flags(&self) -> u8 {
        if self.enable_stabilization {
            FLAG_STABILIZED
        } else {
            0
        }
    }

    pub fn build_handshake_init(&self) -> V2Result<Vec<u8>> {
        let mut challenge = vec![0u8; 16];
        rand::thread_rng().fill_bytes(&mut challenge);
        self.codec.seal_frame(&ArmoredFrame {
            pkt_type: VlitePacketType::HandshakeInit,
            flags: self.base_flags(),
            session_id: self.session_id,
            epoch: self.current_epoch(),
            seq_or_group: 0,
            body: challenge,
        })
    }

    pub fn build_handshake_ack(&self, echo: &[u8]) -> V2Result<Vec<u8>> {
        self.codec.seal_frame(&ArmoredFrame {
            pkt_type: VlitePacketType::HandshakeAck,
            flags: self.base_flags(),
            session_id: self.session_id,
            epoch: self.current_epoch(),
            seq_or_group: 0,
            body: echo.to_vec(),
        })
    }

    /// Encrypt `(target, payload)` and emit either 1 armored UDP datagram (when `!enable_fec`)
    /// or `K + M` FEC-encoded armored UDP datagrams (when `enable_fec`), optionally prepended by a
    /// `Renegotiate` control packet when the key-rotation threshold is crossed.
    pub fn encode_datagram(&self, target: &Destination, payload: &[u8]) -> V2Result<Vec<Vec<u8>>> {
        let seq = self.tx_seq.fetch_add(1, Ordering::Relaxed);
        let mut out_packets = Vec::new();

        if self.enable_renegotiation && seq > 0 && seq % VLITE_RENEGOTIATE_INTERVAL_PKTS == 0 {
            let next_ep = (self.tx_epoch.fetch_add(1, Ordering::Relaxed) + 1) & 0xffff;
            let reneg = self.codec.seal_frame(&ArmoredFrame {
                pkt_type: VlitePacketType::Renegotiate,
                flags: self.base_flags(),
                session_id: self.session_id,
                epoch: next_ep as u16,
                seq_or_group: seq as u32,
                body: next_ep.to_be_bytes().to_vec(),
            })?;
            out_packets.push(reneg);
        }

        let epoch = self.current_epoch();
        let mut plain = Vec::with_capacity(22 + payload.len());
        write_socks_address_port(&mut plain, &target.address, target.port)?;
        plain.extend_from_slice(payload);

        let cipher = self
            .codec
            .keys()
            .epoch_cipher(self.session_id, u32::from(epoch));
        let mut nonce = [0u8; 12];
        nonce[0..2].copy_from_slice(&epoch.to_be_bytes());
        nonce[4..12].copy_from_slice(&seq.to_be_bytes());
        let mut aad = [0u8; 6];
        aad[0..4].copy_from_slice(&self.session_id.to_be_bytes());
        aad[4..6].copy_from_slice(&epoch.to_be_bytes());

        let ct = cipher
            .encrypt(
                (&nonce).into(),
                Payload {
                    msg: &plain,
                    aad: &aad,
                },
            )
            .map_err(|_| V2Error::crypto("VLite AEAD encrypt failed"))?;

        let mut inner_envelope = Vec::with_capacity(8 + ct.len());
        inner_envelope.extend_from_slice(&seq.to_be_bytes());
        inner_envelope.extend_from_slice(&ct);

        if self.enable_fec {
            let group_id = self.tx_group.fetch_add(1, Ordering::Relaxed);
            let shards = self.fec_encoder.encode_shards(&inner_envelope)?;
            for shard_body in shards {
                out_packets.push(self.codec.seal_frame(&ArmoredFrame {
                    pkt_type: VlitePacketType::Data,
                    flags: self.base_flags() | FLAG_FEC_SHARD,
                    session_id: self.session_id,
                    epoch,
                    seq_or_group: group_id,
                    body: shard_body,
                })?);
            }
        } else {
            out_packets.push(self.codec.seal_frame(&ArmoredFrame {
                pkt_type: VlitePacketType::Data,
                flags: self.base_flags(),
                session_id: self.session_id,
                epoch,
                seq_or_group: seq as u32,
                body: inner_envelope,
            })?);
        }

        Ok(out_packets)
    }

    /// Process an incoming outer UDP datagram (parses `ArmoredFrame` once and dispatches to `decode_armored_frame`).
    pub fn decode_datagram(&self, raw_udp: &[u8]) -> V2Result<DecodedVliteEvent> {
        let armored = self.codec.open_frame(raw_udp)?;
        self.decode_armored_frame(armored)
    }

    /// Process an already-opened `ArmoredFrame` without decrypting the outer armor layer twice (`REV-P0-26`).
    pub fn decode_armored_frame(&self, armored: ArmoredFrame) -> V2Result<DecodedVliteEvent> {
        match armored.pkt_type {
            VlitePacketType::HandshakeInit => Ok(DecodedVliteEvent::HandshakeInit {
                session_id: armored.session_id,
                challenge: armored.body,
            }),
            VlitePacketType::HandshakeAck => Ok(DecodedVliteEvent::HandshakeAck {
                session_id: armored.session_id,
            }),
            VlitePacketType::Renegotiate => Ok(DecodedVliteEvent::Renegotiate {
                session_id: armored.session_id,
                new_epoch: armored.epoch,
            }),
            VlitePacketType::Keepalive => Ok(DecodedVliteEvent::Keepalive),
            VlitePacketType::Data => {
                let inner_envelope = if (armored.flags & FLAG_FEC_SHARD) != 0 {
                    let mut g = self.rx_state.lock();
                    g.last_seen = Instant::now();
                    let Some(reconstructed) = g
                        .fec_assembler
                        .push_shard(armored.seq_or_group, &armored.body)?
                    else {
                        return Ok(DecodedVliteEvent::PendingFecShard);
                    };
                    reconstructed
                } else {
                    armored.body
                };

                if inner_envelope.len() < 8 + 16 {
                    return Err(V2Error::protocol("truncated VLite AEAD inner envelope"));
                }
                let seq = u64::from_be_bytes(inner_envelope[..8].try_into().unwrap());
                let ct = &inner_envelope[8..];

                let cipher = self
                    .codec
                    .keys()
                    .epoch_cipher(armored.session_id, u32::from(armored.epoch));
                let mut nonce = [0u8; 12];
                nonce[0..2].copy_from_slice(&armored.epoch.to_be_bytes());
                nonce[4..12].copy_from_slice(&seq.to_be_bytes());
                let mut aad = [0u8; 6];
                aad[0..4].copy_from_slice(&armored.session_id.to_be_bytes());
                aad[4..6].copy_from_slice(&armored.epoch.to_be_bytes());

                let plain = cipher
                    .decrypt(
                        (&nonce).into(),
                        Payload {
                            msg: ct,
                            aad: &aad,
                        },
                    )
                    .map_err(|_| V2Error::crypto("VLite inner AEAD tag verification failed"))?;

                // Strictly check anti-replay AFTER AEAD authentication succeeds!
                {
                    let mut g = self.rx_state.lock();
                    g.last_seen = Instant::now();
                    if g.replay_windows.len() >= 8 && !g.replay_windows.contains_key(&armored.epoch)
                    {
                        if let Some(oldest_epoch) = g.replay_windows.keys().copied().min() {
                            g.replay_windows.remove(&oldest_epoch);
                        }
                    }
                    let win = g.replay_windows.entry(armored.epoch).or_default();
                    if !win.check(seq) {
                        return Err(V2Error::crypto("VLite replay packet rejected"));
                    }
                }

                let ((addr, port), consumed) = parse_socks_address_port(&plain, false)?;
                Ok(DecodedVliteEvent::Data {
                    session_id: armored.session_id,
                    target: Destination::udp(addr, port),
                    payload: plain[consumed..].to_vec(),
                })
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodedVliteEvent {
    HandshakeInit { session_id: u32, challenge: Vec<u8> },
    HandshakeAck { session_id: u32 },
    Renegotiate { session_id: u32, new_epoch: u16 },
    Keepalive,
    PendingFecShard,
    Data {
        session_id: u32,
        target: Destination,
        payload: Vec<u8>,
    },
}

// ============================================================================
// Length-Prefixed Stream <-> Datagram Framing Helper (for Stream-Wrapped UDPConns)
// ============================================================================

async fn write_framed_datagram<W: tokio::io::AsyncWrite + Unpin>(
    writer: &mut W,
    pkt: &[u8],
) -> V2Result<()> {
    if pkt.len() > VLITE_MAX_PACKET_SIZE {
        return Err(V2Error::protocol("VLite UDP datagram exceeds 65535 bytes"));
    }
    let len = pkt.len() as u16;
    let mut frame = Vec::with_capacity(2 + pkt.len());
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(pkt);
    writer.write_all(&frame).await?;
    writer.flush().await?;
    Ok(())
}

async fn read_framed_datagram<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut R,
) -> V2Result<Option<Vec<u8>>> {
    let mut len_b = [0u8; 2];
    match reader.read_exact(&mut len_b).await {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(V2Error::Io(e)),
    }
    let len = u16::from_be_bytes(len_b) as usize;
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).await?;
    Ok(Some(buf))
}

async fn write_vlite_packet<W: tokio::io::AsyncWrite + Unpin>(
    writer: &mut W,
    pkt: &[u8],
    raw_udp: bool,
) -> V2Result<()> {
    if raw_udp {
        writer.write_all(pkt).await?;
        writer.flush().await?;
        Ok(())
    } else {
        write_framed_datagram(writer, pkt).await
    }
}

async fn read_vlite_packet<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut [u8],
    raw_udp: bool,
) -> V2Result<Option<Vec<u8>>> {
    if raw_udp {
        let n = reader.read(buf).await?;
        if n == 0 {
            return Ok(None);
        }
        Ok(Some(buf[..n].to_vec()))
    } else {
        read_framed_datagram(reader).await
    }
}

// ============================================================================
// `VliteInbound` (`v2ray.core.proxy.vlite.inbound.UDPProtocolConfig`)
// ============================================================================

pub struct VliteInbound {
    codec: PacketArmorCodec,
    enable_fec: bool,
    enable_stabilization: bool,
    enable_renegotiation: bool,
    sessions: DashSessions,
    instance: InstanceHandle,
}

type DashSessions = Arc<Mutex<HashMap<u32, (Arc<VliteSessionCrypto>, Instant)>>>;

impl VliteInbound {
    pub fn new(cfg: &InboundUdpProtocolConfig, instance: InstanceHandle) -> V2Result<Self> {
        if cfg.password.is_empty() {
            return Err(V2Error::config("VLite inbound password must not be empty"));
        }
        Ok(Self {
            codec: PacketArmorCodec::new(
                &cfg.password,
                cfg.scramble_packet,
                cfg.handshake_masking_padding_size,
            ),
            enable_fec: cfg.enable_fec,
            enable_stabilization: cfg.enable_stabilization,
            enable_renegotiation: cfg.enable_renegotiation,
            sessions: Arc::new(Mutex::new(HashMap::new())),
            instance,
        })
    }

    fn policy(&self) -> SessionPolicy {
        self.instance
            .get_feature::<dyn PolicyManager>()
            .map_or_else(SessionPolicy::default, |pm| pm.for_level(0))
    }

    fn get_or_create_session(&self, session_id: u32) -> Arc<VliteSessionCrypto> {
        let mut g = self.sessions.lock();
        let now = Instant::now();
        if let Some((s, last_seen)) = g.get_mut(&session_id) {
            *last_seen = now;
            return Arc::clone(s);
        }
        if g.len() >= 1024 {
            g.retain(|_, (_, ts)| now.saturating_duration_since(*ts) < VLITE_DEFAULT_IDLE_TIMEOUT);
            if g.len() >= 1024 {
                if let Some(oldest_id) = g
                    .iter()
                    .min_by_key(|(_, (_, ts))| *ts)
                    .map(|(k, _)| *k)
                {
                    g.remove(&oldest_id);
                }
            }
        }
        let created = Arc::new(VliteSessionCrypto::new(
            self.codec.clone(),
            session_id,
            self.enable_fec,
            self.enable_stabilization,
            self.enable_renegotiation,
        ));
        g.insert(session_id, (Arc::clone(&created), now));
        created
    }
}

#[async_trait]
impl InboundProxy for VliteInbound {
    fn supported_networks(&self) -> &'static [Network] {
        &[Network::Udp]
    }

    async fn process(
        &self,
        mut ctx: SessionContext,
        network: Network,
        conn: BoxedTransportStream,
        meta: ConnectionMeta,
        dispatcher: Arc<dyn Dispatcher>,
    ) -> V2Result<()> {
        if ctx.inbound.is_none() {
            let mut info = InboundSessionInfo::new("vlite-in");
            info.source = meta
                .remote_addr
                .map(|sa| Destination::from_socket_addr(network, sa));
            ctx.inbound = Some(info);
        }

        // `REV-P0-26`: On `Network::Udp` (`UdpSessionStream` from `UdpWorker`), read and write
        // raw UDP datagrams directly with NO 2-byte length prefix!
        let raw_udp = network == Network::Udp;

        let policy = self.policy();
        let idle_timeout = policy
            .timeouts
            .connection_idle
            .max(VLITE_DEFAULT_IDLE_TIMEOUT);
        let cancel = CancellationToken::new();
        let timer = ActivityTimer::spawn(idle_timeout, cancel.clone());
        let half_closed = Arc::new(AtomicBool::new(false));

        let (mut reader, writer) = tokio::io::split(conn);
        let writer = Arc::new(AsyncMutex::new(writer));
        let active_session: Arc<Mutex<Option<Arc<VliteSessionCrypto>>>> =
            Arc::new(Mutex::new(None));

        let (relay, mut resp_rx) =
            InboundUdpRelay::new_bounded(ctx.clone(), dispatcher, PacketAddrType::Packet);

        let tx_writer = Arc::clone(&writer);
        let tx_sess_holder = Arc::clone(&active_session);
        let tx_timer = timer.clone();
        let hc_down = Arc::clone(&half_closed);
        let downlink = async {
            while let Some((src_dest, payload)) = resp_rx.recv().await {
                let maybe_sess = tx_sess_holder.lock().clone();
                let Some(sess) = maybe_sess else {
                    continue;
                };
                if let Ok(packets) = sess.encode_datagram(&src_dest, &payload) {
                    tx_timer.update();
                    let mut wg = tx_writer.lock().await;
                    for pkt in packets {
                        write_vlite_packet(&mut *wg, &pkt, raw_udp).await?;
                    }
                }
            }
            hc_down.store(true, Ordering::Release);
            tx_timer.set_timeout(policy.timeouts.uplink_only);
            Ok::<(), V2Error>(())
        };

        let t_up = timer.clone();
        let hc_up = Arc::clone(&half_closed);
        let uplink = async {
            let mut rx_buf = vec![0u8; 65_536];
            while let Some(raw_pkt) = read_vlite_packet(&mut reader, &mut rx_buf, raw_udp).await? {
                t_up.update();
                // Single-pass outer frame open (`REV-P0-26`: eliminates double `open_frame` decryption!)
                let armored = match self.codec.open_frame(&raw_pkt) {
                    Ok(f) => f,
                    Err(_) => continue, // Silently drop malformed / wrong-password probes
                };
                let sess = self.get_or_create_session(armored.session_id);
                *active_session.lock() = Some(Arc::clone(&sess));

                match sess.decode_armored_frame(armored) {
                    Ok(DecodedVliteEvent::HandshakeInit { challenge, .. }) => {
                        if let Ok(ack) = sess.build_handshake_ack(&challenge) {
                            let mut wg = writer.lock().await;
                            write_vlite_packet(&mut *wg, &ack, raw_udp).await?;
                        }
                    }
                    Ok(DecodedVliteEvent::Data {
                        target, payload, ..
                    }) => {
                        relay.dispatch_packet(target, &payload).await?;
                    }
                    Ok(_) => {}
                    Err(_) => continue,
                }
            }
            relay.close_uplinks().await;
            hc_up.store(true, Ordering::Release);
            t_up.set_timeout(policy.timeouts.downlink_only);
            Ok::<(), V2Error>(())
        };

        let outcome = tokio::select! {
            () = ctx.cancel.cancelled() => Err(V2Error::Canceled),
            () = cancel.cancelled() => {
                if half_closed.load(Ordering::Acquire) {
                    Ok(())
                } else {
                    Err(V2Error::Timeout)
                }
            }
            res = async { tokio::try_join!(uplink, downlink) } => res.map(|_| ()),
        };
        timer.cancel();
        drop(relay);
        outcome
    }
}

// ============================================================================
// `VliteOutbound` (`v2ray.core.proxy.vlite.outbound.UDPProtocolConfig`)
// ============================================================================

enum VliteUnderlay {
    Datagram(BoxedPacketConn, Destination),
    RawUdpStream(BoxedTransportStream),
}

pub struct VliteOutbound {
    server_dest: Destination,
    codec: PacketArmorCodec,
    enable_fec: bool,
    enable_stabilization: bool,
    enable_renegotiation: bool,
    instance: InstanceHandle,
}

impl VliteOutbound {
    pub fn new(cfg: &OutboundUdpProtocolConfig, instance: InstanceHandle) -> V2Result<Self> {
        let pb_addr = cfg
            .address
            .as_ref()
            .ok_or_else(|| V2Error::config("VLite outbound requires server address"))?;
        let addr = Address::from_proto(pb_addr)?;
        let port = u16::try_from(cfg.port)
            .map_err(|_| V2Error::config("VLite outbound port out of u16 range"))?;
        if port == 0 {
            return Err(V2Error::config("VLite outbound port must be non-zero"));
        }
        if cfg.password.is_empty() {
            return Err(V2Error::config("VLite outbound password must not be empty"));
        }

        Ok(Self {
            server_dest: Destination::udp(addr, port),
            codec: PacketArmorCodec::new(
                &cfg.password,
                cfg.scramble_packet,
                cfg.handshake_masking_padding_size,
            ),
            enable_fec: cfg.enable_fec,
            enable_stabilization: cfg.enable_stabilization,
            enable_renegotiation: cfg.enable_renegotiation,
            instance,
        })
    }

    fn policy(&self) -> SessionPolicy {
        self.instance
            .get_feature::<dyn PolicyManager>()
            .map_or_else(SessionPolicy::default, |pm| pm.for_level(0))
    }

    async fn open_underlay(&self, ctx: &SessionContext, dialer: &dyn Dialer) -> V2Result<VliteUnderlay> {
        if let Ok(pc) = dialer.dial_udp(ctx).await {
            return Ok(VliteUnderlay::Datagram(pc, self.server_dest.clone()));
        }
        let (stream, _meta) = dialer.dial(ctx, self.server_dest.clone()).await?;
        Ok(VliteUnderlay::RawUdpStream(stream))
    }
}

#[async_trait]
impl OutboundProxy for VliteOutbound {
    async fn process(
        &self,
        ctx: &mut SessionContext,
        link: Link,
        dialer: &dyn Dialer,
    ) -> V2Result<()> {
        let target = ctx
            .outbound
            .as_ref()
            .map(|o| o.target.clone())
            .ok_or_else(|| V2Error::protocol("VLite outbound missing target destination"))?;

        let session_id: u32 = rand::thread_rng().gen::<u32>().max(1);
        let crypto = Arc::new(VliteSessionCrypto::new(
            self.codec.clone(),
            session_id,
            self.enable_fec,
            self.enable_stabilization,
            self.enable_renegotiation,
        ));

        let policy = self.policy();
        let idle_timeout = policy
            .timeouts
            .connection_idle
            .max(VLITE_DEFAULT_IDLE_TIMEOUT);
        let cancel = CancellationToken::new();
        let timer = ActivityTimer::spawn(idle_timeout, cancel.clone());
        let half_closed = Arc::new(AtomicBool::new(false));

        let underlay = self.open_underlay(ctx, dialer).await?;
        let hs_pkt = crypto.build_handshake_init()?;

        let packet_addr_adapter = PacketAddrLinkAdapter::try_from_link(&link, &target);
        if packet_addr_adapter.is_none() && target.network != Network::Udp {
            timer.cancel();
            return Err(V2Error::Unsupported(
                "VLite UDP protocol outbound only supports PacketAddr or UDP destinations".into(),
            ));
        }

        let outcome = match underlay {
            VliteUnderlay::Datagram(pc, srv_dest) => {
                let pc = Arc::new(pc);
                pc.send_to(&hs_pkt, &srv_dest).await?;

                let pc_tx = Arc::clone(&pc);
                let srv_tx = srv_dest.clone();
                let crypto_tx = Arc::clone(&crypto);
                let t_up = timer.clone();
                let hc_up = Arc::clone(&half_closed);
                let reader = link.reader.clone();
                let target_clone = target.clone();
                let is_pa = packet_addr_adapter.is_some();
                let pa_down = packet_addr_adapter.clone();
                let pa_up = packet_addr_adapter;

                let uplink = async move {
                    if let Some(ref pa) = pa_up {
                        while let Some((dst_sa, payload)) = pa.recv_packet().await? {
                            t_up.update();
                            let dst = Destination::from_socket_addr(Network::Udp, dst_sa);
                            for pkt in crypto_tx.encode_datagram(&dst, &payload)? {
                                pc_tx.send_to(&pkt, &srv_tx).await?;
                            }
                        }
                    } else {
                        while let Some(mb) = reader.read_multi_buffer().await? {
                            t_up.update();
                            for b in mb {
                                if b.is_empty() {
                                    continue;
                                }
                                let dst = b
                                    .endpoint
                                    .clone()
                                    .unwrap_or_else(|| target_clone.clone());
                                for pkt in crypto_tx.encode_datagram(&dst, b.as_slice())? {
                                    pc_tx.send_to(&pkt, &srv_tx).await?;
                                }
                            }
                        }
                    }
                    hc_up.store(true, Ordering::Release);
                    t_up.set_timeout(policy.timeouts.downlink_only);
                    Ok::<(), V2Error>(())
                };

                let pc_rx = Arc::clone(&pc);
                let crypto_rx = Arc::clone(&crypto);
                let t_down = timer.clone();
                let hc_down = Arc::clone(&half_closed);
                let writer = link.writer.clone();

                let downlink = async move {
                    let mut buf = vec![0u8; 65_535];
                    loop {
                        let (n, _from) = pc_rx.recv_from(&mut buf).await?;
                        if n == 0 {
                            break;
                        }
                        t_down.update();
                        if let Ok(DecodedVliteEvent::Data {
                            target: src_dest,
                            payload,
                            ..
                        }) = crypto_rx.decode_datagram(&buf[..n])
                        {
                            if is_pa {
                                if let (Some(ref pa), Some(sa)) =
                                    (&pa_down, src_dest.to_socket_addr())
                                {
                                    pa.send_packet(sa, &payload).await?;
                                }
                            } else {
                                let mut ib = IoBuffer::from_slice(&payload);
                                ib.endpoint = Some(src_dest);
                                let mut mb = MultiBuffer::new();
                                mb.push(ib);
                                writer.write_multi_buffer(mb).await?;
                            }
                        }
                    }
                    writer.close();
                    hc_down.store(true, Ordering::Release);
                    t_down.set_timeout(policy.timeouts.uplink_only);
                    Ok::<(), V2Error>(())
                };

                tokio::select! {
                    () = ctx.cancel.cancelled() => Err(V2Error::Canceled),
                    () = cancel.cancelled() => {
                        if half_closed.load(Ordering::Acquire) {
                            Ok(())
                        } else {
                            Err(V2Error::Timeout)
                        }
                    }
                    res = async { tokio::try_join!(uplink, downlink) } => res.map(|_| ()),
                }
            }
            VliteUnderlay::RawUdpStream(stream) => {
                let (mut s_read, mut s_write) = tokio::io::split(stream);
                write_vlite_packet(&mut s_write, &hs_pkt, true).await?;

                let crypto_tx = Arc::clone(&crypto);
                let t_up = timer.clone();
                let hc_up = Arc::clone(&half_closed);
                let reader = link.reader.clone();
                let target_clone = target.clone();
                let is_pa = packet_addr_adapter.is_some();
                let pa_down = packet_addr_adapter.clone();
                let pa_up = packet_addr_adapter;

                let uplink = async move {
                    if let Some(ref pa) = pa_up {
                        while let Some((dst_sa, payload)) = pa.recv_packet().await? {
                            t_up.update();
                            let dst = Destination::from_socket_addr(Network::Udp, dst_sa);
                            for pkt in crypto_tx.encode_datagram(&dst, &payload)? {
                                write_vlite_packet(&mut s_write, &pkt, true).await?;
                            }
                        }
                    } else {
                        while let Some(mb) = reader.read_multi_buffer().await? {
                            t_up.update();
                            for b in mb {
                                if b.is_empty() {
                                    continue;
                                }
                                let dst = b
                                    .endpoint
                                    .clone()
                                    .unwrap_or_else(|| target_clone.clone());
                                for pkt in crypto_tx.encode_datagram(&dst, b.as_slice())? {
                                    write_vlite_packet(&mut s_write, &pkt, true).await?;
                                }
                            }
                        }
                    }
                    s_write.flush().await?;
                    hc_up.store(true, Ordering::Release);
                    t_up.set_timeout(policy.timeouts.downlink_only);
                    Ok::<(), V2Error>(())
                };

                let crypto_rx = Arc::clone(&crypto);
                let t_down = timer.clone();
                let hc_down = Arc::clone(&half_closed);
                let writer = link.writer.clone();

                let downlink = async move {
                    let mut rx_buf = vec![0u8; 65_536];
                    while let Some(raw_pkt) = read_vlite_packet(&mut s_read, &mut rx_buf, true).await?
                    {
                        t_down.update();
                        if let Ok(DecodedVliteEvent::Data {
                            target: src_dest,
                            payload,
                            ..
                        }) = crypto_rx.decode_datagram(&raw_pkt)
                        {
                            if is_pa {
                                if let (Some(ref pa), Some(sa)) =
                                    (&pa_down, src_dest.to_socket_addr())
                                {
                                    pa.send_packet(sa, &payload).await?;
                                }
                            } else {
                                let mut ib = IoBuffer::from_slice(&payload);
                                ib.endpoint = Some(src_dest);
                                let mut mb = MultiBuffer::new();
                                mb.push(ib);
                                writer.write_multi_buffer(mb).await?;
                            }
                        }
                    }
                    writer.close();
                    hc_down.store(true, Ordering::Release);
                    t_down.set_timeout(policy.timeouts.uplink_only);
                    Ok::<(), V2Error>(())
                };

                tokio::select! {
                    () = ctx.cancel.cancelled() => Err(V2Error::Canceled),
                    () = cancel.cancelled() => {
                        if half_closed.load(Ordering::Acquire) {
                            Ok(())
                        } else {
                            Err(V2Error::Timeout)
                        }
                    }
                    res = async { tokio::try_join!(uplink, downlink) } => res.map(|_| ()),
                }
            }
        };

        timer.cancel();
        if outcome.is_err() {
            link.reader.interrupt();
            link.writer.interrupt();
        } else {
            link.writer.close();
            link.reader.interrupt();
        }
        outcome
    }
}

pub fn register(reg: &mut ComponentRegistry) {
    reg.register_inbound_proxy(
        <InboundUdpProtocolConfig as prost::Name>::full_name(),
        |any: &Any, _env: ProxyEnv, handle: InstanceHandle| {
            let cfg: InboundUdpProtocolConfig = unpack_any(any)?;
            Ok(Arc::new(VliteInbound::new(&cfg, handle)?))
        },
    );

    reg.register_outbound_proxy(
        <OutboundUdpProtocolConfig as prost::Name>::full_name(),
        |any: &Any, _env: ProxyEnv, handle: InstanceHandle| {
            let cfg: OutboundUdpProtocolConfig = unpack_any(any)?;
            Ok(Arc::new(VliteOutbound::new(&cfg, handle)?))
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::{decode_packet_addr_packet, encode_packet_addr_packet};
    use std::net::SocketAddr;
    use v2ray_common::packetaddr::packet_addr_destination;
    use v2ray_common::{link_pair, OutboundSessionInfo, PipeOptions};
    use v2ray_core::Feature;
    use v2ray_proto::v2ray::core::common::net::{ip_or_domain, IpOrDomain};

    #[test]
    fn packet_armor_padding_scrambling_and_wrong_password_rejection() {
        let codec = PacketArmorCodec::new("vlite-secret-2026", true, 512);
        let wrong_codec = PacketArmorCodec::new("wrong-password", true, 512);

        let hs = ArmoredFrame {
            pkt_type: VlitePacketType::HandshakeInit,
            flags: FLAG_STABILIZED,
            session_id: 0xdead_beef,
            epoch: 0,
            seq_or_group: 0,
            body: vec![1, 2, 3, 4, 5, 6, 7, 8],
        };
        let sealed = codec.seal_frame(&hs).unwrap();
        assert_eq!(
            sealed.len(),
            512,
            "handshake packet must pad up to handshake_masking_padding_size"
        );
        // Must not expose plaintext magic 0x564c anywhere in header
        assert_ne!(&sealed[8..10], &[0x56, 0x4c]);
        assert!(wrong_codec.open_frame(&sealed).is_err());

        let opened = codec.open_frame(&sealed).unwrap();
        assert_eq!(opened, hs);
    }

    #[test]
    fn reed_solomon_fec_recovers_payload_under_33_percent_packet_loss() {
        let codec = PacketArmorCodec::new("fec-psk", true, 256);
        let tx = VliteSessionCrypto::new(codec.clone(), 42, true, true, true);
        let rx = VliteSessionCrypto::new(codec, 42, true, true, true);

        let target = Destination::udp(Address::parse("8.8.8.8"), 53);
        let payload = b"reed-solomon-erasure-coding-recovers-lost-udp-shards!".repeat(8);
        let shards = tx.encode_datagram(&target, &payload).unwrap();
        assert_eq!(shards.len(), VLITE_FEC_TOTAL_SHARDS); // 6 shards (4 data + 2 parity)

        // Drop data shard 0 AND data shard 2 (33% packet loss!), deliver shards 1, 3, 4, 5 out-of-order!
        for &idx in &[5usize, 1, 4] {
            assert_eq!(
                rx.decode_datagram(&shards[idx]).unwrap(),
                DecodedVliteEvent::PendingFecShard
            );
        }
        // 4th arriving shard (index 3) triggers immediate GF(2^8) erasure reconstruction!
        match rx.decode_datagram(&shards[3]).unwrap() {
            DecodedVliteEvent::Data {
                target: got_dest,
                payload: got_payload,
                ..
            } => {
                assert_eq!(got_dest, target);
                assert_eq!(got_payload, payload);
            }
            other => panic!("expected reconstructed Data, got {other:?}"),
        }

        // Late redundant shard 0 of an already-completed FEC group must be deduplicated cleanly
        assert_eq!(
            rx.decode_datagram(&shards[0]).unwrap(),
            DecodedVliteEvent::PendingFecShard
        );
    }

    struct VliteEchoDispatcher;
    impl Feature for VliteEchoDispatcher {
        fn name(&self) -> &'static str {
            "vlite-echo-disp"
        }
    }

    #[async_trait]
    impl Dispatcher for VliteEchoDispatcher {
        async fn dispatch(&self, _ctx: SessionContext, dest: Destination) -> V2Result<Link> {
            let (c_link, s_link) = link_pair(PipeOptions::default());
            assert!(v2ray_common::packetaddr::is_packet_addr_destination(&dest));
            tokio::spawn(async move {
                while let Ok(Some(mb)) = s_link.reader.read_multi_buffer().await {
                    let mut out = MultiBuffer::new();
                    for b in mb {
                        let (sa, data) = decode_packet_addr_packet(b.as_slice()).unwrap();
                        let mut echoed = format!("VLITE[{sa}]:").into_bytes();
                        echoed.extend_from_slice(data);
                        out.push(IoBuffer::from_slice(&encode_packet_addr_packet(
                            sa, &echoed,
                        )));
                    }
                    if s_link.writer.write_multi_buffer(out).await.is_err() {
                        break;
                    }
                }
                s_link.writer.close();
            });
            Ok(c_link)
        }
    }

    struct LossyMemVliteDialer {
        inbound: Arc<VliteInbound>,
    }

    /// Datagram-boundary-preserving in-memory `AsyncRead + AsyncWrite` stream matching real
    /// `UdpSessionStream` (`proxyman/inbound`), plus a `PacketConn` client end with ~20% packet loss!
    struct MemDatagramStream {
        rx: tokio::sync::mpsc::Receiver<Vec<u8>>,
        tx: tokio::sync::mpsc::Sender<Vec<u8>>,
    }

    impl tokio::io::AsyncRead for MemDatagramStream {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            match self.rx.poll_recv(cx) {
                std::task::Poll::Pending => std::task::Poll::Pending,
                std::task::Poll::Ready(None) => std::task::Poll::Ready(Ok(())),
                std::task::Poll::Ready(Some(pkt)) => {
                    let take = pkt.len().min(buf.remaining());
                    buf.put_slice(&pkt[..take]);
                    std::task::Poll::Ready(Ok(()))
                }
            }
        }
    }

    impl tokio::io::AsyncWrite for MemDatagramStream {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<io::Result<usize>> {
            match self.tx.try_send(buf.to_vec()) {
                Ok(()) => std::task::Poll::Ready(Ok(buf.len())),
                Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                    std::task::Poll::Ready(Ok(buf.len()))
                }
                Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => std::task::Poll::Ready(
                    Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed")),
                ),
            }
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    struct LossyMemPacketConn {
        c2s_tx: tokio::sync::mpsc::Sender<Vec<u8>>,
        s2c_rx: AsyncMutex<tokio::sync::mpsc::Receiver<Vec<u8>>>,
        tx_count: AtomicU64,
    }

    #[async_trait]
    impl v2ray_core::PacketConn for LossyMemPacketConn {
        async fn send_to(&self, payload: &[u8], _dest: &Destination) -> V2Result<usize> {
            let n = self.tx_count.fetch_add(1, Ordering::Relaxed) + 1;
            // Keep packet 1 (handshake), then drop every 5th FEC shard (~20% loss)!
            if n > 1 && n % 5 == 0 {
                return Ok(payload.len());
            }
            let _ = self.c2s_tx.send(payload.to_vec()).await;
            Ok(payload.len())
        }

        async fn recv_from(&self, buf: &mut [u8]) -> V2Result<(usize, Destination)> {
            let mut rx = self.s2c_rx.lock().await;
            let Some(pkt) = rx.recv().await else {
                return Ok((0, Destination::udp(Address::localhost_v4(), 19000)));
            };
            let take = pkt.len().min(buf.len());
            buf[..take].copy_from_slice(&pkt[..take]);
            Ok((take, Destination::udp(Address::localhost_v4(), 19000)))
        }
    }

    #[async_trait]
    impl Dialer for LossyMemVliteDialer {
        async fn dial(
            &self,
            _ctx: &SessionContext,
            _dest: Destination,
        ) -> V2Result<(BoxedTransportStream, ConnectionMeta)> {
            Err(V2Error::Unsupported("use dial_udp for raw UDP VLite test".into()))
        }

        async fn dial_udp(&self, _ctx: &SessionContext) -> V2Result<BoxedPacketConn> {
            let (c2s_tx, c2s_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(256);
            let (s2c_tx, s2c_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(256);
            let srv_stream = MemDatagramStream {
                rx: c2s_rx,
                tx: s2c_tx,
            };
            let inb = Arc::clone(&self.inbound);
            tokio::spawn(async move {
                let _ = inb
                    .process(
                        SessionContext::with_inbound_tag("vlite-in"),
                        Network::Udp,
                        Box::new(srv_stream),
                        ConnectionMeta::default(),
                        Arc::new(VliteEchoDispatcher),
                    )
                    .await;
            });
            Ok(Box::new(LossyMemPacketConn {
                c2s_tx,
                s2c_rx: AsyncMutex::new(s2c_rx),
                tx_count: AtomicU64::new(0),
            }))
        }
    }

    #[tokio::test]
    async fn vlite_fec_packetaddr_full_cone_roundtrip_over_lossy_link() {
        let inst = v2ray_core::Instance::new(
            v2ray_proto::v2ray::core::Config::default(),
            Arc::new(ComponentRegistry::new()),
        )
        .await
        .unwrap();
        let handle = inst.handle();

        let inbound = Arc::new(
            VliteInbound::new(
                &InboundUdpProtocolConfig {
                    password: "vlite-tunnel-pw".into(),
                    scramble_packet: true,
                    enable_fec: true,
                    enable_stabilization: true,
                    enable_renegotiation: true,
                    handshake_masking_padding_size: 320,
                },
                handle.clone(),
            )
            .unwrap(),
        );

        let outbound = VliteOutbound::new(
            &OutboundUdpProtocolConfig {
                address: Some(IpOrDomain {
                    address: Some(ip_or_domain::Address::Ip(vec![127, 0, 0, 1])),
                }),
                port: 19000,
                password: "vlite-tunnel-pw".into(),
                scramble_packet: true,
                enable_fec: true,
                enable_stabilization: true,
                enable_renegotiation: true,
                handshake_masking_padding_size: 320,
            },
            handle,
        )
        .unwrap();

        let dialer = LossyMemVliteDialer { inbound };
        let (app_l, proxy_l) = link_pair(PipeOptions::default());
        let mut ctx = SessionContext::new();
        ctx.outbound = Some(OutboundSessionInfo::new(packet_addr_destination()));
        let fut = tokio::spawn(async move { outbound.process(&mut ctx, proxy_l, &dialer).await });

        let sa1: SocketAddr = "1.1.1.1:53".parse().unwrap();
        let sa2: SocketAddr = "9.9.9.9:5353".parse().unwrap();
        let mut mb = MultiBuffer::new();
        mb.push(IoBuffer::from_slice(&encode_packet_addr_packet(
            sa1,
            b"dns-query-1",
        )));
        mb.push(IoBuffer::from_slice(&encode_packet_addr_packet(
            sa2,
            b"dns-query-2",
        )));
        app_l.writer.write_multi_buffer(mb).await.unwrap();

        let mut received = Vec::new();
        while received.len() < 2 {
            let rmb = app_l.reader.read_multi_buffer().await.unwrap().unwrap();
            for b in rmb {
                let (src, data) = decode_packet_addr_packet(b.as_slice()).unwrap();
                received.push((src, data.to_vec()));
            }
        }
        app_l.writer.close();
        let _ = fut.await.unwrap();

        assert!(received.contains(&(sa1, b"VLITE[1.1.1.1:53]:dns-query-1".to_vec())));
        assert!(received.contains(&(sa2, b"VLITE[9.9.9.9:5353]:dns-query-2".to_vec())));
    }
}
