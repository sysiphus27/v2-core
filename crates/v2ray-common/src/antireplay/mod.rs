#![forbid(unsafe_code)]
//! Anti-replay filters: Dual-Cuckoo `ReplayFilter` (VMess/SS2022 TCP), 10-slot `BloomRing` (Shadowsocks),
//! and 1024-packet `[u64; 16]` `SlidingReplayWindow1024` (SS2022 UDP).

use ahash::{AHashSet, RandomState};
use parking_lot::Mutex;
use std::time::{Duration, Instant};

// ============================================================================
// 1. Dual-Generation Rotating Cuckoo `ReplayFilter` (VMess AEAD / SS2022 TCP)
// ============================================================================

pub const DEFAULT_REPLAY_INTERVAL_SECS: u64 = 120;

const CUCKOO_BUCKETS: usize = 32_768; // 32,768 * 4 = 131,072 slots (> 100,000 Go capacity)
const CUCKOO_BUCKET_MASK: usize = CUCKOO_BUCKETS - 1;
const CUCKOO_MAX_KICKS: usize = 500;

const HASH_K0: u64 = 0x243f_6a88_85a3_08d3;
const HASH_K1: u64 = 0x1319_8a2e_0370_7344;
const HASH_K2: u64 = 0xa409_3822_299f_31d0;
const HASH_K3: u64 = 0x082e_fa98_ec4e_6c89;

struct CuckooPool {
    buckets: Vec<[u32; 4]>,
    overflow: AHashSet<(u16, u32)>,
    hasher: RandomState,
}

impl CuckooPool {
    fn new(seed_offset: u64) -> Self {
        Self {
            buckets: vec![[0u32; 4]; CUCKOO_BUCKETS],
            overflow: AHashSet::new(),
            hasher: RandomState::with_seeds(
                HASH_K0 ^ seed_offset,
                HASH_K1,
                HASH_K2 ^ seed_offset,
                HASH_K3,
            ),
        }
    }

    #[inline]
    fn fp_alt_delta(fp: u32) -> usize {
        // Non-zero odd delta guarantees `i2 != i1` and involutive `(i1 ^ d) ^ d == i1`.
        let mixed = fp.wrapping_mul(0x5bd1_e995) ^ (fp >> 15);
        ((mixed as usize) | 1) & CUCKOO_BUCKET_MASK
    }

    #[inline]
    fn index_and_fp(&self, sum: &[u8]) -> (usize, usize, u32) {
        let h = self.hasher.hash_one(sum);
        let i1 = (h as usize) & CUCKOO_BUCKET_MASK;
        let raw_fp = (h >> 32) as u32;
        let fp = if raw_fp == 0 { 1 } else { raw_fp };
        let i2 = (i1 ^ Self::fp_alt_delta(fp)) & CUCKOO_BUCKET_MASK;
        (i1, i2, fp)
    }

    #[inline]
    fn contains(&self, sum: &[u8]) -> bool {
        let (i1, i2, fp) = self.index_and_fp(sum);
        if self.buckets[i1].contains(&fp) || self.buckets[i2].contains(&fp) {
            return true;
        }
        !self.overflow.is_empty()
            && (self.overflow.contains(&(i1 as u16, fp))
                || self.overflow.contains(&(i2 as u16, fp)))
    }

    fn insert_unchecked(&mut self, sum: &[u8]) {
        let (i1, i2, fp) = self.index_and_fp(sum);
        for slot in &mut self.buckets[i1] {
            if *slot == 0 {
                *slot = fp;
                return;
            }
        }
        for slot in &mut self.buckets[i2] {
            if *slot == 0 {
                *slot = fp;
                return;
            }
        }

        let mut cur_bucket = i1;
        let mut cur_fp = fp;
        for kick in 0..CUCKOO_MAX_KICKS {
            let victim_slot = (kick.wrapping_mul(3) ^ (cur_fp as usize)) & 3;
            std::mem::swap(&mut cur_fp, &mut self.buckets[cur_bucket][victim_slot]);
            cur_bucket = (cur_bucket ^ Self::fp_alt_delta(cur_fp)) & CUCKOO_BUCKET_MASK;
            for slot in &mut self.buckets[cur_bucket] {
                if *slot == 0 {
                    *slot = cur_fp;
                    return;
                }
            }
        }

        self.overflow.insert((cur_bucket as u16, cur_fp));
    }

    fn reset(&mut self) {
        self.buckets.fill([0u32; 4]);
        self.overflow.clear();
    }
}

struct ReplayFilterInner {
    pools: Option<(CuckooPool, CuckooPool)>,
    pool_swap: bool,
    last_swap: Option<Instant>,
}

/// Dual-generation rotating Cuckoo anti-replay filter (`common/antireplay/replayfilter.go`).
/// Each entry remains un-replayable across `[interval, 2 * interval]` with $O(1)$ generation reset.
pub struct ReplayFilter {
    interval: Duration,
    inner: Mutex<ReplayFilterInner>,
}

impl Default for ReplayFilter {
    fn default() -> Self {
        Self::with_interval_secs(DEFAULT_REPLAY_INTERVAL_SECS)
    }
}

impl ReplayFilter {
    pub fn new(interval: Duration) -> Self {
        Self {
            interval: if interval.is_zero() {
                Duration::from_secs(DEFAULT_REPLAY_INTERVAL_SECS)
            } else {
                interval
            },
            inner: Mutex::new(ReplayFilterInner {
                pools: None,
                pool_swap: false,
                last_swap: None,
            }),
        }
    }

    pub fn with_interval_secs(secs: u64) -> Self {
        Self::new(Duration::from_secs(secs.max(1)))
    }

    #[inline]
    pub fn interval(&self) -> Duration {
        self.interval
    }

    #[inline]
    pub fn interval_secs(&self) -> u64 {
        self.interval.as_secs()
    }

    /// Returns `true` if `sum` has NOT been seen within the active window and records it;
    /// returns `false` if `sum` is a duplicate replay.
    pub fn check(&self, sum: &[u8]) -> bool {
        self.check_at(sum, Instant::now())
    }

    /// Timestamp-explicit variant of `check` for deterministic time-travel testing.
    pub fn check_at(&self, sum: &[u8], now: Instant) -> bool {
        let mut g = self.inner.lock();
        if g.pools.is_none() {
            g.pools = Some((CuckooPool::new(0), CuckooPool::new(0x9e37_79b9_7f4a_7c15)));
            g.last_swap = Some(now);
        }

        if let Some(last) = g.last_swap {
            let elapsed = now.saturating_duration_since(last);
            if elapsed >= self.interval.saturating_mul(2) {
                let (a, b) = g.pools.as_mut().unwrap();
                a.reset();
                b.reset();
                g.pool_swap = false;
                g.last_swap = Some(now);
            } else if elapsed >= self.interval {
                let swap_a = g.pool_swap;
                let (a, b) = g.pools.as_mut().unwrap();
                if swap_a {
                    a.reset();
                } else {
                    b.reset();
                }
                g.pool_swap = !swap_a;
                g.last_swap = Some(now);
            }
        }

        let (pool_a, pool_b) = g.pools.as_mut().unwrap();
        if pool_a.contains(sum) || pool_b.contains(sum) {
            return false;
        }
        pool_a.insert_unchecked(sum);
        pool_b.insert_unchecked(sum);
        true
    }
}

// ============================================================================
// 2. 10-Slot Rotating `BloomRing` (Classic Shadowsocks Salt Anti-Replay)
// ============================================================================

pub const DEFAULT_BLOOM_SLOTS: usize = 10;
pub const DEFAULT_BLOOM_CAPACITY: usize = 1_000_000;
pub const DEFAULT_BLOOM_FPR: f64 = 1e-6;

struct BloomSlot {
    words: Vec<u64>,
    bit_count: u64,
}

impl BloomSlot {
    fn new(bit_count: usize) -> Self {
        let word_len = bit_count.div_ceil(64).max(1);
        Self {
            words: vec![0u64; word_len],
            bit_count: (word_len * 64) as u64,
        }
    }

    #[inline]
    fn probe_bit(h1: u64, h2: u64, i: u32, bit_count: u64) -> u64 {
        let mut z = h1
            .wrapping_add((i as u64).wrapping_mul(h2))
            .wrapping_add((i as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15));
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        (z ^ (z >> 31)) % bit_count
    }

    #[inline]
    fn test(&self, h1: u64, h2: u64, k: u32) -> bool {
        for i in 0..k {
            let bit = Self::probe_bit(h1, h2, i, self.bit_count);
            let word = (bit >> 6) as usize;
            let mask = 1u64 << (bit & 63);
            if (self.words[word] & mask) == 0 {
                return false;
            }
        }
        true
    }

    #[inline]
    fn add(&mut self, h1: u64, h2: u64, k: u32) {
        for i in 0..k {
            let bit = Self::probe_bit(h1, h2, i, self.bit_count);
            let word = (bit >> 6) as usize;
            let mask = 1u64 << (bit & 63);
            self.words[word] |= mask;
        }
    }

    fn clear(&mut self) {
        self.words.fill(0);
    }
}

struct BloomRingInner {
    slots: Vec<BloomSlot>,
    active_idx: usize,
    active_entries: usize,
}

/// 10-slot rotating Bloom filter ring (`common/antireplay/bloomring.go` / `v2fly/ss-bloomring`).
pub struct BloomRing {
    slot_count: usize,
    per_slot_capacity: usize,
    hash_k: u32,
    hasher1: RandomState,
    hasher2: RandomState,
    inner: Mutex<BloomRingInner>,
}

impl Default for BloomRing {
    fn default() -> Self {
        Self::new()
    }
}

impl BloomRing {
    pub fn new() -> Self {
        Self::with_params(DEFAULT_BLOOM_SLOTS, DEFAULT_BLOOM_CAPACITY, DEFAULT_BLOOM_FPR)
    }

    pub fn with_params(slots: usize, total_capacity: usize, fpr: f64) -> Self {
        let slot_count = slots.max(2);
        let per_slot_capacity = (total_capacity / slot_count).max(1);
        let per_slot_fpr = (fpr.clamp(1e-12, 0.5) / (slot_count as f64)).max(1e-15);

        let ln2 = std::f64::consts::LN_2;
        let m_bits = (-(per_slot_capacity as f64) * per_slot_fpr.ln() / (ln2 * ln2))
            .ceil()
            .max(64.0) as usize;
        let actual_bits = (m_bits.div_ceil(64) * 64) as f64;
        let hash_k = (((actual_bits / per_slot_capacity as f64) * ln2).round() as u32)
            .clamp(1, 30);

        let ring_slots = (0..slot_count).map(|_| BloomSlot::new(m_bits)).collect();

        Self {
            slot_count,
            per_slot_capacity,
            hash_k,
            hasher1: RandomState::with_seeds(HASH_K0, HASH_K1, HASH_K2, HASH_K3),
            hasher2: RandomState::with_seeds(HASH_K3, HASH_K2, HASH_K1, HASH_K0),
            inner: Mutex::new(BloomRingInner {
                slots: ring_slots,
                active_idx: 0,
                active_entries: 0,
            }),
        }
    }

    #[inline]
    pub fn interval_secs(&self) -> i64 {
        9_999_999
    }

    #[inline]
    pub fn active_slot_index(&self) -> usize {
        self.inner.lock().active_idx
    }

    /// Returns `false` if `sum` is present in any of the ring's Bloom slots;
    /// otherwise inserts `sum` into the active slot (rotating when full) and returns `true`.
    pub fn check(&self, sum: &[u8]) -> bool {
        let h1 = self.hasher1.hash_one(sum);
        let h2 = self.hasher2.hash_one(sum) | 1;

        let mut g = self.inner.lock();
        for slot in &g.slots {
            if slot.test(h1, h2, self.hash_k) {
                return false;
            }
        }

        let cur = g.active_idx;
        g.slots[cur].add(h1, h2, self.hash_k);
        g.active_entries += 1;

        if g.active_entries >= self.per_slot_capacity {
            let next = (cur + 1) % self.slot_count;
            g.slots[next].clear();
            g.active_idx = next;
            g.active_entries = 0;
        }
        true
    }
}

// ============================================================================
// 3. 1024-Packet `[u64; 16]` Bitmap `SlidingReplayWindow1024` (SS2022 UDP)
// ============================================================================

/// Exact 1024-packet `[u64; 16]` sliding anti-replay window for Shadowsocks-2022 UDP.
///
/// Bit `d` (`bitmap[d / 64] & (1 << (d % 64))`) tracks whether `max_seq - d` has been seen
/// for `0 <= d < 1024`. Supports two-phase AEAD verification (`check_only` before decryption,
/// `check_and_update` after tag authentication) as well as single-step `check`.
#[derive(Debug, Clone)]
pub struct SlidingReplayWindow1024 {
    bitmap: [u64; 16],
    max_seq: u64,
    initialized: bool,
}

impl Default for SlidingReplayWindow1024 {
    fn default() -> Self {
        Self::new()
    }
}

impl SlidingReplayWindow1024 {
    pub const WINDOW_SIZE: u64 = 1024;

    #[inline]
    pub const fn new() -> Self {
        Self {
            bitmap: [0u64; 16],
            max_seq: 0,
            initialized: false,
        }
    }

    #[inline]
    pub fn reset(&mut self) {
        self.bitmap = [0u64; 16];
        self.max_seq = 0;
        self.initialized = false;
    }

    #[inline]
    pub const fn max_seq(&self) -> Option<u64> {
        if self.initialized {
            Some(self.max_seq)
        } else {
            None
        }
    }

    /// Read-only pre-authentication check: returns `true` if `seq` would be accepted,
    /// without mutating the window (preventing unauthenticated forged packets from advancing `max_seq`).
    #[inline]
    pub fn check_only(&self, seq: u64) -> bool {
        if !self.initialized || seq > self.max_seq {
            return true;
        }
        let diff = self.max_seq - seq;
        if diff >= Self::WINDOW_SIZE {
            return false;
        }
        let word = (diff >> 6) as usize;
        let mask = 1u64 << (diff & 63);
        (self.bitmap[word] & mask) == 0
    }

    /// Commits `seq` into the 1024-packet bitmap if valid, returning `true` on acceptance
    /// and `false` if duplicate or older than `max_seq - 1023`.
    pub fn check_and_update(&mut self, seq: u64) -> bool {
        if !self.initialized {
            self.initialized = true;
            self.max_seq = seq;
            self.bitmap = [0u64; 16];
            self.bitmap[0] = 1;
            return true;
        }

        if seq > self.max_seq {
            let shift = seq - self.max_seq;
            self.max_seq = seq;
            if shift >= Self::WINDOW_SIZE {
                self.bitmap = [0u64; 16];
                self.bitmap[0] = 1;
                return true;
            }

            let word_shift = (shift >> 6) as usize;
            let bit_shift = (shift & 63) as u32;
            for i in (0..16).rev() {
                let mut val = if i >= word_shift {
                    self.bitmap[i - word_shift] << bit_shift
                } else {
                    0
                };
                if bit_shift > 0 && i > word_shift {
                    val |= self.bitmap[i - word_shift - 1] >> (64 - bit_shift);
                }
                self.bitmap[i] = val;
            }
            self.bitmap[0] |= 1;
            return true;
        }

        let diff = self.max_seq - seq;
        if diff >= Self::WINDOW_SIZE {
            return false;
        }
        let word = (diff >> 6) as usize;
        let mask = 1u64 << (diff & 63);
        if (self.bitmap[word] & mask) != 0 {
            return false;
        }
        self.bitmap[word] |= mask;
        true
    }

    #[inline]
    pub fn check(&mut self, seq: u64) -> bool {
        self.check_and_update(seq)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replay_filter_dual_generation_120s_rotation() {
        let filter = ReplayFilter::with_interval_secs(120);
        let t0 = Instant::now();
        let salt1 = b"vmess-authid-0001";
        let salt2 = b"vmess-authid-0002";

        // Initial insertion succeeds; immediate duplicate fails
        assert!(filter.check_at(salt1, t0));
        assert!(!filter.check_at(salt1, t0 + Duration::from_secs(10)));

        // At t0 + 125s (1 rotation: poolB cleared, poolA still holds salt1!), salt1 is STILL rejected!
        let t1 = t0 + Duration::from_secs(125);
        assert!(filter.check_at(salt2, t1));
        assert!(!filter.check_at(salt1, t1));

        // At t0 + 250s (2nd rotation: poolA cleared, poolB only holds salt2!),
        // salt1 has aged out of BOTH generations while salt2 is still protected!
        let t2 = t0 + Duration::from_secs(250);
        assert!(!filter.check_at(salt2, t2));
        assert!(filter.check_at(salt1, t2));
    }

    #[test]
    fn bloom_ring_10_slot_rotation_and_eviction() {
        // 10 slots, 100 total capacity -> 10 entries per slot
        let ring = BloomRing::with_params(10, 100, 1e-6);
        assert_eq!(ring.active_slot_index(), 0);

        // Insert 10 salts into slot 0 -> triggers rotation to slot 1
        for i in 0..10u32 {
            let key = format!("ss-salt-{i}");
            assert!(ring.check(key.as_bytes()));
            assert!(!ring.check(key.as_bytes()));
        }
        assert_eq!(ring.active_slot_index(), 1);
        // Slot 0 entries are still remembered while ring advances through slots 1..9
        assert!(!ring.check(b"ss-salt-0"));

        // Push 90 more distinct entries (9 slots * 10 entries) -> wraps back and clears slot 0!
        for i in 10..100u32 {
            let key = format!("ss-salt-{i}");
            assert!(ring.check(key.as_bytes()));
        }
        assert_eq!(ring.active_slot_index(), 0);
        // Now slot 0 has been cleared, so `ss-salt-0` is accepted again, while recent `ss-salt-95` is rejected!
        assert!(!ring.check(b"ss-salt-95"));
        assert!(ring.check(b"ss-salt-0"));
    }

    #[test]
    fn sliding_replay_window_1024_boundary_and_out_of_order() {
        let mut win = SlidingReplayWindow1024::new();
        assert_eq!(win.max_seq(), None);

        // Sequence 0 accepted once, rejected on replay
        assert!(win.check(0));
        assert!(!win.check(0));

        // Jump by exact word boundary 64, then to 1023
        assert!(win.check(64));
        assert!(!win.check(64));
        assert!(win.check(1023));
        // At max_seq = 1023, seq 0 (diff = 1023) was already seen -> false; seq 1 (diff = 1022) unseen -> true!
        assert!(!win.check(0));
        assert!(win.check(1));
        assert!(!win.check(1));

        // Advance to 1024: seq 0 is now at diff = 1024 (outside 1024-packet window!), seq 1 is at diff = 1023 (already seen), seq 2 is at diff = 1022 (unseen -> true!)
        assert!(win.check(1024));
        assert!(!win.check_only(0));
        assert!(!win.check(0));
        assert!(!win.check(1));
        assert!(win.check_only(2));
        assert!(win.check(2));
        assert!(!win.check(2));

        // Huge jump >= 1024 clears entire history
        assert!(win.check(5000));
        assert!(!win.check(5000));
        assert!(!win.check(5000 - 1024));
        assert!(win.check(5000 - 1023));
        assert!(win.check(4999));
    }
}
