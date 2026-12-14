//! Anti-probing connection drainer (`common/drain/drainer.go`).
//!
//! Uses `crc::CRC_64_XZ` to match Go's reflected `crc64.ECMA` polynomial bit-for-bit,
//! and `crc::CRC_64_GO_ISO` to match Go's `crc64.ISO`.

use crc::Crc;
use hmac::{Hmac, Mac};
use rand::Rng;
use sha2::Sha256;
use std::io;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt};
use v2ray_common::{V2Error, V2Result};

/// Exact polynomial match for Go `crc64.MakeTable(crc64.ECMA)` (`proxy/vmess/validator.go:152`).
pub const GO_CRC64_ECMA: Crc<u64> = Crc::<u64>::new(&crc::CRC_64_XZ);

/// Exact polynomial match for Go `crc64.MakeTable(crc64.ISO)` (`proxy/vmess/outbound/outbound.go:136`).
pub const GO_CRC64_ISO: Crc<u64> = Crc::<u64>::new(&crc::CRC_64_GO_ISO);

/// Maximum drain timeout so slowloris probes cannot stall file descriptors indefinitely.
const DRAIN_READ_TIMEOUT: Duration = Duration::from_secs(4);

/// Accumulates VMess server behavior seed across registered user UUIDs (`HMAC-SHA256("VMESSBSKDF", uuid)` + `CRC_64_XZ`).
///
/// Feeding sequential 32-byte HMAC outputs into `GO_CRC64_ECMA` (`CRC_64_XZ`, `init = !0, xorout = !0`)
/// produces the exact bit-for-bit `uint64` of Go's `crc64.Update(seed, crc64.MakeTable(crc64.ECMA), sum)`
/// starting from `seed = 0`.
pub fn update_vmess_server_behavior_seed(prev_seed: u64, uuid_bytes: &[u8; 16]) -> u64 {
    let mut mac =
        Hmac::<Sha256>::new_from_slice(b"VMESSBSKDF").expect("HMAC accepts arbitrary key lengths");
    mac.update(uuid_bytes);
    let tag = mac.finalize().into_bytes();
    crc64_ecma_update(prev_seed, &tag)
}

/// Exact replication of Go `crc64.Update(prev_crc, crc64.MakeTable(crc64.ECMA), data)`.
pub fn crc64_ecma_update(prev_crc: u64, data: &[u8]) -> u64 {
    // In `crc` v3, `digest_with_initial(initial)` applies `initial.reverse_bits()` when `refin == true`
    // (`CRC_64_XZ`), whereas `finalize()` returns `reg ^ !0` without reversing (`refin ^ refout == false`).
    // Passing `(!prev_crc).reverse_bits()` sets the internal register directly to `!prev_crc`, matching
    // Go's `crc64.Update` bit-for-bit across arbitrary chained calls!
    let mut digest = GO_CRC64_ECMA.digest_with_initial((!prev_crc).reverse_bits());
    digest.update(data);
    digest.finalize()
}

/// Computes VMess client behavior seed (`HMAC-SHA256("VMessBF", uuid)` + `CRC_64_GO_ISO`).
pub fn vmess_client_behavior_seed(uuid_bytes: &[u8; 16]) -> u64 {
    let mut mac =
        Hmac::<Sha256>::new_from_slice(b"VMessBF").expect("HMAC accepts arbitrary key lengths");
    mac.update(uuid_bytes);
    let tag = mac.finalize().into_bytes();
    GO_CRC64_ISO.checksum(&tag)
}

/// Computes Shadowsocks server/client behavior seed (`HMAC-SHA256("SSBSKDF", key)` + `CRC32-IEEE`).
pub fn shadowsocks_behavior_seed(cipher_key: &[u8]) -> u64 {
    let mut mac =
        Hmac::<Sha256>::new_from_slice(b"SSBSKDF").expect("HMAC accepts arbitrary key lengths");
    mac.update(cipher_key);
    let tag = mac.finalize().into_bytes();
    u64::from(crc32fast::hash(&tag))
}

/// Computes a generic behavior seed over `auth_key` using `CRC_64_XZ` (`crc64.ECMA`).
pub fn behavior_seed_from_auth_key(auth_key: &[u8]) -> u64 {
    GO_CRC64_ECMA.checksum(auth_key)
}

/// Deterministic SplitMix64 PRNG seeded with `behavior_seed` for reproducible per-instance `BaseDrainSize`.
struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn roll(&mut self, n: usize) -> usize {
        if n <= 1 {
            return 0;
        }
        (self.next_u64() % (n as u64)) as usize
    }
}

/// Deterministic + bounded-jitter anti-probing connection drainer (`common/drain/drainer.go`).
#[derive(Debug, Clone)]
pub struct BehaviorSeedLimitedDrainer {
    remaining_drain_bytes: usize,
}

impl BehaviorSeedLimitedDrainer {
    /// Construct a drainer matching Go `NewBehaviorSeedLimitedDrainer(behaviorSeed, drainFoundation, maxBaseDrainSize, maxRandDrain)`.
    pub fn new(
        behavior_seed: u64,
        drain_foundation: usize,
        max_base_drain_size: usize,
        max_rand_drain: usize,
    ) -> Self {
        let mut det = SplitMix64::new(behavior_seed);
        let base_drain_size = det.roll(max_base_drain_size);
        let rand_drain_max = det.roll(max_rand_drain) + 1;
        let rand_drain_rolled = if rand_drain_max <= 1 {
            0
        } else {
            rand::thread_rng().gen_range(0..rand_drain_max)
        };
        Self {
            remaining_drain_bytes: drain_foundation + base_drain_size + rand_drain_rolled,
        }
    }

    /// Construct directly from an authentication key, base foundation size, and maximum read budget.
    pub fn from_auth_key(auth_key: &[u8], base_drain_size: usize, max_read_size: usize) -> Self {
        let seed = behavior_seed_from_auth_key(auth_key);
        let max_extra = max_read_size.saturating_sub(base_drain_size);
        Self::new(seed, base_drain_size, max_extra, 64)
    }

    /// Standard VMess server drainer parameters (`foundation = 16 + 38 = 54`, `max_base = 3266`, `max_rand = 64`).
    pub fn for_vmess_server(behavior_seed: u64) -> Self {
        Self::new(behavior_seed, 16 + 38, 3266, 64)
    }

    /// Standard VMess client drainer parameters (`foundation = 18`, `max_base = 3266`, `max_rand = 64`).
    pub fn for_vmess_client(behavior_seed: u64) -> Self {
        Self::new(behavior_seed, 18, 3266, 64)
    }

    /// Standard Shadowsocks drainer parameters (`foundation = 16 + 38 = 54`, `max_base = 3266`, `max_rand = 64`).
    pub fn for_shadowsocks(cipher_key: &[u8]) -> Self {
        Self::new(shadowsocks_behavior_seed(cipher_key), 16 + 38, 3266, 64)
    }

    #[inline]
    pub fn remaining(&self) -> usize {
        self.remaining_drain_bytes
    }

    #[inline]
    pub fn acknowledge_receive(&mut self, bytes_read: usize) {
        self.remaining_drain_bytes = self.remaining_drain_bytes.saturating_sub(bytes_read);
    }

    /// Drain up to `remaining_drain_bytes` from `reader` before returning, masking exact error byte offsets.
    pub async fn drain<R: AsyncRead + Unpin>(&mut self, reader: &mut R) {
        if self.remaining_drain_bytes == 0 {
            return;
        }
        let target = self.remaining_drain_bytes;
        self.remaining_drain_bytes = 0;
        let _ = tokio::time::timeout(DRAIN_READ_TIMEOUT, drain_exact_or_eof(reader, target)).await;
    }

    /// Drain `reader` and return the original `err` (`drain.WithError` equivalent).
    pub async fn with_error<T, R: AsyncRead + Unpin>(
        &mut self,
        reader: &mut R,
        err: V2Error,
    ) -> V2Result<T> {
        self.drain(reader).await;
        Err(err)
    }
}

async fn drain_exact_or_eof<R: AsyncRead + Unpin>(
    reader: &mut R,
    mut remaining: usize,
) -> io::Result<()> {
    let mut discard = [0u8; 1024];
    while remaining > 0 {
        let chunk = remaining.min(discard.len());
        let n = reader.read(&mut discard[..chunk]).await?;
        if n == 0 {
            break;
        }
        remaining -= n;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc64_xz_matches_go_crc64_ecma_and_chained_updates() {
        // Known check value for CRC-64/XZ (Go's crc64.ECMA) on "123456789" is 0x995DC9BBDF1939FA.
        assert_eq!(GO_CRC64_ECMA.checksum(b"123456789"), 0x995D_C9BB_DF19_39FA);

        // Chained updates must equal single continuous checksum.
        let s1 = crc64_ecma_update(0, b"1234");
        let s2 = crc64_ecma_update(s1, b"56789");
        assert_eq!(s2, 0x995D_C9BB_DF19_39FA);
    }

    #[tokio::test]
    async fn drainer_consumes_exact_remaining_threshold() {
        let mut drainer = BehaviorSeedLimitedDrainer::new(0x1234_5678_9ABC_DEF0, 54, 100, 1);
        let initial = drainer.remaining();
        assert!((54..=154).contains(&initial));

        drainer.acknowledge_receive(16);
        assert_eq!(drainer.remaining(), initial - 16);

        let wire = vec![0xAAu8; 512];
        let mut cursor = std::io::Cursor::new(wire);
        drainer.drain(&mut cursor).await;
        assert_eq!(cursor.position() as usize, initial - 16);
        assert_eq!(drainer.remaining(), 0);
    }
}
