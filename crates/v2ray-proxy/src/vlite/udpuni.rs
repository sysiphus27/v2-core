//! Layer 3: VLite Stabilization (`UdpUni`, `headerHolder`, `PacketArmor`, `AntiReplaySet`).
//!
//! Wire-exact pure-Rust port of:
//! - `xiaokangwang/VLite/transport/http/headerHolder` (76B `HttpHeaderHolder` + AES-256-SIV -> 124B URL-safe base64 token)
//! - `xiaokangwang/VLite/transport/udp/packetarmor` (directional `U`/`D` AES-256-SIV padded container)
//! - `xiaokangwang/VLite/transport/antiReplayWindow` (120s dual-pool replay filter)

use super::masking::cshake128_derive;
use super::siv::AesSivCmac;
use base64::engine::general_purpose::URL_SAFE;
use base64::Engine as _;
use rand::RngCore;
use std::collections::HashSet;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use v2ray_common::{V2Error, V2Result};

/// Customization string for `UdpUni` handshake header token.
const UDP_UNI_SECRET_SALT: &[u8] = b"UdpUniSecret";

/// Customization string for `UdpUni` `PacketArmor`.
const UDP_UNI_PACKET_ARMOR_SALT: &[u8] = b"UdpUniPacketArmor";

/// Exact unpacked byte length of `proto.HttpHeaderHolder`:
/// `Masker(i64:8) + ConnID(24) + Rand(24) + Time(i64:8) + Flags(i64:8) + ConnIter(i32:4) = 76`.
pub const HEADER_HOLDER_PLAIN_LEN: usize = 76;

/// Exact encoded token length: `ceil((76 + 16) / 3) * 4 = 124` ASCII bytes (with `=` padding).
pub const HEADER_HOLDER_TOKEN_LEN: usize = 124;

/// Fixed overhead of `PacketArmor`: `Nonce(16) + SIV_Tag(16) + DataLen(2) + PaddingLen(2) = 36`.
pub const PACKET_ARMOR_OVERHEAD: usize = 36;

/// Minimum `handshake_masking_padding_size` when wrapping a 124B `UdpUni` token: `124 + 36 = 160`.
pub const PACKET_ARMOR_MIN_TOKEN_LEN: usize = HEADER_HOLDER_TOKEN_LEN + PACKET_ARMOR_OVERHEAD;

/// Maximum number of packets during which duplicate handshake echoes are filtered (matches `udpunic`/`udpunis`).
pub const UDP_UNI_DUPLICATE_FILTER_PACKETS: usize = 300;

/// Exact Go `proto.HttpHeaderHolder` wire structure (all integers big-endian).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpHeaderHolder {
    pub masker: i64,
    pub conn_id: [u8; 24],
    pub rand: [u8; 24],
    pub time: i64,
    pub flags: i64,
    pub conn_iter: i32,
}

impl HttpHeaderHolder {
    /// Construct a fresh `UdpUni` handshake header for `conn_id` and `conn_iter`.
    pub fn new_now(conn_id: [u8; 24], conn_iter: i32) -> Self {
        let mut rand_bytes = [0u8; 24];
        rand::thread_rng().fill_bytes(&mut rand_bytes);
        let time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs() as i64);
        Self {
            masker: 0,
            conn_id,
            rand: rand_bytes,
            time,
            flags: 0,
            conn_iter,
        }
    }

    pub fn pack(&self) -> [u8; HEADER_HOLDER_PLAIN_LEN] {
        let mut out = [0u8; HEADER_HOLDER_PLAIN_LEN];
        out[0..8].copy_from_slice(&self.masker.to_be_bytes());
        out[8..32].copy_from_slice(&self.conn_id);
        out[32..56].copy_from_slice(&self.rand);
        out[56..64].copy_from_slice(&self.time.to_be_bytes());
        out[64..72].copy_from_slice(&self.flags.to_be_bytes());
        out[72..76].copy_from_slice(&self.conn_iter.to_be_bytes());
        out
    }

    pub fn unpack(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != HEADER_HOLDER_PLAIN_LEN {
            return None;
        }
        let masker = i64::from_be_bytes(bytes[0..8].try_into().ok()?);
        let mut conn_id = [0u8; 24];
        conn_id.copy_from_slice(&bytes[8..32]);
        let mut rand = [0u8; 24];
        rand.copy_from_slice(&bytes[32..56]);
        let time = i64::from_be_bytes(bytes[56..64].try_into().ok()?);
        let flags = i64::from_be_bytes(bytes[64..72].try_into().ok()?);
        let conn_iter = i32::from_be_bytes(bytes[72..76].try_into().ok()?);
        Some(Self {
            masker,
            conn_id,
            rand,
            time,
            flags,
            conn_iter,
        })
    }
}

/// Codec for `UdpUni` 124-byte URL-safe base64 handshake tokens (`headerHolder`).
#[derive(Clone)]
pub struct HeaderHolderCodec {
    siv: AesSivCmac,
}

impl HeaderHolderCodec {
    pub fn new(password: &str) -> Self {
        let mut key = [0u8; 64];
        cshake128_derive(UDP_UNI_SECRET_SALT, password.as_bytes(), &mut key);
        Self {
            siv: AesSivCmac::new_256(&key),
        }
    }

    /// Encrypt and base64-URL-encode (with `=` padding) to a 124-byte ASCII token.
    pub fn seal(&self, holder: &HttpHeaderHolder) -> String {
        let plain = holder.pack();
        let sealed = self.siv.seal(b"", &plain, b"");
        URL_SAFE.encode(sealed)
    }

    /// Decode and decrypt a 124-byte base64-URL token.
    pub fn open(&self, token: &[u8]) -> Option<HttpHeaderHolder> {
        if token.len() != HEADER_HOLDER_TOKEN_LEN {
            return None;
        }
        let raw = URL_SAFE.decode(token).ok()?;
        let plain = self.siv.open(b"", &raw, b"")?;
        HttpHeaderHolder::unpack(&plain)
    }
}

/// Directional `PacketArmor` (`packetarmor.go`) using AES-256-SIV-CMAC with 16B random nonce
/// and exact zero-padded length (`handshake_masking_padding_size`).
#[derive(Clone)]
pub struct PacketArmor {
    tx_siv: AesSivCmac,
    rx_siv: AesSivCmac,
}

impl PacketArmor {
    pub fn new(password: &str, is_client: bool) -> Self {
        let derive = |suffix: u8| {
            let mut input = Vec::with_capacity(password.len() + 1);
            input.extend_from_slice(password.as_bytes());
            input.push(suffix);
            let mut key = [0u8; 64];
            cshake128_derive(UDP_UNI_PACKET_ARMOR_SALT, &input, &mut key);
            AesSivCmac::new_256(&key)
        };
        // Matches Go `packetarmor.go:29-33`:
        // Client TX ("U") -> Server RX ("U"); Server TX ("D") -> Client RX ("D").
        let (tx_suffix, rx_suffix) = if is_client { (b'U', b'D') } else { (b'D', b'U') };
        Self {
            tx_siv: derive(tx_suffix),
            rx_siv: derive(rx_suffix),
        }
    }

    /// Pack `input` into an armored datagram of EXACT length `target_len` bytes.
    pub fn pack(&self, input: &[u8], target_len: usize) -> V2Result<Vec<u8>> {
        let min_len = PACKET_ARMOR_OVERHEAD + input.len();
        if target_len < min_len {
            return Err(V2Error::protocol(format!(
                "VLite PacketArmor target length {target_len} too small (min {min_len})"
            )));
        }
        if input.len() > u16::MAX as usize {
            return Err(V2Error::protocol("VLite PacketArmor payload exceeds u16"));
        }
        let padding_len = target_len - min_len;
        if padding_len > u16::MAX as usize {
            return Err(V2Error::protocol("VLite PacketArmor padding exceeds u16"));
        }

        let mut plain = Vec::with_capacity(4 + input.len() + padding_len);
        plain.extend_from_slice(&(input.len() as u16).to_be_bytes());
        plain.extend_from_slice(input);
        plain.extend_from_slice(&(padding_len as u16).to_be_bytes());
        plain.resize(plain.len() + padding_len, 0u8);

        let mut nonce = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut nonce);

        let sealed = self.tx_siv.seal(&nonce, &plain, b"");
        let mut out = Vec::with_capacity(16 + sealed.len());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&sealed);
        debug_assert_eq!(out.len(), target_len);
        Ok(out)
    }

    /// Unpack an armored datagram received from the peer, returning the inner data bytes.
    pub fn unpack(&self, encrypted_input: &[u8]) -> V2Result<Vec<u8>> {
        if encrypted_input.len() < PACKET_ARMOR_OVERHEAD {
            return Err(V2Error::protocol("VLite PacketArmor datagram too short"));
        }
        let nonce = &encrypted_input[..16];
        let ct = &encrypted_input[16..];
        let plain = self
            .rx_siv
            .open(nonce, ct, b"")
            .ok_or_else(|| V2Error::crypto("VLite PacketArmor SIV authentication failed"))?;

        if plain.len() < 4 {
            return Err(V2Error::protocol("truncated VLite PacketArmor container"));
        }
        let data_len = u16::from_be_bytes([plain[0], plain[1]]) as usize;
        if plain.len() < 2 + data_len + 2 {
            return Err(V2Error::protocol("invalid VLite PacketArmor data length"));
        }
        let data = plain[2..2 + data_len].to_vec();
        let pad_len = u16::from_be_bytes([plain[2 + data_len], plain[3 + data_len]]) as usize;
        if plain.len() < 4 + data_len + pad_len {
            return Err(V2Error::protocol("invalid VLite PacketArmor padding length"));
        }
        Ok(data)
    }
}

/// Dual-pool rotating anti-replay filter matching Go `antiReplayWindow` (120s rotation).
pub struct AntiReplaySet {
    pool_a: HashSet<[u8; 24]>,
    pool_b: HashSet<[u8; 24]>,
    last_swap: Instant,
    swap_flag: bool,
    window: Duration,
}

impl AntiReplaySet {
    pub fn new(window: Duration) -> Self {
        Self {
            pool_a: HashSet::new(),
            pool_b: HashSet::new(),
            last_swap: Instant::now(),
            swap_flag: false,
            window,
        }
    }

    /// Returns `true` if `rand_token` has NOT been seen within the replay window.
    pub fn check_and_insert(&mut self, rand_token: [u8; 24]) -> bool {
        let now = Instant::now();
        if now.saturating_duration_since(self.last_swap) >= self.window {
            if self.swap_flag {
                self.swap_flag = false;
                self.pool_a.clear();
            } else {
                self.swap_flag = true;
                self.pool_b.clear();
            }
            self.last_swap = now;
        }
        // Bound pool sizes against memory exhaustion
        if self.pool_a.len() > 10_000 {
            self.pool_a.clear();
        }
        if self.pool_b.len() > 10_000 {
            self.pool_b.clear();
        }
        let a_new = self.pool_a.insert(rand_token);
        let b_new = self.pool_b.insert(rand_token);
        a_new && b_new
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_holder_matches_go_vlite_golden_token() {
        let codec = HeaderHolderCodec::new("test-password");
        let mut conn_id = [0u8; 24];
        let mut rand_bytes = [0u8; 24];
        for i in 0..24 {
            conn_id[i] = (i + 1) as u8;
            rand_bytes[i] = (i + 101) as u8;
        }
        let hdr = HttpHeaderHolder {
            masker: 0,
            conn_id,
            rand: rand_bytes,
            time: 1_700_000_000,
            flags: 0,
            conn_iter: -1,
        };
        let token = codec.seal(&hdr);
        assert_eq!(token.len(), HEADER_HOLDER_TOKEN_LEN);
        assert_eq!(
            token,
            "EBUrktuGCv9IECTAl7Mk0aAW7wbzpOo_Gns4grLstgky0uOsaQ4vchkjmfSHM4MdqpGuGTPhBg-vTLPWUoFvxffFn1UMAC9POteoViEl_cWjWsu5FSpsslUCRWc="
        );

        let decoded = codec.open(token.as_bytes()).expect("token must decode");
        assert_eq!(decoded, hdr);

        // Wrong password must fail
        let wrong = HeaderHolderCodec::new("other-password");
        assert!(wrong.open(token.as_bytes()).is_none());
    }

    #[test]
    fn packet_armor_unpacks_go_vlite_golden_sample_and_roundtrips() {
        let go_sample_hex = "533722018dd49dd2bebe89d3ad89a7484c0fe09d6da7c47ae714e326782fba66d97d47a589515b74711f138a429f157e6ce445b3eb50a1e87651e9ee3756d8374433968495b950e6fe66580936de688f6a07be78437abe0a3dba64f2c470b7c3d77f67931492f9e895b9a202d4b092e7ab5d018e6b6fde5e6e9bef2bbe86a143f1423978662a182af19627c631c554e2f3a49338cd12e6714e998e78a5d2f7948fdfeed14d887328e695084eab29a66afaad5f38f390f97ba00dd9a021cd5eb41a4cb345bc53279a113949ea7248fd6513e4080a78522daa025d676ce5112f3321b1f47ce7a158f92368d75fcc43abd1c9bcf7a9178ceb433c1ec20b5c157999";
        let go_sample = hex::decode(go_sample_hex).unwrap();
        assert_eq!(go_sample.len(), 256);

        let srv_armor = PacketArmor::new("test-password", false);
        let cli_armor = PacketArmor::new("test-password", true);

        let unpacked = srv_armor.unpack(&go_sample).expect("server must unpack Go client armor");
        assert_eq!(
            std::str::from_utf8(&unpacked).unwrap(),
            "EBUrktuGCv9IECTAl7Mk0aAW7wbzpOo_Gns4grLstgky0uOsaQ4vchkjmfSHM4MdqpGuGTPhBg-vTLPWUoFvxffFn1UMAC9POteoViEl_cWjWsu5FSpsslUCRWc="
        );

        // Client cannot unpack a client-sent ("U") packet using its RX ("D") key!
        assert!(cli_armor.unpack(&go_sample).is_err());

        // Server reply ("D") -> Client RX ("D") roundtrip with exact target length
        let reply = srv_armor.pack(&unpacked, 256).unwrap();
        assert_eq!(reply.len(), 256);
        assert_eq!(cli_armor.unpack(&reply).unwrap(), unpacked);

        // Too-short target length rejected cleanly
        assert!(cli_armor.pack(&unpacked, 159).is_err());
        assert_eq!(cli_armor.pack(&unpacked, 160).unwrap().len(), 160);
    }

    #[test]
    fn anti_replay_rejects_duplicate_and_allows_fresh() {
        let mut arw = AntiReplaySet::new(Duration::from_secs(120));
        let r1 = [1u8; 24];
        let r2 = [2u8; 24];
        assert!(arw.check_and_insert(r1));
        assert!(!arw.check_and_insert(r1));
        assert!(arw.check_and_insert(r2));
    }
}
