//! 100% Pure-Rust `#![forbid(unsafe_code)]` QUIC Cryptography Adapter for `quinn` / `quinn-proto`.
//!
//! Bridges `rustls::quic` + `rustls_rustcrypto` into `quinn_proto::crypto`, providing complete
//! RFC 9001 `TLS_AES_128_GCM_SHA256` and `TLS_CHACHA20_POLY1305_SHA256` packet & header protection
//! without `ring` or `aws-lc-rs`, and working around `rustls-rustcrypto = "0.0.2-alpha"` leaving
//! `Tls13CipherSuite.quic = None` / `todo!()` in its upstream `quic` module.

use bytes::BytesMut;
use quinn_proto::crypto::{
    self as qcrypto, CryptoError, ExportKeyingMaterialError, HeaderKey, HmacKey, KeyPair, Keys,
    PacketKey,
};
use quinn_proto::transport_parameters::TransportParameters;
use quinn_proto::{ConnectError, ConnectionId, Side, TransportError, TransportErrorCode};
use rustls::crypto::cipher::{AeadKey, Iv};
use rustls::pki_types::ServerName;
use rustls::quic::{
    Algorithm as RustlsQuicAlgorithm, ClientConnection as QuicTlsClientConn, Connection as QuicConn,
    HeaderProtectionKey as RustlsHpKey, KeyChange, PacketKey as RustlsPacketKey, Secrets,
    ServerConnection as QuicTlsServerConn, Suite as QuicSuite, Tag as QuicTag, Version as QuicVer,
};
use rustls::{CipherSuite, SupportedCipherSuite, Tls13CipherSuite};
use std::any::Any;
use std::io;
use std::sync::Arc;

// ============================================================================
// 1. Pure-Rust AES-128 Block Cipher & GHASH (`AES-128-GCM` for RFC 9001 Initial/Retry/1-RTT)
// ============================================================================

const SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

const RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

#[derive(Clone)]
struct PureAes128 {
    round_keys: [[u8; 16]; 11],
}

impl PureAes128 {
    fn new(key: &[u8; 16]) -> Self {
        let mut rk = [[0u8; 16]; 11];
        rk[0] = *key;
        for r in 1..=10 {
            let prev = rk[r - 1];
            let t0 = SBOX[prev[13] as usize] ^ RCON[r - 1];
            let t1 = SBOX[prev[14] as usize];
            let t2 = SBOX[prev[15] as usize];
            let t3 = SBOX[prev[12] as usize];

            rk[r][0] = prev[0] ^ t0;
            rk[r][1] = prev[1] ^ t1;
            rk[r][2] = prev[2] ^ t2;
            rk[r][3] = prev[3] ^ t3;
            for c in 1..4 {
                for row in 0..4 {
                    rk[r][c * 4 + row] = prev[c * 4 + row] ^ rk[r][(c - 1) * 4 + row];
                }
            }
        }
        Self { round_keys: rk }
    }

    #[inline]
    fn xtime(x: u8) -> u8 {
        (x << 1) ^ (((x >> 7) & 1).wrapping_mul(0x1b))
    }

    fn encrypt_block(&self, block: &mut [u8; 16]) {
        for i in 0..16 {
            block[i] ^= self.round_keys[0][i];
        }
        for r in 1..=10 {
            let s = *block;
            // SubBytes + ShiftRows combined
            let mut sr = [0u8; 16];
            sr[0] = SBOX[s[0] as usize];
            sr[1] = SBOX[s[5] as usize];
            sr[2] = SBOX[s[10] as usize];
            sr[3] = SBOX[s[15] as usize];

            sr[4] = SBOX[s[4] as usize];
            sr[5] = SBOX[s[9] as usize];
            sr[6] = SBOX[s[14] as usize];
            sr[7] = SBOX[s[3] as usize];

            sr[8] = SBOX[s[8] as usize];
            sr[9] = SBOX[s[13] as usize];
            sr[10] = SBOX[s[2] as usize];
            sr[11] = SBOX[s[7] as usize];

            sr[12] = SBOX[s[12] as usize];
            sr[13] = SBOX[s[1] as usize];
            sr[14] = SBOX[s[6] as usize];
            sr[15] = SBOX[s[11] as usize];

            if r < 10 {
                // MixColumns
                for c in 0..4 {
                    let i = c * 4;
                    let a0 = sr[i];
                    let a1 = sr[i + 1];
                    let a2 = sr[i + 2];
                    let a3 = sr[i + 3];
                    let t = a0 ^ a1 ^ a2 ^ a3;
                    sr[i] = a0 ^ t ^ Self::xtime(a0 ^ a1);
                    sr[i + 1] = a1 ^ t ^ Self::xtime(a1 ^ a2);
                    sr[i + 2] = a2 ^ t ^ Self::xtime(a2 ^ a3);
                    sr[i + 3] = a3 ^ t ^ Self::xtime(a3 ^ a0);
                }
            }
            for i in 0..16 {
                block[i] = sr[i] ^ self.round_keys[r][i];
            }
        }
    }
}

/// Constant-time bitwise GF(2^128) multiplication (`x * h mod (1 + alpha + alpha^2 + alpha^7 + alpha^128)`).
fn ghash_mul(x: u128, h: u128) -> u128 {
    let mut z: u128 = 0;
    let mut v: u128 = h;
    for bit in (0..128).rev() {
        let mask = 0u128.wrapping_sub((x >> bit) & 1);
        z ^= v & mask;
        let lsb = v & 1;
        v = (v >> 1) ^ ((0u128.wrapping_sub(lsb)) & 0xe100_0000_0000_0000_0000_0000_0000_0000u128);
    }
    z
}

#[derive(Clone)]
struct PureAes128Gcm {
    aes: PureAes128,
    h: u128,
}

impl PureAes128Gcm {
    fn new(key: &[u8; 16]) -> Self {
        let aes = PureAes128::new(key);
        let mut h_block = [0u8; 16];
        aes.encrypt_block(&mut h_block);
        Self {
            aes,
            h: u128::from_be_bytes(h_block),
        }
    }

    fn ghash(&self, aad: &[u8], ciphertext: &[u8]) -> [u8; 16] {
        let mut y: u128 = 0;
        for chunk in aad.chunks(16) {
            let mut blk = [0u8; 16];
            blk[..chunk.len()].copy_from_slice(chunk);
            y = ghash_mul(y ^ u128::from_be_bytes(blk), self.h);
        }
        for chunk in ciphertext.chunks(16) {
            let mut blk = [0u8; 16];
            blk[..chunk.len()].copy_from_slice(chunk);
            y = ghash_mul(y ^ u128::from_be_bytes(blk), self.h);
        }
        let mut lengths = [0u8; 16];
        lengths[..8].copy_from_slice(&((aad.len() as u64) * 8).to_be_bytes());
        lengths[8..].copy_from_slice(&((ciphertext.len() as u64) * 8).to_be_bytes());
        y = ghash_mul(y ^ u128::from_be_bytes(lengths), self.h);
        y.to_be_bytes()
    }

    fn apply_ctr(&self, nonce: &[u8; 12], data: &mut [u8]) {
        let mut counter: u32 = 2;
        for chunk in data.chunks_mut(16) {
            let mut ctr_blk = [0u8; 16];
            ctr_blk[..12].copy_from_slice(nonce);
            ctr_blk[12..].copy_from_slice(&counter.to_be_bytes());
            self.aes.encrypt_block(&mut ctr_blk);
            for (b, k) in chunk.iter_mut().zip(ctr_blk.iter()) {
                *b ^= *k;
            }
            counter = counter.wrapping_add(1);
        }
    }

    fn compute_tag(&self, nonce: &[u8; 12], aad: &[u8], ciphertext: &[u8]) -> [u8; 16] {
        let mut j0 = [0u8; 16];
        j0[..12].copy_from_slice(nonce);
        j0[15] = 1;
        self.aes.encrypt_block(&mut j0);
        let mut s = self.ghash(aad, ciphertext);
        for i in 0..16 {
            s[i] ^= j0[i];
        }
        s
    }

    fn seal_in_place(&self, nonce: &[u8; 12], aad: &[u8], plaintext: &mut [u8]) -> [u8; 16] {
        self.apply_ctr(nonce, plaintext);
        self.compute_tag(nonce, aad, plaintext)
    }

    fn open_in_place(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        ciphertext_and_tag: &mut [u8],
    ) -> Result<usize, ()> {
        if ciphertext_and_tag.len() < 16 {
            return Err(());
        }
        let ct_len = ciphertext_and_tag.len() - 16;
        let (ct, received_tag) = ciphertext_and_tag.split_at_mut(ct_len);
        let expected_tag = self.compute_tag(nonce, aad, ct);
        let mut diff = 0u8;
        for i in 0..16 {
            diff |= expected_tag[i] ^ received_tag[i];
        }
        if diff != 0 {
            return Err(());
        }
        self.apply_ctr(nonce, ct);
        Ok(ct_len)
    }
}

// ============================================================================
// 2. Pure-Rust ChaCha20 Block Function (RFC 9001 §5.4.3 Header Protection)
// ============================================================================

#[inline]
fn quarter_round(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(16);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(12);

    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(8);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(7);
}

fn chacha20_hp_mask(key: &[u8; 32], sample: &[u8; 16]) -> [u8; 5] {
    let mut state = [0u32; 16];
    state[0] = 0x6170_7865;
    state[1] = 0x3320_646e;
    state[2] = 0x7962_2d32;
    state[3] = 0x6b20_6574;
    for i in 0..8 {
        let off = i * 4;
        state[4 + i] = u32::from_le_bytes([key[off], key[off + 1], key[off + 2], key[off + 3]]);
    }
    state[12] = u32::from_le_bytes([sample[0], sample[1], sample[2], sample[3]]);
    state[13] = u32::from_le_bytes([sample[4], sample[5], sample[6], sample[7]]);
    state[14] = u32::from_le_bytes([sample[8], sample[9], sample[10], sample[11]]);
    state[15] = u32::from_le_bytes([sample[12], sample[13], sample[14], sample[15]]);

    let initial = state;
    for _ in 0..10 {
        quarter_round(&mut state, 0, 4, 8, 12);
        quarter_round(&mut state, 1, 5, 9, 13);
        quarter_round(&mut state, 2, 6, 10, 14);
        quarter_round(&mut state, 3, 7, 11, 15);

        quarter_round(&mut state, 0, 5, 10, 15);
        quarter_round(&mut state, 1, 6, 11, 12);
        quarter_round(&mut state, 2, 7, 8, 13);
        quarter_round(&mut state, 3, 4, 9, 14);
    }

    let w0 = state[0].wrapping_add(initial[0]).to_le_bytes();
    let w1 = state[1].wrapping_add(initial[1]).to_le_bytes();
    [w0[0], w0[1], w0[2], w0[3], w1[0]]
}

// ============================================================================
// 3. `rustls::quic::Algorithm` Implementations for AES-128-GCM & ChaCha20-Poly1305
// ============================================================================

fn apply_hp_mask(mask: &[u8; 5], first: &mut u8, pn: &mut [u8], is_decrypt: bool) {
    let first_mask = if (*first & 0x80) != 0 {
        mask[0] & 0x0f
    } else {
        mask[0] & 0x1f
    };
    if is_decrypt {
        *first ^= first_mask;
        let pn_len = ((*first & 0x03) + 1) as usize;
        for (b, &m) in pn.iter_mut().take(pn_len).zip(&mask[1..]) {
            *b ^= m;
        }
    } else {
        let pn_len = ((*first & 0x03) + 1) as usize;
        *first ^= first_mask;
        for (b, &m) in pn.iter_mut().take(pn_len).zip(&mask[1..]) {
            *b ^= m;
        }
    }
}

struct Aes128HpKey(PureAes128);

impl RustlsHpKey for Aes128HpKey {
    fn encrypt_in_place(
        &self,
        sample: &[u8],
        first: &mut u8,
        packet_number: &mut [u8],
    ) -> Result<(), rustls::Error> {
        let mut blk: [u8; 16] = sample
            .get(..16)
            .and_then(|s| s.try_into().ok())
            .ok_or(rustls::Error::General("short QUIC HP sample".into()))?;
        self.0.encrypt_block(&mut blk);
        let mask = [blk[0], blk[1], blk[2], blk[3], blk[4]];
        apply_hp_mask(&mask, first, packet_number, false);
        Ok(())
    }

    fn decrypt_in_place(
        &self,
        sample: &[u8],
        first: &mut u8,
        packet_number: &mut [u8],
    ) -> Result<(), rustls::Error> {
        let mut blk: [u8; 16] = sample
            .get(..16)
            .and_then(|s| s.try_into().ok())
            .ok_or(rustls::Error::General("short QUIC HP sample".into()))?;
        self.0.encrypt_block(&mut blk);
        let mask = [blk[0], blk[1], blk[2], blk[3], blk[4]];
        apply_hp_mask(&mask, first, packet_number, true);
        Ok(())
    }

    fn sample_len(&self) -> usize {
        16
    }
}

struct Aes128GcmPacketKey {
    gcm: PureAes128Gcm,
    iv: Iv,
}

impl RustlsPacketKey for Aes128GcmPacketKey {
    fn encrypt_in_place(
        &self,
        packet_number: u64,
        aad: &[u8],
        payload: &mut [u8],
    ) -> Result<QuicTag, rustls::Error> {
        let nonce = rustls::crypto::cipher::Nonce::new(&self.iv, packet_number).0;
        let tag = self.gcm.seal_in_place(&nonce, aad, payload);
        Ok(QuicTag::from(tag.as_slice()))
    }

    fn decrypt_in_place<'a>(
        &self,
        packet_number: u64,
        aad: &[u8],
        payload: &'a mut [u8],
    ) -> Result<&'a [u8], rustls::Error> {
        let nonce = rustls::crypto::cipher::Nonce::new(&self.iv, packet_number).0;
        let plain_len = self
            .gcm
            .open_in_place(&nonce, aad, payload)
            .map_err(|_| rustls::Error::DecryptError)?;
        Ok(&payload[..plain_len])
    }

    fn tag_len(&self) -> usize {
        16
    }

    fn confidentiality_limit(&self) -> u64 {
        1 << 23
    }

    fn integrity_limit(&self) -> u64 {
        1 << 52
    }
}

struct Aes128QuicAlg;

impl RustlsQuicAlgorithm for Aes128QuicAlg {
    fn packet_key(&self, key: AeadKey, iv: Iv) -> Box<dyn RustlsPacketKey> {
        let mut k = [0u8; 16];
        k.copy_from_slice(&key.as_ref()[..16]);
        Box::new(Aes128GcmPacketKey {
            gcm: PureAes128Gcm::new(&k),
            iv,
        })
    }

    fn header_protection_key(&self, key: AeadKey) -> Box<dyn RustlsHpKey> {
        let mut k = [0u8; 16];
        k.copy_from_slice(&key.as_ref()[..16]);
        Box::new(Aes128HpKey(PureAes128::new(&k)))
    }

    fn aead_key_len(&self) -> usize {
        16
    }
}

struct ChaCha20HpKey([u8; 32]);

impl RustlsHpKey for ChaCha20HpKey {
    fn encrypt_in_place(
        &self,
        sample: &[u8],
        first: &mut u8,
        packet_number: &mut [u8],
    ) -> Result<(), rustls::Error> {
        let samp: &[u8; 16] = sample
            .get(..16)
            .and_then(|s| s.try_into().ok())
            .ok_or(rustls::Error::General("short ChaCha20 HP sample".into()))?;
        let mask = chacha20_hp_mask(&self.0, samp);
        apply_hp_mask(&mask, first, packet_number, false);
        Ok(())
    }

    fn decrypt_in_place(
        &self,
        sample: &[u8],
        first: &mut u8,
        packet_number: &mut [u8],
    ) -> Result<(), rustls::Error> {
        let samp: &[u8; 16] = sample
            .get(..16)
            .and_then(|s| s.try_into().ok())
            .ok_or(rustls::Error::General("short ChaCha20 HP sample".into()))?;
        let mask = chacha20_hp_mask(&self.0, samp);
        apply_hp_mask(&mask, first, packet_number, true);
        Ok(())
    }

    fn sample_len(&self) -> usize {
        16
    }
}

struct ChaCha20QuicAlg;

impl RustlsQuicAlgorithm for ChaCha20QuicAlg {
    fn packet_key(&self, key: AeadKey, iv: Iv) -> Box<dyn RustlsPacketKey> {
        let SupportedCipherSuite::Tls13(base) = rustls_rustcrypto::TLS13_CHACHA20_POLY1305_SHA256
        else {
            unreachable!()
        };
        Box::new(rustls_rustcrypto::quic::PacketKey::new(base, key, iv))
    }

    fn header_protection_key(&self, key: AeadKey) -> Box<dyn RustlsHpKey> {
        let mut k = [0u8; 32];
        k.copy_from_slice(&key.as_ref()[..32]);
        Box::new(ChaCha20HpKey(k))
    }

    fn aead_key_len(&self) -> usize {
        32
    }
}

const fn tls13_with_quic(
    sc: SupportedCipherSuite,
    quic_alg: &'static dyn RustlsQuicAlgorithm,
) -> Tls13CipherSuite {
    let s = match sc {
        SupportedCipherSuite::Tls13(s) => s,
        SupportedCipherSuite::Tls12(_) => panic!("expected TLS 1.3 cipher suite"),
    };
    Tls13CipherSuite {
        common: rustls::crypto::CipherSuiteCommon {
            suite: s.common.suite,
            hash_provider: s.common.hash_provider,
            confidentiality_limit: s.common.confidentiality_limit,
        },
        hkdf_provider: s.hkdf_provider,
        aead_alg: s.aead_alg,
        quic: Some(quic_alg),
    }
}

static QUIC_AES_128_GCM_SUITE: Tls13CipherSuite =
    tls13_with_quic(rustls_rustcrypto::TLS13_AES_128_GCM_SHA256, &Aes128QuicAlg);

static QUIC_CHACHA20_SUITE: Tls13CipherSuite = tls13_with_quic(
    rustls_rustcrypto::TLS13_CHACHA20_POLY1305_SHA256,
    &ChaCha20QuicAlg,
);

/// Build a `rustls::crypto::CryptoProvider` backed by `rustls-rustcrypto` WITH QUIC cipher suites enabled!
pub fn pure_rust_quic_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    let mut base = rustls_rustcrypto::provider();
    base.cipher_suites = vec![
        SupportedCipherSuite::Tls13(&QUIC_AES_128_GCM_SUITE),
        SupportedCipherSuite::Tls13(&QUIC_CHACHA20_SUITE),
    ];
    Arc::new(base)
}

fn initial_quic_suite() -> QuicSuite {
    QUIC_AES_128_GCM_SUITE
        .quic_suite()
        .expect("QUIC_AES_128_GCM_SUITE has quic != None")
}

// ============================================================================
// 4. Pure-Rust `HmacKey` & `HandshakeTokenKey` (using `rustls_rustcrypto` SHA-256)
// ============================================================================

pub struct PureHmacSha256Key([u8; 64]);

impl PureHmacSha256Key {
    pub fn new(raw_key: &[u8]) -> Self {
        let sha256 = QUIC_AES_128_GCM_SUITE.common.hash_provider;
        let mut key_block = [0u8; 64];
        if raw_key.len() > 64 {
            let digest = sha256.hash(raw_key);
            key_block[..32].copy_from_slice(digest.as_ref());
        } else {
            key_block[..raw_key.len()].copy_from_slice(raw_key);
        }
        Self(key_block)
    }

    fn compute(&self, data: &[u8]) -> [u8; 32] {
        let sha256 = QUIC_AES_128_GCM_SUITE.common.hash_provider;
        let mut ipad = [0x36u8; 64];
        let mut opad = [0x5cu8; 64];
        for i in 0..64 {
            ipad[i] ^= self.0[i];
            opad[i] ^= self.0[i];
        }
        let mut inner_ctx = sha256.start();
        inner_ctx.update(&ipad);
        inner_ctx.update(data);
        let inner_hash = inner_ctx.finish();

        let mut outer_ctx = sha256.start();
        outer_ctx.update(&opad);
        outer_ctx.update(inner_hash.as_ref());
        let outer_hash = outer_ctx.finish();

        let mut out = [0u8; 32];
        out.copy_from_slice(outer_hash.as_ref());
        out
    }
}

impl HmacKey for PureHmacSha256Key {
    fn sign(&self, data: &[u8], signature_out: &mut [u8]) {
        let mac = self.compute(data);
        let n = signature_out.len().min(32);
        signature_out[..n].copy_from_slice(&mac[..n]);
    }

    fn signature_len(&self) -> usize {
        32
    }

    fn verify(&self, data: &[u8], signature: &[u8]) -> Result<(), CryptoError> {
        if signature.len() != 32 {
            return Err(CryptoError);
        }
        let expected = self.compute(data);
        let mut diff = 0u8;
        for i in 0..32 {
            diff |= expected[i] ^ signature[i];
        }
        if diff == 0 {
            Ok(())
        } else {
            Err(CryptoError)
        }
    }
}

pub struct PureTokenKey([u8; 32]);

impl PureTokenKey {
    pub fn new(seed: [u8; 32]) -> Self {
        Self(seed)
    }
}

struct PureTokenAead(PureAes128Gcm);

impl qcrypto::AeadKey for PureTokenAead {
    fn seal(&self, data: &mut Vec<u8>, additional_data: &[u8]) -> Result<(), CryptoError> {
        let nonce = [0u8; 12];
        let tag = self.0.seal_in_place(&nonce, additional_data, data);
        data.extend_from_slice(&tag);
        Ok(())
    }

    fn open<'a>(
        &self,
        data: &'a mut [u8],
        additional_data: &[u8],
    ) -> Result<&'a mut [u8], CryptoError> {
        let nonce = [0u8; 12];
        let plain_len = self
            .0
            .open_in_place(&nonce, additional_data, data)
            .map_err(|_| CryptoError)?;
        Ok(&mut data[..plain_len])
    }
}

impl qcrypto::HandshakeTokenKey for PureTokenKey {
    fn aead_from_hkdf(&self, random_bytes: &[u8]) -> Box<dyn qcrypto::AeadKey> {
        let mac = PureHmacSha256Key::new(&self.0).compute(random_bytes);
        let mut k = [0u8; 16];
        k.copy_from_slice(&mac[..16]);
        Box::new(PureTokenAead(PureAes128Gcm::new(&k)))
    }
}

// ============================================================================
// 5. `quinn_proto::crypto` Session / ClientConfig / ServerConfig Wrappers
// ============================================================================

struct WrappedHpKey(Box<dyn RustlsHpKey>);

impl HeaderKey for WrappedHpKey {
    fn decrypt(&self, pn_offset: usize, packet: &mut [u8]) {
        let (header, sample) = packet.split_at_mut(pn_offset + 4);
        let (first, rest) = header.split_at_mut(1);
        let pn_end = (pn_offset + 3).min(rest.len());
        let _ = self.0.decrypt_in_place(
            &sample[..self.0.sample_len()],
            &mut first[0],
            &mut rest[pn_offset - 1..pn_end],
        );
    }

    fn encrypt(&self, pn_offset: usize, packet: &mut [u8]) {
        let (header, sample) = packet.split_at_mut(pn_offset + 4);
        let (first, rest) = header.split_at_mut(1);
        let pn_end = (pn_offset + 3).min(rest.len());
        let _ = self.0.encrypt_in_place(
            &sample[..self.0.sample_len()],
            &mut first[0],
            &mut rest[pn_offset - 1..pn_end],
        );
    }

    fn sample_size(&self) -> usize {
        self.0.sample_len()
    }
}

struct WrappedPacketKey(Box<dyn RustlsPacketKey>);

impl PacketKey for WrappedPacketKey {
    fn encrypt(&self, packet: u64, buf: &mut [u8], header_len: usize) {
        let (header, payload_and_tag) = buf.split_at_mut(header_len);
        let tag_len = self.0.tag_len();
        let plain_len = payload_and_tag.len() - tag_len;
        let (payload, tag_out) = payload_and_tag.split_at_mut(plain_len);
        let tag = self
            .0
            .encrypt_in_place(packet, header, payload)
            .expect("QUIC packet encryption");
        tag_out.copy_from_slice(tag.as_ref());
    }

    fn decrypt(
        &self,
        packet: u64,
        header: &[u8],
        payload: &mut BytesMut,
    ) -> Result<(), CryptoError> {
        let plain_len = self
            .0
            .decrypt_in_place(packet, header, payload.as_mut())
            .map_err(|_| CryptoError)?
            .len();
        payload.truncate(plain_len);
        Ok(())
    }

    fn tag_len(&self) -> usize {
        self.0.tag_len()
    }

    fn confidentiality_limit(&self) -> u64 {
        self.0.confidentiality_limit()
    }

    fn integrity_limit(&self) -> u64 {
        self.0.integrity_limit()
    }
}

fn convert_keys(keys: rustls::quic::Keys) -> Keys {
    Keys {
        header: KeyPair {
            local: Box::new(WrappedHpKey(keys.local.header)),
            remote: Box::new(WrappedHpKey(keys.remote.header)),
        },
        packet: KeyPair {
            local: Box::new(WrappedPacketKey(keys.local.packet)),
            remote: Box::new(WrappedPacketKey(keys.remote.packet)),
        },
    }
}

fn map_version(version: u32) -> Result<QuicVer, qcrypto::UnsupportedVersion> {
    match version {
        0x0000_0001 => Ok(QuicVer::V1),
        0xff00_001d..=0xff00_0020 => Ok(QuicVer::V1Draft),
        _ => Err(qcrypto::UnsupportedVersion),
    }
}

const RETRY_KEY_V1: [u8; 16] = [
    0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a, 0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8, 0x4e,
];
const RETRY_NONCE_V1: [u8; 12] = [
    0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb,
];

pub struct PureHandshakeData {
    pub protocol: Option<Vec<u8>>,
    pub server_name: Option<String>,
}

struct PureQuicTlsSession {
    version: QuicVer,
    got_handshake_data: bool,
    next_secrets: Option<Secrets>,
    inner: QuicConn,
    suite: QuicSuite,
}

impl PureQuicTlsSession {
    fn side(&self) -> Side {
        match self.inner {
            QuicConn::Client(_) => Side::Client,
            QuicConn::Server(_) => Side::Server,
        }
    }
}

impl qcrypto::Session for PureQuicTlsSession {
    fn initial_keys(&self, dst_cid: &ConnectionId, side: Side) -> Keys {
        let rside = match side {
            Side::Client => rustls::Side::Client,
            Side::Server => rustls::Side::Server,
        };
        convert_keys(self.suite.keys(dst_cid, rside, self.version))
    }

    fn handshake_data(&self) -> Option<Box<dyn Any>> {
        if !self.got_handshake_data {
            return None;
        }
        Some(Box::new(PureHandshakeData {
            protocol: self.inner.alpn_protocol().map(|p| p.to_vec()),
            server_name: match &self.inner {
                QuicConn::Client(_) => None,
                QuicConn::Server(s) => s.server_name().map(str::to_owned),
            },
        }))
    }

    fn peer_identity(&self) -> Option<Box<dyn Any>> {
        self.inner.peer_certificates().map(|certs| -> Box<dyn Any> {
            let owned: Vec<rustls::pki_types::CertificateDer<'static>> =
                certs.iter().map(|c| c.clone().into_owned()).collect();
            Box::new(owned)
        })
    }

    fn early_crypto(&self) -> Option<(Box<dyn HeaderKey>, Box<dyn PacketKey>)> {
        let k = self.inner.zero_rtt_keys()?;
        Some((
            Box::new(WrappedHpKey(k.header)),
            Box::new(WrappedPacketKey(k.packet)),
        ))
    }

    fn early_data_accepted(&self) -> Option<bool> {
        match &self.inner {
            QuicConn::Client(c) => Some(c.is_early_data_accepted()),
            QuicConn::Server(_) => None,
        }
    }

    fn is_handshaking(&self) -> bool {
        self.inner.is_handshaking()
    }

    #[allow(deprecated)]
    fn read_handshake(&mut self, buf: &[u8]) -> Result<bool, TransportError> {
        self.inner.read_hs(buf).map_err(|e| {
            if let Some(alert) = self.inner.alert() {
                TransportError {
                    code: TransportErrorCode::crypto(alert.into()),
                    frame: None,
                    reason: e.to_string(),
                }
            } else {
                TransportError {
                    code: TransportErrorCode::PROTOCOL_VIOLATION,
                    frame: None,
                    reason: format!("TLS error: {e}"),
                }
            }
        })?;

        if !self.got_handshake_data {
            let have_sni = match &self.inner {
                QuicConn::Client(_) => false,
                QuicConn::Server(s) => s.server_name().is_some(),
            };
            if self.inner.alpn_protocol().is_some() || have_sni || !self.is_handshaking() {
                self.got_handshake_data = true;
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn transport_parameters(&self) -> Result<Option<TransportParameters>, TransportError> {
        match self.inner.quic_transport_parameters() {
            None => Ok(None),
            Some(raw) => TransportParameters::read(self.side(), &mut io::Cursor::new(raw))
                .map(Some)
                .map_err(Into::into),
        }
    }

    fn write_handshake(&mut self, buf: &mut Vec<u8>) -> Option<Keys> {
        let keys = match self.inner.write_hs(buf)? {
            KeyChange::Handshake { keys } => keys,
            KeyChange::OneRtt { keys, next } => {
                self.next_secrets = Some(next);
                keys
            }
        };
        Some(convert_keys(keys))
    }

    fn next_1rtt_keys(&mut self) -> Option<KeyPair<Box<dyn PacketKey>>> {
        let secrets = self.next_secrets.as_mut()?;
        let next = secrets.next_packet_keys();
        Some(KeyPair {
            local: Box::new(WrappedPacketKey(next.local)),
            remote: Box::new(WrappedPacketKey(next.remote)),
        })
    }

    fn is_valid_retry(&self, orig_dst_cid: &ConnectionId, header: &[u8], payload: &[u8]) -> bool {
        let Some(tag_offset) = payload.len().checked_sub(16) else {
            return false;
        };
        let mut aad = Vec::with_capacity(1 + orig_dst_cid.len() + header.len() + tag_offset);
        aad.push(orig_dst_cid.len() as u8);
        aad.extend_from_slice(orig_dst_cid);
        aad.extend_from_slice(header);
        aad.extend_from_slice(&payload[..tag_offset]);

        let expected = PureAes128Gcm::new(&RETRY_KEY_V1).compute_tag(&RETRY_NONCE_V1, &aad, &[]);
        expected == payload[tag_offset..]
    }

    fn export_keying_material(
        &self,
        output: &mut [u8],
        label: &[u8],
        context: &[u8],
    ) -> Result<(), ExportKeyingMaterialError> {
        self.inner
            .export_keying_material(output, label, Some(context))
            .map(|_| ())
            .map_err(|_| ExportKeyingMaterialError)
    }
}

pub struct PureRustQuicClientConfig {
    tls: Arc<rustls::ClientConfig>,
}

impl PureRustQuicClientConfig {
    pub fn new(tls: Arc<rustls::ClientConfig>) -> Self {
        let _ = CipherSuite::TLS13_AES_128_GCM_SHA256;
        Self { tls }
    }
}

impl qcrypto::ClientConfig for PureRustQuicClientConfig {
    fn start_session(
        self: Arc<Self>,
        version: u32,
        server_name: &str,
        params: &TransportParameters,
    ) -> Result<Box<dyn qcrypto::Session>, ConnectError> {
        let ver = map_version(version)?;
        let sni = ServerName::try_from(server_name)
            .map_err(|_| ConnectError::InvalidServerName(server_name.to_owned()))?
            .to_owned();
        let mut tp_bytes = Vec::with_capacity(128);
        params.write(&mut tp_bytes);

        let conn = QuicTlsClientConn::new(Arc::clone(&self.tls), ver, sni, tp_bytes)
            .map_err(|_| ConnectError::EndpointStopping)?;

        Ok(Box::new(PureQuicTlsSession {
            version: ver,
            got_handshake_data: false,
            next_secrets: None,
            inner: QuicConn::Client(conn),
            suite: initial_quic_suite(),
        }))
    }
}

pub struct PureRustQuicServerConfig {
    tls: Arc<rustls::ServerConfig>,
}

impl PureRustQuicServerConfig {
    pub fn new(tls: Arc<rustls::ServerConfig>) -> Self {
        Self { tls }
    }
}

impl qcrypto::ServerConfig for PureRustQuicServerConfig {
    fn initial_keys(
        &self,
        version: u32,
        dst_cid: &ConnectionId,
    ) -> Result<Keys, qcrypto::UnsupportedVersion> {
        let ver = map_version(version)?;
        Ok(convert_keys(initial_quic_suite().keys(
            dst_cid,
            rustls::Side::Server,
            ver,
        )))
    }

    fn retry_tag(&self, _version: u32, orig_dst_cid: &ConnectionId, packet: &[u8]) -> [u8; 16] {
        let mut aad = Vec::with_capacity(1 + orig_dst_cid.len() + packet.len());
        aad.push(orig_dst_cid.len() as u8);
        aad.extend_from_slice(orig_dst_cid);
        aad.extend_from_slice(packet);
        PureAes128Gcm::new(&RETRY_KEY_V1).compute_tag(&RETRY_NONCE_V1, &aad, &[])
    }

    fn start_session(
        self: Arc<Self>,
        version: u32,
        params: &TransportParameters,
    ) -> Box<dyn qcrypto::Session> {
        let ver = map_version(version).expect("validated in initial_keys");
        let mut tp_bytes = Vec::with_capacity(128);
        params.write(&mut tp_bytes);
        let conn =
            QuicTlsServerConn::new(Arc::clone(&self.tls), ver, tp_bytes).expect("QUIC server session");
        Box::new(PureQuicTlsSession {
            version: ver,
            got_handshake_data: false,
            next_secrets: None,
            inner: QuicConn::Server(conn),
            suite: initial_quic_suite(),
        })
    }
}
