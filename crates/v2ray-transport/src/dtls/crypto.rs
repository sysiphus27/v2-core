use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use aes::Aes128;
use aes_gcm::{aead::AeadInPlace, Aes128Gcm, Nonce};
use chacha20poly1305::ChaCha20Poly1305;
use hmac::{Hmac, Mac};
use p256::elliptic_curve::sec1::ToEncodedPoint;
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::sync::Arc;
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use v2ray_proto::v2ray::core::transport::internet::dtls::DtlsCipherSuite;

use super::wire::{DTLS_RECORD_HEADER_LEN, DTLS_VERSION_1_2};

/// IANA / RFC 6347 / `pion/dtls/v3` cipher suite IDs supported by v2ray DTLS PSK.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum CipherSuiteId {
    /// `TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA256` (RFC 5489, default `DtlsCipherSuite(0)`).
    EcdhePskAes128CbcSha256 = 0xC037,
    /// `TLS_PSK_WITH_AES_128_GCM_SHA256` (RFC 5487, `DtlsCipherSuite(1)`).
    PskAes128GcmSha256 = 0x00A8,
    /// `TLS_PSK_WITH_CHACHA20_POLY1305_SHA256` (RFC 7905, `DtlsCipherSuite(2)`).
    PskChaCha20Poly1305Sha256 = 0xCCAB,
}

impl CipherSuiteId {
    pub fn from_proto(raw: i32) -> Self {
        match DtlsCipherSuite::try_from(raw) {
            Ok(DtlsCipherSuite::PskAes128GcmSha256) => Self::PskAes128GcmSha256,
            Ok(DtlsCipherSuite::PskChacha20Poly1305Sha256) => Self::PskChaCha20Poly1305Sha256,
            _ => Self::EcdhePskAes128CbcSha256,
        }
    }

    pub fn from_u16(id: u16) -> Option<Self> {
        match id {
            0xC037 => Some(Self::EcdhePskAes128CbcSha256),
            0x00A8 => Some(Self::PskAes128GcmSha256),
            0xCCAB => Some(Self::PskChaCha20Poly1305Sha256),
            _ => None,
        }
    }

    #[inline]
    pub fn id(self) -> u16 {
        self as u16
    }

    #[inline]
    pub fn is_ecdhe(self) -> bool {
        matches!(self, Self::EcdhePskAes128CbcSha256)
    }

    #[inline]
    pub fn key_material_lens(self) -> (usize, usize, usize) {
        match self {
            // (mac_len, key_len, iv_len)
            Self::EcdhePskAes128CbcSha256 => (32, 16, 16), // 128B total
            Self::PskAes128GcmSha256 => (0, 16, 4),        // 40B total
            Self::PskChaCha20Poly1305Sha256 => (0, 32, 12), // 88B total
        }
    }

    /// Max plaintext bytes per record so the encrypted record fits comfortably within `mtu`.
    pub fn max_plaintext_for_mtu(self, mtu: usize) -> usize {
        let overhead = match self {
            // 13B hdr + 16B IV + 32B MAC + up to 16B pad = 77B
            Self::EcdhePskAes128CbcSha256 => DTLS_RECORD_HEADER_LEN + 16 + 32 + 16,
            // 13B hdr + 8B explicit nonce + 16B tag = 37B
            Self::PskAes128GcmSha256 => DTLS_RECORD_HEADER_LEN + 8 + 16,
            // 13B hdr + 16B tag = 29B
            Self::PskChaCha20Poly1305Sha256 => DTLS_RECORD_HEADER_LEN + 16,
        };
        mtu.saturating_sub(overhead).max(64)
    }
}

/// Supported named elliptic curves for `TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA256`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum NamedCurve {
    X25519 = 0x001D,
    P256 = 0x0017,
    P384 = 0x0018,
}

pub const SUPPORTED_CURVES: [NamedCurve; 3] = [
    NamedCurve::X25519,
    NamedCurve::P256,
    NamedCurve::P384,
];

impl NamedCurve {
    pub fn from_u16(id: u16) -> Option<Self> {
        match id {
            0x001D => Some(Self::X25519),
            0x0017 => Some(Self::P256),
            0x0018 => Some(Self::P384),
            _ => None,
        }
    }

    #[inline]
    pub fn id(self) -> u16 {
        self as u16
    }
}

pub enum EcdheKeypair {
    X25519 {
        secret: x25519_dalek::StaticSecret,
        public: [u8; 32],
    },
    P256 {
        secret: p256::ecdh::EphemeralSecret,
        public: Vec<u8>,
    },
    P384 {
        secret: p384::ecdh::EphemeralSecret,
        public: Vec<u8>,
    },
}

impl EcdheKeypair {
    pub fn generate(curve: NamedCurve) -> Self {
        let mut rng = rand::thread_rng();
        match curve {
            NamedCurve::X25519 => {
                let secret = x25519_dalek::StaticSecret::random_from_rng(&mut rng);
                let public = x25519_dalek::PublicKey::from(&secret).to_bytes();
                Self::X25519 { secret, public }
            }
            NamedCurve::P256 => {
                let secret = p256::ecdh::EphemeralSecret::random(&mut rng);
                let pk = secret.public_key();
                let public = pk.to_encoded_point(false).as_bytes().to_vec();
                Self::P256 { secret, public }
            }
            NamedCurve::P384 => {
                let secret = p384::ecdh::EphemeralSecret::random(&mut rng);
                let pk = secret.public_key();
                let public = pk.to_encoded_point(false).as_bytes().to_vec();
                Self::P384 { secret, public }
            }
        }
    }

    pub fn curve(&self) -> NamedCurve {
        match self {
            Self::X25519 { .. } => NamedCurve::X25519,
            Self::P256 { .. } => NamedCurve::P256,
            Self::P384 { .. } => NamedCurve::P384,
        }
    }

    pub fn public_key_bytes(&self) -> Vec<u8> {
        match self {
            Self::X25519 { public, .. } => public.to_vec(),
            Self::P256 { public, .. } | Self::P384 { public, .. } => public.clone(),
        }
    }

    pub fn diffie_hellman(self, peer_pub: &[u8]) -> Result<Vec<u8>, &'static str> {
        match self {
            Self::X25519 { secret, .. } => {
                let peer_arr: [u8; 32] = peer_pub
                    .try_into()
                    .map_err(|_| "invalid X25519 public key length")?;
                let peer_pk = x25519_dalek::PublicKey::from(peer_arr);
                let shared = secret.diffie_hellman(&peer_pk);
                if !shared.was_contributory() {
                    return Err("non-contributory X25519 shared secret");
                }
                Ok(shared.as_bytes().to_vec())
            }
            Self::P256 { secret, .. } => {
                if peer_pub.len() != 65 || peer_pub[0] != 0x04 {
                    return Err("invalid P-256 uncompressed SEC1 public key");
                }
                let peer_pk = p256::PublicKey::from_sec1_bytes(peer_pub)
                    .map_err(|_| "invalid P-256 public key point")?;
                Ok(secret
                    .diffie_hellman(&peer_pk)
                    .raw_secret_bytes()
                    .as_slice()
                    .to_vec())
            }
            Self::P384 { secret, .. } => {
                if peer_pub.len() != 97 || peer_pub[0] != 0x04 {
                    return Err("invalid P-384 uncompressed SEC1 public key");
                }
                let peer_pk = p384::PublicKey::from_sec1_bytes(peer_pub)
                    .map_err(|_| "invalid P-384 public key point")?;
                Ok(secret
                    .diffie_hellman(&peer_pk)
                    .raw_secret_bytes()
                    .as_slice()
                    .to_vec())
            }
        }
    }
}

/// TLS 1.2 PRF using HMAC-SHA256 (`P_SHA256`, RFC 5246 §5).
pub fn p_sha256(secret: &[u8], label: &[u8], seed: &[u8], out_len: usize) -> Vec<u8> {
    let mut full_seed = Vec::with_capacity(label.len() + seed.len());
    full_seed.extend_from_slice(label);
    full_seed.extend_from_slice(seed);

    let mut out = Vec::with_capacity(out_len + 32);
    let mut a = hmac_sha256(secret, &[&full_seed]);
    while out.len() < out_len {
        let block = hmac_sha256(secret, &[&a, &full_seed]);
        out.extend_from_slice(&block);
        if out.len() < out_len {
            a = hmac_sha256(secret, &[&a]);
        }
    }
    out.truncate(out_len);
    out
}

#[inline]
pub fn hmac_sha256(key: &[u8], chunks: &[&[u8]]) -> [u8; 32] {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC-SHA256 accepts any key");
    for chunk in chunks {
        mac.update(chunk);
    }
    mac.finalize().into_bytes().into()
}

/// RFC 4279 §2 plain PSK PreMasterSecret: `[N: u16 BE][0u8; N][N: u16 BE][psk]`.
pub fn psk_pre_master_secret(psk: &[u8]) -> Vec<u8> {
    let n = psk.len() as u16;
    let mut out = Vec::with_capacity(4 + 2 * psk.len());
    out.extend_from_slice(&n.to_be_bytes());
    out.resize(2 + psk.len(), 0u8);
    out.extend_from_slice(&n.to_be_bytes());
    out.extend_from_slice(psk);
    out
}

/// RFC 5489 §2 ECDHE_PSK PreMasterSecret: `[len(Z): u16 BE][Z][len(psk): u16 BE][psk]`.
pub fn ecdhe_psk_pre_master_secret(z: &[u8], psk: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + z.len() + psk.len());
    out.extend_from_slice(&(z.len() as u16).to_be_bytes());
    out.extend_from_slice(z);
    out.extend_from_slice(&(psk.len() as u16).to_be_bytes());
    out.extend_from_slice(psk);
    out
}

/// RFC 7627 Extended Master Secret: `P_SHA256(PMS, "extended master secret", SHA256(transcript), 48)`.
pub fn derive_extended_master_secret(pms: &[u8], session_hash: &[u8; 32]) -> [u8; 48] {
    let v = p_sha256(pms, b"extended master secret", session_hash, 48);
    v.try_into().expect("48B master secret")
}

/// Legacy RFC 5246 Master Secret: `P_SHA256(PMS, "master secret", client_random || server_random, 48)`.
pub fn derive_legacy_master_secret(
    pms: &[u8],
    client_random: &[u8; 32],
    server_random: &[u8; 32],
) -> [u8; 48] {
    let mut seed = [0u8; 64];
    seed[0..32].copy_from_slice(client_random);
    seed[32..64].copy_from_slice(server_random);
    let v = p_sha256(pms, b"master secret", &seed, 48);
    v.try_into().expect("48B master secret")
}

/// Client `Finished.verify_data` (12 bytes): `P_SHA256(MS, "client finished", SHA256(transcript), 12)`.
pub fn verify_data_client(master_secret: &[u8; 48], transcript: &[u8]) -> [u8; 12] {
    let digest: [u8; 32] = Sha256::digest(transcript).into();
    let v = p_sha256(master_secret, b"client finished", &digest, 12);
    v.try_into().expect("12B verify_data")
}

/// Server `Finished.verify_data` (12 bytes): `P_SHA256(MS, "server finished", SHA256(transcript), 12)`.
pub fn verify_data_server(master_secret: &[u8; 48], transcript: &[u8]) -> [u8; 12] {
    let digest: [u8; 32] = Sha256::digest(transcript).into();
    let v = p_sha256(master_secret, b"server finished", &digest, 12);
    v.try_into().expect("12B verify_data")
}

/// Pure-Rust AES-128-CBC in-place encryption using `aes::Aes128`.
pub fn aes128_cbc_encrypt(key: &[u8; 16], iv: &[u8; 16], data: &mut [u8]) {
    debug_assert_eq!(data.len() % 16, 0);
    let cipher = Aes128::new(key.into());
    let mut prev = *iv;
    for chunk in data.chunks_exact_mut(16) {
        for i in 0..16 {
            chunk[i] ^= prev[i];
        }
        let mut block = aes::Block::clone_from_slice(chunk);
        cipher.encrypt_block(&mut block);
        chunk.copy_from_slice(&block);
        prev.copy_from_slice(chunk);
    }
}

/// Pure-Rust AES-128-CBC in-place decryption using `aes::Aes128`.
pub fn aes128_cbc_decrypt(key: &[u8; 16], iv: &[u8; 16], data: &mut [u8]) {
    debug_assert_eq!(data.len() % 16, 0);
    let cipher = Aes128::new(key.into());
    let mut prev = *iv;
    for chunk in data.chunks_exact_mut(16) {
        let mut saved_ct = [0u8; 16];
        saved_ct.copy_from_slice(chunk);
        let mut block = aes::Block::clone_from_slice(chunk);
        cipher.decrypt_block(&mut block);
        for i in 0..16 {
            chunk[i] = block[i] ^ prev[i];
        }
        prev = saved_ct;
    }
}

/// Constant-time TLS CBC padding inspection (RFC 5246 §6.2.3.2).
/// Returns `(pad_len_including_length_byte, valid_choice)`.
fn examine_cbc_padding(payload: &[u8]) -> (usize, Choice) {
    if payload.is_empty() {
        return (0, Choice::from(0u8));
    }
    let pad_byte = payload[payload.len() - 1];
    let pad_u32 = u32::from(pad_byte);
    let len_u32 = payload.len() as u32;

    // Check pad_u32 <= len_u32 - 1 without branching
    let t_len = (len_u32 - 1).wrapping_sub(pad_u32);
    let mut good = Choice::from((((t_len >> 31) ^ 1) & 1) as u8);

    let to_check = payload.len().min(256);
    for i in 0..to_check {
        let t = pad_u32.wrapping_sub(i as u32);
        let in_pad = Choice::from((((t >> 31) ^ 1) & 1) as u8);
        let b = payload[payload.len() - 1 - i];
        let eq = b.ct_eq(&pad_byte);
        good &= (!in_pad) | eq;
    }

    (usize::from(pad_byte) + 1, good)
}

#[inline]
fn build_aad13(epoch: u16, seq: u64, content_type: u8, plain_len: usize) -> [u8; 13] {
    let epoch_seq64 = (u64::from(epoch) << 48) | (seq & 0x0000_FFFF_FFFF_FFFF);
    let mut aad = [0u8; 13];
    aad[0..8].copy_from_slice(&epoch_seq64.to_be_bytes());
    aad[8] = content_type;
    aad[9..11].copy_from_slice(&DTLS_VERSION_1_2);
    aad[11..13].copy_from_slice(&(plain_len as u16).to_be_bytes());
    aad
}

/// Directional DTLS 1.2 record protection engine for epoch >= 1.
#[derive(Clone)]
pub enum RecordCipher {
    EcdhePskAes128CbcSha256 {
        key: [u8; 16],
        mac_key: [u8; 32],
    },
    PskAes128GcmSha256 {
        aead: Arc<Aes128Gcm>,
        fixed_iv: [u8; 4],
    },
    PskChaCha20Poly1305Sha256 {
        aead: Arc<ChaCha20Poly1305>,
        fixed_iv: [u8; 12],
    },
}

impl RecordCipher {
    /// Derive `(client_write_cipher, server_write_cipher)` via TLS 1.2 key expansion.
    /// Per RFC 5246 §6.3, key expansion seed is **`server_random || client_random`**!
    pub fn derive_pair(
        suite: CipherSuiteId,
        master_secret: &[u8; 48],
        client_random: &[u8; 32],
        server_random: &[u8; 32],
    ) -> (Self, Self) {
        let (mac_len, key_len, iv_len) = suite.key_material_lens();
        let total_len = 2 * mac_len + 2 * key_len + 2 * iv_len;

        let mut seed = [0u8; 64];
        seed[0..32].copy_from_slice(server_random);
        seed[32..64].copy_from_slice(client_random);

        let kb = p_sha256(master_secret, b"key expansion", &seed, total_len);
        let mut off = 0;

        let c_mac = &kb[off..off + mac_len];
        off += mac_len;
        let s_mac = &kb[off..off + mac_len];
        off += mac_len;

        let c_key = &kb[off..off + key_len];
        off += key_len;
        let s_key = &kb[off..off + key_len];
        off += key_len;

        let c_iv = &kb[off..off + iv_len];
        off += iv_len;
        let s_iv = &kb[off..off + iv_len];

        match suite {
            CipherSuiteId::EcdhePskAes128CbcSha256 => (
                Self::EcdhePskAes128CbcSha256 {
                    key: c_key.try_into().expect("16B key"),
                    mac_key: c_mac.try_into().expect("32B mac"),
                },
                Self::EcdhePskAes128CbcSha256 {
                    key: s_key.try_into().expect("16B key"),
                    mac_key: s_mac.try_into().expect("32B mac"),
                },
            ),
            CipherSuiteId::PskAes128GcmSha256 => (
                Self::PskAes128GcmSha256 {
                    aead: Arc::new(Aes128Gcm::new(c_key.into())),
                    fixed_iv: c_iv.try_into().expect("4B iv"),
                },
                Self::PskAes128GcmSha256 {
                    aead: Arc::new(Aes128Gcm::new(s_key.into())),
                    fixed_iv: s_iv.try_into().expect("4B iv"),
                },
            ),
            CipherSuiteId::PskChaCha20Poly1305Sha256 => (
                Self::PskChaCha20Poly1305Sha256 {
                    aead: Arc::new(ChaCha20Poly1305::new(c_key.into())),
                    fixed_iv: c_iv.try_into().expect("12B iv"),
                },
                Self::PskChaCha20Poly1305Sha256 {
                    aead: Arc::new(ChaCha20Poly1305::new(s_key.into())),
                    fixed_iv: s_iv.try_into().expect("12B iv"),
                },
            ),
        }
    }

    /// Encrypt `plain` into a full DTLS 1.2 record (13-byte header + encrypted fragment).
    pub fn seal_record(&self, content_type: u8, epoch: u16, seq: u64, plain: &[u8]) -> Vec<u8> {
        let seq48 = seq & 0x0000_FFFF_FFFF_FFFF;
        let epoch_seq64 = (u64::from(epoch) << 48) | seq48;
        let epoch_seq_bytes = epoch_seq64.to_be_bytes();
        let aad = build_aad13(epoch, seq48, content_type, plain.len());

        let fragment = match self {
            Self::EcdhePskAes128CbcSha256 { key, mac_key } => {
                let mac = hmac_sha256(mac_key, &[&aad, plain]);
                let pad_len = 16 - ((plain.len() + 32) % 16);
                let pad_byte = (pad_len - 1) as u8;
                let mut iv = [0u8; 16];
                rand::thread_rng().fill_bytes(&mut iv);

                let mut frag = Vec::with_capacity(16 + plain.len() + 32 + pad_len);
                frag.extend_from_slice(&iv);
                let body_start = frag.len();
                frag.extend_from_slice(plain);
                frag.extend_from_slice(&mac);
                frag.resize(frag.len() + pad_len, pad_byte);
                aes128_cbc_encrypt(key, &iv, &mut frag[body_start..]);
                frag
            }
            Self::PskAes128GcmSha256 { aead, fixed_iv } => {
                let mut nonce = [0u8; 12];
                nonce[0..4].copy_from_slice(fixed_iv);
                nonce[4..12].copy_from_slice(&epoch_seq_bytes);

                let mut frag = Vec::with_capacity(8 + plain.len() + 16);
                frag.extend_from_slice(&epoch_seq_bytes);
                let ct_start = frag.len();
                frag.extend_from_slice(plain);
                let tag = aead
                    .encrypt_in_place_detached(Nonce::from_slice(&nonce), &aad, &mut frag[ct_start..])
                    .expect("AES-128-GCM seal");
                frag.extend_from_slice(&tag);
                frag
            }
            Self::PskChaCha20Poly1305Sha256 { aead, fixed_iv } => {
                // RFC 7905: NO explicit nonce on wire; XOR implicit IV[4..12] with epoch||seq48.
                let mut nonce = *fixed_iv;
                for i in 0..8 {
                    nonce[4 + i] ^= epoch_seq_bytes[i];
                }

                let mut frag = Vec::with_capacity(plain.len() + 16);
                frag.extend_from_slice(plain);
                let tag = aead
                    .encrypt_in_place_detached(Nonce::from_slice(&nonce), &aad, &mut frag)
                    .expect("ChaCha20-Poly1305 seal");
                frag.extend_from_slice(&tag);
                frag
            }
        };

        let mut out = Vec::with_capacity(DTLS_RECORD_HEADER_LEN + fragment.len());
        out.push(content_type);
        out.extend_from_slice(&DTLS_VERSION_1_2);
        out.extend_from_slice(&epoch.to_be_bytes());
        out.extend_from_slice(&seq48.to_be_bytes()[2..8]);
        out.extend_from_slice(&(fragment.len() as u16).to_be_bytes());
        out.extend_from_slice(&fragment);
        out
    }

    /// Decrypt and authenticate a DTLS 1.2 record fragment (after the 13-byte header).
    /// Returns `Some(plaintext)` iff authentication succeeds.
    pub fn open_fragment(
        &self,
        content_type: u8,
        epoch: u16,
        seq: u64,
        fragment: &[u8],
    ) -> Option<Vec<u8>> {
        let seq48 = seq & 0x0000_FFFF_FFFF_FFFF;
        let epoch_seq64 = (u64::from(epoch) << 48) | seq48;
        let epoch_seq_bytes = epoch_seq64.to_be_bytes();

        match self {
            Self::EcdhePskAes128CbcSha256 { key, mac_key } => {
                // 16B explicit IV + at least 32B HMAC + 1B padding rounded up to 16B = 64B min
                if fragment.len() < 64 || fragment.len() % 16 != 0 {
                    return None;
                }
                let iv: [u8; 16] = fragment[0..16].try_into().ok()?;
                let mut body = fragment[16..].to_vec();
                aes128_cbc_decrypt(key, &iv, &mut body);

                let (raw_pad_len, pad_good) = examine_cbc_padding(&body);
                let max_pad = (body.len() - 32) as u32;
                let t_space = max_pad.wrapping_sub(raw_pad_len as u32);
                let space_good = Choice::from((((t_space >> 31) ^ 1) & 1) as u8);
                let pad_and_space_good = pad_good & space_good;

                let safe_pad_len =
                    u32::conditional_select(&1u32, &(raw_pad_len as u32), pad_and_space_good)
                        as usize;
                let data_end = body.len() - 32 - safe_pad_len;
                let expected_mac = &body[data_end..data_end + 32];

                let aad = build_aad13(epoch, seq48, content_type, data_end);
                let actual_mac = hmac_sha256(mac_key, &[&aad, &body[..data_end]]);
                let mac_good = actual_mac.ct_eq(expected_mac);

                if bool::from(mac_good & pad_and_space_good) {
                    body.truncate(data_end);
                    Some(body)
                } else {
                    None
                }
            }
            Self::PskAes128GcmSha256 { aead, fixed_iv } => {
                if fragment.len() < 8 + 16 {
                    return None;
                }
                let mut nonce = [0u8; 12];
                nonce[0..4].copy_from_slice(fixed_iv);
                nonce[4..12].copy_from_slice(&fragment[0..8]);
                let plain_len = fragment.len() - 8 - 16;
                let aad = build_aad13(epoch, seq48, content_type, plain_len);

                let mut buf = fragment[8..].to_vec();
                aead.decrypt_in_place(Nonce::from_slice(&nonce), &aad, &mut buf)
                    .ok()?;
                Some(buf)
            }
            Self::PskChaCha20Poly1305Sha256 { aead, fixed_iv } => {
                if fragment.len() < 16 {
                    return None;
                }
                let mut nonce = *fixed_iv;
                for i in 0..8 {
                    nonce[4 + i] ^= epoch_seq_bytes[i];
                }
                let plain_len = fragment.len() - 16;
                let aad = build_aad13(epoch, seq48, content_type, plain_len);

                let mut buf = fragment.to_vec();
                aead.decrypt_in_place(Nonce::from_slice(&nonce), &aad, &mut buf)
                    .ok()?;
                Some(buf)
            }
        }
    }
}
