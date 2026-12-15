//! AES-SIV-CMAC (RFC 5297) matching Go `github.com/secure-io/siv-go` byte-for-byte.
//!
//! Supports 32-byte (AES-128-SIV) and 64-byte (AES-256-SIV) keys (`K1 = key[..half]` for CMAC,
//! `K2 = key[half..]` for CTR).
//!
//! Includes the exact `siv-go` S2V associated-data quirk (`aes_cmac_generic.go:61-83`):
//! - When `ad.is_empty() && nonce.is_empty()` (as in `headerHolder`), S2V absorbs 0 vectors.
//! - When `ad.is_empty() && !nonce.is_empty()` (as in `PacketArmor`), `siv-go` STILL absorbs
//!   `CMAC(K1, b"")` FIRST (`D = dbl(D) ^ CMAC(K1, b"")`) and THEN `CMAC(K1, nonce)`!

use aes::{Aes128, Aes256};
use cipher::generic_array::GenericArray;
use cipher::{BlockEncrypt, KeyInit};
use subtle::ConstantTimeEq;

#[derive(Clone)]
enum AesBlockCipher {
    Aes128(Aes128),
    Aes256(Aes256),
}

impl AesBlockCipher {
    fn from_slice(key: &[u8]) -> Option<Self> {
        match key.len() {
            16 => Aes128::new_from_slice(key).ok().map(Self::Aes128),
            32 => Aes256::new_from_slice(key).ok().map(Self::Aes256),
            _ => None,
        }
    }

    #[inline]
    fn encrypt_block(&self, block: &mut [u8; 16]) {
        let ga = GenericArray::from_mut_slice(block);
        match self {
            Self::Aes128(c) => c.encrypt_block(ga),
            Self::Aes256(c) => c.encrypt_block(ga),
        }
    }
}

/// GF(2^128) doubling with polynomial `x^128 + x^7 + x^2 + x + 1` (`0x87`), constant-time.
#[inline]
fn dbl(b: &mut [u8; 16]) {
    let mut carry = 0u8;
    for byte in b.iter_mut().rev() {
        let next_carry = *byte >> 7;
        *byte = (*byte << 1) | carry;
        carry = next_carry;
    }
    let mask = 0u8.wrapping_sub(carry);
    b[15] ^= 0x87 & mask;
}

#[inline]
fn xor_in_place(dst: &mut [u8; 16], src: &[u8; 16]) {
    for (d, s) in dst.iter_mut().zip(src.iter()) {
        *d ^= *s;
    }
}

/// Pure-Rust RFC 4493 AES-CMAC (128-bit / 256-bit).
#[derive(Clone)]
struct AesCmac {
    cipher: AesBlockCipher,
    k1: [u8; 16],
    k2: [u8; 16],
}

impl AesCmac {
    fn new(cipher: AesBlockCipher) -> Self {
        let mut l = [0u8; 16];
        cipher.encrypt_block(&mut l);
        let mut k1 = l;
        dbl(&mut k1);
        let mut k2 = k1;
        dbl(&mut k2);
        Self { cipher, k1, k2 }
    }

    /// Compute CMAC over the concatenation of `parts`.
    fn mac_parts(&self, parts: &[&[u8]]) -> [u8; 16] {
        let total_len: usize = parts.iter().map(|p| p.len()).sum();
        let mut state = [0u8; 16];
        let mut buf = [0u8; 16];
        let mut buf_len = 0usize;
        let mut remaining = total_len;

        if total_len == 0 {
            buf[0] = 0x80;
            xor_in_place(&mut buf, &self.k2);
            self.cipher.encrypt_block(&mut buf);
            return buf;
        }

        for &part in parts {
            let mut slice = part;
            while !slice.is_empty() {
                let take = (16 - buf_len).min(slice.len());
                buf[buf_len..buf_len + take].copy_from_slice(&slice[..take]);
                buf_len += take;
                slice = &slice[take..];
                remaining -= take;

                if buf_len == 16 && remaining > 0 {
                    xor_in_place(&mut state, &buf);
                    self.cipher.encrypt_block(&mut state);
                    buf_len = 0;
                }
            }
        }

        if buf_len == 16 {
            xor_in_place(&mut buf, &self.k1);
        } else {
            buf[buf_len] = 0x80;
            for b in &mut buf[buf_len + 1..] {
                *b = 0;
            }
            xor_in_place(&mut buf, &self.k2);
        }
        xor_in_place(&mut state, &buf);
        self.cipher.encrypt_block(&mut state);
        state
    }
}

/// AES-CTR (big-endian 128-bit counter increment, matching Go `crypto/cipher.NewCTR`).
fn aes_ctr_xor(cipher: &AesBlockCipher, iv: [u8; 16], data: &mut [u8]) {
    let mut counter = u128::from_be_bytes(iv);
    let mut offset = 0usize;
    while offset < data.len() {
        let mut keystream = counter.to_be_bytes();
        cipher.encrypt_block(&mut keystream);
        counter = counter.wrapping_add(1);
        let take = (data.len() - offset).min(16);
        for i in 0..take {
            data[offset + i] ^= keystream[i];
        }
        offset += take;
    }
}

/// AES-128-SIV-CMAC (32-byte key) / AES-256-SIV-CMAC (64-byte key) matching `secure-io/siv-go`.
#[derive(Clone)]
pub struct AesSivCmac {
    cmac: AesCmac,
    ctr_cipher: AesBlockCipher,
}

impl AesSivCmac {
    /// Create a new AES-SIV-CMAC instance from a 32-byte (AES-128-SIV) or 64-byte (AES-256-SIV) key.
    pub fn new(key: &[u8]) -> Option<Self> {
        if key.len() != 32 && key.len() != 64 {
            return None;
        }
        let half = key.len() / 2;
        let k1 = AesBlockCipher::from_slice(&key[..half])?;
        let k2 = AesBlockCipher::from_slice(&key[half..])?;
        Some(Self {
            cmac: AesCmac::new(k1),
            ctr_cipher: k2,
        })
    }

    /// Create an AES-256-SIV-CMAC instance from a 64-byte key.
    pub fn new_256(key: &[u8; 64]) -> Self {
        Self::new(key).expect("64-byte AES-256-SIV key is valid")
    }

    /// Exact `siv-go` `s2vGeneric` implementation (`aes_cmac_generic.go:55-102`).
    fn s2v(&self, ad: &[u8], nonce: &[u8], plaintext: &[u8]) -> [u8; 16] {
        let mut d = self.cmac.mac_parts(&[&[0u8; 16]]);

        if !ad.is_empty() || !nonce.is_empty() {
            let t_ad = self.cmac.mac_parts(&[ad]);
            dbl(&mut d);
            xor_in_place(&mut d, &t_ad);

            if !nonce.is_empty() {
                let t_nonce = self.cmac.mac_parts(&[nonce]);
                dbl(&mut d);
                xor_in_place(&mut d, &t_nonce);
            }
        }

        if plaintext.len() >= 16 {
            let split = plaintext.len() - 16;
            let mut last = [0u8; 16];
            last.copy_from_slice(&plaintext[split..]);
            xor_in_place(&mut last, &d);
            self.cmac.mac_parts(&[&plaintext[..split], &last])
        } else {
            let mut padded = [0u8; 16];
            padded[..plaintext.len()].copy_from_slice(plaintext);
            padded[plaintext.len()] = 0x80;
            dbl(&mut d);
            xor_in_place(&mut padded, &d);
            self.cmac.mac_parts(&[&padded])
        }
    }

    #[inline]
    fn iv_from_tag(mut tag: [u8; 16]) -> [u8; 16] {
        tag[8] &= 0x7f;
        tag[12] &= 0x7f;
        tag
    }

    /// Seal `plaintext`, returning `[SIV_Tag: 16B][Ciphertext]`.
    /// `nonce` must be empty or 16 bytes (matching `siv-go`).
    pub fn seal(&self, nonce: &[u8], plaintext: &[u8], ad: &[u8]) -> Vec<u8> {
        debug_assert!(nonce.is_empty() || nonce.len() == 16);
        let tag = self.s2v(ad, nonce, plaintext);
        let mut out = Vec::with_capacity(16 + plaintext.len());
        out.extend_from_slice(&tag);
        out.extend_from_slice(plaintext);
        aes_ctr_xor(&self.ctr_cipher, Self::iv_from_tag(tag), &mut out[16..]);
        out
    }

    /// Open `[SIV_Tag: 16B][Ciphertext]`, returning `Some(plaintext)` iff tag matches.
    pub fn open(&self, nonce: &[u8], ciphertext: &[u8], ad: &[u8]) -> Option<Vec<u8>> {
        if (!nonce.is_empty() && nonce.len() != 16) || ciphertext.len() < 16 {
            return None;
        }
        let mut tag = [0u8; 16];
        tag.copy_from_slice(&ciphertext[..16]);

        let mut plaintext = ciphertext[16..].to_vec();
        aes_ctr_xor(&self.ctr_cipher, Self::iv_from_tag(tag), &mut plaintext);

        let expected = self.s2v(ad, nonce, &plaintext);
        if bool::from(expected.ct_eq(&tag)) {
            Some(plaintext)
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc5297_and_siv_go_vectors() {
        // Vectors directly from `github.com/secure-io/siv-go/vectors_test.go` (includes RFC 5297 A.1/A.2)
        let vectors: &[(&str, &str, &str, &str, &str)] = &[
            // RFC 5297 A.1 (AES-128-SIV, 1 AD, no nonce)
            (
                "fffefdfcfbfaf9f8f7f6f5f4f3f2f1f0f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
                "112233445566778899aabbccddee",
                "101112131415161718191a1b1c1d1e1f2021222324252627",
                "",
                "85632d07c6e8f37f950acd320a2ecc9340c02b9690c4dc04daef7f6afe5c",
            ),
            // AES-256-SIV (64B key, 1 AD, no nonce)
            (
                "fffefdfcfbfaf9f8f7f6f5f4f3f2f1f06f6e6d6c6b6a69686766656463626160f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff000102030405060708090a0b0c0d0e0f",
                "112233445566778899aabbccddee",
                "101112131415161718191a1b1c1d1e1f2021222324252627",
                "",
                "f125274c598065cfc26b0e71575029088b035217e380cac8919ee800c126",
            ),
            // Empty plaintext, empty AD, empty nonce
            (
                "fffefdfcfbfaf9f8f7f6f5f4f3f2f1f0f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
                "",
                "",
                "",
                "f2007a5beb2b8900c588a7adf599f172",
            ),
            // 16B plaintext, empty AD, empty nonce
            (
                "fffefdfcfbfaf9f8f7f6f5f4f3f2f1f0f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
                "00112233445566778899aabbccddeeff",
                "",
                "",
                "f304f912863e303d5b540e5057c7010c942ffaf45b0e5ca5fb9a56a5263bb065",
            ),
            // AD + 16B nonce + 47B plaintext
            (
                "7f7e7d7c7b7a79787776757473727170404142434445464748494a4b4c4d4e4f",
                "7468697320697320736f6d6520706c61696e7465787420746f20656e6372797074207573696e67205349562d414553",
                "00112233445566778899aabbccddeeffdeaddadadeaddadaffeeddccbbaa99887766554433221100",
                "09f911029d74e35bd84156c5635688c0",
                "85825e22e90cf2ddda2c548dc7c1b6310dcdaca0cebf9dc6cb90583f5bf1506e02cd48832b00e4e598b2b22a53e6199d4df0c1666a35a0433b250dc134d776",
            ),
        ];

        for (idx, &(k_hex, pt_hex, ad_hex, n_hex, ct_hex)) in vectors.iter().enumerate() {
            let key = hex::decode(k_hex).unwrap();
            let pt = hex::decode(pt_hex).unwrap();
            let ad = hex::decode(ad_hex).unwrap();
            let nonce = hex::decode(n_hex).unwrap();
            let expected_ct = hex::decode(ct_hex).unwrap();

            let siv = AesSivCmac::new(&key).unwrap();
            let sealed = siv.seal(&nonce, &pt, &ad);
            assert_eq!(sealed, expected_ct, "vector {idx} seal mismatch");

            let opened = siv.open(&nonce, &sealed, &ad).expect("open must succeed");
            assert_eq!(opened, pt, "vector {idx} open mismatch");

            // Tampering any bit must fail authentication
            let mut tampered = sealed.clone();
            tampered[0] ^= 0x01;
            assert!(siv.open(&nonce, &tampered, &ad).is_none());
        }
    }

    #[test]
    fn siv_go_empty_ad_non_empty_nonce_quirk_matches_go_golden() {
        let mut key = [0u8; 64];
        for (i, b) in key.iter_mut().enumerate() {
            *b = i as u8;
        }
        let siv = AesSivCmac::new_256(&key);
        let nonce: [u8; 16] = [
            0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
            0x1e, 0x1f,
        ];
        let pt = b"vlite-siv-quirk-test-payload";

        let ct_with_nonce = siv.seal(&nonce, pt, b"");
        assert_eq!(
            hex::encode(&ct_with_nonce),
            "d881d1b46284d6f0c2b74d61e647f34cafe738db57dee75a1b851c153c46e843bb0b01faaa5af9126f67b988"
        );
        assert_eq!(siv.open(&nonce, &ct_with_nonce, b"").as_deref(), Some(&pt[..]));

        let ct_no_nonce = siv.seal(b"", pt, b"");
        assert_eq!(
            hex::encode(&ct_no_nonce),
            "396e5755b5baf7cb0d7800ef803eb454ecaf2625abc919fd7fd90eedb36fb1ca938fc77ce48a5b32cd77335c"
        );
        assert_eq!(siv.open(b"", &ct_no_nonce, b"").as_deref(), Some(&pt[..]));
    }
}
