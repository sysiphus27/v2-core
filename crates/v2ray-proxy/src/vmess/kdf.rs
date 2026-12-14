//! VMess AEAD dynamic nested HMAC-SHA256 KDF (`proxy/vmess/aead/kdf.go`),
//! UUID `CmdKey` derivation, ChaCha20 double-MD5 key expansion, and FNV-1a 32-bit checksum.

use hmac::{Hmac, Mac};
use md5::{Digest as Md5Digest, Md5};
use sha2::Sha256;

pub const KDF_SALT_VMESS_AEAD_KDF: &[u8] = b"VMess AEAD KDF";
pub const VMESS_CMD_KEY_MAGIC: &[u8] = b"c48619fe-8f02-49e0-b9e9-edf763e17e21";

/// 1:1 pure-Rust replication of Go `proxy/vmess/aead/kdf.go` arbitrary-depth nested HMAC-SHA256.
///
/// Each path segment `p_i` constructs `HMAC(H_{i-1}, key = p_i)` where `H_{i-1}` itself is the
/// underlying `BlockSize = 64, OutputSize = 32` hash function. Critically, when `p_i.len() > 64`,
/// RFC 2104 key compression invokes the parent nested `H_{i-1}`, NOT bare SHA-256.
pub enum VmessNestedHmac {
    Root(Hmac<Sha256>),
    Layer {
        inner: Box<VmessNestedHmac>,
        outer: Box<VmessNestedHmac>,
    },
}

impl VmessNestedHmac {
    pub fn from_path(path: &[&[u8]]) -> Self {
        let Some((&tag_key, parent_path)) = path.split_last() else {
            return Self::Root(
                Hmac::<Sha256>::new_from_slice(KDF_SALT_VMESS_AEAD_KDF)
                    .expect("HMAC accepts arbitrary key length"),
            );
        };

        let mut key_block = [0u8; 64];
        if tag_key.len() > 64 {
            let mut parent = Self::from_path(parent_path);
            parent.update(tag_key);
            key_block[..32].copy_from_slice(&parent.finalize());
        } else {
            key_block[..tag_key.len()].copy_from_slice(tag_key);
        }

        let ipad = key_block.map(|b| b ^ 0x36);
        let opad = key_block.map(|b| b ^ 0x5c);

        let mut inner = Box::new(Self::from_path(parent_path));
        inner.update(&ipad);
        let mut outer = Box::new(Self::from_path(parent_path));
        outer.update(&opad);

        Self::Layer { inner, outer }
    }

    pub fn update(&mut self, data: &[u8]) {
        match self {
            Self::Root(h) => Mac::update(h, data),
            Self::Layer { inner, .. } => inner.update(data),
        }
    }

    pub fn finalize(self) -> [u8; 32] {
        match self {
            Self::Root(h) => h.finalize().into_bytes().into(),
            Self::Layer { inner, mut outer } => {
                let inner_digest = inner.finalize();
                outer.update(&inner_digest);
                outer.finalize()
            }
        }
    }
}

#[inline]
pub fn vmess_kdf(key: &[u8], path: &[&[u8]]) -> [u8; 32] {
    let mut mac = VmessNestedHmac::from_path(path);
    mac.update(key);
    mac.finalize()
}

#[inline]
pub fn vmess_kdf16(key: &[u8], path: &[&[u8]]) -> [u8; 16] {
    let full = vmess_kdf(key, path);
    let mut out = [0u8; 16];
    out.copy_from_slice(&full[..16]);
    out
}

/// `CmdKey = MD5(UUID_bytes || "c48619fe-8f02-49e0-b9e9-edf763e17e21")` (`common/protocol/id.go:50-57`).
pub fn cmd_key_from_uuid(uuid_bytes: &[u8; 16]) -> [u8; 16] {
    let mut md5 = Md5::new();
    Md5Digest::update(&mut md5, uuid_bytes);
    Md5Digest::update(&mut md5, VMESS_CMD_KEY_MAGIC);
    md5.finalize().into()
}

/// VMess non-standard 16B -> 32B ChaCha20-Poly1305 key expansion (`MD5(key) || MD5(MD5(key))`, `encoding/auth.go:70-77`).
pub fn generate_chacha20_poly1305_key(body_key_16b: &[u8; 16]) -> [u8; 32] {
    let first: [u8; 16] = Md5::digest(body_key_16b).into();
    let second: [u8; 16] = Md5::digest(first).into();
    let mut out = [0u8; 32];
    out[..16].copy_from_slice(&first);
    out[16..].copy_from_slice(&second);
    out
}

/// FNV-1a 32-bit checksum (`encoding/auth.go:15-19`).
#[inline]
pub fn fnv1a_32(data: &[u8]) -> u32 {
    let mut hash: u32 = 0x811c_9dc5;
    for &b in data {
        hash ^= u32::from(b);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}
