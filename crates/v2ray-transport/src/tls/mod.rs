use aes::cipher::{BlockEncrypt, KeyInit as _};
use aes::{Aes128, Aes256};
use aes_gcm::{AeadInPlace, Aes128Gcm, Aes256Gcm};
use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine as _;
use chacha20poly1305::ChaCha20Poly1305;
use dashmap::DashMap;
use der::asn1::Ia5String;
use der::{Decode, Encode};
use p256::ecdsa::{DerSignature, SigningKey as P256SigningKey};
use p256::pkcs8::{DecodePrivateKey, EncodePrivateKey};
use prost_types::Any;
use rand::RngCore;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::crypto::cipher::{AeadKey as RustlsAeadKey, Iv as RustlsIv};
use rustls::crypto::{
    verify_tls12_signature, verify_tls13_signature, CryptoProvider, WebPkiSupportedAlgorithms,
};
use rustls::server::{ClientHello, ResolvesServerCert, WebPkiClientVerifier};
use rustls::sign::CertifiedKey;
use rustls::{
    CipherSuite, ClientConfig, DigitallySignedStruct, Error as RustlsError, RootCertStore,
    ServerConfig, SignatureScheme, SupportedCipherSuite, SupportedProtocolVersion,
    Tls13CipherSuite,
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use sha2::{Digest, Sha256};
use spki::SubjectPublicKeyInfoOwned;
use std::collections::HashMap;
use std::io::BufReader;
use std::net::IpAddr;
use std::str::FromStr;
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use subtle::ConstantTimeEq;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use v2ray_common::{ConnectionMeta, V2Error, V2Result};
use v2ray_core::{BoxedTransportStream, InstanceHandle, SecurityEngine, TransportEnv};
use v2ray_proto::unpack_any;
use v2ray_proto::v2ray::core::transport::internet::tls::{
    certificate::Usage as CertUsage, config::TlsVersion, Config as TlsConfig,
};
use x509_cert::builder::{Builder as _, CertificateBuilder, Profile};
use x509_cert::ext::pkix::{name::GeneralName, SubjectAltName};
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::time::Validity;
use x509_cert::Certificate as X509Certificate;

// ============================================================================
// 1. Pure-Rust `rustls-rustcrypto` Provider + Pure-Rust RFC 9001 QUIC Algorithms
// ============================================================================

struct QuicAes128GcmAlg;
struct QuicAes256GcmAlg;
struct QuicChaCha20Poly1305Alg;

static QUIC_AES_128_GCM_ALG: QuicAes128GcmAlg = QuicAes128GcmAlg;
static QUIC_AES_256_GCM_ALG: QuicAes256GcmAlg = QuicAes256GcmAlg;
static QUIC_CHACHA20_ALG: QuicChaCha20Poly1305Alg = QuicChaCha20Poly1305Alg;

#[inline]
fn make_quic_nonce(iv: &[u8; 12], packet_number: u64) -> [u8; 12] {
    let mut nonce = *iv;
    let pn_be = packet_number.to_be_bytes();
    for i in 0..8 {
        nonce[4 + i] ^= pn_be[i];
    }
    nonce
}

#[inline]
fn apply_hp_mask_encrypt(
    mask: &[u8; 5],
    first: &mut u8,
    packet_number: &mut [u8],
) -> Result<(), RustlsError> {
    if packet_number.is_empty() || packet_number.len() > 4 {
        return Err(RustlsError::General("invalid QUIC packet_number slice".into()));
    }
    let pn_len = ((*first & 0x03) as usize) + 1;
    if (*first & 0x80) != 0 {
        *first ^= mask[0] & 0x0f;
    } else {
        *first ^= mask[0] & 0x1f;
    }
    let end = pn_len.min(packet_number.len());
    for (b, m) in packet_number[..end].iter_mut().zip(&mask[1..]) {
        *b ^= *m;
    }
    Ok(())
}

#[inline]
fn apply_hp_mask_decrypt(
    mask: &[u8; 5],
    first: &mut u8,
    packet_number: &mut [u8],
) -> Result<(), RustlsError> {
    if packet_number.is_empty() || packet_number.len() > 4 {
        return Err(RustlsError::General("invalid QUIC packet_number slice".into()));
    }
    if (*first & 0x80) != 0 {
        *first ^= mask[0] & 0x0f;
    } else {
        *first ^= mask[0] & 0x1f;
    }
    let pn_len = ((*first & 0x03) as usize) + 1;
    let end = pn_len.min(packet_number.len());
    for (b, m) in packet_number[..end].iter_mut().zip(&mask[1..]) {
        *b ^= *m;
    }
    Ok(())
}

struct PureAes128PacketKey {
    aead: Aes128Gcm,
    iv: [u8; 12],
}

impl rustls::quic::PacketKey for PureAes128PacketKey {
    fn encrypt_in_place(
        &self,
        packet_number: u64,
        header: &[u8],
        payload: &mut [u8],
    ) -> Result<rustls::quic::Tag, RustlsError> {
        let nonce = make_quic_nonce(&self.iv, packet_number);
        let tag = self
            .aead
            .encrypt_in_place_detached((&nonce).into(), header, payload)
            .map_err(|_| RustlsError::EncryptError)?;
        Ok(rustls::quic::Tag::from(tag.as_slice()))
    }

    fn decrypt_in_place<'a>(
        &self,
        packet_number: u64,
        header: &[u8],
        payload: &'a mut [u8],
    ) -> Result<&'a [u8], RustlsError> {
        if payload.len() < 16 {
            return Err(RustlsError::DecryptError);
        }
        let nonce = make_quic_nonce(&self.iv, packet_number);
        let ct_len = payload.len() - 16;
        let (ct, tag) = payload.split_at_mut(ct_len);
        self.aead
            .decrypt_in_place_detached((&nonce).into(), header, ct, (&*tag).into())
            .map_err(|_| RustlsError::DecryptError)?;
        Ok(&payload[..ct_len])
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

struct PureAes256PacketKey {
    aead: Aes256Gcm,
    iv: [u8; 12],
}

impl rustls::quic::PacketKey for PureAes256PacketKey {
    fn encrypt_in_place(
        &self,
        packet_number: u64,
        header: &[u8],
        payload: &mut [u8],
    ) -> Result<rustls::quic::Tag, RustlsError> {
        let nonce = make_quic_nonce(&self.iv, packet_number);
        let tag = self
            .aead
            .encrypt_in_place_detached((&nonce).into(), header, payload)
            .map_err(|_| RustlsError::EncryptError)?;
        Ok(rustls::quic::Tag::from(tag.as_slice()))
    }

    fn decrypt_in_place<'a>(
        &self,
        packet_number: u64,
        header: &[u8],
        payload: &'a mut [u8],
    ) -> Result<&'a [u8], RustlsError> {
        if payload.len() < 16 {
            return Err(RustlsError::DecryptError);
        }
        let nonce = make_quic_nonce(&self.iv, packet_number);
        let ct_len = payload.len() - 16;
        let (ct, tag) = payload.split_at_mut(ct_len);
        self.aead
            .decrypt_in_place_detached((&nonce).into(), header, ct, (&*tag).into())
            .map_err(|_| RustlsError::DecryptError)?;
        Ok(&payload[..ct_len])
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

struct PureChaCha20PacketKey {
    aead: ChaCha20Poly1305,
    iv: [u8; 12],
}

impl rustls::quic::PacketKey for PureChaCha20PacketKey {
    fn encrypt_in_place(
        &self,
        packet_number: u64,
        header: &[u8],
        payload: &mut [u8],
    ) -> Result<rustls::quic::Tag, RustlsError> {
        let nonce = make_quic_nonce(&self.iv, packet_number);
        let tag = self
            .aead
            .encrypt_in_place_detached((&nonce).into(), header, payload)
            .map_err(|_| RustlsError::EncryptError)?;
        Ok(rustls::quic::Tag::from(tag.as_slice()))
    }

    fn decrypt_in_place<'a>(
        &self,
        packet_number: u64,
        header: &[u8],
        payload: &'a mut [u8],
    ) -> Result<&'a [u8], RustlsError> {
        if payload.len() < 16 {
            return Err(RustlsError::DecryptError);
        }
        let nonce = make_quic_nonce(&self.iv, packet_number);
        let ct_len = payload.len() - 16;
        let (ct, tag) = payload.split_at_mut(ct_len);
        self.aead
            .decrypt_in_place_detached((&nonce).into(), header, ct, (&*tag).into())
            .map_err(|_| RustlsError::DecryptError)?;
        Ok(&payload[..ct_len])
    }

    fn tag_len(&self) -> usize {
        16
    }

    fn confidentiality_limit(&self) -> u64 {
        u64::MAX
    }

    fn integrity_limit(&self) -> u64 {
        1 << 36
    }
}

struct PureAes128HpKey(Aes128);

impl rustls::quic::HeaderProtectionKey for PureAes128HpKey {
    fn encrypt_in_place(
        &self,
        sample: &[u8],
        first: &mut u8,
        packet_number: &mut [u8],
    ) -> Result<(), RustlsError> {
        if sample.len() != 16 {
            return Err(RustlsError::General("QUIC AES-128 HP sample must be 16B".into()));
        }
        let mut block = aes::Block::clone_from_slice(sample);
        self.0.encrypt_block(&mut block);
        let mask: [u8; 5] = block[..5].try_into().unwrap();
        apply_hp_mask_encrypt(&mask, first, packet_number)
    }

    fn decrypt_in_place(
        &self,
        sample: &[u8],
        first: &mut u8,
        packet_number: &mut [u8],
    ) -> Result<(), RustlsError> {
        if sample.len() != 16 {
            return Err(RustlsError::General("QUIC AES-128 HP sample must be 16B".into()));
        }
        let mut block = aes::Block::clone_from_slice(sample);
        self.0.encrypt_block(&mut block);
        let mask: [u8; 5] = block[..5].try_into().unwrap();
        apply_hp_mask_decrypt(&mask, first, packet_number)
    }

    fn sample_len(&self) -> usize {
        16
    }
}

struct PureAes256HpKey(Aes256);

impl rustls::quic::HeaderProtectionKey for PureAes256HpKey {
    fn encrypt_in_place(
        &self,
        sample: &[u8],
        first: &mut u8,
        packet_number: &mut [u8],
    ) -> Result<(), RustlsError> {
        if sample.len() != 16 {
            return Err(RustlsError::General("QUIC AES-256 HP sample must be 16B".into()));
        }
        let mut block = aes::Block::clone_from_slice(sample);
        self.0.encrypt_block(&mut block);
        let mask: [u8; 5] = block[..5].try_into().unwrap();
        apply_hp_mask_encrypt(&mask, first, packet_number)
    }

    fn decrypt_in_place(
        &self,
        sample: &[u8],
        first: &mut u8,
        packet_number: &mut [u8],
    ) -> Result<(), RustlsError> {
        if sample.len() != 16 {
            return Err(RustlsError::General("QUIC AES-256 HP sample must be 16B".into()));
        }
        let mut block = aes::Block::clone_from_slice(sample);
        self.0.encrypt_block(&mut block);
        let mask: [u8; 5] = block[..5].try_into().unwrap();
        apply_hp_mask_decrypt(&mask, first, packet_number)
    }

    fn sample_len(&self) -> usize {
        16
    }
}

/// RFC 8439 Section 2.3 pure-Rust single-block ChaCha20 function (panic-free for ALL `0..=u32::MAX`
/// counters, avoiding `cipher::StreamCipherSeek`'s `u32::MAX` sentinel overflow on RFC 9001 HP).
fn rfc8439_chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    #[inline]
    fn qr(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
        s[a] = s[a].wrapping_add(s[b]);
        s[d] ^= s[a];
        s[d] = s[d].rotate_left(16);
        s[c] = s[c].wrapping_add(s[d]);
        s[b] ^= s[c];
        s[b] = s[b].rotate_left(12);
        s[a] = s[a].wrapping_add(s[b]);
        s[d] ^= s[a];
        s[d] = s[d].rotate_left(8);
        s[c] = s[c].wrapping_add(s[d]);
        s[b] ^= s[c];
        s[b] = s[b].rotate_left(7);
    }

    let mut state = [0u32; 16];
    state[0] = 0x6170_7865;
    state[1] = 0x3320_646e;
    state[2] = 0x7962_2d32;
    state[3] = 0x6b20_6574;
    for i in 0..8 {
        state[4 + i] = u32::from_le_bytes([
            key[4 * i],
            key[4 * i + 1],
            key[4 * i + 2],
            key[4 * i + 3],
        ]);
    }
    state[12] = counter;
    for i in 0..3 {
        state[13 + i] = u32::from_le_bytes([
            nonce[4 * i],
            nonce[4 * i + 1],
            nonce[4 * i + 2],
            nonce[4 * i + 3],
        ]);
    }

    let mut working = state;
    for _ in 0..10 {
        qr(&mut working, 0, 4, 8, 12);
        qr(&mut working, 1, 5, 9, 13);
        qr(&mut working, 2, 6, 10, 14);
        qr(&mut working, 3, 7, 11, 15);
        qr(&mut working, 0, 5, 10, 15);
        qr(&mut working, 1, 6, 11, 12);
        qr(&mut working, 2, 7, 8, 13);
        qr(&mut working, 3, 4, 9, 14);
    }

    let mut out = [0u8; 64];
    for i in 0..16 {
        let word = working[i].wrapping_add(state[i]).to_le_bytes();
        out[4 * i..4 * i + 4].copy_from_slice(&word);
    }
    out
}

struct PureChaCha20HpKey([u8; 32]);

impl PureChaCha20HpKey {
    fn compute_mask(&self, sample: &[u8]) -> Result<[u8; 5], RustlsError> {
        if sample.len() != 16 {
            return Err(RustlsError::General("QUIC ChaCha20 HP sample must be 16B".into()));
        }
        let counter = u32::from_le_bytes([sample[0], sample[1], sample[2], sample[3]]);
        let nonce: [u8; 12] = sample[4..16].try_into().unwrap();
        let block = rfc8439_chacha20_block(&self.0, counter, &nonce);
        Ok([block[0], block[1], block[2], block[3], block[4]])
    }
}

impl rustls::quic::HeaderProtectionKey for PureChaCha20HpKey {
    fn encrypt_in_place(
        &self,
        sample: &[u8],
        first: &mut u8,
        packet_number: &mut [u8],
    ) -> Result<(), RustlsError> {
        let mask = self.compute_mask(sample)?;
        apply_hp_mask_encrypt(&mask, first, packet_number)
    }

    fn decrypt_in_place(
        &self,
        sample: &[u8],
        first: &mut u8,
        packet_number: &mut [u8],
    ) -> Result<(), RustlsError> {
        let mask = self.compute_mask(sample)?;
        apply_hp_mask_decrypt(&mask, first, packet_number)
    }

    fn sample_len(&self) -> usize {
        16
    }
}

impl rustls::quic::Algorithm for QuicAes128GcmAlg {
    fn packet_key(&self, key: RustlsAeadKey, iv: RustlsIv) -> Box<dyn rustls::quic::PacketKey> {
        let aead = Aes128Gcm::new_from_slice(key.as_ref()).expect("16B AES-128-GCM key");
        let iv_arr: [u8; 12] = iv.as_ref().try_into().expect("12B QUIC IV");
        Box::new(PureAes128PacketKey { aead, iv: iv_arr })
    }

    fn header_protection_key(
        &self,
        key: RustlsAeadKey,
    ) -> Box<dyn rustls::quic::HeaderProtectionKey> {
        Box::new(PureAes128HpKey(
            Aes128::new_from_slice(key.as_ref()).expect("16B AES-128 HP key"),
        ))
    }

    fn aead_key_len(&self) -> usize {
        16
    }
}

impl rustls::quic::Algorithm for QuicAes256GcmAlg {
    fn packet_key(&self, key: RustlsAeadKey, iv: RustlsIv) -> Box<dyn rustls::quic::PacketKey> {
        let aead = Aes256Gcm::new_from_slice(key.as_ref()).expect("32B AES-256-GCM key");
        let iv_arr: [u8; 12] = iv.as_ref().try_into().expect("12B QUIC IV");
        Box::new(PureAes256PacketKey { aead, iv: iv_arr })
    }

    fn header_protection_key(
        &self,
        key: RustlsAeadKey,
    ) -> Box<dyn rustls::quic::HeaderProtectionKey> {
        Box::new(PureAes256HpKey(
            Aes256::new_from_slice(key.as_ref()).expect("32B AES-256 HP key"),
        ))
    }

    fn aead_key_len(&self) -> usize {
        32
    }
}

impl rustls::quic::Algorithm for QuicChaCha20Poly1305Alg {
    fn packet_key(&self, key: RustlsAeadKey, iv: RustlsIv) -> Box<dyn rustls::quic::PacketKey> {
        let aead = ChaCha20Poly1305::new_from_slice(key.as_ref()).expect("32B ChaCha20 key");
        let iv_arr: [u8; 12] = iv.as_ref().try_into().expect("12B QUIC IV");
        Box::new(PureChaCha20PacketKey { aead, iv: iv_arr })
    }

    fn header_protection_key(
        &self,
        key: RustlsAeadKey,
    ) -> Box<dyn rustls::quic::HeaderProtectionKey> {
        let arr: [u8; 32] = key.as_ref().try_into().expect("32B ChaCha20 HP key");
        Box::new(PureChaCha20HpKey(arr))
    }

    fn aead_key_len(&self) -> usize {
        32
    }
}

/// Process-wide singleton pure-Rust `CryptoProvider` (`rustls_rustcrypto::provider()` augmented with
/// pure-Rust RFC 9001 QUIC `Tls13CipherSuite::quic` implementations).
pub fn rustcrypto_provider() -> Arc<CryptoProvider> {
    static PROVIDER: OnceLock<Arc<CryptoProvider>> = OnceLock::new();
    Arc::clone(PROVIDER.get_or_init(|| {
        let mut base = rustls_rustcrypto::provider();
        base.cipher_suites = base
            .cipher_suites
            .into_iter()
            .map(|cs| match cs {
                SupportedCipherSuite::Tls13(t13) => {
                    let quic_alg: Option<&'static dyn rustls::quic::Algorithm> =
                        match t13.common.suite {
                            CipherSuite::TLS13_AES_128_GCM_SHA256 => Some(&QUIC_AES_128_GCM_ALG),
                            CipherSuite::TLS13_AES_256_GCM_SHA384 => Some(&QUIC_AES_256_GCM_ALG),
                            CipherSuite::TLS13_CHACHA20_POLY1305_SHA256 => {
                                Some(&QUIC_CHACHA20_ALG)
                            }
                            _ => None,
                        };
                    if quic_alg.is_some() {
                        let upgraded: &'static Tls13CipherSuite =
                            Box::leak(Box::new(Tls13CipherSuite {
                                common: CipherSuiteCommonClone::clone_common(&t13.common),
                                hkdf_provider: t13.hkdf_provider,
                                aead_alg: t13.aead_alg,
                                quic: quic_alg,
                            }));
                        SupportedCipherSuite::Tls13(upgraded)
                    } else {
                        SupportedCipherSuite::Tls13(t13)
                    }
                }
                other => other,
            })
            .collect();
        Arc::new(base)
    }))
}

/// Canonical alias for [`rustcrypto_provider`] exported for downstream crates (`v2ray-proxy`, `v2ray-app-dns`).
/// Provides 100% pure-Rust TLS 1.2/1.3 and RFC 9001 QUIC (AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305)
/// crypto with panic-free `decrypt_in_place_detached`.
pub fn pure_rust_crypto_provider() -> Arc<CryptoProvider> {
    rustcrypto_provider()
}

struct CipherSuiteCommonClone;
impl CipherSuiteCommonClone {
    fn clone_common(c: &rustls::crypto::CipherSuiteCommon) -> rustls::crypto::CipherSuiteCommon {
        rustls::crypto::CipherSuiteCommon {
            suite: c.suite,
            hash_provider: c.hash_provider,
            confidentiality_limit: c.confidentiality_limit,
        }
    }
}

// ============================================================================
// 2. Cascaded Merkle Chain Hash Pinning (`transport/internet/tls/pin.go:24-36`)
// ============================================================================

/// Compute V2Ray's cascaded Merkle certificate chain hash:
/// $h_0 = \text{SHA256}(\text{cert}_0)$, $h_i = \text{SHA256}(h_{i-1} \parallel \text{SHA256}(\text{cert}_i))$.
pub fn generate_cert_chain_hash<T: AsRef<[u8]>>(raw_certs: &[T]) -> [u8; 32] {
    let mut hash_val: Option<[u8; 32]> = None;
    for cert in raw_certs {
        let out: [u8; 32] = Sha256::digest(cert.as_ref()).into();
        hash_val = Some(match hash_val {
            None => out,
            Some(prev) => {
                let mut h = Sha256::new();
                h.update(prev);
                h.update(out);
                h.finalize().into()
            }
        });
    }
    hash_val.unwrap_or([0u8; 32])
}

/// Equivalent of Go `CalculatePEMCertChainSHA256Hash(certContent)`.
pub fn calculate_pem_cert_chain_sha256_hash(pem_content: &[u8]) -> V2Result<String> {
    let certs = parse_certs_pem_or_der(pem_content)?;
    let hash = generate_cert_chain_hash(&certs);
    Ok(BASE64_STD.encode(hash))
}

#[derive(Debug)]
pub struct V2ServerCertVerifier {
    webpki: Option<Arc<WebPkiServerVerifier>>,
    algos: WebPkiSupportedAlgorithms,
    allow_insecure: bool,
    allow_insecure_if_pinned: bool,
    pinned_chain_hashes: Vec<[u8; 32]>,
}

impl V2ServerCertVerifier {
    pub fn new(
        roots: Arc<RootCertStore>,
        provider: &Arc<CryptoProvider>,
        allow_insecure: bool,
        allow_insecure_if_pinned: bool,
        pinned_chain_hashes: Vec<[u8; 32]>,
    ) -> V2Result<Self> {
        let webpki = if roots.is_empty() {
            None
        } else {
            Some(
                WebPkiServerVerifier::builder_with_provider(roots, Arc::clone(provider))
                    .build()
                    .map_err(|e| V2Error::crypto(format!("failed to build WebPKI verifier: {e}")))?,
            )
        };
        Ok(Self {
            webpki,
            algos: provider.signature_verification_algorithms,
            allow_insecure,
            allow_insecure_if_pinned,
            pinned_chain_hashes,
        })
    }
}

impl ServerCertVerifier for V2ServerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        if !self.pinned_chain_hashes.is_empty() {
            let mut full_chain: Vec<&[u8]> = Vec::with_capacity(1 + intermediates.len());
            full_chain.push(end_entity.as_ref());
            for ic in intermediates {
                full_chain.push(ic.as_ref());
            }
            let actual_hash = generate_cert_chain_hash(&full_chain);
            let matched = self
                .pinned_chain_hashes
                .iter()
                .any(|pin| bool::from(actual_hash.ct_eq(pin)));
            if !matched {
                return Err(RustlsError::General(format!(
                    "peer cert chain hash is unrecognized: {}",
                    BASE64_STD.encode(actual_hash)
                )));
            }
        }

        let skip_webpki = self.allow_insecure
            || (self.allow_insecure_if_pinned && !self.pinned_chain_hashes.is_empty());
        if skip_webpki {
            return Ok(ServerCertVerified::assertion());
        }

        let Some(webpki) = &self.webpki else {
            return Err(RustlsError::General(
                "no trusted root certificates configured".into(),
            ));
        };
        webpki.verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls12_signature(message, cert, dss, &self.algos)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls13_signature(message, cert, dss, &self.algos)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algos.supported_schemes()
    }
}

// ============================================================================
// 3. Pure-Rust X.509v3 Certificate Generation & `AuthorityIssue` Dynamic CA Signing
// ============================================================================

fn random_serial() -> SerialNumber {
    let mut bytes = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut bytes);
    bytes[0] &= 0x7f; // Ensure positive ASN.1 INTEGER
    if bytes.iter().all(|&b| b == 0) {
        bytes[15] = 1;
    }
    SerialNumber::new(&bytes).unwrap_or_else(|_| SerialNumber::from(1u32))
}

fn sanitize_cn(domain: &str) -> String {
    let clean: String = domain
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        .collect();
    if clean.is_empty() {
        "v2ray.internal".to_owned()
    } else {
        clean
    }
}

fn build_san_extension(domains: &[String]) -> V2Result<SubjectAltName> {
    let mut sans = Vec::with_capacity(domains.len().max(1));
    for d in domains {
        if d.is_empty() {
            continue;
        }
        if let Ok(ip) = d.parse::<IpAddr>() {
            sans.push(GeneralName::from(ip));
        } else if let Ok(ia5) = Ia5String::new(d) {
            sans.push(GeneralName::DnsName(ia5));
        }
    }
    if sans.is_empty() {
        let ia5 = Ia5String::new("localhost").map_err(|e| V2Error::crypto(e.to_string()))?;
        sans.push(GeneralName::DnsName(ia5));
    }
    Ok(SubjectAltName(sans))
}

/// Generate a pure-Rust self-signed ECDSA P-256 X.509v3 certificate (`(cert_der, pkcs8_key_der)`).
pub fn generate_self_signed_p256_cert(
    domains: &[String],
    is_ca: bool,
) -> V2Result<(Vec<u8>, Vec<u8>)> {
    let signing_key = P256SigningKey::random(&mut rand::thread_rng());
    let spki = SubjectPublicKeyInfoOwned::from_key(*signing_key.verifying_key())
        .map_err(|e| V2Error::crypto(format!("failed to encode P-256 SPKI: {e}")))?;

    let cn = domains
        .first()
        .map(|s| sanitize_cn(s))
        .unwrap_or_else(|| "v2ray.internal".to_owned());
    let subject = Name::from_str(&format!("CN={cn}"))
        .map_err(|e| V2Error::crypto(format!("invalid X.509 subject CN: {e}")))?;
    let validity = Validity::from_now(Duration::from_secs(90 * 86400))
        .map_err(|e| V2Error::crypto(format!("invalid X.509 validity: {e}")))?;

    let profile = if is_ca {
        Profile::Root
    } else {
        Profile::Leaf {
            issuer: subject.clone(),
            enable_key_agreement: false,
            enable_key_encipherment: true,
        }
    };

    let mut builder = CertificateBuilder::new(
        profile,
        random_serial(),
        validity,
        subject,
        spki,
        &signing_key,
    )
    .map_err(|e| V2Error::crypto(format!("X.509 CertificateBuilder failed: {e}")))?;

    if !is_ca {
        let san = build_san_extension(domains)?;
        builder
            .add_extension(&san)
            .map_err(|e| V2Error::crypto(format!("failed to add SAN extension: {e}")))?;
    }

    let cert = builder
        .build::<DerSignature>()
        .map_err(|e| V2Error::crypto(format!("failed to sign X.509 certificate: {e}")))?;
    let cert_der = cert
        .to_der()
        .map_err(|e| V2Error::crypto(format!("failed to serialize X.509 DER: {e}")))?;
    let pkcs8_doc = signing_key
        .to_pkcs8_der()
        .map_err(|e| V2Error::crypto(format!("failed to serialize P-256 PKCS#8 DER: {e}")))?;

    Ok((cert_der, pkcs8_doc.as_bytes().to_vec()))
}

struct ParsedCaIssuer {
    ca_cert_der: Vec<u8>,
    issuer_name: Name,
    signing_key: P256SigningKey,
}

impl ParsedCaIssuer {
    fn from_proto(ca_cert_raw: &[u8], ca_key_raw: &[u8]) -> V2Result<Self> {
        let certs = parse_certs_pem_or_der(ca_cert_raw)?;
        let first_der = certs
            .into_iter()
            .next()
            .ok_or_else(|| V2Error::config("empty AUTHORITY_ISSUE CA certificate"))?;
        let x509 = X509Certificate::from_der(first_der.as_ref())
            .map_err(|e| V2Error::crypto(format!("failed to parse CA X.509 DER: {e}")))?;
        let issuer_name = x509.tbs_certificate.subject;

        let signing_key = parse_p256_signing_key(ca_key_raw)?;
        Ok(Self {
            ca_cert_der: first_der.as_ref().to_vec(),
            issuer_name,
            signing_key,
        })
    }

    fn issue_for_domain(
        &self,
        domain: &str,
        provider: &Arc<CryptoProvider>,
    ) -> V2Result<Arc<CertifiedKey>> {
        let leaf_key = P256SigningKey::random(&mut rand::thread_rng());
        let leaf_spki = SubjectPublicKeyInfoOwned::from_key(*leaf_key.verifying_key())
            .map_err(|e| V2Error::crypto(format!("failed to encode leaf P-256 SPKI: {e}")))?;

        let cn = sanitize_cn(domain);
        let subject = Name::from_str(&format!("CN={cn}"))
            .map_err(|e| V2Error::crypto(format!("invalid leaf CN: {e}")))?;
        let validity = Validity::from_now(Duration::from_secs(90 * 86400))
            .map_err(|e| V2Error::crypto(format!("invalid leaf validity: {e}")))?;
        let profile = Profile::Leaf {
            issuer: self.issuer_name.clone(),
            enable_key_agreement: false,
            enable_key_encipherment: true,
        };

        let mut builder = CertificateBuilder::new(
            profile,
            random_serial(),
            validity,
            subject,
            leaf_spki,
            &self.signing_key,
        )
        .map_err(|e| V2Error::crypto(format!("dynamic leaf builder failed: {e}")))?;

        let san = build_san_extension(&[domain.to_owned()])?;
        builder
            .add_extension(&san)
            .map_err(|e| V2Error::crypto(format!("dynamic leaf SAN failed: {e}")))?;

        let leaf_cert = builder
            .build::<DerSignature>()
            .map_err(|e| V2Error::crypto(format!("dynamic leaf signing failed: {e}")))?;
        let leaf_der = leaf_cert
            .to_der()
            .map_err(|e| V2Error::crypto(format!("dynamic leaf DER encode failed: {e}")))?;
        let leaf_pkcs8 = leaf_key
            .to_pkcs8_der()
            .map_err(|e| V2Error::crypto(format!("dynamic leaf PKCS#8 encode failed: {e}")))?;

        let rustls_key = provider
            .key_provider
            .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                leaf_pkcs8.as_bytes().to_vec(),
            )))
            .map_err(|e| V2Error::crypto(format!("rustls load dynamic leaf key failed: {e}")))?;

        let chain = vec![
            CertificateDer::from(leaf_der),
            CertificateDer::from(self.ca_cert_der.clone()),
        ];
        Ok(Arc::new(CertifiedKey::new(chain, rustls_key)))
    }
}

/// Issue a dynamic leaf X.509v3 certificate signed by a P-256 CA (`Certificate::Usage::AuthorityIssue`).
pub fn issue_leaf_cert_from_ca(
    ca_cert_bytes: &[u8],
    ca_key_bytes: &[u8],
    domain: &str,
) -> V2Result<Arc<CertifiedKey>> {
    let provider = rustcrypto_provider();
    let issuer = ParsedCaIssuer::from_proto(ca_cert_bytes, ca_key_bytes)?;
    issuer.issue_for_domain(domain, &provider)
}

fn parse_p256_signing_key(raw: &[u8]) -> V2Result<P256SigningKey> {
    if let Ok(s) = std::str::from_utf8(raw) {
        if s.contains("-----BEGIN") {
            if let Ok(k) = P256SigningKey::from_pkcs8_pem(s) {
                return Ok(k);
            }
            if let Ok(sec1) = p256::SecretKey::from_sec1_pem(s) {
                return Ok(P256SigningKey::from(sec1));
            }
        }
    }
    if let Ok(k) = P256SigningKey::from_pkcs8_der(raw) {
        return Ok(k);
    }
    if let Ok(sec1) = p256::SecretKey::from_sec1_der(raw) {
        return Ok(P256SigningKey::from(sec1));
    }
    Err(V2Error::crypto(
        "AUTHORITY_ISSUE CA private key must be a valid P-256 PKCS#8 or SEC1 PEM/DER key",
    ))
}

const MAX_DYNAMIC_ISSUED_CERTS: usize = 4096;
const MAX_CACHED_TLS_CONFIGS: usize = 256;

/// Extract lowercase DNS names (SAN dNSName entries, falling back to Subject CN) from a DER X.509 certificate.
fn extract_leaf_cert_dns_names(cert_der: &[u8]) -> Vec<String> {
    let Ok(parsed) = X509Certificate::from_der(cert_der) else {
        return Vec::new();
    };
    let mut names = Vec::new();

    // 1. Subject Alternative Name (`2.5.29.17`) dNSName entries
    if let Ok(san_oid) = der::oid::ObjectIdentifier::new("2.5.29.17") {
        if let Some(exts) = &parsed.tbs_certificate.extensions {
            for ext in exts {
                if ext.extn_id == san_oid {
                    if let Ok(san) = SubjectAltName::from_der(ext.extn_value.as_bytes()) {
                        for gn in san.0 {
                            if let GeneralName::DnsName(ia5) = gn {
                                let normalized =
                                    ia5.as_str().trim().trim_end_matches('.').to_ascii_lowercase();
                                if !normalized.is_empty() {
                                    names.push(normalized);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // 2. Subject CommonName (`2.5.4.3`) fallback when SAN has no DNS names (matching Go `BuildNameToCertificate`)
    if names.is_empty() {
        if let Ok(cn_oid) = der::oid::ObjectIdentifier::new("2.5.4.3") {
            for rdn in &parsed.tbs_certificate.subject.0 {
                for atv in rdn.0.iter() {
                    if atv.oid == cn_oid {
                        if let Ok(cn) = std::str::from_utf8(atv.value.value()) {
                            let normalized =
                                cn.trim().trim_end_matches('.').to_ascii_lowercase();
                            if !normalized.is_empty() {
                                names.push(normalized);
                            }
                        }
                    }
                }
            }
        }
    }

    names
}

#[derive(Clone)]
struct ServerCertResolver {
    static_default: Option<Arc<CertifiedKey>>,
    static_exact: HashMap<String, Arc<CertifiedKey>>,
    static_wildcards: HashMap<String, Arc<CertifiedKey>>,
    ca_issuers: Arc<Vec<ParsedCaIssuer>>,
    issued_cache: Arc<DashMap<String, Arc<CertifiedKey>>>,
    provider: Arc<CryptoProvider>,
}

impl std::fmt::Debug for ServerCertResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerCertResolver")
            .field("has_static_default", &self.static_default.is_some())
            .field("static_exact_len", &self.static_exact.len())
            .field("static_wildcards_len", &self.static_wildcards.len())
            .field("ca_issuers_len", &self.ca_issuers.len())
            .field("issued_cache_len", &self.issued_cache.len())
            .finish()
    }
}

impl ServerCertResolver {
    fn lookup_static(&self, normalized_sni: &str) -> Option<Arc<CertifiedKey>> {
        if let Some(exact) = self.static_exact.get(normalized_sni) {
            return Some(Arc::clone(exact));
        }
        if let Some((_, parent)) = normalized_sni.split_once('.') {
            let wildcard_key = format!("*.{parent}");
            if let Some(wc) = self.static_wildcards.get(&wildcard_key) {
                return Some(Arc::clone(wc));
            }
        }
        None
    }

    fn issue_or_cached(&self, domain: &str) -> Option<Arc<CertifiedKey>> {
        if let Some(cached) = self.issued_cache.get(domain) {
            return Some(Arc::clone(cached.value()));
        }
        for issuer in self.ca_issuers.iter() {
            if let Ok(ck) = issuer.issue_for_domain(domain, &self.provider) {
                if self.issued_cache.len() < MAX_DYNAMIC_ISSUED_CERTS {
                    self.issued_cache
                        .insert(domain.to_owned(), Arc::clone(&ck));
                }
                return Some(ck);
            }
        }
        None
    }
}

impl ResolvesServerCert for ServerCertResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let sni = client_hello
            .server_name()
            .unwrap_or("")
            .trim()
            .trim_end_matches('.')
            .to_ascii_lowercase();

        if !sni.is_empty() {
            if let Some(static_ck) = self.lookup_static(&sni) {
                return Some(static_ck);
            }
            if !self.ca_issuers.is_empty() {
                if let Some(issued) = self.issue_or_cached(&sni) {
                    return Some(issued);
                }
            }
        } else if self.static_default.is_none() && !self.ca_issuers.is_empty() {
            if let Some(issued) = self.issue_or_cached("localhost") {
                return Some(issued);
            }
        }

        self.static_default.clone()
    }
}

// ============================================================================
// 4. PEM/DER Loaders & `ClientConfig` / `ServerConfig` Builders
// ============================================================================

pub fn parse_certs_pem_or_der(raw: &[u8]) -> V2Result<Vec<CertificateDer<'static>>> {
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    if raw.windows(10).any(|w| w == b"-----BEGIN") {
        let mut reader = BufReader::new(raw);
        let certs: Result<Vec<CertificateDer<'static>>, _> =
            rustls_pemfile::certs(&mut reader).collect();
        let parsed =
            certs.map_err(|e| V2Error::config(format!("failed to parse PEM certificate: {e}")))?;
        if !parsed.is_empty() {
            return Ok(parsed);
        }
    }
    Ok(vec![CertificateDer::from(raw.to_vec())])
}

pub fn parse_private_key_pem_or_der(raw: &[u8]) -> V2Result<PrivateKeyDer<'static>> {
    if raw.is_empty() {
        return Err(V2Error::config("empty TLS private key"));
    }
    if raw.windows(10).any(|w| w == b"-----BEGIN") {
        let mut reader = BufReader::new(raw);
        if let Some(key) = rustls_pemfile::private_key(&mut reader)
            .map_err(|e| V2Error::config(format!("failed to parse PEM private key: {e}")))?
        {
            return Ok(key);
        }
    }
    Ok(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(raw.to_vec())))
}

fn select_protocol_versions(cfg: &TlsConfig) -> Vec<&'static SupportedProtocolVersion> {
    let min = TlsVersion::try_from(cfg.min_version).unwrap_or(TlsVersion::Default);
    let max = TlsVersion::try_from(cfg.max_version).unwrap_or(TlsVersion::Default);

    let allow_12 = !matches!(min, TlsVersion::Tls13);
    let allow_13 = !matches!(
        max,
        TlsVersion::Tls10 | TlsVersion::Tls11 | TlsVersion::Tls12
    );

    let mut out = Vec::new();
    if allow_13 {
        out.push(&rustls::version::TLS13);
    }
    if allow_12 {
        out.push(&rustls::version::TLS12);
    }
    if out.is_empty() {
        out.push(&rustls::version::TLS13);
    }
    out
}

pub fn resolve_effective_server_name(
    cfg: &TlsConfig,
    fallback_sni: Option<&str>,
) -> Option<String> {
    let configured = cfg
        .server_name
        .strip_prefix("experiment:8357")
        .unwrap_or(cfg.server_name.as_str())
        .trim();
    if !configured.is_empty() {
        return Some(configured.to_owned());
    }
    fallback_sni
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

pub fn build_root_store(cfg: &TlsConfig) -> V2Result<RootCertStore> {
    let mut roots = RootCertStore::empty();
    if !cfg.disable_system_root {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }
    for entry in &cfg.certificate {
        let usage = CertUsage::try_from(entry.usage).unwrap_or(CertUsage::Encipherment);
        if usage == CertUsage::AuthorityVerify {
            for cert in parse_certs_pem_or_der(&entry.certificate)? {
                roots
                    .add(cert)
                    .map_err(|e| V2Error::config(format!("invalid AUTHORITY_VERIFY cert: {e}")))?;
            }
        }
    }
    Ok(roots)
}

/// Build a pure-Rust `rustls::ClientConfig` from V2Ray `tls::Config` (reused by `tls`, `utls`, and `quic`).
pub fn build_rustls_client_config(
    cfg: &TlsConfig,
    custom_provider: Option<Arc<CryptoProvider>>,
) -> V2Result<ClientConfig> {
    let provider = custom_provider.unwrap_or_else(rustcrypto_provider);
    let versions = select_protocol_versions(cfg);
    let roots = Arc::new(build_root_store(cfg)?);

    let mut pins = Vec::new();
    for p in &cfg.pinned_peer_certificate_chain_sha256 {
        if let Ok(arr) = <[u8; 32]>::try_from(p.as_slice()) {
            pins.push(arr);
        } else {
            return Err(V2Error::config(format!(
                "pinned_peer_certificate_chain_sha256 must be 32 bytes, got {}",
                p.len()
            )));
        }
    }

    let verifier = Arc::new(V2ServerCertVerifier::new(
        roots,
        &provider,
        cfg.allow_insecure,
        cfg.allow_insecure_if_pinned_peer_certificate,
        pins,
    )?);

    let builder = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&versions)
        .map_err(|e| V2Error::config(format!("invalid TLS protocol versions: {e}")))?
        .dangerous()
        .with_custom_certificate_verifier(verifier);

    // Optional client auth certificate (`Usage::Encipherment` on client config)
    let mut client_auth_pair: Option<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> = None;
    for entry in &cfg.certificate {
        let usage = CertUsage::try_from(entry.usage).unwrap_or(CertUsage::Encipherment);
        if usage == CertUsage::Encipherment && !entry.certificate.is_empty() && !entry.key.is_empty()
        {
            let certs = parse_certs_pem_or_der(&entry.certificate)?;
            let key = parse_private_key_pem_or_der(&entry.key)?;
            client_auth_pair = Some((certs, key));
            break;
        }
    }

    let mut client_cfg = if let Some((certs, key)) = client_auth_pair {
        builder
            .with_client_auth_cert(certs, key)
            .map_err(|e| V2Error::crypto(format!("invalid client auth certificate: {e}")))?
    } else {
        builder.with_no_client_auth()
    };

    if cfg.next_protocol.is_empty() {
        client_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    } else {
        client_cfg.alpn_protocols = cfg
            .next_protocol
            .iter()
            .map(|p| p.as_bytes().to_vec())
            .collect();
    }

    if !cfg.enable_session_resumption {
        client_cfg.resumption = rustls::client::Resumption::disabled();
    }

    Ok(client_cfg)
}

/// Build a pure-Rust `rustls::ServerConfig` from V2Ray `tls::Config` (reused by `tls` and `quic`).
pub fn build_rustls_server_config(
    cfg: &TlsConfig,
    ephemeral_fallback_domain: Option<&str>,
) -> V2Result<ServerConfig> {
    let provider = rustcrypto_provider();
    let versions = select_protocol_versions(cfg);

    let builder = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&versions)
        .map_err(|e| V2Error::config(format!("invalid server TLS versions: {e}")))?;

    let builder = if cfg.verify_client_certificate {
        let mut client_roots = RootCertStore::empty();
        for entry in &cfg.certificate {
            let usage = CertUsage::try_from(entry.usage).unwrap_or(CertUsage::Encipherment);
            if usage == CertUsage::AuthorityVerifyClient || usage == CertUsage::AuthorityVerify {
                for cert in parse_certs_pem_or_der(&entry.certificate)? {
                    client_roots.add(cert).map_err(|e| {
                        V2Error::config(format!("invalid client verification CA cert: {e}"))
                    })?;
                }
            }
        }
        let client_verifier =
            WebPkiClientVerifier::builder_with_provider(Arc::new(client_roots), Arc::clone(&provider))
                .build()
                .map_err(|e| V2Error::crypto(format!("client cert verifier error: {e}")))?;
        builder.with_client_cert_verifier(client_verifier)
    } else {
        builder.with_no_client_auth()
    };

    let mut static_default: Option<Arc<CertifiedKey>> = None;
    let mut static_exact: HashMap<String, Arc<CertifiedKey>> = HashMap::new();
    let mut static_wildcards: HashMap<String, Arc<CertifiedKey>> = HashMap::new();
    let mut ca_issuers: Vec<ParsedCaIssuer> = Vec::new();

    for entry in &cfg.certificate {
        let usage = CertUsage::try_from(entry.usage).unwrap_or(CertUsage::Encipherment);
        match usage {
            CertUsage::Encipherment => {
                if !entry.certificate.is_empty() && !entry.key.is_empty() {
                    let certs = parse_certs_pem_or_der(&entry.certificate)?;
                    let key_der = parse_private_key_pem_or_der(&entry.key)?;
                    let signing_key = provider
                        .key_provider
                        .load_private_key(key_der)
                        .map_err(|e| V2Error::crypto(format!("invalid TLS private key: {e}")))?;
                    let leaf_names = certs
                        .first()
                        .map(|c| extract_leaf_cert_dns_names(c.as_ref()))
                        .unwrap_or_default();
                    let ck = Arc::new(CertifiedKey::new(certs, signing_key));
                    if static_default.is_none() {
                        static_default = Some(Arc::clone(&ck));
                    }
                    for name in leaf_names {
                        if name.starts_with("*.") {
                            static_wildcards
                                .entry(name)
                                .or_insert_with(|| Arc::clone(&ck));
                        } else {
                            static_exact.entry(name).or_insert_with(|| Arc::clone(&ck));
                        }
                    }
                }
            }
            CertUsage::AuthorityIssue => {
                if !entry.certificate.is_empty() && !entry.key.is_empty() {
                    ca_issuers.push(ParsedCaIssuer::from_proto(&entry.certificate, &entry.key)?);
                }
            }
            _ => {}
        }
    }

    if static_default.is_none() && ca_issuers.is_empty() {
        if let Some(domain) = ephemeral_fallback_domain {
            let (cert_der, key_der) =
                generate_self_signed_p256_cert(&[domain.to_owned()], false)?;
            let signing_key = provider
                .key_provider
                .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der)))
                .map_err(|e| V2Error::crypto(format!("ephemeral key load failed: {e}")))?;
            static_default = Some(Arc::new(CertifiedKey::new(
                vec![CertificateDer::from(cert_der)],
                signing_key,
            )));
        } else {
            return Err(V2Error::config(
                "TLS server config requires at least one ENCIPHERMENT or AUTHORITY_ISSUE certificate",
            ));
        }
    }

    let resolver = Arc::new(ServerCertResolver {
        static_default,
        static_exact,
        static_wildcards,
        ca_issuers: Arc::new(ca_issuers),
        issued_cache: Arc::new(DashMap::new()),
        provider,
    });

    let mut server_cfg = builder.with_cert_resolver(resolver);
    if cfg.next_protocol.is_empty() {
        server_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    } else {
        server_cfg.alpn_protocols = cfg
            .next_protocol
            .iter()
            .map(|p| p.as_bytes().to_vec())
            .collect();
    }
    Ok(server_cfg)
}

pub fn make_server_name(sni_opt: Option<&str>) -> V2Result<ServerName<'static>> {
    let raw = sni_opt
        .filter(|s| !s.is_empty())
        .unwrap_or("localhost");
    ServerName::try_from(raw.to_owned())
        .map_err(|e| V2Error::config(format!("invalid TLS SNI `{raw}`: {e}")))
}

// ============================================================================
// 5. `TlsSecurityEngine` (`SecurityEngine` implementation)
// ============================================================================

pub struct TlsSecurityEngine {
    server_cfg_cache: DashMap<[u8; 32], Arc<ServerConfig>>,
    client_cfg_cache: DashMap<([u8; 32], bool), Arc<ClientConfig>>,
}

impl Default for TlsSecurityEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl TlsSecurityEngine {
    pub fn new() -> Self {
        Self {
            server_cfg_cache: DashMap::new(),
            client_cfg_cache: DashMap::new(),
        }
    }

    fn get_or_build_server_config(&self, security_settings: &Any) -> V2Result<Arc<ServerConfig>> {
        let key: [u8; 32] = Sha256::digest(&security_settings.value).into();
        if let Some(cached) = self.server_cfg_cache.get(&key) {
            return Ok(Arc::clone(cached.value()));
        }
        let tls_cfg = unpack_any::<TlsConfig>(security_settings)?;
        let built = Arc::new(build_rustls_server_config(&tls_cfg, None)?);
        if self.server_cfg_cache.len() < MAX_CACHED_TLS_CONFIGS {
            self.server_cfg_cache.insert(key, Arc::clone(&built));
        }
        Ok(built)
    }

    fn get_or_build_client_config(
        &self,
        security_settings: &Any,
        tls_cfg: &TlsConfig,
        enable_sni: bool,
    ) -> V2Result<Arc<ClientConfig>> {
        let key: [u8; 32] = Sha256::digest(&security_settings.value).into();
        if let Some(cached) = self.client_cfg_cache.get(&(key, enable_sni)) {
            return Ok(Arc::clone(cached.value()));
        }
        let mut rustls_cfg = build_rustls_client_config(tls_cfg, None)?;
        if !enable_sni {
            rustls_cfg.enable_sni = false;
        }
        let built = Arc::new(rustls_cfg);
        if self.client_cfg_cache.len() < MAX_CACHED_TLS_CONFIGS {
            self.client_cfg_cache
                .insert((key, enable_sni), Arc::clone(&built));
        }
        Ok(built)
    }
}

#[async_trait]
impl SecurityEngine for TlsSecurityEngine {
    fn protocol_name(&self) -> &'static str {
        "tls"
    }

    async fn wrap_client(
        &self,
        conn: BoxedTransportStream,
        mut meta: ConnectionMeta,
        security_settings: &Any,
        server_name_fallback: Option<&str>,
        _env: &TransportEnv,
        _instance: &InstanceHandle,
    ) -> V2Result<(BoxedTransportStream, ConnectionMeta)> {
        let tls_cfg = if security_settings.value.is_empty() {
            TlsConfig::default()
        } else {
            unpack_any::<TlsConfig>(security_settings)?
        };

        let effective_sni = resolve_effective_server_name(&tls_cfg, server_name_fallback);
        let enable_sni = effective_sni.is_some();
        let rustls_cfg = self.get_or_build_client_config(security_settings, &tls_cfg, enable_sni)?;
        let server_name = make_server_name(effective_sni.as_deref())?;

        let connector = TlsConnector::from(rustls_cfg);
        let tls_stream = connector
            .connect(server_name, conn)
            .await
            .map_err(|e| V2Error::crypto(format!("TLS client handshake failed: {e}")))?;

        let (_, client_conn) = tls_stream.get_ref();
        meta.negotiated_alpn = client_conn
            .alpn_protocol()
            .and_then(|b| std::str::from_utf8(b).ok())
            .map(Arc::from);
        if let Some(sni) = effective_sni {
            meta.sni = Some(Arc::from(sni));
        }
        meta.peer_cert_chain_der = client_conn
            .peer_certificates()
            .map(|certs| {
                certs
                    .iter()
                    .map(|c| c.as_ref().to_vec().into_boxed_slice())
                    .collect()
            })
            .unwrap_or_default();

        Ok((Box::new(tls_stream), meta))
    }

    async fn wrap_server(
        &self,
        conn: BoxedTransportStream,
        mut meta: ConnectionMeta,
        security_settings: &Any,
        _env: &TransportEnv,
        _instance: &InstanceHandle,
    ) -> V2Result<(BoxedTransportStream, ConnectionMeta)> {
        let server_cfg = self.get_or_build_server_config(security_settings)?;
        let acceptor = TlsAcceptor::from(server_cfg);

        let tls_stream = acceptor
            .accept(conn)
            .await
            .map_err(|e| V2Error::crypto(format!("TLS server handshake failed: {e}")))?;

        let (_, srv_conn) = tls_stream.get_ref();
        meta.negotiated_alpn = srv_conn
            .alpn_protocol()
            .and_then(|b| std::str::from_utf8(b).ok())
            .map(Arc::from);
        meta.sni = srv_conn.server_name().map(Arc::from);
        meta.peer_cert_chain_der = srv_conn
            .peer_certificates()
            .map(|certs| {
                certs
                    .iter()
                    .map(|c| c.as_ref().to_vec().into_boxed_slice())
                    .collect()
            })
            .unwrap_or_default();

        Ok((Box::new(tls_stream), meta))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use v2ray_proto::pack_any;
    use v2ray_proto::v2ray::core::transport::internet::tls::Certificate as ProtoCertificate;

    #[test]
    fn test_cascaded_merkle_cert_chain_hash_exact_parity() {
        let c0 = b"leaf-cert-der-bytes";
        let c1 = b"intermediate-cert-der-bytes";
        let c2 = b"root-cert-der-bytes";

        let h0: [u8; 32] = Sha256::digest(c0).into();
        let h1_leaf: [u8; 32] = Sha256::digest(c1).into();
        let mut s1 = Sha256::new();
        s1.update(h0);
        s1.update(h1_leaf);
        let h1: [u8; 32] = s1.finalize().into();

        let h2_leaf: [u8; 32] = Sha256::digest(c2).into();
        let mut s2 = Sha256::new();
        s2.update(h1);
        s2.update(h2_leaf);
        let expected: [u8; 32] = s2.finalize().into();

        assert_eq!(generate_cert_chain_hash(&[&c0[..], &c1[..], &c2[..]]), expected);
        // Order matters in Merkle chain hash!
        assert_ne!(
            generate_cert_chain_hash(&[&c1[..], &c0[..], &c2[..]]),
            expected
        );
    }

    #[tokio::test]
    async fn test_tls_dynamic_ca_authority_issue_and_merkle_chain_pinning() {
        let mut reg = v2ray_core::ComponentRegistry::new();
        crate::register(&mut reg);
        let inst = v2ray_core::Instance::new(Default::default(), Arc::new(reg))
            .await
            .unwrap();
        let env = TransportEnv::standalone();

        // 1. Generate pure-Rust Root CA (`Usage::AuthorityIssue`)
        let (ca_cert_der, ca_key_der) =
            generate_self_signed_p256_cert(&["V2Ray Dynamic Root CA".into()], true).unwrap();

        let server_tls_cfg = TlsConfig {
            certificate: vec![ProtoCertificate {
                certificate: ca_cert_der.clone(),
                key: ca_key_der,
                usage: CertUsage::AuthorityIssue as i32,
                ..Default::default()
            }],
            next_protocol: vec!["h2".into(), "http/1.1".into()],
            ..Default::default()
        };
        let server_any = pack_any(&server_tls_cfg);

        // Client trusts the Root CA via `AuthorityVerify` (no system roots needed!)
        let client_tls_cfg = TlsConfig {
            server_name: "dynamic.sni.example.test".into(),
            disable_system_root: true,
            certificate: vec![ProtoCertificate {
                certificate: ca_cert_der.clone(),
                usage: CertUsage::AuthorityVerify as i32,
                ..Default::default()
            }],
            next_protocol: vec!["h2".into()],
            ..Default::default()
        };
        let client_any = pack_any(&client_tls_cfg);

        let engine = TlsSecurityEngine::new();
        let (c_raw, s_raw) = tokio::io::duplex(32768);
        let env_s = env.clone();
        let h_s = inst.handle();
        let srv_fut = tokio::spawn(async move {
            let (mut s_stream, s_meta) = engine
                .wrap_server(
                    Box::new(s_raw),
                    ConnectionMeta::default(),
                    &server_any,
                    &env_s,
                    &h_s,
                )
                .await
                .unwrap();
            assert_eq!(s_meta.sni.as_deref(), Some("dynamic.sni.example.test"));
            assert_eq!(s_meta.negotiated_alpn.as_deref(), Some("h2"));
            let mut buf = [0u8; 8];
            s_stream.read_exact(&mut buf).await.unwrap();
            s_stream.write_all(&buf).await.unwrap();
        });

        let (mut c_stream, c_meta) = TlsSecurityEngine::new()
            .wrap_client(
                Box::new(c_raw),
                ConnectionMeta::default(),
                &client_any,
                None,
                &env,
                &inst.handle(),
            )
            .await
            .unwrap();
        assert_eq!(c_meta.negotiated_alpn.as_deref(), Some("h2"));
        assert_eq!(c_meta.peer_cert_chain_der.len(), 2); // Dynamic leaf + CA!

        c_stream.write_all(b"tls-ok!!").await.unwrap();
        let mut reply = [0u8; 8];
        c_stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"tls-ok!!");
        srv_fut.await.unwrap();

        // 2. Test Cascaded Merkle Chain Pinning (`allow_insecure_if_pinned_peer_certificate`)
        let (leaf_der, leaf_key) =
            generate_self_signed_p256_cert(&["pinned.local".into()], false).unwrap();
        let chain_pin = generate_cert_chain_hash(&[&leaf_der[..], &ca_cert_der[..]]);

        let pinned_srv_any = pack_any(&TlsConfig {
            certificate: vec![ProtoCertificate {
                // Present 2-cert chain `[leaf, ca]`
                certificate: {
                    let mut pem = String::new();
                    pem.push_str(&format!(
                        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
                        BASE64_STD.encode(&leaf_der)
                    ));
                    pem.push_str(&format!(
                        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
                        BASE64_STD.encode(&ca_cert_der)
                    ));
                    pem.into_bytes()
                },
                key: leaf_key,
                usage: CertUsage::Encipherment as i32,
                ..Default::default()
            }],
            ..Default::default()
        });

        // Matching pin succeeds without root store:
        let (c2, s2) = tokio::io::duplex(16384);
        let srv_any_ok = pinned_srv_any.clone();
        let env2 = env.clone();
        let h2 = inst.handle();
        let s2_task = tokio::spawn(async move {
            TlsSecurityEngine::new()
                .wrap_server(Box::new(s2), ConnectionMeta::default(), &srv_any_ok, &env2, &h2)
                .await
                .unwrap()
        });
        let good_pin_any = pack_any(&TlsConfig {
            server_name: "pinned.local".into(),
            disable_system_root: true,
            allow_insecure_if_pinned_peer_certificate: true,
            pinned_peer_certificate_chain_sha256: vec![chain_pin.to_vec()],
            ..Default::default()
        });
        let (_client_pinned, pinned_meta) = TlsSecurityEngine::new()
            .wrap_client(
                Box::new(c2),
                ConnectionMeta::default(),
                &good_pin_any,
                None,
                &env,
                &inst.handle(),
            )
            .await
            .unwrap();
        assert_eq!(pinned_meta.peer_cert_chain_der.len(), 2);
        let _server_pinned = s2_task.await.unwrap();

        // Wrong pin MUST fail handshake!
        let (c3, s3) = tokio::io::duplex(16384);
        let env3 = env.clone();
        let h3 = inst.handle();
        let s3_task = tokio::spawn(async move {
            let _ = TlsSecurityEngine::new()
                .wrap_server(
                    Box::new(s3),
                    ConnectionMeta::default(),
                    &pinned_srv_any,
                    &env3,
                    &h3,
                )
                .await;
        });
        let bad_pin_any = pack_any(&TlsConfig {
            server_name: "pinned.local".into(),
            disable_system_root: true,
            allow_insecure_if_pinned_peer_certificate: true,
            pinned_peer_certificate_chain_sha256: vec![vec![0xAA; 32]],
            ..Default::default()
        });
        let bad_res = TlsSecurityEngine::new()
            .wrap_client(
                Box::new(c3),
                ConnectionMeta::default(),
                &bad_pin_any,
                None,
                &env,
                &inst.handle(),
            )
            .await;
        assert!(bad_res.is_err());
        let _ = s3_task.await;
    }

    #[test]
    fn test_pure_rust_quic_crypto_all_three_suites_no_panic() {
        let provider = pure_rust_crypto_provider();
        let target_suites = [
            CipherSuite::TLS13_AES_128_GCM_SHA256,
            CipherSuite::TLS13_AES_256_GCM_SHA384,
            CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
        ];

        for suite_id in target_suites {
            let t13 = provider
                .cipher_suites
                .iter()
                .find_map(|cs| match cs {
                    SupportedCipherSuite::Tls13(s) if s.common.suite == suite_id => Some(s),
                    _ => None,
                })
                .expect("TLS 1.3 cipher suite present");
            let alg = t13.quic.expect("pure-Rust QUIC alg present");
            let (pk, hp): (
                Box<dyn rustls::quic::PacketKey>,
                Box<dyn rustls::quic::HeaderProtectionKey>,
            ) = if alg.aead_key_len() == 16 {
                let keys = rustls::quic::Suite {
                    suite: t13,
                    quic: alg,
                }
                .keys(b"12345678", rustls::Side::Client, rustls::quic::Version::V1);
                (keys.local.packet, keys.local.header)
            } else {
                let key = RustlsAeadKey::from([0x33u8; 32]);
                let hp_key = RustlsAeadKey::from([0x44u8; 32]);
                (
                    alg.packet_key(key, RustlsIv::new([0x55u8; 12])),
                    alg.header_protection_key(hp_key),
                )
            };

            let header = b"quic-hdr";
            let mut buf = b"hello-quic-payload!".to_vec();
            let tag = pk.encrypt_in_place(42, header, &mut buf).unwrap();
            buf.extend_from_slice(tag.as_ref());

            let plain = pk.decrypt_in_place(42, header, &mut buf).unwrap();
            assert_eq!(plain, b"hello-quic-payload!");

            // Tampered ciphertext must return Err without panic
            let mut bad = buf.clone();
            bad[0] ^= 0xff;
            assert!(pk.decrypt_in_place(42, header, &mut bad).is_err());

            // Short buffer (< 16B tag) must return Err without panic
            let mut short = vec![0u8; 5];
            assert!(pk.decrypt_in_place(42, header, &mut short).is_err());

            // Header protection encrypt/decrypt roundtrip (including counter = 0xFFFF_FFFF)
            let sample = [0xFFu8; 16];
            let mut first = 0x41u8; // short header, 2-byte pn_len
            let mut pn = [0x12u8, 0x34u8];
            hp.encrypt_in_place(&sample, &mut first, &mut pn).unwrap();
            hp.decrypt_in_place(&sample, &mut first, &mut pn).unwrap();
            assert_eq!(first, 0x41u8);
            assert_eq!(pn, [0x12u8, 0x34u8]);
        }

        // Verify RFC 8439 Section 2.3.2 official ChaCha20 block test vector!
        let mut key = [0u8; 32];
        for (i, b) in key.iter_mut().enumerate() {
            *b = i as u8;
        }
        let nonce = [0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x4a, 0x00, 0x00, 0x00, 0x00];
        let blk = rfc8439_chacha20_block(&key, 1, &nonce);
        assert_eq!(
            &blk[0..8],
            &[0x10, 0xf1, 0xe7, 0xe4, 0xd1, 0x3b, 0x59, 0x15]
        );
    }

    #[tokio::test]
    async fn test_tls_multi_cert_sni_selection_and_server_config_cache() {
        let mut reg = v2ray_core::ComponentRegistry::new();
        crate::register(&mut reg);
        let inst = v2ray_core::Instance::new(Default::default(), Arc::new(reg))
            .await
            .unwrap();
        let env = TransportEnv::standalone();

        // Build 3 distinct static certificates: default/alpha, wildcard *.beta, and gamma
        let (alpha_der, alpha_key) =
            generate_self_signed_p256_cert(&["alpha.example.test".into()], false).unwrap();
        let (beta_der, beta_key) =
            generate_self_signed_p256_cert(&["*.beta.example.test".into()], false).unwrap();
        let (gamma_der, gamma_key) =
            generate_self_signed_p256_cert(&["gamma.example.test".into()], false).unwrap();

        let multi_srv_any = pack_any(&TlsConfig {
            certificate: vec![
                ProtoCertificate {
                    certificate: alpha_der.clone(),
                    key: alpha_key,
                    usage: CertUsage::Encipherment as i32,
                    ..Default::default()
                },
                ProtoCertificate {
                    certificate: beta_der.clone(),
                    key: beta_key,
                    usage: CertUsage::Encipherment as i32,
                    ..Default::default()
                },
                ProtoCertificate {
                    certificate: gamma_der.clone(),
                    key: gamma_key,
                    usage: CertUsage::Encipherment as i32,
                    ..Default::default()
                },
            ],
            ..Default::default()
        });

        let srv_engine = Arc::new(TlsSecurityEngine::new());
        let client_engine = Arc::new(TlsSecurityEngine::new());

        for (sni, expected_leaf) in [
            ("alpha.example.test", &alpha_der),
            ("api.beta.example.test", &beta_der),
            ("gamma.example.test", &gamma_der),
            ("unmatched.other.test", &alpha_der), // default fallback -> first cert
        ] {
            let (c_raw, s_raw) = tokio::io::duplex(16384);
            let se = Arc::clone(&srv_engine);
            let sa = multi_srv_any.clone();
            let env_s = env.clone();
            let h_s = inst.handle();
            let s_task = tokio::spawn(async move {
                se.wrap_server(Box::new(s_raw), ConnectionMeta::default(), &sa, &env_s, &h_s)
                    .await
                    .unwrap()
            });
            let c_any = pack_any(&TlsConfig {
                server_name: sni.into(),
                allow_insecure: true,
                disable_system_root: true,
                ..Default::default()
            });
            let (_c_stream, c_meta) = client_engine
                .wrap_client(
                    Box::new(c_raw),
                    ConnectionMeta::default(),
                    &c_any,
                    None,
                    &env,
                    &inst.handle(),
                )
                .await
                .unwrap();
            assert_eq!(c_meta.peer_cert_chain_der[0].as_ref(), expected_leaf.as_slice());
            let _ = s_task.await.unwrap();
        }

        // Verify cached ServerConfig preserves `issued_cache` across multiple connections!
        let (ca_der, ca_key) =
            generate_self_signed_p256_cert(&["Cache Test CA".into()], true).unwrap();
        let ca_srv_any = pack_any(&TlsConfig {
            certificate: vec![ProtoCertificate {
                certificate: ca_der,
                key: ca_key,
                usage: CertUsage::AuthorityIssue as i32,
                ..Default::default()
            }],
            ..Default::default()
        });
        let mut issued_leaves = Vec::new();
        for _ in 0..2 {
            let (c_raw, s_raw) = tokio::io::duplex(16384);
            let se = Arc::clone(&srv_engine);
            let sa = ca_srv_any.clone();
            let env_s = env.clone();
            let h_s = inst.handle();
            let s_task = tokio::spawn(async move {
                se.wrap_server(Box::new(s_raw), ConnectionMeta::default(), &sa, &env_s, &h_s)
                    .await
                    .unwrap()
            });
            let c_any = pack_any(&TlsConfig {
                server_name: "cached.sni.test".into(),
                allow_insecure: true,
                disable_system_root: true,
                ..Default::default()
            });
            let (_c_stream, c_meta) = client_engine
                .wrap_client(
                    Box::new(c_raw),
                    ConnectionMeta::default(),
                    &c_any,
                    None,
                    &env,
                    &inst.handle(),
                )
                .await
                .unwrap();
            issued_leaves.push(c_meta.peer_cert_chain_der[0].to_vec());
            let _ = s_task.await.unwrap();
        }
        // Same dynamically issued leaf cert DER returned on 2nd connection -> proves cache hit!
        assert_eq!(issued_leaves[0], issued_leaves[1]);
    }
}
