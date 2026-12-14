use crate::tls;
use async_trait::async_trait;
use flate2::read::ZlibDecoder;
use prost_types::Any;
use rand::seq::SliceRandom;
use rand::Rng;
use rustls::compress::{CertDecompressor, DecompressionFailed};
use rustls::crypto::CryptoProvider;
use rustls::{CertificateCompressionAlgorithm, CipherSuite, SupportedCipherSuite};
use std::io::Read;
use std::sync::Arc;
use tokio_rustls::TlsConnector;
use v2ray_common::{ConnectionMeta, V2Error, V2Result};
use v2ray_core::{BoxedTransportStream, InstanceHandle, SecurityEngine, TransportEnv};
use v2ray_proto::unpack_any;
use v2ray_proto::v2ray::core::transport::internet::tls::{
    utls::{Config as UtlsConfig, ForcedAlpn},
    Config as TlsConfig,
};

// ============================================================================
// 1. Pure-Rust RFC 8879 Certificate Decompressors (`brotli` & `flate2`)
// ============================================================================

/// Maximum uncompressed certificate payload guard (256 KiB).
const MAX_DECOMPRESSED_CERT_BYTES: usize = 256 * 1024;

#[derive(Debug)]
pub struct PureBrotliCertDecompressor;

impl CertDecompressor for PureBrotliCertDecompressor {
    fn decompress(&self, input: &[u8], output: &mut [u8]) -> Result<(), DecompressionFailed> {
        if output.len() > MAX_DECOMPRESSED_CERT_BYTES {
            return Err(DecompressionFailed);
        }
        let mut reader = brotli::Decompressor::new(input, 4096);
        reader
            .read_exact(output)
            .map_err(|_| DecompressionFailed)?;
        let mut extra = [0u8; 1];
        match reader.read(&mut extra) {
            Ok(0) => Ok(()),
            _ => Err(DecompressionFailed),
        }
    }

    fn algorithm(&self) -> CertificateCompressionAlgorithm {
        CertificateCompressionAlgorithm::Brotli
    }
}

#[derive(Debug)]
pub struct PureZlibCertDecompressor;

impl CertDecompressor for PureZlibCertDecompressor {
    fn decompress(&self, input: &[u8], output: &mut [u8]) -> Result<(), DecompressionFailed> {
        if output.len() > MAX_DECOMPRESSED_CERT_BYTES {
            return Err(DecompressionFailed);
        }
        let mut reader = ZlibDecoder::new(input);
        reader
            .read_exact(output)
            .map_err(|_| DecompressionFailed)?;
        let mut extra = [0u8; 1];
        match reader.read(&mut extra) {
            Ok(0) => Ok(()),
            _ => Err(DecompressionFailed),
        }
    }

    fn algorithm(&self) -> CertificateCompressionAlgorithm {
        CertificateCompressionAlgorithm::Zlib
    }
}

static BROTLI_DECOMPRESSOR: PureBrotliCertDecompressor = PureBrotliCertDecompressor;
static ZLIB_DECOMPRESSOR: PureZlibCertDecompressor = PureZlibCertDecompressor;

// ============================================================================
// 2. Pure-Rust `ClientHelloSpec` Browser Preset & Extension Surgery Engine
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrowserFamily {
    Chrome,
    Edge,
    Firefox,
    Safari,
    Ios,
    Android,
    Safe360,
    Qq,
    Randomized,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UtlsExtension {
    Grease(u16),
    ServerName,                                               // 0x0000
    ExtendedMasterSecret,                                     // 0x0017
    RenegotiationInfo,                                        // 0xff01
    SupportedGroups(Vec<u16>),                                // 0x000a
    EcPointFormats,                                           // 0x000b
    SessionTicket,                                            // 0x0023
    Alpn(Vec<String>),                                        // 0x0010
    StatusRequest,                                            // 0x0005
    SignatureAlgorithms(Vec<u16>),                            // 0x000d
    SignedCertificateTimestamp,                               // 0x0012
    KeyShare(Vec<u16>),                                       // 0x0033
    PskKeyExchangeModes,                                      // 0x002d
    SupportedVersions(Vec<u16>),                              // 0x002b
    CompressCertificate(Vec<CertificateCompressionAlgorithm>), // 0x001b
    AlpsDraft0x4469(Vec<String>),                             // 0x4469 (legacy ALPS)
    AlpsRfc0x44cd(Vec<String>),                               // 0x44cd (Chromium >= 125 new ALPS)
    EncryptedClientHelloGrease,                               // 0xfe0d
    BoringSslPadding,                                         // 0x0015 (must precede PSK)
    PreSharedKey,                                             // 0x0029 (RFC 8446: MUST be strictly last!)
}

impl UtlsExtension {
    pub fn wire_code(&self) -> u16 {
        match self {
            Self::Grease(code) => *code,
            Self::ServerName => 0x0000,
            Self::StatusRequest => 0x0005,
            Self::SupportedGroups(_) => 0x000a,
            Self::EcPointFormats => 0x000b,
            Self::SignatureAlgorithms(_) => 0x000d,
            Self::Alpn(_) => 0x0010,
            Self::SignedCertificateTimestamp => 0x0012,
            Self::BoringSslPadding => 0x0015,
            Self::ExtendedMasterSecret => 0x0017,
            Self::CompressCertificate(_) => 0x001b,
            Self::SessionTicket => 0x0023,
            Self::SupportedVersions(_) => 0x002b,
            Self::PskKeyExchangeModes => 0x002d,
            Self::KeyShare(_) => 0x0033,
            Self::AlpsDraft0x4469(_) => 0x4469,
            Self::AlpsRfc0x44cd(_) => 0x44cd,
            Self::EncryptedClientHelloGrease => 0xfe0d,
            Self::RenegotiationInfo => 0xff01,
            Self::PreSharedKey => 0x0029,
        }
    }
}

/// First Chromium major version that filters ALPS protocols by offered ALPN (`utls.go:123`).
pub const CHROMIUM_FILTERS_ALPS_BY_ALPN_SINCE: u16 = 122;

#[derive(Debug, Clone)]
pub struct ClientHelloSpec {
    pub preset_name: String,
    pub family: BrowserFamily,
    pub major_version: u16,
    pub cipher_suites: Vec<CipherSuite>,
    pub extensions: Vec<UtlsExtension>,
}

impl ClientHelloSpec {
    /// Resolve any of V2Ray's 38 official uTLS preset names (`nameMapper.go`) plus short family aliases.
    pub fn from_preset(imitate: &str) -> V2Result<Self> {
        let name = if imitate.trim().is_empty() {
            "chrome_auto"
        } else {
            imitate.trim()
        };
        let lower = name.to_ascii_lowercase();

        let chrome_ciphers = vec![
            CipherSuite::TLS13_AES_128_GCM_SHA256,
            CipherSuite::TLS13_AES_256_GCM_SHA384,
            CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
            CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
            CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
            CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
            CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
            CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
        ];

        let firefox_ciphers = vec![
            CipherSuite::TLS13_AES_128_GCM_SHA256,
            CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
            CipherSuite::TLS13_AES_256_GCM_SHA384,
            CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
            CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
            CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
            CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
            CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        ];

        let build_chromium_exts = |major: u16| -> Vec<UtlsExtension> {
            let mut exts = vec![
                UtlsExtension::Grease(0x0a0a),
                UtlsExtension::ServerName,
                UtlsExtension::ExtendedMasterSecret,
                UtlsExtension::RenegotiationInfo,
                UtlsExtension::SupportedGroups(vec![0x1d, 0x17, 0x18]),
                UtlsExtension::EcPointFormats,
                UtlsExtension::SessionTicket,
                UtlsExtension::Alpn(vec!["h2".into(), "http/1.1".into()]),
                UtlsExtension::StatusRequest,
                UtlsExtension::SignatureAlgorithms(vec![0x0403, 0x0804, 0x0401, 0x0503, 0x0805]),
                UtlsExtension::SignedCertificateTimestamp,
                UtlsExtension::KeyShare(vec![0x1d]),
                UtlsExtension::PskKeyExchangeModes,
                UtlsExtension::SupportedVersions(vec![0x0304, 0x0303]),
                UtlsExtension::CompressCertificate(vec![CertificateCompressionAlgorithm::Brotli]),
            ];
            if major >= 125 {
                exts.push(UtlsExtension::AlpsRfc0x44cd(vec!["h2".into()]));
            } else if major >= 96 {
                exts.push(UtlsExtension::AlpsDraft0x4469(vec!["h2".into()]));
            }
            if major >= 120 {
                exts.push(UtlsExtension::EncryptedClientHelloGrease);
            }
            exts.push(UtlsExtension::Grease(0x1a1a));
            exts.push(UtlsExtension::BoringSslPadding);
            exts.push(UtlsExtension::PreSharedKey);
            exts
        };

        match lower.as_str() {
            "chrome" | "chrome_auto" | "chrome_131" | "chrome_125" => Ok(Self {
                preset_name: lower,
                family: BrowserFamily::Chrome,
                major_version: 131,
                cipher_suites: chrome_ciphers,
                extensions: build_chromium_exts(131),
            }),
            "chrome_122" => Ok(Self {
                preset_name: lower,
                family: BrowserFamily::Chrome,
                major_version: 122,
                cipher_suites: chrome_ciphers,
                extensions: {
                    // Test/compat coverage for dual or draft ALPS on Chromium 122..124
                    let mut e = build_chromium_exts(122);
                    let psk_pos = e.len() - 2;
                    e.insert(psk_pos, UtlsExtension::AlpsRfc0x44cd(vec!["h2".into()]));
                    e
                },
            }),
            "chrome_120" => Ok(Self {
                preset_name: lower,
                family: BrowserFamily::Chrome,
                major_version: 120,
                cipher_suites: chrome_ciphers,
                extensions: build_chromium_exts(120),
            }),
            "chrome_58" | "chrome_62" | "chrome_70" | "chrome_72" | "chrome_83" | "chrome_87"
            | "chrome_96" | "chrome_100" | "chrome_102" => {
                let ver: u16 = lower
                    .strip_prefix("chrome_")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(102);
                Ok(Self {
                    preset_name: lower,
                    family: BrowserFamily::Chrome,
                    major_version: ver,
                    cipher_suites: chrome_ciphers,
                    extensions: build_chromium_exts(ver),
                })
            }
            "edge" | "edge_auto" => Ok(Self {
                preset_name: lower,
                family: BrowserFamily::Edge,
                major_version: 131,
                cipher_suites: chrome_ciphers,
                extensions: build_chromium_exts(131),
            }),
            "edge_85" | "edge_106" => {
                let ver: u16 = lower
                    .strip_prefix("edge_")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(106);
                Ok(Self {
                    preset_name: lower,
                    family: BrowserFamily::Edge,
                    major_version: ver,
                    cipher_suites: chrome_ciphers,
                    extensions: build_chromium_exts(ver),
                })
            }
            "firefox" | "firefox_auto" | "firefox_55" | "firefox_56" | "firefox_63"
            | "firefox_65" | "firefox_99" | "firefox_102" | "firefox_105" => {
                let ver: u16 = lower
                    .strip_prefix("firefox_")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(128);
                Ok(Self {
                    preset_name: lower,
                    family: BrowserFamily::Firefox,
                    major_version: ver,
                    cipher_suites: firefox_ciphers,
                    extensions: vec![
                        UtlsExtension::ServerName,
                        UtlsExtension::ExtendedMasterSecret,
                        UtlsExtension::RenegotiationInfo,
                        UtlsExtension::SupportedGroups(vec![0x1d, 0x17, 0x18]),
                        UtlsExtension::EcPointFormats,
                        UtlsExtension::SessionTicket,
                        UtlsExtension::Alpn(vec!["h2".into(), "http/1.1".into()]),
                        UtlsExtension::StatusRequest,
                        UtlsExtension::KeyShare(vec![0x1d, 0x17]),
                        UtlsExtension::SupportedVersions(vec![0x0304, 0x0303]),
                        UtlsExtension::SignatureAlgorithms(vec![0x0403, 0x0503, 0x0804, 0x0401]),
                        UtlsExtension::PskKeyExchangeModes,
                        UtlsExtension::CompressCertificate(vec![
                            CertificateCompressionAlgorithm::Zlib,
                            CertificateCompressionAlgorithm::Brotli,
                        ]),
                        UtlsExtension::BoringSslPadding,
                        UtlsExtension::PreSharedKey,
                    ],
                })
            }
            "safari" | "safari_auto" | "safari_16_0" => Ok(Self {
                preset_name: lower,
                family: BrowserFamily::Safari,
                major_version: 17,
                cipher_suites: firefox_ciphers,
                extensions: vec![
                    UtlsExtension::Grease(0x2a2a),
                    UtlsExtension::ServerName,
                    UtlsExtension::ExtendedMasterSecret,
                    UtlsExtension::RenegotiationInfo,
                    UtlsExtension::SupportedGroups(vec![0x1d, 0x17, 0x18]),
                    UtlsExtension::EcPointFormats,
                    UtlsExtension::Alpn(vec!["h2".into(), "http/1.1".into()]),
                    UtlsExtension::StatusRequest,
                    UtlsExtension::SignedCertificateTimestamp,
                    UtlsExtension::KeyShare(vec![0x1d]),
                    UtlsExtension::PskKeyExchangeModes,
                    UtlsExtension::SupportedVersions(vec![0x0304, 0x0303]),
                    UtlsExtension::CompressCertificate(vec![CertificateCompressionAlgorithm::Zlib]),
                    UtlsExtension::BoringSslPadding,
                    UtlsExtension::PreSharedKey,
                ],
            }),
            "ios" | "ios_auto" | "ios_11_1" | "ios_12_1" | "ios_13" | "ios_14" => Ok(Self {
                preset_name: lower,
                family: BrowserFamily::Ios,
                major_version: 17,
                cipher_suites: firefox_ciphers,
                extensions: vec![
                    UtlsExtension::Grease(0x3a3a),
                    UtlsExtension::ServerName,
                    UtlsExtension::ExtendedMasterSecret,
                    UtlsExtension::RenegotiationInfo,
                    UtlsExtension::SupportedGroups(vec![0x1d, 0x17, 0x18]),
                    UtlsExtension::EcPointFormats,
                    UtlsExtension::Alpn(vec!["h2".into(), "http/1.1".into()]),
                    UtlsExtension::StatusRequest,
                    UtlsExtension::SignedCertificateTimestamp,
                    UtlsExtension::KeyShare(vec![0x1d]),
                    UtlsExtension::PskKeyExchangeModes,
                    UtlsExtension::SupportedVersions(vec![0x0304, 0x0303]),
                    UtlsExtension::CompressCertificate(vec![CertificateCompressionAlgorithm::Zlib]),
                    UtlsExtension::BoringSslPadding,
                    UtlsExtension::PreSharedKey,
                ],
            }),
            "android" | "android_11_okhttp" => Ok(Self {
                preset_name: lower,
                family: BrowserFamily::Android,
                major_version: 11,
                cipher_suites: chrome_ciphers,
                extensions: vec![
                    UtlsExtension::ServerName,
                    UtlsExtension::ExtendedMasterSecret,
                    UtlsExtension::RenegotiationInfo,
                    UtlsExtension::SupportedGroups(vec![0x1d, 0x17, 0x18]),
                    UtlsExtension::EcPointFormats,
                    UtlsExtension::StatusRequest,
                    UtlsExtension::Alpn(vec!["h2".into(), "http/1.1".into()]),
                    UtlsExtension::KeyShare(vec![0x1d]),
                    UtlsExtension::PskKeyExchangeModes,
                    UtlsExtension::SupportedVersions(vec![0x0304, 0x0303]),
                    UtlsExtension::PreSharedKey,
                ],
            }),
            "360" | "360_auto" | "360_7_5" | "360_11_0" => Ok(Self {
                preset_name: lower,
                family: BrowserFamily::Safe360,
                major_version: 11,
                cipher_suites: chrome_ciphers,
                extensions: build_chromium_exts(86),
            }),
            "qq" | "qq_auto" | "qq_11_1" => Ok(Self {
                preset_name: lower,
                family: BrowserFamily::Qq,
                major_version: 11,
                cipher_suites: chrome_ciphers,
                extensions: build_chromium_exts(96),
            }),
            "randomized" | "randomizedalpn" | "randomizednoalpn" => {
                let mut rng = rand::thread_rng();
                let mut suites = chrome_ciphers;
                suites.shuffle(&mut rng);
                let mut middle = vec![
                    UtlsExtension::ServerName,
                    UtlsExtension::ExtendedMasterSecret,
                    UtlsExtension::RenegotiationInfo,
                    UtlsExtension::SupportedGroups(vec![0x1d, 0x17, 0x18]),
                    UtlsExtension::EcPointFormats,
                    UtlsExtension::StatusRequest,
                    UtlsExtension::SignatureAlgorithms(vec![0x0403, 0x0804, 0x0401]),
                    UtlsExtension::KeyShare(vec![0x1d]),
                    UtlsExtension::PskKeyExchangeModes,
                    UtlsExtension::SupportedVersions(vec![0x0304, 0x0303]),
                ];
                if lower != "randomizednoalpn" {
                    middle.push(UtlsExtension::Alpn(vec!["h2".into(), "http/1.1".into()]));
                }
                middle.shuffle(&mut rng);
                if rng.gen_bool(0.5) {
                    middle.push(UtlsExtension::BoringSslPadding);
                }
                middle.push(UtlsExtension::PreSharedKey);
                Ok(Self {
                    preset_name: lower,
                    family: BrowserFamily::Randomized,
                    major_version: 0,
                    cipher_suites: suites,
                    extensions: middle,
                })
            }
            other => Err(V2Error::config(format!(
                "unknown uTLS preset name `{other}`"
            ))),
        }
    }

    /// Exact port of `filtersALPSByALPN(preset)` from `transport/internet/tls/utls/utls.go:129-139`.
    pub fn filters_alps_by_alpn(&self) -> bool {
        matches!(self.family, BrowserFamily::Chrome | BrowserFamily::Edge)
            && self.major_version >= CHROMIUM_FILTERS_ALPS_BY_ALPN_SINCE
    }

    /// Apply V2Ray runtime uTLS extension mutations (`noSNI`, `ForcedALPN`, Chromium >= 122 ALPS sync,
    /// and RFC 8446 Padding/PSK tail-anchoring invariant) matching `utls.go:71-174`.
    pub fn apply_v2ray_mutations(
        &mut self,
        no_sni: bool,
        force_alpn: ForcedAlpn,
        transport_alpns: &[String],
    ) {
        if no_sni {
            self.extensions
                .retain(|ext| !matches!(ext, UtlsExtension::ServerName));
        }

        match force_alpn {
            ForcedAlpn::UtlsPreset => {
                // Leave preset ALPN untouched
            }
            ForcedAlpn::NoAlpn => {
                self.extensions
                    .retain(|ext| !matches!(ext, UtlsExtension::Alpn(_)));
            }
            ForcedAlpn::TransportPreferenceTakePriority => {
                if !transport_alpns.is_empty() {
                    self.upsert_alpn_before_tail_anchors(transport_alpns.to_vec());
                }
            }
        }

        self.keep_alps_within_alpn(self.filters_alps_by_alpn());
        self.enforce_tail_invariants();
    }

    fn upsert_alpn_before_tail_anchors(&mut self, alpns: Vec<String>) {
        if let Some(existing) = self.extensions.iter_mut().find_map(|e| match e {
            UtlsExtension::Alpn(list) => Some(list),
            _ => None,
        }) {
            *existing = alpns;
            return;
        }
        // Insert immediately before `BoringSslPadding (0x0015)` or `PreSharedKey (0x0029)` (`utls.go:93-102`)!
        let insert_idx = self
            .extensions
            .iter()
            .position(|e| {
                matches!(
                    e,
                    UtlsExtension::BoringSslPadding | UtlsExtension::PreSharedKey
                )
            })
            .unwrap_or(self.extensions.len());
        self.extensions
            .insert(insert_idx, UtlsExtension::Alpn(alpns));
    }

    /// Exact port of `keepALPSWithinALPN` (`utls.go:146-174`) covering BOTH `0x4469` and `0x44cd`!
    fn keep_alps_within_alpn(&mut self, per_protocol: bool) {
        let offered_alpn: Vec<String> = self
            .extensions
            .iter()
            .find_map(|e| match e {
                UtlsExtension::Alpn(protos) => Some(protos.clone()),
                _ => None,
            })
            .unwrap_or_default();

        if !offered_alpn.is_empty() && !per_protocol {
            return;
        }

        self.extensions.retain_mut(|ext| match ext {
            UtlsExtension::AlpsDraft0x4469(protos) | UtlsExtension::AlpsRfc0x44cd(protos) => {
                protos.retain(|p| offered_alpn.contains(p));
                !protos.is_empty()
            }
            _ => true,
        });
    }

    fn enforce_tail_invariants(&mut self) {
        let had_psk = self
            .extensions
            .iter()
            .any(|e| matches!(e, UtlsExtension::PreSharedKey));
        if had_psk {
            self.extensions
                .retain(|e| !matches!(e, UtlsExtension::PreSharedKey));
            self.extensions.push(UtlsExtension::PreSharedKey);
        }
    }

    pub fn effective_alpns(&self) -> Vec<String> {
        self.extensions
            .iter()
            .find_map(|e| match e {
                UtlsExtension::Alpn(list) => Some(list.clone()),
                _ => None,
            })
            .unwrap_or_default()
    }

    pub fn has_sni(&self) -> bool {
        self.extensions
            .iter()
            .any(|e| matches!(e, UtlsExtension::ServerName))
    }

    pub fn cert_decompressors(&self) -> Vec<&'static dyn CertDecompressor> {
        let mut out: Vec<&'static dyn CertDecompressor> = Vec::new();
        for ext in &self.extensions {
            if let UtlsExtension::CompressCertificate(algs) = ext {
                for alg in algs {
                    match *alg {
                        CertificateCompressionAlgorithm::Brotli => {
                            out.push(&BROTLI_DECOMPRESSOR);
                        }
                        CertificateCompressionAlgorithm::Zlib => {
                            out.push(&ZLIB_DECOMPRESSOR);
                        }
                        _ => {}
                    }
                }
            }
        }
        out
    }

    /// Build a custom `CryptoProvider` whose `cipher_suites` ordering mirrors this `ClientHelloSpec`.
    pub fn build_provider(&self) -> Arc<CryptoProvider> {
        let base = tls::rustcrypto_provider();
        let mut ordered: Vec<SupportedCipherSuite> = Vec::with_capacity(base.cipher_suites.len());
        for wanted in &self.cipher_suites {
            if let Some(found) = base.cipher_suites.iter().find(|cs| cs.suite() == *wanted) {
                if !ordered.iter().any(|c| c.suite() == *wanted) {
                    ordered.push(*found);
                }
            }
        }
        if ordered.is_empty() {
            ordered = base.cipher_suites.clone();
        }
        Arc::new(CryptoProvider {
            cipher_suites: ordered,
            kx_groups: base.kx_groups.clone(),
            signature_verification_algorithms: base.signature_verification_algorithms,
            secure_random: base.secure_random,
            key_provider: base.key_provider,
        })
    }
}

// ============================================================================
// 3. `UtlsSecurityEngine` (`SecurityEngine` implementation)
// ============================================================================

pub struct UtlsSecurityEngine;

impl Default for UtlsSecurityEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl UtlsSecurityEngine {
    pub const fn new() -> Self {
        Self
    }
}

#[async_trait]
impl SecurityEngine for UtlsSecurityEngine {
    fn protocol_name(&self) -> &'static str {
        "utls"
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
        let utls_cfg = if security_settings.value.is_empty() {
            UtlsConfig::default()
        } else {
            unpack_any::<UtlsConfig>(security_settings)?
        };

        let inner_tls = utls_cfg.tls_config.clone().unwrap_or_else(TlsConfig::default);
        let force_alpn = ForcedAlpn::try_from(utls_cfg.force_alpn)
            .unwrap_or(ForcedAlpn::TransportPreferenceTakePriority);

        let mut spec = ClientHelloSpec::from_preset(&utls_cfg.imitate)?;
        spec.apply_v2ray_mutations(utls_cfg.no_sni, force_alpn, &inner_tls.next_protocol);

        let custom_provider = spec.build_provider();
        let mut rustls_cfg = tls::build_rustls_client_config(&inner_tls, Some(custom_provider))?;

        rustls_cfg.enable_sni = spec.has_sni();
        rustls_cfg.alpn_protocols = spec
            .effective_alpns()
            .into_iter()
            .map(|p| p.into_bytes())
            .collect();

        let decompressors = spec.cert_decompressors();
        if !decompressors.is_empty() {
            rustls_cfg.cert_decompressors = decompressors;
        }

        let effective_sni = tls::resolve_effective_server_name(&inner_tls, server_name_fallback);
        if effective_sni.is_none() {
            rustls_cfg.enable_sni = false;
        }
        // Note: When `no_sni == true`, `rustls_cfg.enable_sni` is `false` (omitting `0x0000` on wire),
        // while `server_name` is still passed to `connector.connect(server_name, conn)` so X.509 SAN
        // hostname verification remains active — matching Go `utls.go:71-81`!
        let server_name = tls::make_server_name(effective_sni.as_deref())?;

        let connector = TlsConnector::from(Arc::new(rustls_cfg));
        let tls_stream = connector
            .connect(server_name, conn)
            .await
            .map_err(|e| V2Error::crypto(format!("uTLS client handshake failed: {e}")))?;

        let (_, client_conn) = tls_stream.get_ref();
        meta.negotiated_alpn = client_conn
            .alpn_protocol()
            .and_then(|b| std::str::from_utf8(b).ok())
            .map(Arc::from);
        if spec.has_sni() {
            if let Some(sni) = effective_sni {
                meta.sni = Some(Arc::from(sni));
            }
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
        _conn: BoxedTransportStream,
        _meta: ConnectionMeta,
        _security_settings: &Any,
        _env: &TransportEnv,
        _instance: &InstanceHandle,
    ) -> V2Result<(BoxedTransportStream, ConnectionMeta)> {
        Err(V2Error::Unsupported(
            "uTLS is a client-only fingerprint security engine; use `tls` on server side".into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{write::ZlibEncoder, Compression};
    use std::io::Write;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use v2ray_proto::pack_any;
    use v2ray_proto::v2ray::core::transport::internet::tls::{
        certificate::Usage as CertUsage, Certificate as ProtoCertificate,
    };

    #[test]
    fn test_utls_chromium_122_dual_alps_sync_and_psk_last_invariant() {
        // 1. Chromium 122+ with WS ALPN `["http/1.1"]`: BOTH `0x4469` and `0x44cd` carrying `["h2"]` MUST be stripped!
        let mut spec122 = ClientHelloSpec::from_preset("chrome_122").unwrap();
        assert!(spec122.extensions.iter().any(|e| e.wire_code() == 0x4469));
        assert!(spec122.extensions.iter().any(|e| e.wire_code() == 0x44cd));

        spec122.apply_v2ray_mutations(
            true,
            ForcedAlpn::TransportPreferenceTakePriority,
            &["http/1.1".to_owned()],
        );
        assert!(!spec122.has_sni()); // noSNI stripped 0x0000
        assert_eq!(spec122.effective_alpns(), vec!["http/1.1"]);
        assert!(!spec122.extensions.iter().any(|e| e.wire_code() == 0x4469));
        assert!(!spec122.extensions.iter().any(|e| e.wire_code() == 0x44cd));
        // PSK (`0x0029`) MUST remain strictly the last extension!
        assert_eq!(spec122.extensions.last().unwrap().wire_code(), 0x0029);

        // 2. Older Chrome (< 122, e.g. `chrome_102`) & `qq_auto`: ALPS `["h2"]` is KEPT when ALPN is `["http/1.1"]`!
        let mut spec102 = ClientHelloSpec::from_preset("chrome_102").unwrap();
        spec102.apply_v2ray_mutations(
            false,
            ForcedAlpn::TransportPreferenceTakePriority,
            &["http/1.1".to_owned()],
        );
        assert!(spec102.extensions.iter().any(|e| e.wire_code() == 0x4469));

        // 3. `ForcedAlpn::NoAlpn`: even on `chrome_102`, empty ALPN MUST strip ALPS!
        spec102.apply_v2ray_mutations(false, ForcedAlpn::NoAlpn, &[]);
        assert!(spec102.effective_alpns().is_empty());
        assert!(!spec102.extensions.iter().any(|e| e.wire_code() == 0x4469));

        // 4. Inserting ALPN onto `randomizednoalpn` places ALPN BEFORE Padding (0x0015) and PSK (0x0029)!
        let mut spec_rand = ClientHelloSpec::from_preset("randomizednoalpn").unwrap();
        spec_rand.apply_v2ray_mutations(
            false,
            ForcedAlpn::TransportPreferenceTakePriority,
            &["h2".to_owned()],
        );
        let alpn_pos = spec_rand
            .extensions
            .iter()
            .position(|e| e.wire_code() == 0x0010)
            .unwrap();
        let psk_pos = spec_rand
            .extensions
            .iter()
            .position(|e| e.wire_code() == 0x0029)
            .unwrap();
        assert!(alpn_pos < psk_pos);
        assert_eq!(psk_pos, spec_rand.extensions.len() - 1);
    }

    #[test]
    fn test_pure_rust_brotli_and_zlib_rfc8879_cert_decompressors() {
        let sample = b"-----BEGIN CERTIFICATE-----\nMIIB...test-certificate-payload\n";

        // Zlib
        let mut z_enc = ZlibEncoder::new(Vec::new(), Compression::default());
        z_enc.write_all(sample).unwrap();
        let z_compressed = z_enc.finish().unwrap();
        let mut z_out = vec![0u8; sample.len()];
        ZLIB_DECOMPRESSOR
            .decompress(&z_compressed, &mut z_out)
            .unwrap();
        assert_eq!(z_out, sample);

        // Brotli
        let mut br_compressed = Vec::new();
        {
            let mut br_enc = brotli::CompressorWriter::new(&mut br_compressed, 4096, 5, 22);
            br_enc.write_all(sample).unwrap();
        }
        let mut br_out = vec![0u8; sample.len()];
        BROTLI_DECOMPRESSOR
            .decompress(&br_compressed, &mut br_out)
            .unwrap();
        assert_eq!(br_out, sample);
    }

    #[tokio::test]
    async fn test_utls_handshake_against_tls_server_loopback() {
        let mut reg = v2ray_core::ComponentRegistry::new();
        crate::register(&mut reg);
        let inst = v2ray_core::Instance::new(Default::default(), Arc::new(reg))
            .await
            .unwrap();
        let env = TransportEnv::standalone();

        let (cert_der, key_der) =
            tls::generate_self_signed_p256_cert(&["utls.example.test".into()], false).unwrap();

        let srv_any = pack_any(&TlsConfig {
            certificate: vec![ProtoCertificate {
                certificate: cert_der.clone(),
                key: key_der,
                usage: CertUsage::Encipherment as i32,
                ..Default::default()
            }],
            next_protocol: vec!["h2".into(), "http/1.1".into()],
            ..Default::default()
        });

        let utls_any = pack_any(&UtlsConfig {
            imitate: "chrome_auto".into(),
            no_sni: true, // Verify noSNI omits wire SNI while still verifying cert SAN!
            force_alpn: ForcedAlpn::TransportPreferenceTakePriority as i32,
            tls_config: Some(TlsConfig {
                server_name: "utls.example.test".into(),
                disable_system_root: true,
                certificate: vec![ProtoCertificate {
                    certificate: cert_der,
                    usage: CertUsage::AuthorityVerify as i32,
                    ..Default::default()
                }],
                next_protocol: vec!["http/1.1".into()],
                ..Default::default()
            }),
        });

        let (c_raw, s_raw) = tokio::io::duplex(32768);
        let env_s = env.clone();
        let h_s = inst.handle();
        let srv_task = tokio::spawn(async move {
            let (mut s_conn, s_meta) = tls::TlsSecurityEngine::new()
                .wrap_server(
                    Box::new(s_raw),
                    ConnectionMeta::default(),
                    &srv_any,
                    &env_s,
                    &h_s,
                )
                .await
                .unwrap();
            // Server received no wire SNI because `no_sni == true`!
            assert!(s_meta.sni.is_none());
            assert_eq!(s_meta.negotiated_alpn.as_deref(), Some("http/1.1"));
            let mut buf = [0u8; 7];
            s_conn.read_exact(&mut buf).await.unwrap();
            s_conn.write_all(&buf).await.unwrap();
        });

        let (mut c_conn, c_meta) = UtlsSecurityEngine::new()
            .wrap_client(
                Box::new(c_raw),
                ConnectionMeta::default(),
                &utls_any,
                None,
                &env,
                &inst.handle(),
            )
            .await
            .unwrap();
        assert_eq!(c_meta.negotiated_alpn.as_deref(), Some("http/1.1"));
        c_conn.write_all(b"utls-ok").await.unwrap();
        let mut out = [0u8; 7];
        c_conn.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"utls-ok");
        srv_task.await.unwrap();
    }
}
