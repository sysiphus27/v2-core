pub mod customizer;

pub use customizer::{
    is_grease, parse_client_hello, FirefoxKeyShareSelector, ParsedClientHello,
    UtlsClientHelloCustomizer, FIREFOX_KX_SELECTOR, GREASE_VALUES,
};

use crate::tls;
use async_trait::async_trait;
use flate2::read::ZlibDecoder;
use prost_types::Any;
use rand::seq::SliceRandom;
use rand::Rng;
use rustls::compress::{CertDecompressor, DecompressionFailed};
use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::{
    CertificateCompressionAlgorithm, CipherSuite, ClientConfig, SupportedCipherSuite,
};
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
                    let tail_pos = e.len().saturating_sub(3);
                    e.insert(tail_pos, UtlsExtension::AlpsRfc0x44cd(vec!["h2".into()]));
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
                    UtlsExtension::SignatureAlgorithms(vec![0x0403, 0x0804, 0x0401, 0x0503, 0x0805]),
                    UtlsExtension::SignedCertificateTimestamp,
                    UtlsExtension::KeyShare(vec![0x1d]),
                    UtlsExtension::PskKeyExchangeModes,
                    UtlsExtension::SupportedVersions(vec![0x0304, 0x0303]),
                    UtlsExtension::CompressCertificate(vec![CertificateCompressionAlgorithm::Zlib]),
                    UtlsExtension::Grease(0x4a4a),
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
                    UtlsExtension::SignatureAlgorithms(vec![0x0403, 0x0804, 0x0401, 0x0503, 0x0805]),
                    UtlsExtension::SignedCertificateTimestamp,
                    UtlsExtension::KeyShare(vec![0x1d]),
                    UtlsExtension::PskKeyExchangeModes,
                    UtlsExtension::SupportedVersions(vec![0x0304, 0x0303]),
                    UtlsExtension::CompressCertificate(vec![CertificateCompressionAlgorithm::Zlib]),
                    UtlsExtension::Grease(0x5a5a),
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
                    UtlsExtension::SessionTicket,
                    UtlsExtension::StatusRequest,
                    UtlsExtension::SignatureAlgorithms(vec![0x0403, 0x0804, 0x0401, 0x0503, 0x0805]),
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
                let use_grease = rng.gen_bool(0.5);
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
                if rng.gen_bool(0.5) {
                    middle.push(UtlsExtension::SessionTicket);
                }
                if rng.gen_bool(0.5) {
                    middle.push(UtlsExtension::SignedCertificateTimestamp);
                }
                if lower != "randomizednoalpn" {
                    middle.push(UtlsExtension::Alpn(vec!["h2".into(), "http/1.1".into()]));
                }
                middle.shuffle(&mut rng);
                let mut extensions = Vec::with_capacity(middle.len() + 4);
                if use_grease {
                    extensions.push(UtlsExtension::Grease(0x0a0a));
                }
                extensions.extend(middle);
                if use_grease {
                    extensions.push(UtlsExtension::Grease(0x1a1a));
                }
                if rng.gen_bool(0.5) {
                    extensions.push(UtlsExtension::BoringSslPadding);
                }
                extensions.push(UtlsExtension::PreSharedKey);
                Ok(Self {
                    preset_name: lower,
                    family: BrowserFamily::Randomized,
                    major_version: 0,
                    cipher_suites: suites,
                    extensions,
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
        // Insert immediately before trailing `[Grease, BoringSslPadding, PreSharedKey]` anchors (`utls.go:93-102`)!
        let mut insert_idx = self
            .extensions
            .iter()
            .position(|e| {
                matches!(
                    e,
                    UtlsExtension::BoringSslPadding | UtlsExtension::PreSharedKey
                )
            })
            .unwrap_or(self.extensions.len());
        if insert_idx > 1 && matches!(self.extensions[insert_idx - 1], UtlsExtension::Grease(_)) {
            insert_idx -= 1;
        }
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

    /// Returns `true` if this preset emits RFC 8701 GREASE codepoints on the wire.
    pub fn uses_grease(&self) -> bool {
        self.extensions
            .iter()
            .any(|e| matches!(e, UtlsExtension::Grease(_)))
    }

    /// Returns `true` if this preset randomly permutes middle extensions per handshake
    /// (Chrome 106+, Edge 106+, and Randomized presets).
    pub fn permutes_extensions(&self) -> bool {
        match self.family {
            BrowserFamily::Chrome | BrowserFamily::Edge => self.major_version >= 106,
            BrowserFamily::Randomized => true,
            _ => false,
        }
    }

    /// Key-share named group codes requested by this preset (e.g., `[0x1d, 0x17]` for Firefox).
    pub fn key_share_groups(&self) -> &[u16] {
        self.extensions
            .iter()
            .find_map(|e| match e {
                UtlsExtension::KeyShare(groups) => Some(groups.as_slice()),
                _ => None,
            })
            .unwrap_or(&[])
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

    /// Build a custom `CryptoProvider` whose `cipher_suites` and `kx_groups` ordering
    /// mirror this `ClientHelloSpec`.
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

        let wanted_groups: &[u16] = self
            .extensions
            .iter()
            .find_map(|e| match e {
                UtlsExtension::SupportedGroups(groups) => Some(groups.as_slice()),
                _ => None,
            })
            .unwrap_or(&[]);
        let mut ordered_kx: Vec<&'static dyn SupportedKxGroup> =
            Vec::with_capacity(base.kx_groups.len());
        for &code in wanted_groups {
            if let Some(found) = base
                .kx_groups
                .iter()
                .find(|g| u16::from(g.name()) == code)
            {
                if !ordered_kx.iter().any(|g| g.name() == found.name()) {
                    ordered_kx.push(*found);
                }
            }
        }
        if ordered_kx.is_empty() {
            ordered_kx = base.kx_groups.clone();
        }

        Arc::new(CryptoProvider {
            cipher_suites: ordered,
            kx_groups: ordered_kx,
            signature_verification_algorithms: base.signature_verification_algorithms,
            secure_random: base.secure_random,
            key_provider: base.key_provider,
        })
    }
}

/// Build a pure-Rust `rustls::ClientConfig` configured with the uTLS preset's cipher suites,
/// key-share selector (including Firefox dual key share), certificate decompressors, ALPN/SNI
/// settings, and wire-level [`UtlsClientHelloCustomizer`].
pub fn build_utls_client_config(
    inner_tls: &TlsConfig,
    spec: &ClientHelloSpec,
    no_sni: bool,
    has_effective_sni: bool,
) -> V2Result<ClientConfig> {
    let custom_provider = spec.build_provider();
    let mut rustls_cfg = tls::build_rustls_client_config(inner_tls, Some(custom_provider))?;

    let effective_no_sni = no_sni || !spec.has_sni();
    rustls_cfg.enable_sni = !effective_no_sni && has_effective_sni;
    rustls_cfg.alpn_protocols = spec
        .effective_alpns()
        .into_iter()
        .map(|p| p.into_bytes())
        .collect();

    let decompressors = spec.cert_decompressors();
    if !decompressors.is_empty() {
        rustls_cfg.cert_decompressors = decompressors;
    }

    if spec.key_share_groups().len() >= 2 {
        rustls_cfg.kx_selector = &FIREFOX_KX_SELECTOR;
    }

    rustls_cfg.client_hello_customizer = Some(Arc::new(UtlsClientHelloCustomizer::new(
        spec.clone(),
        effective_no_sni,
    )));

    Ok(rustls_cfg)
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

        let effective_sni = tls::resolve_effective_server_name(&inner_tls, server_name_fallback);
        let rustls_cfg = build_utls_client_config(
            &inner_tls,
            &spec,
            utls_cfg.no_sni,
            effective_sni.is_some(),
        )?;

        // Note: When `no_sni == true`, `rustls_cfg.enable_sni` is `false` and the customizer omits
        // `0x0000` on wire, while `server_name` is still passed to `connector.connect(server_name, conn)`
        // so X.509 SAN hostname verification remains active — matching Go `utls.go:71-81`!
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

    // ========================================================================
    // Wire-Capture Helpers & Comprehensive DEV-01 uTLS Wire Parity Tests
    // ========================================================================

    use crate::utls::customizer::{
        EXT_ALPN, EXT_ALPS_DRAFT, EXT_ALPS_RFC, EXT_COMPRESS_CERTIFICATE, EXT_ECH,
        EXT_EC_POINT_FORMATS, EXT_EXTENDED_MASTER_SECRET, EXT_KEY_SHARE, EXT_PADDING,
        EXT_PRE_SHARED_KEY, EXT_PSK_KEY_EXCHANGE_MODES, EXT_RENEGOTIATION_INFO, EXT_SCT,
        EXT_SERVER_NAME, EXT_SESSION_TICKET, EXT_SIGNATURE_ALGORITHMS, EXT_STATUS_REQUEST,
        EXT_SUPPORTED_GROUPS, EXT_SUPPORTED_VERSIONS,
    };
    use rustls::client::{ClientHelloCustomContext, ClientHelloCustomizer};
    use std::pin::Pin;
    use std::sync::Mutex;
    use std::task::{Context as TaskContext, Poll};
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
    use tokio_rustls::TlsAcceptor;
    use v2ray_proto::v2ray::core::transport::internet::tls::config::TlsVersion;

    struct CapturingStream<S> {
        inner: S,
        captured: Arc<Mutex<Vec<u8>>>,
        limit: usize,
    }

    impl<S> CapturingStream<S> {
        fn new(inner: S, captured: Arc<Mutex<Vec<u8>>>, limit: usize) -> Self {
            Self {
                inner,
                captured,
                limit,
            }
        }
    }

    impl<S: AsyncRead + Unpin> AsyncRead for CapturingStream<S> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut TaskContext<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl<S: AsyncWrite + Unpin> AsyncWrite for CapturingStream<S> {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut TaskContext<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            let poll = Pin::new(&mut self.inner).poll_write(cx, buf);
            if let Poll::Ready(Ok(n)) = &poll {
                let mut guard = self.captured.lock().unwrap();
                if guard.len() < self.limit {
                    let take = (*n).min(self.limit - guard.len());
                    guard.extend_from_slice(&buf[..take]);
                }
            }
            poll
        }

        fn poll_flush(
            mut self: Pin<&mut Self>,
            cx: &mut TaskContext<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut TaskContext<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    fn extract_client_hello_from_records(wire: &[u8]) -> Vec<u8> {
        assert!(wire.len() >= 9, "captured wire too short: {}", wire.len());
        assert_eq!(wire[0], 0x16, "first TLS record must be Handshake (0x16)");
        let rec_len = u16::from_be_bytes([wire[3], wire[4]]) as usize;
        assert!(
            wire.len() >= 5 + rec_len,
            "captured wire truncated: {} < {}",
            wire.len(),
            5 + rec_len
        );
        let hs = &wire[5..5 + rec_len];
        assert_eq!(hs[0], 0x01, "handshake message must be ClientHello (0x01)");
        let hs_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | (hs[3] as usize);
        assert_eq!(hs.len(), 4 + hs_len);
        hs.to_vec()
    }

    fn ext_data<'a>(ch: &'a ParsedClientHello<'a>, code: u16) -> Option<&'a [u8]> {
        ch.extensions
            .iter()
            .find(|(ty, _)| *ty == code)
            .map(|(_, d)| *d)
    }

    fn parse_u16_list_with_u16_len(raw: &[u8]) -> Vec<u16> {
        let len = u16::from_be_bytes([raw[0], raw[1]]) as usize;
        assert_eq!(raw.len(), 2 + len);
        assert_eq!(len % 2, 0);
        raw[2..]
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect()
    }

    fn parse_u16_list_with_u8_len(raw: &[u8]) -> Vec<u16> {
        let len = raw[0] as usize;
        assert_eq!(raw.len(), 1 + len);
        assert_eq!(len % 2, 0);
        raw[1..]
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect()
    }

    fn parse_key_share_entries(raw: &[u8]) -> Vec<(u16, Vec<u8>)> {
        let len = u16::from_be_bytes([raw[0], raw[1]]) as usize;
        assert_eq!(raw.len(), 2 + len);
        let mut pos = 2;
        let mut out = Vec::new();
        while pos < raw.len() {
            let group = u16::from_be_bytes([raw[pos], raw[pos + 1]]);
            let kex_len = u16::from_be_bytes([raw[pos + 2], raw[pos + 3]]) as usize;
            pos += 4;
            let kex = raw[pos..pos + kex_len].to_vec();
            pos += kex_len;
            out.push((group, kex));
        }
        assert_eq!(pos, raw.len());
        out
    }

    fn parse_protocol_name_list(raw: &[u8]) -> Vec<String> {
        let len = u16::from_be_bytes([raw[0], raw[1]]) as usize;
        assert_eq!(raw.len(), 2 + len);
        let mut pos = 2;
        let mut out = Vec::new();
        while pos < raw.len() {
            let plen = raw[pos] as usize;
            pos += 1;
            out.push(String::from_utf8(raw[pos..pos + plen].to_vec()).unwrap());
            pos += plen;
        }
        assert_eq!(pos, raw.len());
        out
    }

    async fn run_wire_capture_handshake(
        imitate: &str,
        no_sni: bool,
        force_alpn: ForcedAlpn,
        client_alpns: Vec<String>,
        client_max_ver: TlsVersion,
        server_max_ver: TlsVersion,
    ) -> (Vec<u8>, Option<String>, rustls::ProtocolVersion) {
        let (cert_der, key_der) =
            tls::generate_self_signed_p256_cert(&["wire.utls.test".into()], false).unwrap();

        let srv_cfg = tls::build_rustls_server_config(
            &TlsConfig {
                certificate: vec![ProtoCertificate {
                    certificate: cert_der.clone(),
                    key: key_der,
                    usage: CertUsage::Encipherment as i32,
                    ..Default::default()
                }],
                next_protocol: vec!["h2".into(), "http/1.1".into()],
                max_version: server_max_ver as i32,
                ..Default::default()
            },
            None,
        )
        .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(srv_cfg));

        let inner_tls = TlsConfig {
            server_name: "wire.utls.test".into(),
            disable_system_root: true,
            certificate: vec![ProtoCertificate {
                certificate: cert_der,
                usage: CertUsage::AuthorityVerify as i32,
                ..Default::default()
            }],
            next_protocol: client_alpns,
            max_version: client_max_ver as i32,
            ..Default::default()
        };

        let mut spec = ClientHelloSpec::from_preset(imitate).unwrap();
        spec.apply_v2ray_mutations(no_sni, force_alpn, &inner_tls.next_protocol);
        let rustls_cfg = build_utls_client_config(&inner_tls, &spec, no_sni, true).unwrap();
        let connector = TlsConnector::from(Arc::new(rustls_cfg));

        let (c_raw, s_raw) = tokio::io::duplex(32768);
        let captured = Arc::new(Mutex::new(Vec::<u8>::new()));
        let c_tap = CapturingStream::new(c_raw, Arc::clone(&captured), 4096);

        let srv_task = tokio::spawn(async move {
            let mut s_stream = acceptor.accept(s_raw).await.unwrap();
            let mut buf = [0u8; 14];
            s_stream.read_exact(&mut buf).await.unwrap();
            s_stream.write_all(&buf).await.unwrap();
            s_stream.flush().await.unwrap();
        });

        let server_name = tls::make_server_name(Some("wire.utls.test")).unwrap();
        let mut c_stream = connector.connect(server_name, c_tap).await.unwrap();
        let (_, conn) = c_stream.get_ref();
        let negotiated_alpn = conn
            .alpn_protocol()
            .and_then(|b| std::str::from_utf8(b).ok())
            .map(ToOwned::to_owned);
        let negotiated_ver = conn.protocol_version().unwrap();

        c_stream.write_all(b"wire-utls-test").await.unwrap();
        c_stream.flush().await.unwrap();
        let mut echo = [0u8; 14];
        c_stream.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"wire-utls-test");
        srv_task.await.unwrap();

        let wire = captured.lock().unwrap().clone();
        let ch_bytes = extract_client_hello_from_records(&wire);
        (ch_bytes, negotiated_alpn, negotiated_ver)
    }

    #[tokio::test]
    async fn test_wire_chrome_auto_full_tls13_handshake_and_extensions() {
        let (ch_bytes, alpn, ver) = run_wire_capture_handshake(
            "chrome_auto",
            false,
            ForcedAlpn::UtlsPreset,
            vec![],
            TlsVersion::Default,
            TlsVersion::Default,
        )
        .await;
        assert_eq!(ver, rustls::ProtocolVersion::TLSv1_3);
        assert_eq!(alpn.as_deref(), Some("h2"));

        let ch = parse_client_hello(&ch_bytes).expect("valid Chrome ClientHello");

        // 1. GREASE cipher suite strictly first; SCSV 0x00ff stripped because 0xff01 is emitted.
        assert!(is_grease(ch.cipher_suites[0]), "first cipher suite must be GREASE");
        assert!(
            !ch.cipher_suites.contains(&0x00ff),
            "0x00ff SCSV must be stripped when 0xff01 is emitted"
        );

        // 2. Leading GREASE ext (empty) & trailing GREASE ext ([0x00], distinct).
        let (first_ty, first_data) = ch.extensions[0];
        assert!(is_grease(first_ty), "first extension must be GREASE");
        assert!(first_data.is_empty(), "grease_ext1 must have empty payload");

        let grease_exts: Vec<(u16, &[u8])> = ch
            .extensions
            .iter()
            .copied()
            .filter(|(ty, _)| is_grease(*ty))
            .collect();
        assert_eq!(grease_exts.len(), 2, "Chrome must emit exactly 2 GREASE extensions");
        assert_ne!(
            grease_exts[0].0, grease_exts[1].0,
            "grease_ext1 and grease_ext2 must be distinct"
        );
        assert_eq!(grease_exts[1].1, &[0x00], "grease_ext2 must have [0x00] payload");

        // 3. SupportedGroups GREASE matches KeyShare GREASE!
        let groups = parse_u16_list_with_u16_len(ext_data(&ch, EXT_SUPPORTED_GROUPS).unwrap());
        assert!(is_grease(groups[0]), "first supported_group must be GREASE");
        assert_eq!(&groups[1..], &[0x001d, 0x0017, 0x0018]);

        let key_shares = parse_key_share_entries(ext_data(&ch, EXT_KEY_SHARE).unwrap());
        assert_eq!(key_shares.len(), 2, "Chrome sends GREASE + X25519 key shares");
        assert_eq!(
            key_shares[0].0, groups[0],
            "key_share GREASE group must match supported_groups GREASE group"
        );
        assert_eq!(key_shares[0].1, vec![0x00]);
        assert_eq!(key_shares[1].0, 0x001d);
        assert_eq!(key_shares[1].1.len(), 32);

        // 4. SupportedVersions has GREASE prepended before TLS 1.3 & TLS 1.2.
        let versions = parse_u16_list_with_u8_len(ext_data(&ch, EXT_SUPPORTED_VERSIONS).unwrap());
        assert!(is_grease(versions[0]), "first supported_version must be GREASE");
        assert_eq!(&versions[1..], &[0x0304, 0x0303]);

        // 5. Required Chrome extensions: SCT, ALPS 0x44cd, ECH GREASE, RenegotiationInfo,
        //    CompressCertificate (Brotli), EMS, SessionTicket, SNI, ALPN.
        assert!(ext_data(&ch, EXT_SERVER_NAME).is_some());
        assert_eq!(ext_data(&ch, EXT_SCT), Some(&[][..]));
        assert_eq!(ext_data(&ch, EXT_RENEGOTIATION_INFO), Some(&[0x00][..]));
        assert_eq!(ext_data(&ch, EXT_EXTENDED_MASTER_SECRET), Some(&[][..]));
        assert_eq!(ext_data(&ch, EXT_SESSION_TICKET), Some(&[][..]));
        assert_eq!(ext_data(&ch, EXT_EC_POINT_FORMATS), Some(&[0x01, 0x00][..]));
        assert_eq!(
            parse_protocol_name_list(ext_data(&ch, EXT_ALPN).unwrap()),
            vec!["h2", "http/1.1"]
        );
        assert_eq!(
            parse_protocol_name_list(ext_data(&ch, EXT_ALPS_RFC).unwrap()),
            vec!["h2"]
        );
        assert!(ext_data(&ch, EXT_ALPS_DRAFT).is_none());
        assert_eq!(
            ext_data(&ch, EXT_COMPRESS_CERTIFICATE),
            Some(&[0x02, 0x00, 0x02][..]) // length=2, Brotli=0x0002
        );

        // Verify RFC 9849 GREASE ECH outer structure.
        let ech = ext_data(&ch, EXT_ECH).expect("chrome_auto must emit 0xfe0d ECH GREASE");
        assert_eq!(ech[0], 0x00); // outer
        assert_eq!(&ech[1..5], &[0x00, 0x01, 0x00, 0x01]); // HKDF-SHA256 / AES-128-GCM
        let enc_len = u16::from_be_bytes([ech[6], ech[7]]) as usize;
        assert_eq!(enc_len, 32);
        let payload_len = u16::from_be_bytes([ech[40], ech[41]]);
        assert!([144, 176, 208, 240].contains(&payload_len));
        assert_eq!(ech.len(), 42 + payload_len as usize);

        // 6. BoringSSL 512B padding invariant: body length is NEVER in 256..=511.
        let body_len = ch_bytes.len() - 4;
        assert!(
            body_len < 256 || body_len >= 512,
            "BoringSSL padding must eliminate 256..=511 body lengths, got {body_len}"
        );
        if let Some(pad) = ext_data(&ch, EXT_PADDING) {
            assert!(pad.iter().all(|&b| b == 0));
            assert_eq!(ch.extensions.last().unwrap().0, EXT_PADDING);
        }

        // 7. Also verify `chrome_102` (no ECH GREASE, unpadded body ~300B) ALWAYS emits 0x0015
        //    padding to EXACTLY 512 bytes AND emits legacy draft ALPS 0x4469!
        let (ch102_bytes, alpn102, ver102) = run_wire_capture_handshake(
            "chrome_102",
            false,
            ForcedAlpn::UtlsPreset,
            vec![],
            TlsVersion::Default,
            TlsVersion::Default,
        )
        .await;
        assert_eq!(ver102, rustls::ProtocolVersion::TLSv1_3);
        assert_eq!(alpn102.as_deref(), Some("h2"));
        assert_eq!(
            ch102_bytes.len() - 4,
            512,
            "chrome_102 ClientHello body must be padded to exactly 512 bytes"
        );
        let ch102 = parse_client_hello(&ch102_bytes).unwrap();
        let pad102 = ext_data(&ch102, EXT_PADDING).expect("chrome_102 must emit 0x0015 padding");
        assert!(!pad102.is_empty() && pad102.iter().all(|&b| b == 0));
        assert_eq!(ch102.extensions.last().unwrap().0, EXT_PADDING);
        assert_eq!(
            parse_protocol_name_list(ext_data(&ch102, EXT_ALPS_DRAFT).unwrap()),
            vec!["h2"]
        );
    }

    #[tokio::test]
    async fn test_wire_firefox_auto_dual_key_shares_no_grease_and_order() {
        let (ch_bytes, alpn, ver) = run_wire_capture_handshake(
            "firefox_auto",
            false,
            ForcedAlpn::UtlsPreset,
            vec![],
            TlsVersion::Default,
            TlsVersion::Default,
        )
        .await;
        assert_eq!(ver, rustls::ProtocolVersion::TLSv1_3);
        assert_eq!(alpn.as_deref(), Some("h2"));

        let ch = parse_client_hello(&ch_bytes).expect("valid Firefox ClientHello");

        // 1. ZERO GREASE anywhere!
        assert!(
            !ch.cipher_suites.iter().any(|&cs| is_grease(cs)),
            "Firefox must NOT emit GREASE cipher suite"
        );
        assert!(!ch.cipher_suites.contains(&0x00ff));
        assert!(
            !ch.extensions.iter().any(|(ty, _)| is_grease(*ty)),
            "Firefox must NOT emit GREASE extensions"
        );

        let groups = parse_u16_list_with_u16_len(ext_data(&ch, EXT_SUPPORTED_GROUPS).unwrap());
        assert!(!groups.iter().any(|&g| is_grease(g)));
        assert_eq!(groups, vec![0x001d, 0x0017, 0x0018]);

        let versions = parse_u16_list_with_u8_len(ext_data(&ch, EXT_SUPPORTED_VERSIONS).unwrap());
        assert!(!versions.iter().any(|&v| is_grease(v)));
        assert_eq!(versions, vec![0x0304, 0x0303]);

        // 2. Dual key shares: X25519 (32B) + secp256r1 (65B uncompressed SEC1)!
        let key_shares = parse_key_share_entries(ext_data(&ch, EXT_KEY_SHARE).unwrap());
        assert_eq!(
            key_shares.len(),
            2,
            "Firefox must offer dual key shares [X25519, secp256r1]"
        );
        assert_eq!(key_shares[0].0, 0x001d);
        assert_eq!(key_shares[0].1.len(), 32);
        assert_eq!(key_shares[1].0, 0x0017);
        assert_eq!(key_shares[1].1.len(), 65);

        // 3. Exact Firefox custom extension ordering (non-permuted)!
        let ext_types: Vec<u16> = ch.extensions.iter().map(|(ty, _)| *ty).collect();
        let expected_prefix = vec![
            EXT_SERVER_NAME,
            EXT_EXTENDED_MASTER_SECRET,
            EXT_RENEGOTIATION_INFO,
            EXT_SUPPORTED_GROUPS,
            EXT_EC_POINT_FORMATS,
            EXT_SESSION_TICKET,
            EXT_ALPN,
            EXT_STATUS_REQUEST,
            EXT_KEY_SHARE,
            EXT_SUPPORTED_VERSIONS,
            EXT_SIGNATURE_ALGORITHMS,
            EXT_PSK_KEY_EXCHANGE_MODES,
            EXT_COMPRESS_CERTIFICATE,
        ];
        assert!(
            ext_types.starts_with(&expected_prefix),
            "Firefox extension order mismatch: got {ext_types:04x?}, expected prefix {expected_prefix:04x?}"
        );
        // CompressCertificate offers Zlib + Brotli in Firefox order.
        assert_eq!(
            ext_data(&ch, EXT_COMPRESS_CERTIFICATE),
            Some(&[0x04, 0x00, 0x01, 0x00, 0x02][..])
        );
    }

    #[tokio::test]
    async fn test_wire_safari_ios_edge_android_360_qq_randomized_handshakes() {
        for preset in [
            "safari_auto",
            "ios_auto",
            "edge_auto",
            "android_11_okhttp",
            "360_auto",
            "qq_auto",
            "randomized",
            "randomizedalpn",
            "randomizednoalpn",
        ] {
            let (ch_bytes, alpn, ver) = run_wire_capture_handshake(
                preset,
                false,
                ForcedAlpn::UtlsPreset,
                vec![],
                TlsVersion::Default,
                TlsVersion::Default,
            )
            .await;
            assert_eq!(
                ver,
                rustls::ProtocolVersion::TLSv1_3,
                "preset {preset} must complete TLS 1.3 handshake"
            );
            let ch = parse_client_hello(&ch_bytes).expect("valid parsed ClientHello");
            assert!(
                ext_data(&ch, EXT_SERVER_NAME).is_some(),
                "preset {preset} must send SNI when no_sni=false"
            );
            assert_eq!(
                ext_data(&ch, EXT_RENEGOTIATION_INFO),
                Some(&[0x00][..]),
                "preset {preset} must emit RenegotiationInfo"
            );
            assert!(
                ext_data(&ch, EXT_SIGNATURE_ALGORITHMS).is_some(),
                "preset {preset} must emit SignatureAlgorithms"
            );

            match preset {
                "safari_auto" | "ios_auto" => {
                    assert!(is_grease(ch.cipher_suites[0]));
                    assert_eq!(ext_data(&ch, EXT_SCT), Some(&[][..]));
                    assert_eq!(
                        ext_data(&ch, EXT_COMPRESS_CERTIFICATE),
                        Some(&[0x02, 0x00, 0x01][..]) // Zlib
                    );
                    assert_eq!(alpn.as_deref(), Some("h2"));
                }
                "android_11_okhttp" => {
                    assert!(!ch.cipher_suites.iter().any(|&c| is_grease(c)));
                    assert!(!ch.extensions.iter().any(|(t, _)| is_grease(*t)));
                    assert_eq!(alpn.as_deref(), Some("h2"));
                }
                "randomizednoalpn" => {
                    assert!(
                        ext_data(&ch, EXT_ALPN).is_none(),
                        "randomizednoalpn must omit ALPN on wire"
                    );
                    assert!(alpn.is_none());
                }
                _ => {
                    assert_eq!(alpn.as_deref(), Some("h2"));
                }
            }
        }
    }

    #[tokio::test]
    async fn test_wire_no_sni_omits_0x0000_and_handshakes() {
        for preset in ["chrome_auto", "firefox_auto"] {
            let (ch_bytes, alpn, ver) = run_wire_capture_handshake(
                preset,
                true,
                ForcedAlpn::TransportPreferenceTakePriority,
                vec!["http/1.1".into()],
                TlsVersion::Default,
                TlsVersion::Default,
            )
            .await;
            assert_eq!(ver, rustls::ProtocolVersion::TLSv1_3);
            assert_eq!(alpn.as_deref(), Some("http/1.1"));

            let ch = parse_client_hello(&ch_bytes).unwrap();
            assert!(
                ext_data(&ch, EXT_SERVER_NAME).is_none(),
                "{preset} with no_sni=true must NOT emit 0x0000 SNI on wire"
            );
            if preset == "chrome_auto" {
                // Chromium >= 122 filters ALPS ["h2"] out when ALPN is ["http/1.1"]!
                assert!(
                    ext_data(&ch, EXT_ALPS_RFC).is_none(),
                    "chrome_auto with ALPN http/1.1 must strip h2 ALPS on wire"
                );
            }
        }
    }

    fn build_synthetic_rustls_client_hello(
        include_sni: bool,
        key_shares: &[(u16, &[u8])],
        cookie: Option<&[u8]>,
        psk_payload: Option<&[u8]>,
    ) -> Vec<u8> {
        let mut exts: Vec<(u16, Vec<u8>)> = Vec::new();
        if include_sni {
            // host_name = "hrr.test" (8B)
            let mut sni = Vec::new();
            sni.extend_from_slice(&11u16.to_be_bytes());
            sni.push(0x00);
            sni.extend_from_slice(&8u16.to_be_bytes());
            sni.extend_from_slice(b"hrr.test");
            exts.push((EXT_SERVER_NAME, sni));
        }
        exts.push((EXT_EXTENDED_MASTER_SECRET, vec![]));
        exts.push((
            EXT_SUPPORTED_GROUPS,
            vec![0x00, 0x06, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18],
        ));
        exts.push((EXT_EC_POINT_FORMATS, vec![0x01, 0x00]));
        exts.push((EXT_ALPN, vec![0x00, 0x03, 0x02, b'h', b'2']));
        exts.push((EXT_STATUS_REQUEST, vec![0x01, 0x00, 0x00, 0x00, 0x00]));
        exts.push((
            EXT_SIGNATURE_ALGORITHMS,
            vec![0x00, 0x06, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01],
        ));
        exts.push((EXT_SUPPORTED_VERSIONS, vec![0x04, 0x03, 0x04, 0x03, 0x03]));
        exts.push((EXT_PSK_KEY_EXCHANGE_MODES, vec![0x01, 0x01]));
        exts.push((EXT_COMPRESS_CERTIFICATE, vec![0x02, 0x00, 0x02]));

        let mut ks_inner = Vec::new();
        for &(grp, kex) in key_shares {
            ks_inner.extend_from_slice(&grp.to_be_bytes());
            ks_inner.extend_from_slice(&(kex.len() as u16).to_be_bytes());
            ks_inner.extend_from_slice(kex);
        }
        let mut ks = Vec::with_capacity(2 + ks_inner.len());
        ks.extend_from_slice(&(ks_inner.len() as u16).to_be_bytes());
        ks.extend_from_slice(&ks_inner);
        exts.push((EXT_KEY_SHARE, ks));

        if let Some(c) = cookie {
            let mut ck = Vec::with_capacity(2 + c.len());
            ck.extend_from_slice(&(c.len() as u16).to_be_bytes());
            ck.extend_from_slice(c);
            exts.push((0x002c, ck));
        }

        if let Some(psk) = psk_payload {
            exts.push((EXT_PRE_SHARED_KEY, psk.to_vec()));
        }

        let mut ext_bytes = Vec::new();
        for (ty, data) in exts {
            ext_bytes.extend_from_slice(&ty.to_be_bytes());
            ext_bytes.extend_from_slice(&(data.len() as u16).to_be_bytes());
            ext_bytes.extend_from_slice(&data);
        }

        let ciphers: &[u16] = &[0x1301, 0x1302, 0x1303, 0xc02b, 0x00ff];
        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // legacy_version
        body.extend_from_slice(&[0x42u8; 32]); // random
        body.push(32);
        body.extend_from_slice(&[0x11u8; 32]); // session_id
        body.extend_from_slice(&((ciphers.len() * 2) as u16).to_be_bytes());
        for &cs in ciphers {
            body.extend_from_slice(&cs.to_be_bytes());
        }
        body.push(1);
        body.push(0); // compression null
        body.extend_from_slice(&(ext_bytes.len() as u16).to_be_bytes());
        body.extend_from_slice(&ext_bytes);

        let mut out = Vec::with_capacity(4 + body.len());
        out.push(0x01);
        out.push(((body.len() >> 16) & 0xff) as u8);
        out.push(((body.len() >> 8) & 0xff) as u8);
        out.push((body.len() & 0xff) as u8);
        out.extend_from_slice(&body);
        out
    }

    #[test]
    fn test_hrr_ch2_determinism_no_grease_keyshare_cookie_and_psk_last_padding() {
        let seed = [0x5au8; 32];
        // Synthetic PSK extension payload: identities (10B) + binders (2B len + 1B len + 32B = 35B)
        let mut psk_payload = Vec::new();
        psk_payload.extend_from_slice(&12u16.to_be_bytes()); // identities_len
        psk_payload.extend_from_slice(&6u16.to_be_bytes()); // id_len
        psk_payload.extend_from_slice(b"ticket");
        psk_payload.extend_from_slice(&0x01020304u32.to_be_bytes()); // obfuscated_ticket_age
        let binder_start = psk_payload.len();
        psk_payload.extend_from_slice(&33u16.to_be_bytes()); // binders_len
        psk_payload.push(32); // binder[0].len
        psk_payload.extend_from_slice(&[0xabu8; 32]); // placeholder binder bytes
        let psk_binder_len = psk_payload.len() - binder_start;
        assert_eq!(psk_binder_len, 35);

        // 1. Chrome auto CH1 vs HRR CH2 with identical handshake_seed.
        let spec = ClientHelloSpec::from_preset("chrome_auto").unwrap();
        let customizer = UtlsClientHelloCustomizer::new(spec, false);

        let x25519_pub = [0x22u8; 32];
        let p256_pub = [0x04u8; 65];
        let mut ch1_bytes = build_synthetic_rustls_client_hello(
            true,
            &[(0x001d, &x25519_pub)],
            None,
            Some(&psk_payload),
        );
        let meta1 = customizer.customize_client_hello(
            &mut ch1_bytes,
            &ClientHelloCustomContext {
                is_retry: false,
                handshake_seed: seed,
                psk_binder_len,
            },
        );
        assert!(meta1.emitted_grease_ech);
        assert!(meta1.extra_sent_extensions.contains(&EXT_ECH));
        assert!(meta1.extra_sent_extensions.contains(&EXT_ALPS_RFC));
        assert!(meta1.extra_sent_extensions.contains(&EXT_SCT));
        assert!(meta1.extra_sent_extensions.contains(&EXT_RENEGOTIATION_INFO));
        assert!(meta1.extra_sent_extensions.contains(&EXT_SESSION_TICKET));

        let mut ch2_bytes = build_synthetic_rustls_client_hello(
            true,
            &[(0x0017, &p256_pub)],
            Some(b"hrr-cookie-bytes"),
            Some(&psk_payload),
        );
        let meta2 = customizer.customize_client_hello(
            &mut ch2_bytes,
            &ClientHelloCustomContext {
                is_retry: true,
                handshake_seed: seed,
                psk_binder_len,
            },
        );
        assert!(meta2.emitted_grease_ech);

        let ch1 = parse_client_hello(&ch1_bytes).unwrap();
        let ch2 = parse_client_hello(&ch2_bytes).unwrap();

        // Identical GREASE values across CH1 & HRR CH2!
        assert_eq!(ch1.cipher_suites[0], ch2.cipher_suites[0]);
        assert_eq!(ch1.extensions[0], ch2.extensions[0]); // grease_ext1
        let g1_groups = parse_u16_list_with_u16_len(ext_data(&ch1, EXT_SUPPORTED_GROUPS).unwrap());
        let g2_groups = parse_u16_list_with_u16_len(ext_data(&ch2, EXT_SUPPORTED_GROUPS).unwrap());
        assert_eq!(g1_groups[0], g2_groups[0]); // grease_group
        let v1 = parse_u16_list_with_u8_len(ext_data(&ch1, EXT_SUPPORTED_VERSIONS).unwrap());
        let v2 = parse_u16_list_with_u8_len(ext_data(&ch2, EXT_SUPPORTED_VERSIONS).unwrap());
        assert_eq!(v1[0], v2[0]); // grease_version

        // Identical ECH GREASE payload across CH1 & HRR CH2!
        assert_eq!(ext_data(&ch1, EXT_ECH), ext_data(&ch2, EXT_ECH));

        // Identical permuted middle extension ordering across CH1 & HRR CH2!
        let common_order_1: Vec<u16> = ch1
            .extensions
            .iter()
            .map(|(t, _)| *t)
            .filter(|t| *t != 0x002c && *t != EXT_PADDING && *t != EXT_PRE_SHARED_KEY)
            .collect();
        let common_order_2: Vec<u16> = ch2
            .extensions
            .iter()
            .map(|(t, _)| *t)
            .filter(|t| *t != 0x002c && *t != EXT_PADDING && *t != EXT_PRE_SHARED_KEY)
            .collect();
        assert_eq!(common_order_1, common_order_2);

        // CH1 key_share has GREASE + X25519; HRR CH2 key_share has ONLY secp256r1 (NO GREASE)!
        let ks1 = parse_key_share_entries(ext_data(&ch1, EXT_KEY_SHARE).unwrap());
        assert_eq!(ks1.len(), 2);
        assert_eq!(ks1[0].0, g1_groups[0]);
        assert_eq!(ks1[1].0, 0x001d);

        let ks2 = parse_key_share_entries(ext_data(&ch2, EXT_KEY_SHARE).unwrap());
        assert_eq!(ks2.len(), 1, "HRR CH2 key_share MUST NOT prepend GREASE!");
        assert_eq!(ks2[0].0, 0x0017);
        assert_eq!(ks2[0].1.len(), 65);

        // HRR cookie (0x002c) preserved in CH2!
        assert!(ext_data(&ch2, 0x002c).is_some());

        // PreSharedKey (0x0029) MUST be strictly LAST and trailing binder bytes untouched!
        assert_eq!(ch1.extensions.last().unwrap().0, EXT_PRE_SHARED_KEY);
        assert_eq!(ch1.extensions.last().unwrap().1, psk_payload.as_slice());
        assert_eq!(
            &ch1_bytes[ch1_bytes.len() - psk_binder_len..],
            &psk_payload[binder_start..]
        );
        assert_eq!(ch2.extensions.last().unwrap().0, EXT_PRE_SHARED_KEY);
        assert_eq!(ch2.extensions.last().unwrap().1, psk_payload.as_slice());
        assert_eq!(
            &ch2_bytes[ch2_bytes.len() - psk_binder_len..],
            &psk_payload[binder_start..]
        );

        // 2. Verify BoringSSL 512-byte padding sits IMMEDIATELY BEFORE 0x0029 (PreSharedKey)
        //    and total body length (including PSK) == EXACTLY 512 bytes!
        let spec102 = ClientHelloSpec::from_preset("chrome_102").unwrap();
        let cust102 = UtlsClientHelloCustomizer::new(spec102, false);
        let mut padded_psk_ch = build_synthetic_rustls_client_hello(
            true,
            &[(0x001d, &x25519_pub)],
            None,
            Some(&psk_payload),
        );
        cust102.customize_client_hello(
            &mut padded_psk_ch,
            &ClientHelloCustomContext {
                is_retry: false,
                handshake_seed: seed,
                psk_binder_len,
            },
        );
        assert_eq!(
            padded_psk_ch.len() - 4,
            512,
            "body length including padding + PSK must be exactly 512 bytes"
        );
        let parsed_padded = parse_client_hello(&padded_psk_ch).unwrap();
        let n = parsed_padded.extensions.len();
        assert_eq!(parsed_padded.extensions[n - 1].0, EXT_PRE_SHARED_KEY);
        assert_eq!(parsed_padded.extensions[n - 1].1, psk_payload.as_slice());
        assert_eq!(
            parsed_padded.extensions[n - 2].0,
            EXT_PADDING,
            "0x0015 padding MUST immediately precede 0x0029 PreSharedKey"
        );
        assert!(parsed_padded.extensions[n - 2].1.iter().all(|&b| b == 0));

        // 3. Verify malformed ClientHello inputs return safely without panicking or mutating.
        for bad in [
            vec![],
            vec![0x02, 0x00, 0x00, 0x00],
            vec![0x01, 0x00, 0x00, 0x10, 0x03, 0x03],
        ] {
            let mut buf = bad.clone();
            let meta = cust102.customize_client_hello(
                &mut buf,
                &ClientHelloCustomContext {
                    is_retry: false,
                    handshake_seed: seed,
                    psk_binder_len: 0,
                },
            );
            assert_eq!(buf, bad);
            assert!(meta.extra_sent_extensions.is_empty());
            assert!(!meta.emitted_grease_ech);
        }
    }

    #[tokio::test]
    async fn test_wire_tls12_server_handshake_with_chrome_auto() {
        // Case 1: Default chrome_auto client (TLS 1.3 + 1.2) connecting to TLS 1.2-only server.
        let (ch_bytes, alpn, ver) = run_wire_capture_handshake(
            "chrome_auto",
            false,
            ForcedAlpn::UtlsPreset,
            vec![],
            TlsVersion::Default,
            TlsVersion::Tls12,
        )
        .await;
        assert_eq!(ver, rustls::ProtocolVersion::TLSv1_2);
        assert_eq!(alpn.as_deref(), Some("h2"));
        let ch = parse_client_hello(&ch_bytes).unwrap();
        assert_eq!(ext_data(&ch, EXT_EXTENDED_MASTER_SECRET), Some(&[][..]));
        assert_eq!(ext_data(&ch, EXT_RENEGOTIATION_INFO), Some(&[0x00][..]));
        assert_eq!(ext_data(&ch, EXT_SESSION_TICKET), Some(&[][..]));

        // Case 2: TLS 1.2-only chrome_auto client connecting to TLS 1.2 server.
        let (ch12_bytes, alpn12, ver12) = run_wire_capture_handshake(
            "chrome_auto",
            false,
            ForcedAlpn::UtlsPreset,
            vec![],
            TlsVersion::Tls12,
            TlsVersion::Tls12,
        )
        .await;
        assert_eq!(ver12, rustls::ProtocolVersion::TLSv1_2);
        assert_eq!(alpn12.as_deref(), Some("h2"));
        let ch12 = parse_client_hello(&ch12_bytes).unwrap();
        assert_eq!(ext_data(&ch12, EXT_EXTENDED_MASTER_SECRET), Some(&[][..]));
        assert_eq!(ext_data(&ch12, EXT_RENEGOTIATION_INFO), Some(&[0x00][..]));
        assert!(
            ext_data(&ch12, EXT_ALPS_RFC).is_none(),
            "TLS 1.2-only ClientHello must not emit TLS 1.3-only ALPS"
        );
        assert!(
            ext_data(&ch12, EXT_ECH).is_none(),
            "TLS 1.2-only ClientHello must not emit TLS 1.3-only ECH"
        );
    }

    #[test]
    fn test_all_37_official_presets_build_valid_specs_and_configs() {
        const OFFICIAL_37_PRESETS: [&str; 37] = [
            "randomized",
            "randomizedalpn",
            "randomizednoalpn",
            "firefox_auto",
            "firefox_55",
            "firefox_56",
            "firefox_63",
            "firefox_65",
            "firefox_99",
            "firefox_102",
            "firefox_105",
            "chrome_auto",
            "chrome_58",
            "chrome_62",
            "chrome_70",
            "chrome_72",
            "chrome_83",
            "chrome_87",
            "chrome_96",
            "chrome_100",
            "chrome_102",
            "ios_auto",
            "ios_11_1",
            "ios_12_1",
            "ios_13",
            "ios_14",
            "android_11_okhttp",
            "edge_auto",
            "edge_85",
            "edge_106",
            "safari_auto",
            "safari_16_0",
            "360_auto",
            "360_7_5",
            "360_11_0",
            "qq_auto",
            "qq_11_1",
        ];

        let inner_tls = TlsConfig {
            server_name: "preset.example.test".into(),
            disable_system_root: true,
            allow_insecure: true,
            ..Default::default()
        };

        for name in OFFICIAL_37_PRESETS {
            let mut spec = ClientHelloSpec::from_preset(name)
                .unwrap_or_else(|e| panic!("preset `{name}` failed: {e}"));
            spec.apply_v2ray_mutations(false, ForcedAlpn::UtlsPreset, &[]);
            let cfg = build_utls_client_config(&inner_tls, &spec, false, true)
                .unwrap_or_else(|e| panic!("config for `{name}` failed: {e}"));
            assert!(
                cfg.client_hello_customizer.is_some(),
                "preset `{name}` must attach client_hello_customizer"
            );
        }
    }

    fn extract_all_client_hellos_from_records(wire: &[u8]) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        let mut pos = 0;
        while pos + 5 <= wire.len() {
            let content_type = wire[pos];
            let rec_len = u16::from_be_bytes([wire[pos + 3], wire[pos + 4]]) as usize;
            if pos + 5 + rec_len > wire.len() {
                break;
            }
            let payload = &wire[pos + 5..pos + 5 + rec_len];
            pos += 5 + rec_len;
            if content_type == 0x16 && payload.len() >= 4 && payload[0] == 0x01 {
                let hs_len = ((payload[1] as usize) << 16)
                    | ((payload[2] as usize) << 8)
                    | (payload[3] as usize);
                if payload.len() == 4 + hs_len {
                    out.push(payload.to_vec());
                }
            }
        }
        out
    }

    #[tokio::test]
    async fn test_wire_real_tls13_hrr_ch1_and_ch2_end_to_end() {
        let (cert_der, key_der) =
            tls::generate_self_signed_p256_cert(&["hrr.utls.test".into()], false).unwrap();

        // Server ONLY supports secp256r1 -> forces a real TLS 1.3 HelloRetryRequest against Chrome's X25519 CH1!
        let base_provider = tls::rustcrypto_provider();
        let p256_only_provider = Arc::new(CryptoProvider {
            cipher_suites: base_provider.cipher_suites.clone(),
            kx_groups: base_provider
                .kx_groups
                .iter()
                .copied()
                .filter(|g| g.name() == rustls::NamedGroup::secp256r1)
                .collect(),
            signature_verification_algorithms: base_provider.signature_verification_algorithms,
            secure_random: base_provider.secure_random,
            key_provider: base_provider.key_provider,
        });
        let certs = tls::parse_certs_pem_or_der(&cert_der).unwrap();
        let key = tls::parse_private_key_pem_or_der(&key_der).unwrap();
        let mut srv_cfg = rustls::ServerConfig::builder_with_provider(p256_only_provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap();
        srv_cfg.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(srv_cfg));

        let inner_tls = TlsConfig {
            server_name: "hrr.utls.test".into(),
            disable_system_root: true,
            certificate: vec![ProtoCertificate {
                certificate: cert_der,
                usage: CertUsage::AuthorityVerify as i32,
                ..Default::default()
            }],
            ..Default::default()
        };
        let mut spec = ClientHelloSpec::from_preset("chrome_auto").unwrap();
        spec.apply_v2ray_mutations(false, ForcedAlpn::UtlsPreset, &[]);
        let rustls_cfg = build_utls_client_config(&inner_tls, &spec, false, true).unwrap();
        let connector = TlsConnector::from(Arc::new(rustls_cfg));

        let (c_raw, s_raw) = tokio::io::duplex(32768);
        let captured = Arc::new(Mutex::new(Vec::<u8>::new()));
        let c_tap = CapturingStream::new(c_raw, Arc::clone(&captured), 8192);

        let srv_task = tokio::spawn(async move {
            let mut s_stream = acceptor.accept(s_raw).await.unwrap();
            let mut buf = [0u8; 8];
            s_stream.read_exact(&mut buf).await.unwrap();
            s_stream.write_all(&buf).await.unwrap();
            s_stream.flush().await.unwrap();
        });

        let server_name = tls::make_server_name(Some("hrr.utls.test")).unwrap();
        let mut c_stream = connector.connect(server_name, c_tap).await.unwrap();
        let (_, conn) = c_stream.get_ref();
        assert_eq!(conn.protocol_version(), Some(rustls::ProtocolVersion::TLSv1_3));
        assert_eq!(
            conn.handshake_kind(),
            Some(rustls::HandshakeKind::FullWithHelloRetryRequest)
        );
        c_stream.write_all(b"hrr-done").await.unwrap();
        c_stream.flush().await.unwrap();
        let mut echo = [0u8; 8];
        c_stream.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"hrr-done");
        srv_task.await.unwrap();

        let wire = captured.lock().unwrap().clone();
        let hellos = extract_all_client_hellos_from_records(&wire);
        assert_eq!(hellos.len(), 2, "real HRR must produce CH1 and CH2 on wire");

        let ch1 = parse_client_hello(&hellos[0]).unwrap();
        let ch2 = parse_client_hello(&hellos[1]).unwrap();

        // Identical GREASE values & ECH GREASE payload across real CH1 and HRR CH2!
        assert_eq!(ch1.cipher_suites[0], ch2.cipher_suites[0]);
        assert_eq!(ch1.extensions[0], ch2.extensions[0]);
        assert_eq!(ext_data(&ch1, EXT_ECH), ext_data(&ch2, EXT_ECH));

        let g1 = parse_u16_list_with_u16_len(ext_data(&ch1, EXT_SUPPORTED_GROUPS).unwrap());
        let g2 = parse_u16_list_with_u16_len(ext_data(&ch2, EXT_SUPPORTED_GROUPS).unwrap());
        assert_eq!(g1[0], g2[0]);

        let ks1 = parse_key_share_entries(ext_data(&ch1, EXT_KEY_SHARE).unwrap());
        assert_eq!(ks1.len(), 2);
        assert_eq!(ks1[0].0, g1[0]); // GREASE key share in CH1
        assert_eq!(ks1[1].0, 0x001d); // X25519 in CH1

        let ks2 = parse_key_share_entries(ext_data(&ch2, EXT_KEY_SHARE).unwrap());
        assert_eq!(ks2.len(), 1, "HRR CH2 key_share must contain ONLY secp256r1 (no GREASE)");
        assert_eq!(ks2[0].0, 0x0017); // secp256r1 in CH2
    }

    #[tokio::test]
    async fn test_wire_real_tls13_psk_resumption_binder_and_padding_end_to_end() {
        let (cert_der, key_der) =
            tls::generate_self_signed_p256_cert(&["psk.utls.test".into()], false).unwrap();

        let srv_cfg = Arc::new(
            tls::build_rustls_server_config(
                &TlsConfig {
                    certificate: vec![ProtoCertificate {
                        certificate: cert_der.clone(),
                        key: key_der,
                        usage: CertUsage::Encipherment as i32,
                        ..Default::default()
                    }],
                    next_protocol: vec!["h2".into()],
                    ..Default::default()
                },
                None,
            )
            .unwrap(),
        );
        let acceptor = TlsAcceptor::from(srv_cfg);

        // Use chrome_auto with session resumption enabled (tests PSK binder signing on customized wire CH).
        let inner_tls = TlsConfig {
            server_name: "psk.utls.test".into(),
            disable_system_root: true,
            enable_session_resumption: true,
            certificate: vec![ProtoCertificate {
                certificate: cert_der,
                usage: CertUsage::AuthorityVerify as i32,
                ..Default::default()
            }],
            ..Default::default()
        };
        let mut spec = ClientHelloSpec::from_preset("chrome_auto").unwrap();
        spec.apply_v2ray_mutations(false, ForcedAlpn::UtlsPreset, &[]);
        let client_cfg = Arc::new(build_utls_client_config(&inner_tls, &spec, false, true).unwrap());
        let connector = TlsConnector::from(client_cfg);

        // Connection 1: full handshake to obtain TLS 1.3 NewSessionTicket.
        {
            let (c_raw, s_raw) = tokio::io::duplex(32768);
            let acc = acceptor.clone();
            let srv = tokio::spawn(async move {
                let mut s = acc.accept(s_raw).await.unwrap();
                let mut b = [0u8; 5];
                s.read_exact(&mut b).await.unwrap();
                s.write_all(&b).await.unwrap();
                s.flush().await.unwrap();
                s.shutdown().await.unwrap();
            });
            let sn = tls::make_server_name(Some("psk.utls.test")).unwrap();
            let mut c = connector.connect(sn, c_raw).await.unwrap();
            assert!(matches!(
                c.get_ref().1.handshake_kind(),
                Some(rustls::HandshakeKind::Full | rustls::HandshakeKind::FullWithHelloRetryRequest)
            ));
            c.write_all(b"first").await.unwrap();
            c.flush().await.unwrap();
            let mut b = [0u8; 5];
            c.read_exact(&mut b).await.unwrap();
            assert_eq!(&b, b"first");
            // Drain NewSessionTicket(s) until server closes.
            let mut drain = Vec::new();
            let _ = c.read_to_end(&mut drain).await;
            srv.await.unwrap();
        }

        // Connection 2: resumed handshake with real 0x0029 PSK + recomputed HMAC binder!
        let (c_raw, s_raw) = tokio::io::duplex(32768);
        let captured = Arc::new(Mutex::new(Vec::<u8>::new()));
        let c_tap = CapturingStream::new(c_raw, Arc::clone(&captured), 4096);
        let acc = acceptor.clone();
        let srv = tokio::spawn(async move {
            let mut s = acc.accept(s_raw).await.unwrap();
            let mut b = [0u8; 7];
            s.read_exact(&mut b).await.unwrap();
            s.write_all(&b).await.unwrap();
            s.flush().await.unwrap();
        });
        let sn = tls::make_server_name(Some("psk.utls.test")).unwrap();
        let mut c = connector.connect(sn, c_tap).await.unwrap();
        assert_eq!(
            c.get_ref().1.handshake_kind(),
            Some(rustls::HandshakeKind::Resumed),
            "second connection must perform real TLS 1.3 PSK resumption with customized ClientHello"
        );
        c.write_all(b"resumed").await.unwrap();
        c.flush().await.unwrap();
        let mut b = [0u8; 7];
        c.read_exact(&mut b).await.unwrap();
        assert_eq!(&b, b"resumed");
        srv.await.unwrap();

        let wire = captured.lock().unwrap().clone();
        let ch2_bytes = extract_client_hello_from_records(&wire);
        let ch2 = parse_client_hello(&ch2_bytes).unwrap();
        assert_eq!(
            ch2.extensions.last().unwrap().0,
            EXT_PRE_SHARED_KEY,
            "0x0029 PreSharedKey MUST be strictly last in real resumed ClientHello"
        );
        assert!(is_grease(ch2.cipher_suites[0]));
        assert!(ext_data(&ch2, EXT_ECH).is_some());
    }
}
