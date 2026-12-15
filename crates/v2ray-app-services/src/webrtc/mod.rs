use aes::cipher::{generic_array::GenericArray, BlockEncrypt, KeyInit as AesKeyInit};
use aes::{Aes128, Aes256};
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes128Gcm, Aes256Gcm, Nonce};
use async_trait::async_trait;
use dashmap::DashMap;
use der::Encode;
use hmac::{Hmac, Mac};
use p256::ecdsa::{DerSignature, SigningKey as P256SigningKey};
use parking_lot::Mutex;
use pkcs8::EncodePrivateKey;
use prost::Message;
use prost_types::Any;
use rand::Rng;
use serde::{Deserialize, Serialize};
use sha1::{Digest as _, Sha1};
use sha2::Sha256;
use spki::SubjectPublicKeyInfoOwned;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use str0m::change::{SdpAnswer, SdpOffer, SdpPendingOffer};
use str0m::channel::{ChannelConfig, ChannelId, Reliability};
use str0m::crypto::dtls::{
    DtlsCert, DtlsImplError, DtlsInstance, DtlsOutput, DtlsProvider, DtlsVersion, ProtocolVersion,
};
use str0m::crypto::{
    AeadAes128Gcm, AeadAes128GcmCipher, AeadAes256Gcm, AeadAes256GcmCipher, Aes128CmSha1_80Cipher,
    CryptoError, CryptoProvider, Sha1HmacProvider, Sha1Provider, Sha256Provider, SrtpProvider,
    SupportedAeadAes128Gcm, SupportedAeadAes256Gcm, SupportedAes128CmSha1_80,
};
use str0m::net::{Protocol, Receive};
use str0m::{Candidate, Event, IceConnectionState, Input, Output, Rtc};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot, Notify};
use tokio_util::sync::CancellationToken;
use v2ray_common::{
    multi_buffer_from_slice, Address, Destination, InboundSessionInfo, Link, OutboundSessionInfo,
    PipeWriter, SessionContext, V2Error, V2Result,
};
use v2ray_core::{
    AppEnv, ComponentRegistry, Dispatcher, Feature, FeatureSlotTag, InstanceHandle,
    OutboundHandler, OutboundManager,
};
use v2ray_proto::unpack_any;
use v2ray_proto::v2ray::core::app::webrtc::{
    Acceptor, Config as WebRtcProtoConfig, ConnectionRequest, ConnectionResponse,
    LocalWebRtcListener, LocalWebRtcSystemListener, Remote, RemoteConnections,
};
use x509_cert::builder::{Builder as _, CertificateBuilder, Profile};
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::time::Validity;

pub const DATA_CHANNEL_LABEL: &str = "v2ray-webrtc";

pub const FRAME_TYPE_OPEN: u8 = 1;
pub const FRAME_TYPE_DATA: u8 = 2;
pub const FRAME_TYPE_CLOSE: u8 = 3;

pub const PORT_BLOSSOM_FIRST_PORT: u16 = 1;
pub const PORT_BLOSSOM_LAST_PORT: u16 = 65535;
pub const DEFAULT_PORT_BLOSSOM_DURATION_SEC: u32 = 6;

const STUN_MAGIC_COOKIE: u32 = 0x2112_A442;

pub trait WebRtcServiceSlot: Feature {}
impl FeatureSlotTag for dyn WebRtcServiceSlot {
    const SLOT_NAME: &'static str = "v2ray.core.app.webrtc.Service";
}

// ============================================================================
// 0. 100% Pure-Rust `str0m::crypto::CryptoProvider` backed by `dimpl` + RustCrypto
// ============================================================================

fn generate_ephemeral_dtls_p256_cert() -> Option<DtlsCert> {
    let signing_key = P256SigningKey::random(&mut rand::thread_rng());
    let spki = SubjectPublicKeyInfoOwned::from_key(*signing_key.verifying_key()).ok()?;
    let subject = Name::from_str("CN=v2ray-webrtc").ok()?;
    let validity = Validity::from_now(Duration::from_secs(30 * 86400)).ok()?;

    let mut serial_bytes = [0u8; 16];
    rand::thread_rng().fill(&mut serial_bytes);
    serial_bytes[0] &= 0x7F;
    serial_bytes[0] |= 0x01;
    let serial = SerialNumber::new(&serial_bytes).ok()?;

    let builder = CertificateBuilder::new(
        Profile::Root,
        serial,
        validity,
        subject,
        spki,
        &signing_key,
    )
    .ok()?;
    let cert = builder.build::<DerSignature>().ok()?;
    let certificate = cert.to_der().ok()?;
    let pkcs8_doc = signing_key.to_pkcs8_der().ok()?;
    Some(DtlsCert {
        certificate,
        private_key: pkcs8_doc.as_bytes().to_vec(),
    })
}

#[derive(Debug)]
struct PureRustDtlsProvider;

impl DtlsProvider for PureRustDtlsProvider {
    fn generate_certificate(&self) -> Option<DtlsCert> {
        generate_ephemeral_dtls_p256_cert()
    }

    fn new_dtls(
        &self,
        cert: &DtlsCert,
        now: Instant,
        dtls_version: DtlsVersion,
        mtu: Option<usize>,
    ) -> Result<Box<dyn DtlsInstance>, CryptoError> {
        let dimpl_cert = dimpl::DtlsCertificate {
            certificate: cert.certificate.clone(),
            private_key: cert.private_key.clone(),
        };
        let mut builder = dimpl::Config::builder()
            .with_crypto_provider(dimpl::crypto::rust_crypto::default_provider())
            .use_server_cookie(false);
        if let Some(mtu) = mtu {
            builder = builder.mtu(mtu);
        }
        let config = Arc::new(
            builder
                .build()
                .map_err(|e| CryptoError::Other(format!("dimpl config error: {e}")))?,
        );
        let dtls = match dtls_version {
            DtlsVersion::Dtls12 => dimpl::Dtls::new_12(config, dimpl_cert, now),
            DtlsVersion::Dtls13 => dimpl::Dtls::new_13(config, dimpl_cert, now),
            DtlsVersion::Auto => dimpl::Dtls::new_auto(config, dimpl_cert, now),
            _ => {
                return Err(CryptoError::Other(format!(
                    "unsupported DTLS version: {dtls_version}"
                )));
            }
        };
        Ok(Box::new(PureRustDtlsInstance { dtls }))
    }
}

struct PureRustDtlsInstance {
    dtls: dimpl::Dtls,
}

impl std::fmt::Debug for PureRustDtlsInstance {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PureRustDtlsInstance").finish()
    }
}

impl DtlsInstance for PureRustDtlsInstance {
    fn set_active(&mut self, active: bool) {
        self.dtls.set_active(active);
    }

    fn handle_packet(&mut self, packet: &[u8]) -> Result<(), DtlsImplError> {
        self.dtls.handle_packet(packet)
    }

    fn poll_output<'a>(&mut self, buf: &'a mut [u8]) -> DtlsOutput<'a> {
        self.dtls.poll_output(buf)
    }

    fn handle_timeout(&mut self, now: Instant) -> Result<(), DtlsImplError> {
        self.dtls.handle_timeout(now)
    }

    fn send_application_data(&mut self, data: &[u8]) -> Result<usize, DtlsImplError> {
        self.dtls.send_application_data(data)
    }

    fn is_active(&self) -> bool {
        self.dtls.is_active()
    }

    fn protocol_version(&self) -> Option<ProtocolVersion> {
        self.dtls.protocol_version()
    }

    fn is_closing(&self) -> bool {
        self.dtls.is_closing()
    }

    fn is_closed(&self) -> bool {
        self.dtls.is_closed()
    }

    fn close(&mut self) -> Result<(), DtlsImplError> {
        self.dtls.close()
    }
}

#[derive(Debug)]
struct PureRustSha1Provider;

impl Sha1Provider for PureRustSha1Provider {
    fn sha1(&self, data: &[u8]) -> [u8; 20] {
        Sha1::digest(data).into()
    }
}

#[derive(Debug)]
struct PureRustSha1HmacProvider;

impl Sha1HmacProvider for PureRustSha1HmacProvider {
    fn sha1_hmac(&self, key: &[u8], payloads: &[&[u8]]) -> [u8; 20] {
        let mut mac =
            <Hmac<Sha1> as Mac>::new_from_slice(key).expect("HMAC accepts keys of any length");
        for p in payloads {
            mac.update(p);
        }
        let bytes = mac.finalize().into_bytes();
        let mut out = [0u8; 20];
        out.copy_from_slice(&bytes);
        out
    }
}

#[derive(Debug)]
struct PureRustSha256Provider;

impl Sha256Provider for PureRustSha256Provider {
    fn sha256(&self, data: &[u8]) -> [u8; 32] {
        Sha256::digest(data).into()
    }
}

struct PureRustAes128CmCipher {
    cipher: Aes128,
}

impl std::fmt::Debug for PureRustAes128CmCipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PureRustAes128CmCipher").finish()
    }
}

impl Aes128CmSha1_80Cipher for PureRustAes128CmCipher {
    fn encrypt(
        &mut self,
        iv: &[u8; 16],
        input: &[u8],
        output: &mut [u8],
    ) -> Result<(), CryptoError> {
        let base_ctr = u128::from_be_bytes(*iv);
        let mut offset = 0usize;
        let mut block_idx = 0u128;
        while offset < input.len() {
            let ctr_bytes = base_ctr.wrapping_add(block_idx).to_be_bytes();
            let mut ks = GenericArray::from(ctr_bytes);
            self.cipher.encrypt_block(&mut ks);
            let n = (input.len() - offset).min(16);
            for i in 0..n {
                output[offset + i] = input[offset + i] ^ ks[i];
            }
            offset += n;
            block_idx += 1;
        }
        Ok(())
    }

    fn decrypt(
        &mut self,
        iv: &[u8; 16],
        input: &[u8],
        output: &mut [u8],
    ) -> Result<(), CryptoError> {
        self.encrypt(iv, input, output)
    }
}

struct PureRustAeadAes128GcmCipher {
    cipher: Aes128Gcm,
}

impl std::fmt::Debug for PureRustAeadAes128GcmCipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PureRustAeadAes128GcmCipher").finish()
    }
}

impl AeadAes128GcmCipher for PureRustAeadAes128GcmCipher {
    fn encrypt(
        &mut self,
        iv: &[u8; AeadAes128Gcm::IV_LEN],
        aad: &[u8],
        input: &[u8],
        output: &mut [u8],
    ) -> Result<(), CryptoError> {
        let nonce = Nonce::from_slice(iv);
        let ct = self
            .cipher
            .encrypt(nonce, Payload { msg: input, aad })
            .map_err(|e| CryptoError::Other(format!("AES-128-GCM encrypt failed: {e:?}")))?;
        output[..ct.len()].copy_from_slice(&ct);
        Ok(())
    }

    fn decrypt(
        &mut self,
        iv: &[u8; AeadAes128Gcm::IV_LEN],
        aads: &[&[u8]],
        input: &[u8],
        output: &mut [u8],
    ) -> Result<usize, CryptoError> {
        let nonce = Nonce::from_slice(iv);
        let aad_buf: Vec<u8>;
        let aad = if aads.len() == 1 {
            aads[0]
        } else {
            aad_buf = aads.concat();
            &aad_buf
        };
        let pt = self
            .cipher
            .decrypt(nonce, Payload { msg: input, aad })
            .map_err(|e| CryptoError::Other(format!("AES-128-GCM decrypt failed: {e:?}")))?;
        output[..pt.len()].copy_from_slice(&pt);
        Ok(pt.len())
    }
}

struct PureRustAeadAes256GcmCipher {
    cipher: Aes256Gcm,
}

impl std::fmt::Debug for PureRustAeadAes256GcmCipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PureRustAeadAes256GcmCipher").finish()
    }
}

impl AeadAes256GcmCipher for PureRustAeadAes256GcmCipher {
    fn encrypt(
        &mut self,
        iv: &[u8; AeadAes256Gcm::IV_LEN],
        aad: &[u8],
        input: &[u8],
        output: &mut [u8],
    ) -> Result<(), CryptoError> {
        let nonce = Nonce::from_slice(iv);
        let ct = self
            .cipher
            .encrypt(nonce, Payload { msg: input, aad })
            .map_err(|e| CryptoError::Other(format!("AES-256-GCM encrypt failed: {e:?}")))?;
        output[..ct.len()].copy_from_slice(&ct);
        Ok(())
    }

    fn decrypt(
        &mut self,
        iv: &[u8; AeadAes256Gcm::IV_LEN],
        aads: &[&[u8]],
        input: &[u8],
        output: &mut [u8],
    ) -> Result<usize, CryptoError> {
        let nonce = Nonce::from_slice(iv);
        let aad_buf: Vec<u8>;
        let aad = if aads.len() == 1 {
            aads[0]
        } else {
            aad_buf = aads.concat();
            &aad_buf
        };
        let pt = self
            .cipher
            .decrypt(nonce, Payload { msg: input, aad })
            .map_err(|e| CryptoError::Other(format!("AES-256-GCM decrypt failed: {e:?}")))?;
        output[..pt.len()].copy_from_slice(&pt);
        Ok(pt.len())
    }
}

#[derive(Debug)]
struct SupportedAes128Cm;
impl SupportedAes128CmSha1_80 for SupportedAes128Cm {
    fn create_cipher(&self, key: [u8; 16], _encrypt: bool) -> Box<dyn Aes128CmSha1_80Cipher> {
        let cipher = Aes128::new(GenericArray::from_slice(&key));
        Box::new(PureRustAes128CmCipher { cipher })
    }
}

#[derive(Debug)]
struct SupportedAes128Gcm;
impl SupportedAeadAes128Gcm for SupportedAes128Gcm {
    fn create_cipher(&self, key: [u8; 16], _encrypt: bool) -> Box<dyn AeadAes128GcmCipher> {
        let cipher = Aes128Gcm::new_from_slice(&key).expect("16-byte AES-128 key");
        Box::new(PureRustAeadAes128GcmCipher { cipher })
    }
}

#[derive(Debug)]
struct SupportedAes256Gcm;
impl SupportedAeadAes256Gcm for SupportedAes256Gcm {
    fn create_cipher(&self, key: [u8; 32], _encrypt: bool) -> Box<dyn AeadAes256GcmCipher> {
        let cipher = Aes256Gcm::new_from_slice(&key).expect("32-byte AES-256 key");
        Box::new(PureRustAeadAes256GcmCipher { cipher })
    }
}

#[derive(Debug)]
struct PureRustSrtpProvider;

impl SrtpProvider for PureRustSrtpProvider {
    fn aes_128_cm_sha1_80(&self) -> &'static dyn SupportedAes128CmSha1_80 {
        &SupportedAes128Cm
    }

    fn aead_aes_128_gcm(&self) -> &'static dyn SupportedAeadAes128Gcm {
        &SupportedAes128Gcm
    }

    fn aead_aes_256_gcm(&self) -> &'static dyn SupportedAeadAes256Gcm {
        &SupportedAes256Gcm
    }

    fn srtp_aes_128_ecb_round(&self, key: &[u8], input: &[u8], output: &mut [u8]) {
        let cipher = Aes128::new(GenericArray::from_slice(key));
        let mut block1 = GenericArray::clone_from_slice(&input[0..16]);
        cipher.encrypt_block(&mut block1);
        output[0..16].copy_from_slice(&block1);
        let mut block2 = GenericArray::from([0x10u8; 16]);
        cipher.encrypt_block(&mut block2);
        output[16..32].copy_from_slice(&block2);
    }

    fn srtp_aes_256_ecb_round(&self, key: &[u8], input: &[u8], output: &mut [u8]) {
        let cipher = Aes256::new(GenericArray::from_slice(key));
        let mut block1 = GenericArray::clone_from_slice(&input[0..16]);
        cipher.encrypt_block(&mut block1);
        output[0..16].copy_from_slice(&block1);
        let mut block2 = GenericArray::from([0x10u8; 16]);
        cipher.encrypt_block(&mut block2);
        output[16..32].copy_from_slice(&block2);
    }
}

/// Returns the singleton 100% Pure-Rust `str0m::crypto::CryptoProvider` (`dimpl` + RustCrypto).
pub fn pure_rust_webrtc_crypto_provider() -> Arc<CryptoProvider> {
    static PROVIDER: OnceLock<Arc<CryptoProvider>> = OnceLock::new();
    Arc::clone(PROVIDER.get_or_init(|| {
        static SRTP: PureRustSrtpProvider = PureRustSrtpProvider;
        static SHA1_HMAC: PureRustSha1HmacProvider = PureRustSha1HmacProvider;
        static SHA1: PureRustSha1Provider = PureRustSha1Provider;
        static SHA256: PureRustSha256Provider = PureRustSha256Provider;
        static DTLS: PureRustDtlsProvider = PureRustDtlsProvider;

        Arc::new(CryptoProvider {
            srtp_provider: &SRTP,
            sha1_hmac_provider: &SHA1_HMAC,
            sha1_provider: &SHA1,
            sha256_provider: &SHA256,
            dtls_provider: &DTLS,
        })
    }))
}

// ============================================================================
// 1. Wire-Exact WebRTC Stream Frame Codec (`app/webrtc/frame.go`)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WebRtcWireFrame {
    Open { stream_id: u32, tag: String },
    Data { stream_id: u32, payload: Vec<u8> },
    Close { stream_id: u32 },
}

impl WebRtcWireFrame {
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::Open { stream_id, tag } => {
                let tag_bytes = tag.as_bytes();
                let mut out = Vec::with_capacity(7 + tag_bytes.len());
                out.push(FRAME_TYPE_OPEN);
                out.extend_from_slice(&stream_id.to_be_bytes());
                out.extend_from_slice(&(tag_bytes.len() as u16).to_be_bytes());
                out.extend_from_slice(tag_bytes);
                out
            }
            Self::Data { stream_id, payload } => {
                let mut out = Vec::with_capacity(9 + payload.len());
                out.push(FRAME_TYPE_DATA);
                out.extend_from_slice(&stream_id.to_be_bytes());
                out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
                out.extend_from_slice(payload);
                out
            }
            Self::Close { stream_id } => {
                let mut out = Vec::with_capacity(5);
                out.push(FRAME_TYPE_CLOSE);
                out.extend_from_slice(&stream_id.to_be_bytes());
                out
            }
        }
    }

    pub fn decode(data: &[u8]) -> V2Result<Self> {
        if data.len() < 5 {
            return Err(V2Error::protocol("short WebRTC wire frame"));
        }
        let frame_type = data[0];
        let stream_id = u32::from_be_bytes([data[1], data[2], data[3], data[4]]);
        match frame_type {
            FRAME_TYPE_OPEN => {
                if data.len() < 7 {
                    return Err(V2Error::protocol("short WebRTC open frame"));
                }
                let tag_len = u16::from_be_bytes([data[5], data[6]]) as usize;
                if data.len() != 7 + tag_len {
                    return Err(V2Error::protocol("invalid WebRTC open frame length"));
                }
                let tag = std::str::from_utf8(&data[7..])
                    .map_err(|_| V2Error::protocol("non-UTF8 tag in WebRTC open frame"))?
                    .to_owned();
                Ok(Self::Open { stream_id, tag })
            }
            FRAME_TYPE_DATA => {
                if data.len() < 9 {
                    return Err(V2Error::protocol("short WebRTC data frame"));
                }
                let payload_len =
                    u32::from_be_bytes([data[5], data[6], data[7], data[8]]) as usize;
                if data.len() != 9 + payload_len {
                    return Err(V2Error::protocol("invalid WebRTC data frame length"));
                }
                Ok(Self::Data {
                    stream_id,
                    payload: data[9..].to_vec(),
                })
            }
            FRAME_TYPE_CLOSE => {
                if data.len() != 5 {
                    return Err(V2Error::protocol("invalid WebRTC close frame length"));
                }
                Ok(Self::Close { stream_id })
            }
            other => Err(V2Error::protocol(format!(
                "unknown WebRTC frame type {other}"
            ))),
        }
    }
}

// ============================================================================
// 2. ICE Candidate JSON, Signaling Codec, & Port-Blossom NAT Puncher (`port_blossom.go`)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IceCandidateInit {
    pub candidate: String,
    #[serde(rename = "sdpMid", skip_serializing_if = "Option::is_none")]
    pub sdp_mid: Option<String>,
    #[serde(rename = "sdpMLineIndex", skip_serializing_if = "Option::is_none")]
    pub sdp_mline_index: Option<u16>,
}

/// 2-byte big-endian port probe payload matching Go `portBlossomPayload` (`port_blossom.go:80-84`).
#[inline]
pub fn port_blossom_payload(port: u16) -> [u8; 2] {
    port.to_be_bytes()
}

/// Extract and validate the non-unspecified target `IpAddr` from a serialized `ICECandidateInit` JSON
/// (`app/webrtc/port_blossom.go:22-45`).
pub fn candidate_blossom_ip(raw_candidate_json: &[u8]) -> V2Result<IpAddr> {
    let init: IceCandidateInit = serde_json::from_slice(raw_candidate_json)
        .map_err(|e| V2Error::protocol(format!("failed to decode ICE candidate JSON: {e}")))?;
    let trimmed = init.candidate.trim();
    if trimmed.is_empty() {
        return Err(V2Error::protocol("candidate for port blossom is empty"));
    }
    let body = trimmed.strip_prefix("candidate:").unwrap_or(trimmed);
    let fields: Vec<&str> = body.split_whitespace().collect();
    if fields.len() < 8 || fields[6] != "typ" {
        return Err(V2Error::protocol(format!(
            "invalid SDP ICE candidate syntax `{trimmed}`"
        )));
    }
    let ip: IpAddr = fields[4]
        .parse()
        .map_err(|_| V2Error::protocol(format!("candidate address `{}` is not an IP", fields[4])))?;
    if ip.is_unspecified() {
        return Err(V2Error::protocol("candidate address is unspecified"));
    }
    Ok(ip)
}

pub fn format_ice_candidate_json(addr: SocketAddr, cand_type: &str) -> Vec<u8> {
    let foundation = if addr.is_ipv4() { "1" } else { "2" };
    let cand = IceCandidateInit {
        candidate: format!(
            "candidate:{foundation} 1 udp 2130706431 {} {} typ {cand_type}",
            addr.ip(),
            addr.port()
        ),
        sdp_mid: Some("0".into()),
        sdp_mline_index: Some(0),
    };
    serde_json::to_vec(&cand).unwrap_or_default()
}

fn parse_str0m_candidate_from_json(raw_candidate_json: &[u8]) -> V2Result<Candidate> {
    let init: IceCandidateInit = serde_json::from_slice(raw_candidate_json)
        .map_err(|e| V2Error::protocol(format!("invalid ICE candidate JSON: {e}")))?;
    let trimmed = init.candidate.trim();
    let sdp_line = if trimmed.starts_with("a=") {
        trimmed.to_owned()
    } else if trimmed.starts_with("candidate:") {
        format!("a={trimmed}")
    } else {
        format!("a=candidate:{trimmed}")
    };
    Candidate::from_sdp_string(&sdp_line)
        .map_err(|e| V2Error::protocol(format!("invalid SDP ICE candidate `{trimmed}`: {e}")))
}

/// Encode/decode helpers for `webrtc.ConnectionRequest` & `webrtc.ConnectionResponse` signaling messages.
pub struct WebRtcSignalingCodec;

impl WebRtcSignalingCodec {
    pub fn encode_request(req: &ConnectionRequest) -> Vec<u8> {
        req.encode_to_vec()
    }

    pub fn decode_request(raw: &[u8]) -> V2Result<ConnectionRequest> {
        ConnectionRequest::decode(raw).map_err(V2Error::from)
    }

    pub fn encode_response(resp: &ConnectionResponse) -> Vec<u8> {
        resp.encode_to_vec()
    }

    pub fn decode_response(raw: &[u8]) -> V2Result<ConnectionResponse> {
        ConnectionResponse::decode(raw).map_err(V2Error::from)
    }
}

fn socket_supports_target_ip(sock: &UdpSocket, target_ip: IpAddr) -> bool {
    match sock.local_addr() {
        Ok(local) => local.is_ipv4() == target_ip.is_ipv4(),
        Err(_) => true,
    }
}

/// Concurrent rate-paced UDP Port-Blossom NAT puncher (`port_blossom.go:47-78`).
pub async fn blossom_udp_ports_range(
    sockets: &[Arc<UdpSocket>],
    target_ip: IpAddr,
    first_port: u16,
    last_port: u16,
    batch_size: usize,
    batch_pause: Duration,
) -> V2Result<usize> {
    if target_ip.is_unspecified() {
        return Err(V2Error::protocol(
            "cannot port-blossom unspecified target IP",
        ));
    }
    let matching: Vec<Arc<UdpSocket>> = sockets
        .iter()
        .filter(|s| socket_supports_target_ip(s, target_ip))
        .cloned()
        .collect();

    if matching.is_empty() {
        return Err(V2Error::NotFound(format!(
            "no listener UDP socket matches address family of {target_ip}"
        )));
    }

    let step = batch_size.max(1);
    let mut join_handles = Vec::with_capacity(matching.len());

    for sock in matching {
        join_handles.push(tokio::spawn(async move {
            let mut sent_count = 0usize;
            for port in first_port..=last_port {
                let payload = port_blossom_payload(port);
                if sock
                    .send_to(&payload, SocketAddr::new(target_ip, port))
                    .await
                    .is_err()
                {
                    break;
                }
                sent_count += 1;
                if !batch_pause.is_zero() && (sent_count % step == 0) {
                    tokio::time::sleep(batch_pause).await;
                }
            }
            sent_count
        }));
    }

    let mut total_probes = 0usize;
    for jh in join_handles {
        if let Ok(c) = jh.await {
            total_probes += c;
        }
    }
    Ok(total_probes)
}

/// Full `1..=65535` Port-Blossom sweep with gentle 512-packet / 250µs pacing.
pub async fn blossom_udp_ports(sockets: &[Arc<UdpSocket>], target_ip: IpAddr) -> V2Result<usize> {
    blossom_udp_ports_range(
        sockets,
        target_ip,
        PORT_BLOSSOM_FIRST_PORT,
        PORT_BLOSSOM_LAST_PORT,
        512,
        Duration::from_micros(250),
    )
    .await
}

/// Minimal RFC 5389 STUN Binding Request client used by `WebRtcLocal` to discover server-reflexive candidates.
pub async fn query_stun_reflexive_addr(
    sock: &UdpSocket,
    stun_server: &str,
    timeout: Duration,
) -> V2Result<SocketAddr> {
    let host_port = stun_server
        .strip_prefix("stun:")
        .unwrap_or(stun_server)
        .trim();
    let target = if host_port.contains(':') {
        host_port.to_owned()
    } else {
        format!("{host_port}:3478")
    };

    let mut tx_id = [0u8; 12];
    rand::thread_rng().fill(&mut tx_id);
    let mut req = [0u8; 20];
    req[0..2].copy_from_slice(&0x0001u16.to_be_bytes());
    req[2..4].copy_from_slice(&0x0000u16.to_be_bytes());
    req[4..8].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    req[8..20].copy_from_slice(&tx_id);

    sock.send_to(&req, &target).await?;
    let mut buf = [0u8; 512];
    let (n, _) = tokio::time::timeout(timeout, sock.recv_from(&mut buf))
        .await
        .map_err(|_| V2Error::Timeout)??;

    parse_stun_xor_mapped_address(&buf[..n], &tx_id)
}

fn parse_stun_xor_mapped_address(pkt: &[u8], expected_tx_id: &[u8; 12]) -> V2Result<SocketAddr> {
    if pkt.len() < 20 {
        return Err(V2Error::protocol("truncated STUN response"));
    }
    let msg_type = u16::from_be_bytes([pkt[0], pkt[1]]);
    if msg_type != 0x0101 {
        return Err(V2Error::protocol(format!(
            "unexpected STUN message type {msg_type:#x}"
        )));
    }
    if &pkt[8..20] != expected_tx_id {
        return Err(V2Error::protocol("STUN transaction ID mismatch"));
    }
    let mut offset = 20usize;
    while offset + 4 <= pkt.len() {
        let attr_type = u16::from_be_bytes([pkt[offset], pkt[offset + 1]]);
        let attr_len = u16::from_be_bytes([pkt[offset + 2], pkt[offset + 3]]) as usize;
        offset += 4;
        if offset + attr_len > pkt.len() {
            break;
        }
        let val = &pkt[offset..offset + attr_len];
        if attr_type == 0x0020 && val.len() >= 8 {
            let family = val[1];
            let xport = u16::from_be_bytes([val[2], val[3]]) ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
            if family == 0x01 {
                let cookie_bytes = STUN_MAGIC_COOKIE.to_be_bytes();
                let ip = Ipv4Addr::new(
                    val[4] ^ cookie_bytes[0],
                    val[5] ^ cookie_bytes[1],
                    val[6] ^ cookie_bytes[2],
                    val[7] ^ cookie_bytes[3],
                );
                return Ok(SocketAddr::new(IpAddr::V4(ip), xport));
            } else if family == 0x02 && val.len() >= 20 {
                let mut mask = [0u8; 16];
                mask[0..4].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
                mask[4..16].copy_from_slice(expected_tx_id);
                let mut octets = [0u8; 16];
                for i in 0..16 {
                    octets[i] = val[4 + i] ^ mask[i];
                }
                return Ok(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), xport));
            }
        }
        offset += (attr_len + 3) & !3;
    }
    Err(V2Error::NotFound(
        "XOR-MAPPED-ADDRESS missing from STUN response".into(),
    ))
}

// ============================================================================
// 3. `WebRtcLocal` Candidate Gatherer
// ============================================================================

/// Local UDP candidate gatherer & port-blossom responder (`LocalWebRTCListener` / `LocalWebRTCSystemListener`).
pub struct WebRtcLocal {
    pub tag: String,
    pub request_port_blossom: bool,
    pub accept_port_blossom: bool,
    pub blossom_duration_sec: u32,
    sockets: Vec<Arc<UdpSocket>>,
    advertised_ips: Vec<IpAddr>,
    stun_servers: Vec<String>,
}

impl WebRtcLocal {
    pub async fn bind_active(cfg: &LocalWebRtcListener) -> V2Result<Arc<Self>> {
        let mut sockets = Vec::new();
        let use_v4 = cfg.use_ipv4 || !cfg.use_ipv6;
        if use_v4 {
            sockets.push(Arc::new(UdpSocket::bind("0.0.0.0:0").await?));
        }
        if cfg.use_ipv6 {
            if let Ok(s6) = UdpSocket::bind("[::]:0").await {
                sockets.push(Arc::new(s6));
            }
        }
        Ok(Arc::new(Self {
            tag: cfg.tag.clone(),
            request_port_blossom: cfg.request_port_blossom,
            accept_port_blossom: cfg.accept_port_blossom,
            blossom_duration_sec: if cfg.port_blossom_duration_sec == 0 {
                DEFAULT_PORT_BLOSSOM_DURATION_SEC
            } else {
                cfg.port_blossom_duration_sec
            },
            sockets,
            advertised_ips: Vec::new(),
            stun_servers: cfg.stun_servers.clone(),
        }))
    }

    pub async fn bind_system(cfg: &LocalWebRtcSystemListener) -> V2Result<Arc<Self>> {
        let mut sockets = Vec::new();
        let mut advertised_ips = Vec::new();
        let port = u16::try_from(cfg.local_port).unwrap_or(0);

        if cfg.ip.len() == 4 {
            let ip4 = Ipv4Addr::new(cfg.ip[0], cfg.ip[1], cfg.ip[2], cfg.ip[3]);
            advertised_ips.push(IpAddr::V4(ip4));
            sockets.push(Arc::new(
                UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port)).await?,
            ));
        } else if !cfg.ip_addr.is_empty() {
            if let Ok(ip) = cfg.ip_addr.parse::<IpAddr>() {
                advertised_ips.push(ip);
                let unspec = if ip.is_ipv4() {
                    IpAddr::V4(Ipv4Addr::UNSPECIFIED)
                } else {
                    IpAddr::V6(Ipv6Addr::UNSPECIFIED)
                };
                sockets.push(Arc::new(
                    UdpSocket::bind(SocketAddr::new(unspec, port)).await?,
                ));
            }
        }

        if cfg.ipv6.len() == 16 {
            let arr: [u8; 16] = cfg.ipv6.as_slice().try_into().unwrap();
            advertised_ips.push(IpAddr::V6(Ipv6Addr::from(arr)));
            if let Ok(s6) =
                UdpSocket::bind(SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port)).await
            {
                sockets.push(Arc::new(s6));
            }
        }

        if sockets.is_empty() {
            sockets.push(Arc::new(
                UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port)).await?,
            ));
        }

        Ok(Arc::new(Self {
            tag: cfg.tag.clone(),
            request_port_blossom: cfg.request_port_blossom,
            accept_port_blossom: cfg.accept_port_blossom,
            blossom_duration_sec: if cfg.port_blossom_duration_sec == 0 {
                DEFAULT_PORT_BLOSSOM_DURATION_SEC
            } else {
                cfg.port_blossom_duration_sec
            },
            sockets,
            advertised_ips,
            stun_servers: Vec::new(),
        }))
    }

    #[inline]
    pub fn sockets(&self) -> &[Arc<UdpSocket>] {
        &self.sockets
    }

    /// Resolve a non-unspecified local candidate `SocketAddr` for the primary bound UDP socket.
    pub fn primary_local_candidate_addr(&self) -> V2Result<SocketAddr> {
        let sock = self
            .sockets
            .first()
            .ok_or_else(|| V2Error::NotFound("WebRtcLocal has no bound UDP socket".into()))?;
        let local = sock.local_addr()?;
        if !self.advertised_ips.is_empty() {
            for &adv in &self.advertised_ips {
                if adv.is_ipv4() == local.is_ipv4() && !adv.is_unspecified() {
                    return Ok(SocketAddr::new(adv, local.port()));
                }
            }
        }
        let ip = if local.ip().is_unspecified() {
            if local.is_ipv4() {
                IpAddr::V4(Ipv4Addr::LOCALHOST)
            } else {
                IpAddr::V6(Ipv6Addr::LOCALHOST)
            }
        } else {
            local.ip()
        };
        Ok(SocketAddr::new(ip, local.port()))
    }

    /// Gather host & STUN server-reflexive ICE candidate JSON payloads.
    pub async fn gather_candidates(&self) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        for sock in &self.sockets {
            if let Ok(local) = sock.local_addr() {
                if self.advertised_ips.is_empty() {
                    let ip = if local.ip().is_unspecified() {
                        if local.is_ipv4() {
                            IpAddr::V4(Ipv4Addr::LOCALHOST)
                        } else {
                            IpAddr::V6(Ipv6Addr::LOCALHOST)
                        }
                    } else {
                        local.ip()
                    };
                    out.push(format_ice_candidate_json(
                        SocketAddr::new(ip, local.port()),
                        "host",
                    ));
                } else {
                    for &adv in &self.advertised_ips {
                        if adv.is_ipv4() == local.is_ipv4() {
                            out.push(format_ice_candidate_json(
                                SocketAddr::new(adv, local.port()),
                                "host",
                            ));
                        }
                    }
                }

                for stun in &self.stun_servers {
                    if let Ok(srflx) =
                        query_stun_reflexive_addr(sock, stun, Duration::from_secs(2)).await
                    {
                        out.push(format_ice_candidate_json(srflx, "srflx"));
                    }
                }
            }
        }
        out
    }
}

// ============================================================================
// 4. Real Pure-Rust `str0m` + `dimpl` WebRTC Peer Session (ICE + SDP + DTLS + SCTP)
// ============================================================================

enum PeerCmd {
    ApplyAnswer {
        answer_sdp: String,
        candidates: Vec<Vec<u8>>,
        reply: oneshot::Sender<V2Result<()>>,
    },
    AddRemoteCandidate(Vec<u8>),
    SendControlFrame(Vec<u8>),
    Close,
}

/// Real WebRTC PeerConnection powered by `str0m` + `dimpl` (ICE/STUN + SDP Offer/Answer +
/// DTLS 1.2/1.3 encryption + SCTP DataChannel `"v2ray-webrtc"` with `ordered=false, maxRetransmits=0`).
pub struct WebRtcRemote {
    pub remote_tag: String,
    local: Arc<WebRtcLocal>,
    cmd_tx: Mutex<Option<mpsc::UnboundedSender<PeerCmd>>>,
    next_stream_id: AtomicU32,
    streams: Arc<DashMap<u32, PipeWriter>>,
    ready_notify: Arc<Notify>,
    ready_flag: Arc<std::sync::atomic::AtomicBool>,
    cancel: CancellationToken,
}

impl WebRtcRemote {
    pub fn new(remote_tag: impl Into<String>, local: Arc<WebRtcLocal>) -> Arc<Self> {
        Arc::new(Self {
            remote_tag: remote_tag.into(),
            local,
            cmd_tx: Mutex::new(None),
            next_stream_id: AtomicU32::new(1),
            streams: Arc::new(DashMap::new()),
            ready_notify: Arc::new(Notify::new()),
            ready_flag: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            cancel: CancellationToken::new(),
        })
    }

    fn build_rtc_with_local_candidates(
        local: &WebRtcLocal,
        extra_candidates_json: &[Vec<u8>],
    ) -> V2Result<(Rtc, SocketAddr, Vec<Vec<u8>>)> {
        let now = Instant::now();
        let mut rtc = Rtc::builder()
            .set_crypto_provider(pure_rust_webrtc_crypto_provider())
            .build(now);

        let local_cand_addr = local.primary_local_candidate_addr()?;
        let host_cand = Candidate::host(local_cand_addr, "udp")
            .map_err(|e| V2Error::protocol(format!("failed to create ICE host candidate: {e}")))?;
        rtc.add_local_candidate(host_cand.clone());

        let mut exported_candidates = vec![serde_json::to_vec(&IceCandidateInit {
            candidate: host_cand.to_sdp_string().trim_start_matches("a=").to_owned(),
            sdp_mid: Some("0".into()),
            sdp_mline_index: Some(0),
        })
        .unwrap_or_default()];

        for raw in extra_candidates_json {
            if let Ok(c) = parse_str0m_candidate_from_json(raw) {
                rtc.add_local_candidate(c);
                exported_candidates.push(raw.clone());
            }
        }

        Ok((rtc, local_cand_addr, exported_candidates))
    }

    /// Offerer role: creates an SDP Offer with an unordered, 0-retransmit SCTP DataChannel
    /// `"v2ray-webrtc"` (matching Go `app/webrtc/peer.go:68-73`), starts the real `str0m` + `dimpl`
    /// Sans-I/O event loop on `local`'s UDP socket, and returns `ConnectionRequest`.
    pub async fn start_as_offerer(
        self: &Arc<Self>,
        session_id: Vec<u8>,
        reply_address_tag: Vec<u8>,
        dispatcher: Option<Arc<dyn Dispatcher>>,
    ) -> V2Result<ConnectionRequest> {
        let gathered = self.local.gather_candidates().await;
        let (mut rtc, local_cand_addr, candidates) =
            Self::build_rtc_with_local_candidates(&self.local, &gathered)?;

        let mut change = rtc.sdp_api();
        let control_cid = change.add_channel_with_config(ChannelConfig {
            label: DATA_CHANNEL_LABEL.to_owned(),
            ordered: false,
            reliability: Reliability::MaxRetransmits { retransmits: 0 },
            negotiated: None,
            protocol: String::new(),
        });
        let (offer, pending) = change
            .apply()
            .ok_or_else(|| V2Error::protocol("str0m failed to produce SDP Offer"))?;
        let offer_sdp = offer.to_sdp_string();

        self.spawn_rtc_event_loop(
            rtc,
            local_cand_addr,
            Some(pending),
            Some(control_cid),
            dispatcher,
        )?;

        Ok(ConnectionRequest {
            reply_address_tag,
            connection_session_id: session_id,
            session_description: offer_sdp.into_bytes(),
            candidates,
            request_port_blossom: self.local.request_port_blossom,
        })
    }

    /// Answerer role: accepts a remote `ConnectionRequest` SDP Offer, produces an SDP Answer,
    /// applies remote ICE candidates, starts the real `str0m` + `dimpl` Sans-I/O event loop,
    /// and returns `ConnectionResponse`.
    pub async fn start_as_answerer(
        self: &Arc<Self>,
        req: &ConnectionRequest,
        dispatcher: Option<Arc<dyn Dispatcher>>,
    ) -> V2Result<ConnectionResponse> {
        let gathered = self.local.gather_candidates().await;
        let (mut rtc, local_cand_addr, candidates) =
            Self::build_rtc_with_local_candidates(&self.local, &gathered)?;

        let offer_str = std::str::from_utf8(&req.session_description)
            .map_err(|_| V2Error::protocol("non-UTF8 SDP Offer in ConnectionRequest"))?;
        let offer = SdpOffer::from_sdp_string(offer_str)
            .map_err(|e| V2Error::protocol(format!("invalid SDP Offer: {e}")))?;

        let answer = rtc
            .sdp_api()
            .accept_offer(offer)
            .map_err(|e| V2Error::protocol(format!("str0m accept_offer failed: {e}")))?;
        let answer_sdp = answer.to_sdp_string();

        for raw_cand in &req.candidates {
            if let Ok(cand) = parse_str0m_candidate_from_json(raw_cand) {
                rtc.add_remote_candidate(cand);
            }
        }

        self.spawn_rtc_event_loop(rtc, local_cand_addr, None, None, dispatcher)?;

        Ok(ConnectionResponse {
            reply_address_tag: req.reply_address_tag.clone(),
            session_description: answer_sdp.into_bytes(),
            candidates,
            stop_polling: false,
        })
    }

    /// Offerer applies the remote `ConnectionResponse` (SDP Answer + ICE candidates).
    pub async fn apply_answer(&self, resp: &ConnectionResponse) -> V2Result<()> {
        let answer_sdp = std::str::from_utf8(&resp.session_description)
            .map_err(|_| V2Error::protocol("non-UTF8 SDP Answer in ConnectionResponse"))?
            .to_owned();
        let tx = self
            .cmd_tx
            .lock()
            .clone()
            .ok_or_else(|| V2Error::protocol("WebRtcRemote event loop not started"))?;
        let (reply_tx, reply_rx) = oneshot::channel();
        tx.send(PeerCmd::ApplyAnswer {
            answer_sdp,
            candidates: resp.candidates.clone(),
            reply: reply_tx,
        })
        .map_err(|_| V2Error::PipeClosed)?;
        reply_rx.await.map_err(|_| V2Error::PipeClosed)?
    }

    /// Add a trickle ICE candidate JSON payload to the running `str0m` peer session.
    pub fn add_remote_candidate(&self, raw_candidate_json: Vec<u8>) -> V2Result<()> {
        let tx = self
            .cmd_tx
            .lock()
            .clone()
            .ok_or_else(|| V2Error::protocol("WebRtcRemote event loop not started"))?;
        tx.send(PeerCmd::AddRemoteCandidate(raw_candidate_json))
            .map_err(|_| V2Error::PipeClosed)
    }

    /// Wait until ICE connectivity + DTLS handshake + SCTP DataChannel `"v2ray-webrtc"` are open.
    pub async fn wait_ready(&self, timeout: Duration) -> V2Result<()> {
        if self.ready_flag.load(Ordering::Acquire) {
            return Ok(());
        }
        let notified = self.ready_notify.notified();
        if self.ready_flag.load(Ordering::Acquire) {
            return Ok(());
        }
        tokio::time::timeout(timeout, notified)
            .await
            .map_err(|_| V2Error::Timeout)
    }

    /// Trigger Port-Blossom NAT hole punching towards all valid remote ICE candidates.
    pub async fn punch_remote_candidates(&self, raw_candidates: &[Vec<u8>]) -> V2Result<usize> {
        let mut total = 0usize;
        for cand in raw_candidates {
            if let Ok(ip) = candidate_blossom_ip(cand) {
                total += blossom_udp_ports(self.local.sockets(), ip).await?;
            }
        }
        Ok(total)
    }

    fn spawn_rtc_event_loop(
        self: &Arc<Self>,
        mut rtc: Rtc,
        local_cand_addr: SocketAddr,
        mut pending_offer: Option<SdpPendingOffer>,
        mut control_cid: Option<ChannelId>,
        dispatcher: Option<Arc<dyn Dispatcher>>,
    ) -> V2Result<()> {
        let sock = self
            .local
            .sockets()
            .first()
            .cloned()
            .ok_or_else(|| V2Error::NotFound("WebRtcLocal has no bound UDP socket".into()))?;
        let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<PeerCmd>();
        *self.cmd_tx.lock() = Some(cmd_tx.clone());

        let streams = Arc::clone(&self.streams);
        let ready_notify = Arc::clone(&self.ready_notify);
        let ready_flag = Arc::clone(&self.ready_flag);
        let cancel = self.cancel.clone();

        tokio::spawn(async move {
            let mut udp_buf = vec![0u8; 65535];
            let mut pending_control_frames: Vec<Vec<u8>> = Vec::new();
            let mut control_open = false;

            loop {
                // === Strictly drain `rtc.poll_output()` to `Output::Timeout` (str0m single-mutation invariant) ===
                let next_timeout = loop {
                    match rtc.poll_output() {
                        Ok(Output::Timeout(t)) => break t,
                        Ok(Output::Transmit(tx)) => {
                            let _ = sock.send_to(&tx.contents, tx.destination).await;
                        }
                        Ok(Output::Event(ev)) => match ev {
                            Event::Connected => {}
                            Event::ChannelOpen(cid, label) => {
                                if label == DATA_CHANNEL_LABEL {
                                    control_cid = Some(cid);
                                    control_open = true;
                                    ready_flag.store(true, Ordering::Release);
                                    ready_notify.notify_waiters();
                                    // Flush any control frames queued before channel open
                                    if let Some(mut ch) = rtc.channel(cid) {
                                        for frame in pending_control_frames.drain(..) {
                                            let _ = ch.write(true, &frame);
                                        }
                                    }
                                }
                            }
                            Event::ChannelData(cd) => {
                                if Some(cd.id) == control_cid {
                                    if let Ok(frame) = WebRtcWireFrame::decode(&cd.data) {
                                        handle_incoming_wire_frame(
                                            frame,
                                            &streams,
                                            &dispatcher,
                                            &cmd_tx,
                                        )
                                        .await;
                                    }
                                }
                            }
                            Event::ChannelClose(cid) => {
                                if Some(cid) == control_cid {
                                    control_open = false;
                                }
                            }
                            Event::IceConnectionStateChange(IceConnectionState::Disconnected)
                            | Event::Closed => {
                                for entry in streams.iter() {
                                    entry.value().close();
                                }
                                streams.clear();
                                return;
                            }
                            _ => {}
                        },
                        Err(_) => {
                            for entry in streams.iter() {
                                entry.value().close();
                            }
                            streams.clear();
                            return;
                        }
                    }
                };

                let now = Instant::now();
                let wait_dur = next_timeout
                    .saturating_duration_since(now)
                    .max(Duration::from_millis(1));
                let sleep_fut = tokio::time::sleep(wait_dur);
                tokio::pin!(sleep_fut);

                // === Wait for ONE input: shutdown, UDP datagram, command, or timer ===
                tokio::select! {
                    _ = cancel.cancelled() => {
                        rtc.disconnect();
                        break;
                    }
                    _ = &mut sleep_fut => {
                        if rtc.handle_input(Input::Timeout(Instant::now())).is_err() {
                            break;
                        }
                    }
                    recv_res = sock.recv_from(&mut udp_buf) => {
                        match recv_res {
                            Ok((n, source)) => {
                                // Ignore 2-byte Port-Blossom NAT punch probes before feeding STUN/DTLS/SCTP to str0m
                                if n <= 2 {
                                    continue;
                                }
                                let Ok(contents) = udp_buf[..n].try_into() else {
                                    continue;
                                };
                                let input = Input::Receive(
                                    Instant::now(),
                                    Receive {
                                        proto: Protocol::Udp,
                                        source,
                                        destination: local_cand_addr,
                                        contents,
                                    },
                                );
                                if rtc.accepts(&input) {
                                    if rtc.handle_input(input).is_err() {
                                        break;
                                    }
                                }
                            }
                            Err(e) if matches!(
                                e.kind(),
                                std::io::ErrorKind::ConnectionRefused
                                    | std::io::ErrorKind::Interrupted
                                    | std::io::ErrorKind::WouldBlock
                            ) => continue,
                            Err(_) => break,
                        }
                    }
                    maybe_cmd = cmd_rx.recv() => {
                        let Some(cmd) = maybe_cmd else { break };
                        match cmd {
                            PeerCmd::ApplyAnswer { answer_sdp, candidates, reply } => {
                                let res = (|| {
                                    let pending = pending_offer.take().ok_or_else(|| {
                                        V2Error::protocol("no pending SDP Offer for Answer")
                                    })?;
                                    let ans = SdpAnswer::from_sdp_string(&answer_sdp)
                                        .map_err(|e| V2Error::protocol(format!("invalid SDP Answer: {e}")))?;
                                    rtc.sdp_api()
                                        .accept_answer(pending, ans)
                                        .map_err(|e| V2Error::protocol(format!("str0m accept_answer failed: {e}")))?;
                                    for raw_cand in &candidates {
                                        if let Ok(cand) = parse_str0m_candidate_from_json(raw_cand) {
                                            rtc.add_remote_candidate(cand);
                                        }
                                    }
                                    Ok(())
                                })();
                                let _ = reply.send(res);
                            }
                            PeerCmd::AddRemoteCandidate(raw_cand) => {
                                if let Ok(cand) = parse_str0m_candidate_from_json(&raw_cand) {
                                    rtc.add_remote_candidate(cand);
                                }
                            }
                            PeerCmd::SendControlFrame(bytes) => {
                                if control_open {
                                    if let Some(cid) = control_cid {
                                        if let Some(mut ch) = rtc.channel(cid) {
                                            let _ = ch.write(true, &bytes);
                                        }
                                    }
                                } else {
                                    pending_control_frames.push(bytes);
                                }
                            }
                            PeerCmd::Close => {
                                rtc.disconnect();
                                break;
                            }
                        }
                    }
                }
            }

            for entry in streams.iter() {
                entry.value().close();
            }
            streams.clear();
        });

        Ok(())
    }

    /// Open a logical forwarded stream over the encrypted DTLS+SCTP `"v2ray-webrtc"` DataChannel.
    pub async fn open_forward_stream(&self, forward_tag: &str, link: Link) -> V2Result<()> {
        let tx = self
            .cmd_tx
            .lock()
            .clone()
            .ok_or_else(|| V2Error::NotFound("WebRtcRemote peer session is not started".into()))?;

        let stream_id = self.next_stream_id.fetch_add(1, Ordering::Relaxed);
        self.streams.insert(stream_id, link.writer);

        let open_pkt = WebRtcWireFrame::Open {
            stream_id,
            tag: forward_tag.to_owned(),
        }
        .encode();
        tx.send(PeerCmd::SendControlFrame(open_pkt))
            .map_err(|_| V2Error::PipeClosed)?;

        let reader = link.reader;
        let cancel = self.cancel.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    res = reader.read_multi_buffer() => {
                        let Ok(Some(mb)) = res else { break };
                        for chunk in mb {
                            let data_pkt = WebRtcWireFrame::Data {
                                stream_id,
                                payload: chunk.as_slice().to_vec(),
                            }
                            .encode();
                            if tx.send(PeerCmd::SendControlFrame(data_pkt)).is_err() {
                                return;
                            }
                        }
                    }
                }
            }
            let close_pkt = WebRtcWireFrame::Close { stream_id }.encode();
            let _ = tx.send(PeerCmd::SendControlFrame(close_pkt));
        });
        Ok(())
    }

    pub fn close(&self) {
        self.cancel.cancel();
        if let Some(tx) = self.cmd_tx.lock().take() {
            let _ = tx.send(PeerCmd::Close);
        }
        for entry in self.streams.iter() {
            entry.value().close();
        }
        self.streams.clear();
    }
}

async fn handle_incoming_wire_frame(
    frame: WebRtcWireFrame,
    streams: &Arc<DashMap<u32, PipeWriter>>,
    dispatcher: &Option<Arc<dyn Dispatcher>>,
    cmd_tx: &mpsc::UnboundedSender<PeerCmd>,
) {
    match frame {
        WebRtcWireFrame::Open { stream_id, tag } => {
            if let Some(disp) = dispatcher {
                let mut ctx = SessionContext::new();
                ctx.inbound = Some(InboundSessionInfo::new(tag.clone()));
                let dest = Destination::udp(Address::Domain(Arc::from(tag.as_str())), 0);
                ctx.outbound = Some(OutboundSessionInfo::new(dest.clone()));
                if let Ok(Link { reader, writer }) = disp.dispatch(ctx, dest).await {
                    streams.insert(stream_id, writer);
                    let tx_back = cmd_tx.clone();
                    let streams_back = Arc::clone(streams);
                    tokio::spawn(async move {
                        while let Ok(Some(mb)) = reader.read_multi_buffer().await {
                            for chunk in mb {
                                let pkt = WebRtcWireFrame::Data {
                                    stream_id,
                                    payload: chunk.as_slice().to_vec(),
                                }
                                .encode();
                                if tx_back.send(PeerCmd::SendControlFrame(pkt)).is_err() {
                                    streams_back.remove(&stream_id);
                                    return;
                                }
                            }
                        }
                        streams_back.remove(&stream_id);
                        let close_pkt = WebRtcWireFrame::Close { stream_id }.encode();
                        let _ = tx_back.send(PeerCmd::SendControlFrame(close_pkt));
                    });
                }
            }
        }
        WebRtcWireFrame::Data { stream_id, payload } => {
            if let Some(w) = streams.get(&stream_id).map(|r| r.clone()) {
                let _ = w
                    .write_multi_buffer(multi_buffer_from_slice(&payload))
                    .await;
            }
        }
        WebRtcWireFrame::Close { stream_id } => {
            if let Some((_, w)) = streams.remove(&stream_id) {
                w.close();
            }
        }
    }
}

struct WebRtcForwardVirtualOutbound {
    outbound_tag: String,
    forward_tag: String,
    remote: Arc<WebRtcRemote>,
}

#[async_trait]
impl OutboundHandler for WebRtcForwardVirtualOutbound {
    fn tag(&self) -> &str {
        &self.outbound_tag
    }
    async fn start(&self) -> V2Result<()> {
        Ok(())
    }
    async fn close(&self) -> V2Result<()> {
        Ok(())
    }
    async fn dispatch(&self, _ctx: SessionContext, link: Link) -> V2Result<()> {
        self.remote
            .open_forward_stream(&self.forward_tag, link)
            .await
    }
}

/// Top-level WebRTC NAT-traversal & UDP port-forwarding service (`v2ray.core.app.webrtc.Config`).
pub struct WebRtcService {
    cfg: WebRtcProtoConfig,
    handle: InstanceHandle,
    locals: Mutex<HashMap<String, Arc<WebRtcLocal>>>,
    remotes: Mutex<Vec<Arc<WebRtcRemote>>>,
    acceptor_sessions: Mutex<Vec<Arc<WebRtcRemote>>>,
    registered_outbounds: Mutex<Vec<String>>,
    _acceptors: Vec<Acceptor>,
    _remote_defs: Vec<Remote>,
    _connections: Vec<RemoteConnections>,
}

impl WebRtcService {
    pub fn new(cfg: WebRtcProtoConfig, handle: InstanceHandle) -> Self {
        let acceptors = cfg.acceptors.clone();
        let remote_defs = cfg.remotes.clone();
        let connections = cfg.connection.clone();
        Self {
            cfg,
            handle,
            locals: Mutex::new(HashMap::new()),
            remotes: Mutex::new(Vec::new()),
            acceptor_sessions: Mutex::new(Vec::new()),
            registered_outbounds: Mutex::new(Vec::new()),
            _acceptors: acceptors,
            _remote_defs: remote_defs,
            _connections: connections,
        }
    }

    /// Accept an incoming signaling `ConnectionRequest` on a configured listener tag, returning
    /// the generated `ConnectionResponse` (SDP Answer + ICE candidates) and starting the Answerer
    /// `str0m` + `dimpl` peer session.
    pub async fn handle_signaling_request(
        &self,
        listener_tag: &str,
        req: &ConnectionRequest,
    ) -> V2Result<ConnectionResponse> {
        let local = self
            .locals
            .lock()
            .get(listener_tag)
            .cloned()
            .ok_or_else(|| {
                V2Error::NotFound(format!("unknown WebRTC local listener tag `{listener_tag}`"))
            })?;
        let disp = self.handle.get_feature::<dyn Dispatcher>();
        let session = WebRtcRemote::new(format!("acceptor-{listener_tag}"), local);
        let resp = session.start_as_answerer(req, disp).await?;
        self.acceptor_sessions.lock().push(session);
        Ok(resp)
    }
}

impl WebRtcServiceSlot for WebRtcService {}

#[async_trait]
impl Feature for WebRtcService {
    fn name(&self) -> &'static str {
        "app-webrtc"
    }

    async fn start(&self) -> V2Result<()> {
        let mut local_map = HashMap::new();
        for l_cfg in &self.cfg.listener {
            if l_cfg.tag.is_empty() {
                return Err(V2Error::config("WebRTC active listener tag cannot be empty"));
            }
            if local_map.contains_key(&l_cfg.tag) {
                return Err(V2Error::config(format!(
                    "duplicate WebRTC listener tag `{}`",
                    l_cfg.tag
                )));
            }
            let local = WebRtcLocal::bind_active(l_cfg).await?;
            local_map.insert(l_cfg.tag.clone(), local);
        }
        for sl_cfg in &self.cfg.system_listener {
            if sl_cfg.tag.is_empty() {
                return Err(V2Error::config("WebRTC system listener tag cannot be empty"));
            }
            if local_map.contains_key(&sl_cfg.tag) {
                return Err(V2Error::config(format!(
                    "duplicate WebRTC listener tag `{}`",
                    sl_cfg.tag
                )));
            }
            let local = WebRtcLocal::bind_system(sl_cfg).await?;
            local_map.insert(sl_cfg.tag.clone(), local);
        }

        // Validate remote definitions
        let mut remote_tags = std::collections::HashSet::new();
        for r in &self.cfg.remotes {
            if r.tag.is_empty() {
                return Err(V2Error::config("WebRTC remote tag cannot be empty"));
            }
            if !remote_tags.insert(r.tag.clone()) {
                return Err(V2Error::config(format!(
                    "duplicate WebRTC remote tag `{}`",
                    r.tag
                )));
            }
        }

        // Validate acceptors reference known local listeners when `accept_on_tag` is specified
        for acc in &self.cfg.acceptors {
            if !acc.accept_on_tag.is_empty() && !local_map.contains_key(&acc.accept_on_tag) {
                return Err(V2Error::config(format!(
                    "WebRTC acceptor references unknown listener tag `{}`",
                    acc.accept_on_tag
                )));
            }
        }

        let om = self.handle.get_feature::<dyn OutboundManager>();
        let mut created_remotes = Vec::new();
        let mut out_tags = Vec::new();

        for conn in &self.cfg.connection {
            let local = local_map.get(&conn.local_listener_tag).ok_or_else(|| {
                V2Error::config(format!(
                    "WebRTC connection references unknown local listener tag `{}`",
                    conn.local_listener_tag
                ))
            })?;
            let remote = WebRtcRemote::new(&conn.remote_tag, Arc::clone(local));
            if let Some(om_ref) = &om {
                for pf in &conn.port_forward {
                    if !pf.accept_connect_on.is_empty() {
                        om_ref
                            .add_handler(Arc::new(WebRtcForwardVirtualOutbound {
                                outbound_tag: pf.accept_connect_on.clone(),
                                forward_tag: pf.tag.clone(),
                                remote: Arc::clone(&remote),
                            }))
                            .await?;
                        out_tags.push(pf.accept_connect_on.clone());
                    }
                }
            }
            created_remotes.push(remote);
        }

        *self.locals.lock() = local_map;
        *self.remotes.lock() = created_remotes;
        *self.registered_outbounds.lock() = out_tags;
        Ok(())
    }

    async fn close(&self) -> V2Result<()> {
        let remotes: Vec<Arc<WebRtcRemote>> = self.remotes.lock().drain(..).collect();
        for r in remotes {
            r.close();
        }
        let accs: Vec<Arc<WebRtcRemote>> = self.acceptor_sessions.lock().drain(..).collect();
        for a in accs {
            a.close();
        }
        let tags: Vec<String> = self.registered_outbounds.lock().drain(..).collect();
        if let Some(om) = self.handle.get_feature::<dyn OutboundManager>() {
            for t in tags {
                let _ = om.remove_handler(&t).await;
            }
        }
        self.locals.lock().clear();
        Ok(())
    }
}

pub fn register(reg: &mut ComponentRegistry) {
    reg.register_app(
        "v2ray.core.app.webrtc.Config",
        |any: &Any, _env: AppEnv, handle: InstanceHandle| -> V2Result<()> {
            let cfg: WebRtcProtoConfig = unpack_any(any)?;
            let svc = Arc::new(WebRtcService::new(cfg, handle.clone()));
            handle.add_feature::<dyn WebRtcServiceSlot>(Arc::clone(&svc) as _, svc)
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use v2ray_common::{link_pair, multi_buffer_to_vec, PipeOptions};

    #[test]
    fn test_webrtc_wire_frame_roundtrips_and_signaling_codec() {
        let open = WebRtcWireFrame::Open {
            stream_id: 7,
            tag: "dns".into(),
        };
        assert_eq!(WebRtcWireFrame::decode(&open.encode()).unwrap(), open);

        let data = WebRtcWireFrame::Data {
            stream_id: 9,
            payload: b"payload".to_vec(),
        };
        assert_eq!(WebRtcWireFrame::decode(&data.encode()).unwrap(), data);

        let close = WebRtcWireFrame::Close { stream_id: 11 };
        assert_eq!(WebRtcWireFrame::decode(&close.encode()).unwrap(), close);

        assert!(
            WebRtcWireFrame::decode(&[FRAME_TYPE_DATA, 0, 0, 0, 1, 0, 0, 0, 4, 1, 2]).is_err()
        );

        let cand = format_ice_candidate_json("203.0.113.42:54321".parse().unwrap(), "srflx");
        assert_eq!(
            candidate_blossom_ip(&cand).unwrap(),
            "203.0.113.42".parse::<IpAddr>().unwrap()
        );
        let unspec = format_ice_candidate_json("0.0.0.0:1234".parse().unwrap(), "host");
        assert!(candidate_blossom_ip(&unspec).is_err());

        let req = ConnectionRequest {
            reply_address_tag: b"tag-1".to_vec(),
            connection_session_id: b"sess-99".to_vec(),
            session_description: b"v=0\r\n".to_vec(),
            candidates: vec![cand],
            request_port_blossom: true,
        };
        let raw_req = WebRtcSignalingCodec::encode_request(&req);
        assert_eq!(WebRtcSignalingCodec::decode_request(&raw_req).unwrap(), req);
    }

    struct EchoDisp;
    #[async_trait]
    impl Feature for EchoDisp {
        fn name(&self) -> &'static str {
            "echo"
        }
    }
    #[async_trait]
    impl Dispatcher for EchoDisp {
        async fn dispatch(&self, _ctx: SessionContext, _dest: Destination) -> V2Result<Link> {
            let (a, b) = link_pair(PipeOptions::default());
            tokio::spawn(async move {
                while let Ok(Some(mb)) = b.reader.read_multi_buffer().await {
                    if b.writer.write_multi_buffer(mb).await.is_err() {
                        break;
                    }
                }
                b.writer.close();
            });
            Ok(a)
        }
    }

    #[tokio::test]
    async fn test_pure_rust_str0m_dimpl_webrtc_ice_dtls_sctp_datachannel_end_to_end() {
        let local_a = WebRtcLocal::bind_active(&LocalWebRtcListener {
            tag: "la".into(),
            use_ipv4: true,
            request_port_blossom: true,
            ..Default::default()
        })
        .await
        .unwrap();
        let local_b = WebRtcLocal::bind_active(&LocalWebRtcListener {
            tag: "lb".into(),
            use_ipv4: true,
            accept_port_blossom: true,
            ..Default::default()
        })
        .await
        .unwrap();

        let b_port = local_b.sockets()[0].local_addr().unwrap().port();
        // Verify Port-Blossom range sweep works alongside real str0m/dimpl stack
        let start_p = b_port.saturating_sub(2).max(1);
        let end_p = b_port.saturating_add(2);
        let sent = blossom_udp_ports_range(
            local_a.sockets(),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            start_p,
            end_p,
            16,
            Duration::ZERO,
        )
        .await
        .unwrap();
        assert_eq!(sent, usize::from(end_p - start_p + 1));

        // Real WebRTC Offer/Answer + ICE STUN connectivity checks + DTLS 1.2/1.3 + SCTP DataChannel "v2ray-webrtc"!
        let remote_a = WebRtcRemote::new("offerer-a", Arc::clone(&local_a));
        let remote_b = WebRtcRemote::new("answerer-b", Arc::clone(&local_b));

        let offer_req = remote_a
            .start_as_offerer(b"sess-1".to_vec(), b"reply-a".to_vec(), None)
            .await
            .unwrap();
        let offer_sdp_str = std::str::from_utf8(&offer_req.session_description).unwrap();
        assert!(offer_sdp_str.contains("a=fingerprint:sha-256"));
        assert!(offer_sdp_str.contains("webrtc-datachannel"));

        let answer_resp = remote_b
            .start_as_answerer(&offer_req, Some(Arc::new(EchoDisp)))
            .await
            .unwrap();
        let answer_sdp_str = std::str::from_utf8(&answer_resp.session_description).unwrap();
        assert!(answer_sdp_str.contains("a=fingerprint:sha-256"));

        remote_a.apply_answer(&answer_resp).await.unwrap();

        // Wait for real ICE + DTLS + SCTP `"v2ray-webrtc"` DataChannel establishment on both sides!
        remote_a.wait_ready(Duration::from_secs(10)).await.unwrap();
        remote_b.wait_ready(Duration::from_secs(10)).await.unwrap();

        // Relay an encrypted WebRtcWireFrame stream across the live DTLS+SCTP DataChannel!
        let (client_link, fwd_link) = link_pair(PipeOptions::default());
        remote_a
            .open_forward_stream("game-udp", fwd_link)
            .await
            .unwrap();

        client_link
            .writer
            .write_multi_buffer(multi_buffer_from_slice(b"encrypted-str0m-dimpl-sctp-payload"))
            .await
            .unwrap();
        client_link.writer.close();

        let echoed = tokio::time::timeout(
            Duration::from_secs(5),
            client_link.reader.read_multi_buffer(),
        )
        .await
        .unwrap()
        .unwrap()
        .unwrap();
        assert_eq!(
            multi_buffer_to_vec(&echoed),
            b"encrypted-str0m-dimpl-sctp-payload"
        );

        remote_a.close();
        remote_b.close();
    }
}
