use crate::{headers, internet, sockopt, tagged, tcp, tls};
use aes_gcm::{
    aead::{AeadInPlace, KeyInit as _},
    Aes128Gcm, Aes256Gcm, Nonce,
};
use async_trait::async_trait;
use bytes::BytesMut;
use chacha20poly1305::ChaCha20Poly1305;
use dashmap::DashMap;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use parking_lot::Mutex;
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, Endpoint, RecvStream, Runtime, SendStream, TokioRuntime, UdpPoller};
use quinn_proto::crypto::{
    self as qcrypto, AeadKey as QuinnAeadKey, CryptoError, ExportKeyingMaterialError,
    HandshakeTokenKey, HeaderKey, HmacKey, KeyPair, Keys, UnsupportedVersion,
};
use quinn_proto::transport_parameters::TransportParameters;
use quinn_proto::{
    ClientConfig as QuinnClientConfig, ConnectError, ConnectionId,
    EndpointConfig as QuinnEndpointConfig, ServerConfig as QuinnServerConfig, Side,
    TransportConfig as QuinnTransportConfig, TransportError, TransportErrorCode,
};
use rand::RngCore;
use rustls::pki_types::CertificateDer;
use rustls::quic::{
    Connection as RustlsQuicConn, HeaderProtectionKey, KeyChange, PacketKey as RustlsPacketKey,
    Secrets, Suite as RustlsQuicSuite, Version as RustlsQuicVersion,
};
use sha2::{Digest, Sha256};
use std::any::Any;
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use v2ray_common::{ConnectionMeta, Destination, Network, SessionContext, V2Error, V2Result};
use v2ray_core::{
    BoxedTransportListener, BoxedTransportStream, InstanceHandle, OnInboundConnection,
    TransientLifecycle, TransportEnv, TransportPlugin,
};
use v2ray_proto::unpack_any;
use v2ray_proto::v2ray::core::common::protocol::SecurityType;
use v2ray_proto::v2ray::core::transport::internet::{
    quic::Config as QuicConfig, tls::Config as TlsConfig, StreamConfig,
};

pub struct QuicTransport;

/// Default ephemeral domain for QUIC server certificates when none are configured (`quic/quic.go:18`).
pub const QUIC_INTERNAL_DOMAIN: &str = "quic.internal.v2fly.org";
/// Official V2Ray QUIC packet obfuscation salt (`quic/config.go:22`).
pub const V2RAY_QUIC_SALT: &str = "v2ray-quic-salt";

// ============================================================================
// 1. V2Ray QUIC Single-Pass SHA-256 Packet Obfuscator (`quic/config.go` & `conn.go`)
// ============================================================================

#[derive(Clone)]
pub enum QuicPacketAead {
    Aes128Gcm(Arc<Aes128Gcm>),
    ChaCha20Poly1305(Arc<ChaCha20Poly1305>),
}

/// Derive V2Ray QUIC obfuscation key using **single-pass `SHA256(key + "v2ray-quic-salt")`** (NOT HKDF!).
pub fn derive_v2ray_quic_key(key: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(key.as_bytes());
    hasher.update(V2RAY_QUIC_SALT.as_bytes());
    hasher.finalize().into()
}

impl QuicPacketAead {
    pub fn from_config(cfg: &QuicConfig) -> V2Result<Option<Self>> {
        let sec_type = cfg
            .security
            .as_ref()
            .and_then(|s| SecurityType::try_from(s.r#type).ok())
            .unwrap_or(SecurityType::None);

        match sec_type {
            SecurityType::None | SecurityType::Unknown => Ok(None),
            SecurityType::Aes128Gcm | SecurityType::Auto => {
                let key32 = derive_v2ray_quic_key(&cfg.key);
                let cipher = Aes128Gcm::new_from_slice(&key32[..16]).expect("16B key");
                Ok(Some(Self::Aes128Gcm(Arc::new(cipher))))
            }
            SecurityType::Chacha20Poly1305 => {
                let key32 = derive_v2ray_quic_key(&cfg.key);
                let cipher = ChaCha20Poly1305::new_from_slice(&key32).expect("32B key");
                Ok(Some(Self::ChaCha20Poly1305(Arc::new(cipher))))
            }
            other => Err(V2Error::Unsupported(format!(
                "unsupported QUIC packet obfuscation security `{other:?}`"
            ))),
        }
    }

    pub fn seal(&self, nonce: &[u8; 12], plain: &[u8], out: &mut Vec<u8>) {
        out.extend_from_slice(nonce);
        let start = out.len();
        out.extend_from_slice(plain);
        let n = Nonce::from_slice(nonce);
        match self {
            Self::Aes128Gcm(c) => {
                let tag = c
                    .encrypt_in_place_detached(n, b"", &mut out[start..])
                    .expect("QUIC obfuscation AES-128-GCM encrypt");
                out.extend_from_slice(&tag);
            }
            Self::ChaCha20Poly1305(c) => {
                let tag = c
                    .encrypt_in_place_detached(n, b"", &mut out[start..])
                    .expect("QUIC obfuscation ChaCha20-Poly1305 encrypt");
                out.extend_from_slice(&tag);
            }
        }
    }

    pub fn open(&self, wire_after_header: &[u8]) -> Result<Vec<u8>, ()> {
        if wire_after_header.len() <= 12 + 16 {
            return Err(());
        }
        let nonce = Nonce::from_slice(&wire_after_header[..12]);
        let mut buf = wire_after_header[12..].to_vec();
        match self {
            Self::Aes128Gcm(c) => c.decrypt_in_place(nonce, b"", &mut buf).map_err(|_| ())?,
            Self::ChaCha20Poly1305(c) => {
                c.decrypt_in_place(nonce, b"", &mut buf).map_err(|_| ())?
            }
        }
        Ok(buf)
    }
}

pub struct QuicObfuscator {
    header: Mutex<Box<dyn headers::PacketHeader>>,
    header_size: usize,
    aead: Option<QuicPacketAead>,
}

impl QuicObfuscator {
    pub fn from_config(cfg: &QuicConfig) -> V2Result<Self> {
        let header: Box<dyn headers::PacketHeader> = if let Some(h_any) = &cfg.header {
            headers::create_packet_header(h_any)?
        } else {
            Box::new(headers::NoopPacketHeader)
        };
        let header_size = header.size();
        let aead = QuicPacketAead::from_config(cfg)?;
        Ok(Self {
            header: Mutex::new(header),
            header_size,
            aead,
        })
    }

    #[inline]
    pub fn is_passthrough(&self) -> bool {
        self.header_size == 0 && self.aead.is_none()
    }

    pub fn seal_packet(&self, plain: &[u8]) -> Vec<u8> {
        let overhead = self.header_size + if self.aead.is_some() { 28 } else { 0 };
        let mut out = Vec::with_capacity(overhead + plain.len());
        if self.header_size > 0 {
            out.resize(self.header_size, 0);
            self.header.lock().serialize(&mut out[..self.header_size]);
        }
        if let Some(aead) = &self.aead {
            let mut nonce = [0u8; 12];
            rand::thread_rng().fill_bytes(&mut nonce);
            aead.seal(&nonce, plain, &mut out);
        } else {
            out.extend_from_slice(plain);
        }
        out
    }

    pub fn open_packet(&self, wire: &[u8]) -> Result<Vec<u8>, ()> {
        if wire.len() <= self.header_size {
            return Err(());
        }
        let body = &wire[self.header_size..];
        if let Some(aead) = &self.aead {
            aead.open(body)
        } else {
            Ok(body.to_vec())
        }
    }
}

struct QuicObfuscatedUdpSocket {
    inner: Arc<dyn AsyncUdpSocket>,
    obfuscator: Arc<QuicObfuscator>,
}

impl std::fmt::Debug for QuicObfuscatedUdpSocket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuicObfuscatedUdpSocket")
            .field("inner", &self.inner)
            .field("passthrough", &self.obfuscator.is_passthrough())
            .finish()
    }
}

impl AsyncUdpSocket for QuicObfuscatedUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Arc::clone(&self.inner).create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        if self.obfuscator.is_passthrough() {
            return self.inner.try_send(transmit);
        }
        let sealed = self.obfuscator.seal_packet(transmit.contents);
        let wrapped = Transmit {
            destination: transmit.destination,
            ecn: transmit.ecn,
            contents: &sealed,
            segment_size: None,
            src_ip: transmit.src_ip,
        };
        self.inner.try_send(&wrapped)
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        if self.obfuscator.is_passthrough() {
            return self.inner.poll_recv(cx, bufs, meta);
        }

        loop {
            let count = match self.inner.poll_recv(cx, bufs, meta) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(n)) => n,
            };

            // Unwrap in-place; drop invalid/unauthenticated packets without tearing down QUIC socket!
            let mut valid_idx = 0usize;
            for i in 0..count {
                let raw_len = meta[i].len;
                if let Ok(plain) = self.obfuscator.open_packet(&bufs[i][..raw_len]) {
                    if plain.len() <= bufs[valid_idx].len() {
                        bufs[valid_idx][..plain.len()].copy_from_slice(&plain);
                        let mut m = meta[i];
                        m.len = plain.len();
                        m.stride = plain.len();
                        meta[valid_idx] = m;
                        valid_idx += 1;
                    }
                }
            }
            if valid_idx > 0 {
                return Poll::Ready(Ok(valid_idx));
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        if self.obfuscator.is_passthrough() {
            self.inner.max_transmit_segments()
        } else {
            1
        }
    }

    fn max_receive_segments(&self) -> usize {
        if self.obfuscator.is_passthrough() {
            self.inner.max_receive_segments()
        } else {
            1
        }
    }
}

// ============================================================================
// 2. Pure-Rust `quinn_proto::crypto` Implementation (`rustls::quic` + RustCrypto!)
// ============================================================================

const RETRY_INTEGRITY_KEY_DRAFT: [u8; 16] = [
    0xcc, 0xce, 0x18, 0x7e, 0xd0, 0x9a, 0x09, 0xd0, 0x57, 0x28, 0x15, 0x5a, 0x6c, 0xb9, 0x6b, 0xe1,
];
const RETRY_INTEGRITY_NONCE_DRAFT: [u8; 12] = [
    0xe5, 0x49, 0x30, 0xf9, 0x7f, 0x21, 0x36, 0xf0, 0x53, 0x0a, 0x8c, 0x1c,
];
const RETRY_INTEGRITY_KEY_V1: [u8; 16] = [
    0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a, 0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8, 0x4e,
];
const RETRY_INTEGRITY_NONCE_V1: [u8; 12] = [
    0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb,
];

/// Pure-Rust CSPRNG-seeded HMAC-SHA256 stateless reset key for `quinn_proto::EndpointConfig`.
pub struct PureRustHmacResetKey([u8; 64]);

impl PureRustHmacResetKey {
    pub fn random() -> Self {
        let mut key = [0u8; 64];
        rand::thread_rng().fill_bytes(&mut key);
        Self(key)
    }
}

impl HmacKey for PureRustHmacResetKey {
    fn sign(&self, data: &[u8], signature_out: &mut [u8]) {
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&self.0).expect("64B HMAC key");
        mac.update(data);
        let tag = mac.finalize().into_bytes();
        let n = signature_out.len().min(tag.len());
        signature_out[..n].copy_from_slice(&tag[..n]);
    }

    fn signature_len(&self) -> usize {
        32
    }

    fn verify(&self, data: &[u8], signature: &[u8]) -> Result<(), CryptoError> {
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&self.0).expect("64B HMAC key");
        mac.update(data);
        mac.verify_slice(signature).map_err(|_| CryptoError)
    }
}

struct PureRustTokenAead(Aes256Gcm);

impl QuinnAeadKey for PureRustTokenAead {
    fn seal(&self, data: &mut Vec<u8>, additional_data: &[u8]) -> Result<(), CryptoError> {
        let zero_nonce = Nonce::from_slice(&[0u8; 12]);
        self.0
            .encrypt_in_place(zero_nonce, additional_data, data)
            .map_err(|_| CryptoError)
    }

    fn open<'a>(
        &self,
        data: &'a mut [u8],
        additional_data: &[u8],
    ) -> Result<&'a mut [u8], CryptoError> {
        if data.len() < 16 {
            return Err(CryptoError);
        }
        let zero_nonce = Nonce::from_slice(&[0u8; 12]);
        let ct_len = data.len() - 16;
        let (ct, tag) = data.split_at_mut(ct_len);
        self.0
            .decrypt_in_place_detached(zero_nonce, additional_data, ct, (&*tag).into())
            .map_err(|_| CryptoError)?;
        Ok(&mut data[..ct_len])
    }
}

struct PureRustHandshakeTokenKey([u8; 64]);

impl PureRustHandshakeTokenKey {
    fn random() -> Self {
        let mut seed = [0u8; 64];
        rand::thread_rng().fill_bytes(&mut seed);
        Self(seed)
    }
}

impl HandshakeTokenKey for PureRustHandshakeTokenKey {
    fn aead_from_hkdf(&self, random_bytes: &[u8]) -> Box<dyn QuinnAeadKey> {
        let (_, hk) = Hkdf::<Sha256>::extract(Some(&self.0), random_bytes);
        let mut key = [0u8; 32];
        hk.expand(b"quinn-token", &mut key).expect("32B expand");
        Box::new(PureRustTokenAead(Aes256Gcm::new((&key).into())))
    }
}

struct WrappedHeaderKey(Box<dyn HeaderProtectionKey>);

impl HeaderKey for WrappedHeaderKey {
    fn decrypt(&self, pn_offset: usize, packet: &mut [u8]) {
        let (header, sample) = packet.split_at_mut(pn_offset + 4);
        let (first, rest) = header.split_at_mut(1);
        let pn_end = Ord::min(pn_offset + 3, rest.len());
        self.0
            .decrypt_in_place(
                &sample[..self.sample_size()],
                &mut first[0],
                &mut rest[pn_offset - 1..pn_end],
            )
            .expect("QUIC header protection decrypt");
    }

    fn encrypt(&self, pn_offset: usize, packet: &mut [u8]) {
        let (header, sample) = packet.split_at_mut(pn_offset + 4);
        let (first, rest) = header.split_at_mut(1);
        let pn_end = Ord::min(pn_offset + 3, rest.len());
        self.0
            .encrypt_in_place(
                &sample[..self.sample_size()],
                &mut first[0],
                &mut rest[pn_offset - 1..pn_end],
            )
            .expect("QUIC header protection encrypt");
    }

    fn sample_size(&self) -> usize {
        self.0.sample_len()
    }
}

struct WrappedPacketKey(Box<dyn RustlsPacketKey>);

impl qcrypto::PacketKey for WrappedPacketKey {
    fn encrypt(&self, packet: u64, buf: &mut [u8], header_len: usize) {
        let (header, payload_tag) = buf.split_at_mut(header_len);
        let (payload, tag_storage) = payload_tag.split_at_mut(payload_tag.len() - self.tag_len());
        let tag = self
            .0
            .encrypt_in_place(packet, header, payload)
            .expect("QUIC packet encrypt");
        tag_storage.copy_from_slice(tag.as_ref());
    }

    fn decrypt(
        &self,
        packet: u64,
        header: &[u8],
        payload: &mut BytesMut,
    ) -> Result<(), CryptoError> {
        let plain = self
            .0
            .decrypt_in_place(packet, header, payload.as_mut())
            .map_err(|_| CryptoError)?;
        let plain_len = plain.len();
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

fn interpret_quic_version(version: u32) -> Result<RustlsQuicVersion, UnsupportedVersion> {
    match version {
        0xff00_001d..=0xff00_0020 => Ok(RustlsQuicVersion::V1Draft),
        0x0000_0001 | 0xff00_0021..=0xff00_0022 => Ok(RustlsQuicVersion::V1),
        _ => Err(UnsupportedVersion),
    }
}

fn side_to_rustls(side: Side) -> rustls::Side {
    match side {
        Side::Client => rustls::Side::Client,
        Side::Server => rustls::Side::Server,
    }
}

fn build_initial_keys(
    version: RustlsQuicVersion,
    dst_cid: ConnectionId,
    side: Side,
    suite: &RustlsQuicSuite,
) -> Keys {
    let keys = suite.keys(&dst_cid, side_to_rustls(side), version);
    Keys {
        header: KeyPair {
            local: Box::new(WrappedHeaderKey(keys.local.header)),
            remote: Box::new(WrappedHeaderKey(keys.remote.header)),
        },
        packet: KeyPair {
            local: Box::new(WrappedPacketKey(keys.local.packet)),
            remote: Box::new(WrappedPacketKey(keys.remote.packet)),
        },
    }
}

fn find_initial_quic_suite(provider: &Arc<rustls::crypto::CryptoProvider>) -> V2Result<RustlsQuicSuite> {
    provider
        .cipher_suites
        .iter()
        .find_map(|cs| match (cs.suite(), cs.tls13()) {
            (rustls::CipherSuite::TLS13_AES_128_GCM_SHA256, Some(t13)) => t13.quic_suite(),
            _ => None,
        })
        .ok_or_else(|| V2Error::crypto("CryptoProvider missing QUIC TLS13_AES_128_GCM_SHA256"))
}

fn encode_transport_params(params: &TransportParameters) -> Vec<u8> {
    let mut out = Vec::new();
    params.write(&mut out);
    out
}

pub struct QuicHandshakeMeta {
    pub protocol: Option<Vec<u8>>,
    pub server_name: Option<String>,
}

struct PureRustQuicSession {
    version: RustlsQuicVersion,
    got_handshake_data: bool,
    next_secrets: Option<Secrets>,
    inner: RustlsQuicConn,
    suite: RustlsQuicSuite,
}

impl PureRustQuicSession {
    fn side(&self) -> Side {
        match self.inner {
            RustlsQuicConn::Client(_) => Side::Client,
            RustlsQuicConn::Server(_) => Side::Server,
        }
    }
}

impl qcrypto::Session for PureRustQuicSession {
    fn initial_keys(&self, dst_cid: &ConnectionId, side: Side) -> Keys {
        build_initial_keys(self.version, *dst_cid, side, &self.suite)
    }

    fn handshake_data(&self) -> Option<Box<dyn Any>> {
        if !self.got_handshake_data {
            return None;
        }
        Some(Box::new(QuicHandshakeMeta {
            protocol: self.inner.alpn_protocol().map(ToOwned::to_owned),
            server_name: match &self.inner {
                RustlsQuicConn::Client(_) => None,
                RustlsQuicConn::Server(s) => s.server_name().map(ToOwned::to_owned),
            },
        }))
    }

    fn peer_identity(&self) -> Option<Box<dyn Any>> {
        self.inner.peer_certificates().map(|v| -> Box<dyn Any> {
            Box::new(
                v.iter()
                    .map(|c| c.clone().into_owned())
                    .collect::<Vec<CertificateDer<'static>>>(),
            )
        })
    }

    fn early_crypto(&self) -> Option<(Box<dyn HeaderKey>, Box<dyn qcrypto::PacketKey>)> {
        let keys = self.inner.zero_rtt_keys()?;
        Some((
            Box::new(WrappedHeaderKey(keys.header)),
            Box::new(WrappedPacketKey(keys.packet)),
        ))
    }

    fn early_data_accepted(&self) -> Option<bool> {
        match &self.inner {
            RustlsQuicConn::Client(c) => Some(c.is_early_data_accepted()),
            RustlsQuicConn::Server(_) => None,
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
            let has_sni = match &self.inner {
                RustlsQuicConn::Client(_) => false,
                RustlsQuicConn::Server(s) => s.server_name().is_some(),
            };
            if self.inner.alpn_protocol().is_some() || has_sni || !self.is_handshaking() {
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
        Some(Keys {
            header: KeyPair {
                local: Box::new(WrappedHeaderKey(keys.local.header)),
                remote: Box::new(WrappedHeaderKey(keys.remote.header)),
            },
            packet: KeyPair {
                local: Box::new(WrappedPacketKey(keys.local.packet)),
                remote: Box::new(WrappedPacketKey(keys.remote.packet)),
            },
        })
    }

    fn next_1rtt_keys(&mut self) -> Option<KeyPair<Box<dyn qcrypto::PacketKey>>> {
        let secrets = self.next_secrets.as_mut()?;
        let keys = secrets.next_packet_keys();
        Some(KeyPair {
            local: Box::new(WrappedPacketKey(keys.local)),
            remote: Box::new(WrappedPacketKey(keys.remote)),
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
        let tag = &payload[tag_offset..];

        let (nonce, key) = match self.version {
            RustlsQuicVersion::V1Draft => (RETRY_INTEGRITY_NONCE_DRAFT, RETRY_INTEGRITY_KEY_DRAFT),
            _ => (RETRY_INTEGRITY_NONCE_V1, RETRY_INTEGRITY_KEY_V1),
        };
        Aes128Gcm::new((&key).into())
            .decrypt_in_place_detached((&nonce).into(), &aad, &mut [], tag.into())
            .is_ok()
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

struct PureQuicClientCrypto {
    inner: Arc<rustls::ClientConfig>,
    initial: RustlsQuicSuite,
}

impl qcrypto::ClientConfig for PureQuicClientCrypto {
    fn start_session(
        self: Arc<Self>,
        version: u32,
        server_name: &str,
        params: &TransportParameters,
    ) -> Result<Box<dyn qcrypto::Session>, ConnectError> {
        let ver = interpret_quic_version(version)?;
        let pki_name = rustls_pki_types::ServerName::try_from(server_name.to_owned())
            .map_err(|_| ConnectError::InvalidServerName(server_name.to_owned()))?;
        let conn = rustls::quic::ClientConnection::new(
            Arc::clone(&self.inner),
            ver,
            pki_name,
            encode_transport_params(params),
        )
        .map_err(|_| ConnectError::InvalidServerName(server_name.to_owned()))?;

        Ok(Box::new(PureRustQuicSession {
            version: ver,
            got_handshake_data: false,
            next_secrets: None,
            inner: RustlsQuicConn::Client(conn),
            suite: self.initial,
        }))
    }
}

struct PureQuicServerCrypto {
    inner: Arc<rustls::ServerConfig>,
    initial: RustlsQuicSuite,
}

impl qcrypto::ServerConfig for PureQuicServerCrypto {
    fn initial_keys(
        &self,
        version: u32,
        dst_cid: &ConnectionId,
    ) -> Result<Keys, UnsupportedVersion> {
        let ver = interpret_quic_version(version)?;
        Ok(build_initial_keys(ver, *dst_cid, Side::Server, &self.initial))
    }

    fn retry_tag(&self, version: u32, orig_dst_cid: &ConnectionId, packet: &[u8]) -> [u8; 16] {
        let ver = interpret_quic_version(version).unwrap_or(RustlsQuicVersion::V1);
        let (nonce, key) = match ver {
            RustlsQuicVersion::V1Draft => (RETRY_INTEGRITY_NONCE_DRAFT, RETRY_INTEGRITY_KEY_DRAFT),
            _ => (RETRY_INTEGRITY_NONCE_V1, RETRY_INTEGRITY_KEY_V1),
        };
        let mut aad = Vec::with_capacity(1 + orig_dst_cid.len() + packet.len());
        aad.push(orig_dst_cid.len() as u8);
        aad.extend_from_slice(orig_dst_cid);
        aad.extend_from_slice(packet);

        let tag = Aes128Gcm::new((&key).into())
            .encrypt_in_place_detached((&nonce).into(), &aad, &mut [])
            .expect("QUIC retry tag AES-128-GCM");
        let mut out = [0u8; 16];
        out.copy_from_slice(&tag);
        out
    }

    fn start_session(
        self: Arc<Self>,
        version: u32,
        params: &TransportParameters,
    ) -> Box<dyn qcrypto::Session> {
        let ver = interpret_quic_version(version).unwrap_or(RustlsQuicVersion::V1);
        let conn = rustls::quic::ServerConnection::new(
            Arc::clone(&self.inner),
            ver,
            encode_transport_params(params),
        )
        .expect("QUIC ServerConnection::new with TLS 1.3 config");

        Box::new(PureRustQuicSession {
            version: ver,
            got_handshake_data: false,
            next_secrets: None,
            inner: RustlsQuicConn::Server(conn),
            suite: self.initial,
        })
    }
}

/// Build a 100% pure-Rust `quinn_proto::ClientConfig` backed by `tls::pure_rust_crypto_provider()`
/// (RFC 9001 AES-128-GCM, AES-256-GCM, and ChaCha20-Poly1305 with panic-free `decrypt_in_place_detached`).
/// Shared by `v2ray-transport::quic`, `v2ray-proxy::hysteria2`, and `v2ray-app-dns` DoQ (`DEV-12`).
pub fn build_pure_rust_quinn_client_config(
    tls_config: Arc<rustls::ClientConfig>,
) -> V2Result<quinn_proto::ClientConfig> {
    let initial_suite = find_initial_quic_suite(tls_config.crypto_provider())?;
    let crypto = Arc::new(PureQuicClientCrypto {
        inner: tls_config,
        initial: initial_suite,
    });
    Ok(QuinnClientConfig::new(crypto))
}

/// Build a 100% pure-Rust `quinn_proto::ServerConfig` backed by `tls::pure_rust_crypto_provider()`
/// and a CSPRNG-seeded HKDF/AES-256-GCM handshake token key (`DEV-12`).
pub fn build_pure_rust_quinn_server_config(
    tls_config: Arc<rustls::ServerConfig>,
) -> V2Result<quinn_proto::ServerConfig> {
    let initial_suite = find_initial_quic_suite(tls_config.crypto_provider())?;
    let srv_crypto = Arc::new(PureQuicServerCrypto {
        inner: tls_config,
        initial: initial_suite,
    });
    Ok(QuinnServerConfig::new(
        srv_crypto,
        Arc::new(PureRustHandshakeTokenKey::random()),
    ))
}

/// Build a 100% pure-Rust `quinn_proto::EndpointConfig` with a CSPRNG random 64-byte HMAC-SHA256
/// stateless reset key (`DEV-12`, `REV-P0-17`).
pub fn build_pure_rust_quinn_endpoint_config() -> quinn_proto::EndpointConfig {
    QuinnEndpointConfig::new(Arc::new(PureRustHmacResetKey::random()))
}

// ============================================================================
// 3. `QuicBiStream`, Pooled QUIC Connections, and `QuicTransport`
// ============================================================================

pub struct QuicBiStream {
    send: SendStream,
    recv: RecvStream,
}

impl QuicBiStream {
    pub fn new(send: SendStream, recv: RecvStream) -> Self {
        Self { send, recv }
    }
}

impl AsyncRead for QuicBiStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        AsyncRead::poll_read(Pin::new(&mut self.recv), cx, buf)
    }
}

impl AsyncWrite for QuicBiStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(Pin::new(&mut self.send), cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_flush(Pin::new(&mut self.send), cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_shutdown(Pin::new(&mut self.send), cx)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct QuicPoolKey {
    target: SocketAddr,
    config_hash: [u8; 32],
    sock_mark: u32,
    proxy_tag: Option<String>,
}

struct PooledQuicConn {
    endpoint: Endpoint,
    conn: quinn::Connection,
    local_addr: Option<SocketAddr>,
    sni: String,
}

struct QuicClientPool {
    conns: DashMap<QuicPoolKey, Arc<PooledQuicConn>>,
    dial_lock: tokio::sync::Mutex<()>,
}

impl QuicClientPool {
    fn new() -> Self {
        Self {
            conns: DashMap::new(),
            dial_lock: tokio::sync::Mutex::new(()),
        }
    }
}

#[async_trait]
impl TransientLifecycle for QuicClientPool {
    fn as_any(&self) -> &(dyn Any + Send + Sync) {
        self
    }

    async fn close_transient(&self) -> V2Result<()> {
        for entry in self.conns.iter() {
            entry.value().conn.close(0u32.into(), b"closing");
            entry.value().endpoint.close(0u32.into(), b"closing");
        }
        self.conns.clear();
        Ok(())
    }
}

fn extract_quic_config(stream_config: Option<&StreamConfig>) -> V2Result<QuicConfig> {
    Ok(
        internet::extract_transport_settings::<QuicConfig>(stream_config, &["quic"])?
            .unwrap_or_default(),
    )
}

fn extract_quic_tls_config(
    stream_config: Option<&StreamConfig>,
    is_client: bool,
) -> V2Result<TlsConfig> {
    if let Some(sc) = stream_config {
        let sec_type = v2ray_proto::strip_type_url(&sc.security_type);
        if !sec_type.is_empty()
            && !sec_type.eq_ignore_ascii_case("none")
            && !sec_type.eq_ignore_ascii_case("tls")
            && sec_type != <TlsConfig as prost::Name>::full_name()
        {
            return Err(V2Error::Unsupported(format!(
                "QUIC transport does not support security_type `{sec_type}`; only `tls` or `none` is permitted"
            )));
        }
        if let Some(first_sec) = sc.security_settings.first() {
            let any_type = v2ray_proto::strip_type_url(&first_sec.type_url);
            if !any_type.is_empty()
                && !any_type.eq_ignore_ascii_case("tls")
                && any_type != <TlsConfig as prost::Name>::full_name()
            {
                return Err(V2Error::Unsupported(format!(
                    "QUIC transport does not support security_settings `{any_type}`; only `tls.Config` is permitted"
                )));
            }
            return Ok(unpack_any::<TlsConfig>(first_sec)?);
        }
        if sec_type.eq_ignore_ascii_case("tls")
            || sec_type == <TlsConfig as prost::Name>::full_name()
        {
            return Ok(TlsConfig::default());
        }
    }
    let mut fallback = TlsConfig::default();
    if is_client {
        // Match Go `quic/dialer.go:203-208`: only when TLS is omitted on QUIC outbound, default
        // `allow_insecure` against the server's auto-generated `quic.internal.v2fly.org` cert.
        fallback.allow_insecure = true;
    }
    Ok(fallback)
}

fn build_quinn_transport_config() -> Arc<QuinnTransportConfig> {
    let mut tc = QuinnTransportConfig::default();
    tc.keep_alive_interval(Some(Duration::from_secs(15)));
    if let Ok(idle) = Duration::from_secs(45).try_into() {
        tc.max_idle_timeout(Some(idle));
    }
    Arc::new(tc)
}

#[async_trait]
impl TransportPlugin for QuicTransport {
    fn protocol_name(&self) -> &'static str {
        "quic"
    }

    fn handles_own_security(&self) -> bool {
        true
    }

    async fn dial_stream(
        &self,
        ctx: &SessionContext,
        dest: Destination,
        stream_config: Option<&StreamConfig>,
        env: &TransportEnv,
        instance: &InstanceHandle,
    ) -> V2Result<(BoxedTransportStream, ConnectionMeta)> {
        let quic_cfg = extract_quic_config(stream_config)?;
        let mut tls_cfg = extract_quic_tls_config(stream_config, true)?;
        if tls_cfg.next_protocol.is_empty() {
            tls_cfg.next_protocol = vec!["h3".into(), "h2".into(), "http/1.1".into()];
        }
        tls_cfg.min_version =
            v2ray_proto::v2ray::core::transport::internet::tls::config::TlsVersion::Tls13 as i32;

        let udp_dest = Destination::new(Network::Udp, dest.address.clone(), dest.port);
        let addrs = sockopt::resolve_destination_addrs_with_ctx(ctx, &udp_dest, instance).await?;
        let target = *addrs
            .first()
            .ok_or_else(|| V2Error::NotFound(format!("unable to resolve `{udp_dest}`")))?;

        let pool_key = QuicPoolKey {
            target,
            config_hash: internet::stream_config_pool_hash(stream_config),
            sock_mark: ctx.sockopt.mark,
            proxy_tag: tagged::get_transport_layer_proxy_tag(ctx).map(ToOwned::to_owned),
        };

        let pool = env
            .transient_storage()
            .get_or_insert_lifecycle("quic-client-pool", || Arc::new(QuicClientPool::new()));

        // Fast path: reuse existing healthy pooled connection
        if let Some(existing) = pool.conns.get(&pool_key) {
            let entry = Arc::clone(existing.value());
            drop(existing);
            if entry.conn.close_reason().is_none() {
                if let Ok((send, recv)) = entry.conn.open_bi().await {
                    let meta = ConnectionMeta {
                        local_addr: entry.local_addr,
                        remote_addr: Some(target),
                        sni: Some(Arc::from(entry.sni.as_str())),
                        ..Default::default()
                    };
                    return Ok((Box::new(QuicBiStream::new(send, recv)), meta));
                }
            }
            pool.conns
                .remove_if(&pool_key, |_, cur| Arc::ptr_eq(cur, &entry));
        }

        let _guard = pool.dial_lock.lock().await;
        if let Some(existing) = pool.conns.get(&pool_key) {
            let entry = Arc::clone(existing.value());
            drop(existing);
            if entry.conn.close_reason().is_none() {
                if let Ok((send, recv)) = entry.conn.open_bi().await {
                    let meta = ConnectionMeta {
                        local_addr: entry.local_addr,
                        remote_addr: Some(target),
                        sni: Some(Arc::from(entry.sni.as_str())),
                        ..Default::default()
                    };
                    return Ok((Box::new(QuicBiStream::new(send, recv)), meta));
                }
            }
            pool.conns
                .remove_if(&pool_key, |_, cur| Arc::ptr_eq(cur, &entry));
        }

        let sock_cfg = stream_config.and_then(|sc| sc.socket_settings.as_ref());
        let local_bind = if target.is_ipv6() {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
        } else {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        };
        let tokio_udp =
            sockopt::bind_udp_with_sockopt(local_bind, false, sock_cfg, ctx.sockopt.mark)?;
        let local_addr = tokio_udp.local_addr().ok();
        let std_udp = tokio_udp.into_std()?;

        let rt: Arc<dyn Runtime> = Arc::new(TokioRuntime);
        let base_async_udp = rt.wrap_udp_socket(std_udp)?;
        let obfuscator = Arc::new(QuicObfuscator::from_config(&quic_cfg)?);
        let quinn_sock: Arc<dyn AsyncUdpSocket> = Arc::new(QuicObfuscatedUdpSocket {
            inner: base_async_udp,
            obfuscator,
        });

        let rustls_client = Arc::new(tls::build_rustls_client_config(&tls_cfg, None)?);
        let mut quinn_client_cfg = build_pure_rust_quinn_client_config(rustls_client)?;
        quinn_client_cfg.transport_config(build_quinn_transport_config());

        let ep_cfg = build_pure_rust_quinn_endpoint_config();
        let mut endpoint = Endpoint::new_with_abstract_socket(ep_cfg, None, quinn_sock, rt)?;
        endpoint.set_default_client_config(quinn_client_cfg);

        let sni = tls::resolve_effective_server_name(&tls_cfg, dest.address.as_domain())
            .unwrap_or_else(|| QUIC_INTERNAL_DOMAIN.to_owned());

        let connecting = endpoint
            .connect(target, &sni)
            .map_err(|e| V2Error::protocol(format!("QUIC connect error: {e}")))?;
        let conn = connecting
            .await
            .map_err(|e| V2Error::protocol(format!("QUIC handshake failed: {e}")))?;

        let (send, recv) = conn
            .open_bi()
            .await
            .map_err(|e| V2Error::protocol(format!("QUIC open_bi failed: {e}")))?;

        let entry = Arc::new(PooledQuicConn {
            endpoint,
            conn: conn.clone(),
            local_addr,
            sni: sni.clone(),
        });
        pool.conns.insert(pool_key.clone(), Arc::clone(&entry));

        // Watch connection close to evict exact `Arc::ptr_eq` entry cleanly
        let pool_weak = Arc::downgrade(&pool);
        let entry_weak = Arc::downgrade(&entry);
        tokio::spawn(async move {
            let _ = conn.closed().await;
            if let Some(p) = pool_weak.upgrade() {
                p.conns.remove_if(&pool_key, |_, cur| {
                    std::sync::Weak::ptr_eq(&Arc::downgrade(cur), &entry_weak)
                });
            }
        });

        let meta = ConnectionMeta {
            local_addr,
            remote_addr: Some(target),
            sni: Some(Arc::from(sni)),
            ..Default::default()
        };
        Ok((Box::new(QuicBiStream::new(send, recv)), meta))
    }

    async fn listen_stream(
        &self,
        bind_addr: Destination,
        stream_config: Option<&StreamConfig>,
        env: &TransportEnv,
        _instance: &InstanceHandle,
        on_conn: OnInboundConnection,
    ) -> V2Result<BoxedTransportListener> {
        let quic_cfg = extract_quic_config(stream_config)?;
        let mut tls_cfg = extract_quic_tls_config(stream_config, false)?;
        if tls_cfg.next_protocol.is_empty() {
            // Matching Go v5.57.2 (`quic/hub.go:155`): default ALPNs `["h3", "h2", "http/1.1"]`
            tls_cfg.next_protocol = vec!["h3".into(), "h2".into(), "http/1.1".into()];
        }
        tls_cfg.min_version =
            v2ray_proto::v2ray::core::transport::internet::tls::config::TlsVersion::Tls13 as i32;

        let rustls_srv = Arc::new(tls::build_rustls_server_config(
            &tls_cfg,
            Some(QUIC_INTERNAL_DOMAIN),
        )?);
        let mut quinn_srv_cfg = build_pure_rust_quinn_server_config(rustls_srv)?;
        quinn_srv_cfg.transport_config(build_quinn_transport_config());

        let sock_cfg = stream_config.and_then(|sc| sc.socket_settings.as_ref());
        let sa = tcp::bind_destination_to_socket_addr(&bind_addr);
        let tokio_udp = sockopt::bind_udp_with_sockopt(sa, true, sock_cfg, 0)?;
        let local_addr = tokio_udp.local_addr().ok();
        let std_udp = tokio_udp.into_std()?;

        let rt: Arc<dyn Runtime> = Arc::new(TokioRuntime);
        let base_async_udp = rt.wrap_udp_socket(std_udp)?;
        let obfuscator = Arc::new(QuicObfuscator::from_config(&quic_cfg)?);
        let quinn_sock: Arc<dyn AsyncUdpSocket> = Arc::new(QuicObfuscatedUdpSocket {
            inner: base_async_udp,
            obfuscator,
        });

        let ep_cfg = build_pure_rust_quinn_endpoint_config();
        let endpoint =
            Endpoint::new_with_abstract_socket(ep_cfg, Some(quinn_srv_cfg), quinn_sock, rt)?;

        let cancel = env.instance_cancel().child_token();
        let loop_cancel = cancel.clone();
        let ep_for_loop = endpoint.clone();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = loop_cancel.cancelled() => {
                        ep_for_loop.close(0u32.into(), b"closed");
                        break;
                    }
                    incoming_opt = ep_for_loop.accept() => {
                        let Some(incoming) = incoming_opt else { break; };
                        let cb = Arc::clone(&on_conn);
                        let conn_cancel = loop_cancel.clone();
                        tokio::spawn(async move {
                            let Ok(conn) = incoming.await else { return; };
                            let remote = conn.remote_address();
                            let hs_meta = conn
                                .handshake_data()
                                .and_then(|any| any.downcast::<QuicHandshakeMeta>().ok());
                            let alpn = hs_meta
                                .as_ref()
                                .and_then(|m| m.protocol.as_deref())
                                .and_then(|b| std::str::from_utf8(b).ok())
                                .map(Arc::from);
                            let sni = hs_meta
                                .as_ref()
                                .and_then(|m| m.server_name.as_deref())
                                .map(Arc::from);

                            loop {
                                tokio::select! {
                                    _ = conn_cancel.cancelled() => break,
                                    bi = conn.accept_bi() => {
                                        let Ok((send, recv)) = bi else { break; };
                                        let meta = ConnectionMeta {
                                            local_addr,
                                            remote_addr: Some(remote),
                                            negotiated_alpn: alpn.clone(),
                                            sni: sni.clone(),
                                            ..Default::default()
                                        };
                                        cb(Box::new(QuicBiStream::new(send, recv)), meta);
                                    }
                                }
                            }
                        });
                    }
                }
            }
        });

        Ok(Box::new(internet::SimpleCancelListener {
            local_addr,
            cancel,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use v2ray_common::Address;
    use v2ray_proto::pack_any;
    use v2ray_proto::v2ray::core::common::protocol::SecurityConfig;
    use v2ray_proto::v2ray::core::transport::internet::{
        headers::srtp::Config as SrtpConfig, TransportConfig,
    };

    #[test]
    fn test_quic_single_sha256_obfuscator_wire_parity() {
        let key_str = "my-v2ray-quic-secret";
        let expected_sha = Sha256::digest(format!("{key_str}v2ray-quic-salt").as_bytes());
        assert_eq!(derive_v2ray_quic_key(key_str), <[u8; 32]>::from(expected_sha));

        let cfg = QuicConfig {
            key: key_str.into(),
            security: Some(SecurityConfig {
                r#type: SecurityType::Aes128Gcm as i32,
            }),
            header: Some(pack_any(&SrtpConfig::default())),
            ..Default::default()
        };
        let obf = QuicObfuscator::from_config(&cfg).unwrap();
        assert!(!obf.is_passthrough());

        let wire = obf.seal_packet(b"quic-initial-datagram");
        // 4B SRTP header (`0xB5, 0xE8, ...`) + 12B nonce + 21B ciphertext + 16B GCM tag = 53B
        assert_eq!(wire.len(), 4 + 12 + 21 + 16);
        assert_eq!(&wire[0..2], &[0xB5, 0xE8]);
        assert_eq!(obf.open_packet(&wire).unwrap(), b"quic-initial-datagram");

        let mut corrupted = wire.clone();
        corrupted[10] ^= 0xff;
        assert!(obf.open_packet(&corrupted).is_err());
    }

    #[tokio::test]
    async fn test_pure_rust_quic_loopback_with_srtp_aes128gcm_obfuscation() {
        let mut reg = v2ray_core::ComponentRegistry::new();
        crate::register(&mut reg);
        let inst = v2ray_core::Instance::new(Default::default(), Arc::new(reg))
            .await
            .unwrap();
        let env = TransportEnv::standalone();

        let quic_cfg = QuicConfig {
            key: "loopback-quic-obf-key".into(),
            security: Some(SecurityConfig {
                r#type: SecurityType::Aes128Gcm as i32,
            }),
            header: Some(pack_any(&SrtpConfig::default())),
            ..Default::default()
        };
        let sc = StreamConfig {
            protocol_name: "quic".into(),
            transport_settings: vec![TransportConfig {
                protocol_name: "quic".into(),
                settings: Some(pack_any(&quic_cfg)),
                ..Default::default()
            }],
            ..Default::default()
        };

        let listener = internet::listen_stream(
            Destination::tcp(Address::localhost_v4(), 0),
            Some(&sc),
            &env,
            &inst.handle(),
            Arc::new(|mut stream, _meta| {
                tokio::spawn(async move {
                    let mut buf = [0u8; 16];
                    stream.read_exact(&mut buf).await.unwrap();
                    stream.write_all(&buf).await.unwrap();
                    stream.shutdown().await.unwrap();
                });
            }),
        )
        .await
        .unwrap();

        let addr = listener.local_addr().unwrap();
        let (mut client, _) = internet::dial_stream(
            &SessionContext::new(),
            Destination::from_socket_addr(Network::Tcp, addr),
            Some(&sc),
            &env,
            &inst.handle(),
        )
        .await
        .unwrap();

        client.write_all(b"pure-rust-quic!!").await.unwrap();
        let mut reply = [0u8; 16];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"pure-rust-quic!!");
        listener.close().await.unwrap();
    }

    #[test]
    fn test_quic_reset_key_is_csprng_and_rejects_unknown_security_settings() {
        let k1 = PureRustHmacResetKey::random();
        let k2 = PureRustHmacResetKey::random();
        assert_ne!(k1.0, [0u8; 64]);
        assert_ne!(k1.0, k2.0);

        let mut sig = [0u8; 32];
        k1.sign(b"cid-bytes", &mut sig);
        assert!(k1.verify(b"cid-bytes", &sig).is_ok());
        let mut bad_sig = sig;
        bad_sig[0] ^= 0x01;
        assert!(k1.verify(b"cid-bytes", &bad_sig).is_err());

        // Unknown security_type / security_settings MUST be rejected instead of falling back to allow_insecure!
        let bad_type_sc = StreamConfig {
            protocol_name: "quic".into(),
            security_type: "utls".into(),
            ..Default::default()
        };
        assert!(extract_quic_tls_config(Some(&bad_type_sc), true).is_err());

        let bad_any_sc = StreamConfig {
            protocol_name: "quic".into(),
            security_settings: vec![prost_types::Any {
                type_url: "v2ray.core.transport.internet.tls.utls.Config".into(),
                value: Vec::new(),
            }],
            ..Default::default()
        };
        assert!(extract_quic_tls_config(Some(&bad_any_sc), true).is_err());
    }

    #[tokio::test]
    async fn test_exported_pure_rust_quinn_helpers_loopback_all_cipher_suites() {
        use quinn_proto::crypto::ServerConfig as _;
        use rustls::CipherSuite;

        // Test RFC 9001 Retry Integrity Tag roundtrip + constant-time tamper rejection
        let base_srv_tls = Arc::new(
            tls::build_rustls_server_config(&TlsConfig::default(), Some("retry.test")).unwrap(),
        );
        let initial_suite = find_initial_quic_suite(base_srv_tls.crypto_provider()).unwrap();
        let srv_crypto = PureQuicServerCrypto {
            inner: base_srv_tls,
            initial: initial_suite,
        };
        let odcid = ConnectionId::new(&[0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08]);
        let retry_hdr = [0xffu8, 0x00, 0x00, 0x00, 0x01];
        let retry_body = b"retry-token-data";
        let mut pseudo_pkt = Vec::new();
        pseudo_pkt.extend_from_slice(&retry_hdr);
        pseudo_pkt.extend_from_slice(retry_body);
        let tag = srv_crypto.retry_tag(0x0000_0001, &odcid, &pseudo_pkt);

        let cli_tls = Arc::new(
            tls::build_rustls_client_config(
                &TlsConfig {
                    allow_insecure: true,
                    disable_system_root: true,
                    next_protocol: vec!["h3".into()],
                    ..Default::default()
                },
                None,
            )
            .unwrap(),
        );
        let quic_conn = rustls::quic::ClientConnection::new(
            cli_tls,
            rustls::quic::Version::V1,
            tls::make_server_name(Some("retry.test")).unwrap(),
            Vec::new(),
        )
        .unwrap();
        let cli_sess = PureRustQuicSession {
            version: rustls::quic::Version::V1,
            got_handshake_data: false,
            next_secrets: None,
            inner: RustlsQuicConn::Client(quic_conn),
            suite: initial_suite,
        };
        let mut payload_with_tag = retry_body.to_vec();
        payload_with_tag.extend_from_slice(&tag);
        assert!(quinn_proto::crypto::Session::is_valid_retry(
            &cli_sess,
            &odcid,
            &retry_hdr,
            &payload_with_tag
        ));
        let mut tampered_payload = payload_with_tag.clone();
        tampered_payload[0] ^= 0x80;
        assert!(!quinn_proto::crypto::Session::is_valid_retry(
            &cli_sess,
            &odcid,
            &retry_hdr,
            &tampered_payload
        ));

        // Real loopback Quinn handshake + bidirectional encrypted transfer across ALL 3 TLS 1.3 suites
        // (AES-128-GCM, AES-256-GCM, and ChaCha20-Poly1305 — zero panics!)
        let base_provider = tls::pure_rust_crypto_provider();
        for target_suite in [
            CipherSuite::TLS13_AES_128_GCM_SHA256,
            CipherSuite::TLS13_AES_256_GCM_SHA384,
            CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
        ] {
            let mut single_provider = (*base_provider).clone();
            // Always keep AES-128-GCM initial suite alongside the target suite, with target_suite FIRST
            // so TLS 1.3 handshake strictly negotiates `target_suite`!
            let mut filtered = Vec::new();
            if let Some(cs) = base_provider
                .cipher_suites
                .iter()
                .find(|cs| cs.suite() == target_suite)
            {
                filtered.push(*cs);
            }
            if target_suite != CipherSuite::TLS13_AES_128_GCM_SHA256 {
                if let Some(cs) = base_provider
                    .cipher_suites
                    .iter()
                    .find(|cs| cs.suite() == CipherSuite::TLS13_AES_128_GCM_SHA256)
                {
                    filtered.push(*cs);
                }
            }
            single_provider.cipher_suites = filtered;
            let custom_provider = Arc::new(single_provider);

            let mut srv_tls_cfg = tls::build_rustls_server_config(
                &TlsConfig {
                    next_protocol: vec!["h3".into()],
                    min_version: v2ray_proto::v2ray::core::transport::internet::tls::config::TlsVersion::Tls13 as i32,
                    ..Default::default()
                },
                Some("pure-rust-quic.test"),
            )
            .unwrap();
            srv_tls_cfg.alpn_protocols = vec![b"h3".to_vec()];
            let quinn_srv_cfg = build_pure_rust_quinn_server_config(Arc::new(srv_tls_cfg)).unwrap();

            let cli_tls_cfg = tls::build_rustls_client_config(
                &TlsConfig {
                    allow_insecure: true,
                    disable_system_root: true,
                    next_protocol: vec!["h3".into()],
                    min_version: v2ray_proto::v2ray::core::transport::internet::tls::config::TlsVersion::Tls13 as i32,
                    ..Default::default()
                },
                Some(custom_provider),
            )
            .unwrap();
            let quinn_cli_cfg = build_pure_rust_quinn_client_config(Arc::new(cli_tls_cfg)).unwrap();

            let rt: Arc<dyn Runtime> = Arc::new(TokioRuntime);
            let srv_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            let srv_addr = srv_sock.local_addr().unwrap();
            let srv_ep = Endpoint::new(
                build_pure_rust_quinn_endpoint_config(),
                Some(quinn_srv_cfg),
                srv_sock,
                Arc::clone(&rt),
            )
            .unwrap();

            let cli_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            let mut cli_ep = Endpoint::new(
                build_pure_rust_quinn_endpoint_config(),
                None,
                cli_sock,
                rt,
            )
            .unwrap();
            cli_ep.set_default_client_config(quinn_cli_cfg);

            let srv_task = tokio::spawn(async move {
                let incoming = srv_ep.accept().await.expect("incoming QUIC conn");
                let conn = incoming.await.expect("server QUIC handshake");
                let (mut s_send, mut s_recv) = conn.accept_bi().await.expect("accept_bi");
                let data = s_recv.read_to_end(65536).await.expect("server read");
                s_send.write_all(&data).await.expect("server write");
                s_send.finish().expect("server finish");
                conn.closed().await;
            });

            let cli_conn = cli_ep
                .connect(srv_addr, "pure-rust-quic.test")
                .unwrap()
                .await
                .expect("client QUIC handshake");
            let (mut c_send, mut c_recv) = cli_conn.open_bi().await.expect("open_bi");
            let payload: Vec<u8> = (0..4096).map(|i| ((i * 31 + 17) % 256) as u8).collect();
            c_send.write_all(&payload).await.unwrap();
            c_send.finish().unwrap();
            let echoed = c_recv.read_to_end(65536).await.unwrap();
            assert_eq!(echoed, payload, "mismatch on cipher suite {target_suite:?}");

            cli_conn.close(0u32.into(), b"done");
            cli_ep.close(0u32.into(), b"done");
            srv_task.await.unwrap();
        }
    }
}
