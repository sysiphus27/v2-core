pub mod enrollment;

use crate::{internet, sockopt, tagged, tcp, tls};
use aes_gcm::{
    aead::{AeadInPlace, KeyInit as _},
    Aes128Gcm, Aes256Gcm, Nonce,
};
use async_trait::async_trait;
use bytes::BytesMut;
use chacha20::{
    cipher::{KeyIvInit, StreamCipher},
    XChaCha20,
};
use hkdf::Hkdf;
use prost_types::Any;
use sha2::Sha256;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{mpsc, oneshot};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_util::sync::CancellationToken;
use v2ray_common::{Address, ConnectionMeta, Destination, SessionContext, V2Error, V2Result};
use v2ray_core::{
    BoxedTransportListener, BoxedTransportStream, InstanceHandle, OnInboundConnection,
    SecurityEngine, TransportEnv, TransportListener, TransportPlugin,
};
use v2ray_proto::unpack_any;
use v2ray_proto::v2ray::core::transport::internet::{
    tls::Config as TlsConfig, tlsmirror::server::Config as TlsMirrorConfig, StreamConfig,
};

// ============================================================================
// 1. Carrier TLS Record Parser & Handshake Random Extractor
// ============================================================================

pub const TLS_CONTENT_CHANGE_CIPHER_SPEC: u8 = 0x14;
pub const TLS_CONTENT_ALERT: u8 = 0x15;
pub const TLS_CONTENT_HANDSHAKE: u8 = 0x16;
pub const TLS_CONTENT_APPLICATION_DATA: u8 = 0x17;

pub const TLS_LEGACY_VERSION_12: u16 = 0x0303;
pub const MAX_TLS_RECORD_FRAGMENT: usize = 18_432;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CarrierTlsRecord {
    pub record_type: u8,
    pub legacy_version: u16,
    pub fragment: Vec<u8>,
}

impl CarrierTlsRecord {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(5 + self.fragment.len());
        out.push(self.record_type);
        out.extend_from_slice(&self.legacy_version.to_be_bytes());
        out.extend_from_slice(&(self.fragment.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.fragment);
        out
    }

    pub async fn read_from<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<Option<Self>> {
        let mut hdr = [0u8; 5];
        match reader.read_exact(&mut hdr).await {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(e) => return Err(e),
        }
        let record_type = hdr[0];
        let legacy_version = u16::from_be_bytes([hdr[1], hdr[2]]);
        let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
        if len > MAX_TLS_RECORD_FRAGMENT {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("TLS record fragment length {len} exceeds limit"),
            ));
        }
        let mut fragment = vec![0u8; len];
        reader.read_exact(&mut fragment).await?;
        Ok(Some(Self {
            record_type,
            legacy_version,
            fragment,
        }))
    }
}

/// Extract 32-byte `ClientRandom` from a TLS `ClientHello` handshake fragment (`handshake_type == 0x01`).
pub fn extract_client_hello_random(fragment: &[u8]) -> V2Result<[u8; 32]> {
    // Handshake header: 1B type (0x01) + 3B length + 2B client_version + 32B random = 38 bytes min
    if fragment.len() < 38 || fragment[0] != 0x01 {
        return Err(V2Error::protocol("invalid TLS ClientHello fragment"));
    }
    let mut random = [0u8; 32];
    random.copy_from_slice(&fragment[6..38]);
    Ok(random)
}

/// RFC 8446 Section 4.1.3 SHA-256("HelloRetryRequest") special ServerRandom sentinel.
const HELLO_RETRY_REQUEST_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

/// Extract 32-byte `ServerRandom` and negotiated `cipher_suite` (`u16` BE) from a TLS `ServerHello` fragment.
pub fn extract_server_hello_random_and_suite(fragment: &[u8]) -> V2Result<([u8; 32], u16)> {
    // 1B type (0x02) + 3B len + 2B server_version + 32B random + 1B sid_len + sid + 2B cipher_suite
    if fragment.len() < 41 || fragment[0] != 0x02 {
        return Err(V2Error::protocol("invalid TLS ServerHello fragment"));
    }
    let mut random = [0u8; 32];
    random.copy_from_slice(&fragment[6..38]);
    let sid_len = fragment[38] as usize;
    if fragment.len() < 39 + sid_len + 2 {
        return Err(V2Error::protocol("truncated TLS ServerHello cipher suite"));
    }
    let cs_off = 39 + sid_len;
    let suite = u16::from_be_bytes([fragment[cs_off], fragment[cs_off + 1]]);
    Ok((random, suite))
}

/// Detect whether the negotiated cipher suite uses TLS 1.2 8-byte explicit nonces on `application_data`.
pub fn is_tls12_explicit_nonce_suite(suite: u16, extra_configured: &[u32]) -> bool {
    if extra_configured.contains(&u32::from(suite)) {
        return true;
    }
    matches!(
        suite,
        0x009c // TLS_RSA_WITH_AES_128_GCM_SHA256
        | 0x009d // TLS_RSA_WITH_AES_256_GCM_SHA384
        | 0xc02b // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
        | 0xc02c // TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
        | 0xc02f // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
        | 0xc030 // TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
    )
}

// ============================================================================
// 2. TransportLayerPadding (`transport/internet/tlsmirror/server/padding.go`)
// ============================================================================

pub fn pack_padded(payload: &[u8], padding_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + padding_len + 4);
    out.extend_from_slice(payload);
    out.resize(payload.len() + padding_len, 0u8);
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out
}

pub fn unpack_padded(wrapped: &[u8]) -> Option<&[u8]> {
    if wrapped.len() < 4 {
        return None;
    }
    let tail_off = wrapped.len() - 4;
    let data_len = u32::from_be_bytes([
        wrapped[tail_off],
        wrapped[tail_off + 1],
        wrapped[tail_off + 2],
        wrapped[tail_off + 3],
    ]) as usize;
    if data_len > tail_off {
        return None;
    }
    Some(&wrapped[..data_len])
}

// ============================================================================
// 3. TLSMirror Cryptography: 96B Expand-Only HKDF, AES-128/256-GCM Trial
//    Decryption (No LE Nonce Advance on Failure), TLS 1.2 Explicit BE Nonce
//    Rewrite, and 24-Byte Nonce XChaCha20 Sequence Watermark!
// ============================================================================

#[derive(Clone)]
pub enum TlsMirrorAead {
    Aes128(Arc<Aes128Gcm>),
    Aes256(Arc<Aes256Gcm>),
}

impl TlsMirrorAead {
    pub fn seal_in_place(&self, nonce: &[u8; 12], buf: &mut Vec<u8>) -> V2Result<()> {
        let n = Nonce::from_slice(nonce);
        match self {
            Self::Aes128(c) => c
                .encrypt_in_place(n, b"", buf)
                .map_err(|_| V2Error::crypto("TLSMirror AES-128-GCM seal failed")),
            Self::Aes256(c) => c
                .encrypt_in_place(n, b"", buf)
                .map_err(|_| V2Error::crypto("TLSMirror AES-256-GCM seal failed")),
        }
    }

    pub fn open_in_place(&self, nonce: &[u8; 12], buf: &mut Vec<u8>) -> Result<(), ()> {
        let n = Nonce::from_slice(nonce);
        match self {
            Self::Aes128(c) => c.decrypt_in_place(n, b"", buf).map_err(|_| ()),
            Self::Aes256(c) => c.decrypt_in_place(n, b"", buf).map_err(|_| ()),
        }
    }
}

/// Derive secondary enrollment/control key via `HKDF-Expand` (no Extract) on 32B `primary_key`,
/// matching `mirrorcrypto/derive_key.go:34-45`.
pub fn derive_secondary_key(primary_key: &[u8; 32], tag: &str) -> [u8; 16] {
    let hk = Hkdf::<Sha256>::from_prk(primary_key).expect("32B >= SHA256 min PRK");
    let info = format!("v2ray-sv77RCEY-e8AhYsbD-BmFC7XRK:tlsmirror-secondary{tag}");
    let mut out = [0u8; 16];
    hk.expand(info.as_bytes(), &mut out)
        .expect("16B HKDF expand valid");
    out
}

pub struct TlsMirrorDirectionCrypto {
    aead: TlsMirrorAead,
    nonce_mask: [u8; 12],
    /// 8-byte little-endian sequence number XORed onto `nonce_mask[4..12]`.
    /// MUST NOT increment when trial decryption fails!
    seq_le: u64,
    /// TLS 1.2 explicit 8-byte big-endian nonce counter (`1, 2, 3, ...`, since `Finished` used `0`).
    tls12_explicit_nonce: bool,
    explicit_be_counter: u64,
    /// Optional 24-byte-nonce `XChaCha20` sequence watermark XORed onto trailing 16 bytes once armed.
    watermark: Option<XChaCha20>,
    watermark_armed: bool,
}

impl TlsMirrorDirectionCrypto {
    /// Derive directional (`":c2s"` or `":s2c"`) TLSMirror crypto state using **Expand-only**
    /// `Hkdf::<Sha256>::from_prk(&combined_96b)` (`mirrorcrypto/derive_key.go:8-76`).
    pub fn derive(
        primary_key: &[u8; 32],
        client_random: &[u8; 32],
        server_random: &[u8; 32],
        direction_tag: &str,
        enable_watermark: bool,
        tls12_explicit_nonce: bool,
    ) -> Self {
        Self::derive_with_key_len(
            primary_key,
            client_random,
            server_random,
            direction_tag,
            enable_watermark,
            tls12_explicit_nonce,
            16,
        )
    }

    pub fn derive_with_key_len(
        primary_key: &[u8; 32],
        client_random: &[u8; 32],
        server_random: &[u8; 32],
        direction_tag: &str,
        enable_watermark: bool,
        tls12_explicit_nonce: bool,
        key_len: usize,
    ) -> Self {
        let mut combined_96b = [0u8; 96];
        combined_96b[0..32].copy_from_slice(primary_key);
        combined_96b[32..64].copy_from_slice(client_random);
        combined_96b[64..96].copy_from_slice(server_random);

        // CRITICAL: Expand-only HKDF (NO Extract!) matching Go `hkdf.Expand(sha256.New, combined, ...)`!
        let hk = Hkdf::<Sha256>::from_prk(&combined_96b).expect("96B >= SHA256 32B min PRK");

        let enc_info =
            format!("v2ray-sp76YMKM-EkGrFUNL-rTJRJMkU:tlsmirror-encryption{direction_tag}");
        let aead = if key_len == 32 {
            let mut key32 = [0u8; 32];
            hk.expand(enc_info.as_bytes(), &mut key32)
                .expect("32B HKDF expand");
            TlsMirrorAead::Aes256(Arc::new(Aes256Gcm::new((&key32).into())))
        } else {
            let mut key16 = [0u8; 16];
            hk.expand(enc_info.as_bytes(), &mut key16)
                .expect("16B HKDF expand");
            TlsMirrorAead::Aes128(Arc::new(Aes128Gcm::new((&key16).into())))
        };

        let mut nonce_mask = [0u8; 12];
        let mask_info =
            format!("v2ray-sp76YMKM-EkGrFUNL-rTJRJMkU:tlsmirror-noncemask{direction_tag}");
        hk.expand(mask_info.as_bytes(), &mut nonce_mask)
            .expect("12B HKDF expand");

        let watermark = enable_watermark.then(|| {
            let mut wm_key = [0u8; 32];
            let mut wm_nonce = [0u8; 24]; // 24-byte nonce -> XChaCha20!
            let wm_key_info = format!(
                "v2ray-xv64FXUU-GxMn8UYz-bTy6UDeE:tlsmirror-sequence-watermark-encryption{direction_tag}"
            );
            let wm_nonce_info = format!(
                "v2ray-xv64FXUU-GxMn8UYz-bTy6UDeE:tlsmirror-sequence-watermark-noncemask{direction_tag}"
            );
            hk.expand(wm_key_info.as_bytes(), &mut wm_key)
                .expect("32B watermark key expand");
            hk.expand(wm_nonce_info.as_bytes(), &mut wm_nonce)
                .expect("24B watermark nonce expand");
            XChaCha20::new((&wm_key).into(), (&wm_nonce).into())
        });

        Self {
            aead,
            nonce_mask,
            seq_le: 0,
            tls12_explicit_nonce,
            explicit_be_counter: 1,
            watermark,
            watermark_armed: false,
        }
    }

    #[inline]
    pub fn current_seq_le(&self) -> u64 {
        self.seq_le
    }

    #[inline]
    pub fn explicit_nonce_len(&self) -> usize {
        if self.tls12_explicit_nonce {
            8
        } else {
            0
        }
    }

    #[inline]
    fn build_nonce(&self, seq: u64) -> [u8; 12] {
        let mut n = self.nonce_mask;
        let le = seq.to_le_bytes();
        for i in 0..8 {
            n[4 + i] ^= le[i];
        }
        n
    }

    fn apply_watermark_tail(&mut self, record_type: u8, fragment: &mut [u8]) {
        if self.watermark_armed
            && matches!(
                record_type,
                TLS_CONTENT_APPLICATION_DATA | TLS_CONTENT_ALERT
            )
            && fragment.len() >= 16
        {
            if let Some(wm) = self.watermark.as_mut() {
                let tail_start = fragment.len() - 16;
                wm.apply_keystream(&mut fragment[tail_start..]);
            }
        }
    }

    fn rewrite_explicit_nonce_if_needed(&mut self, record_type: u8, fragment: &mut [u8]) {
        if self.tls12_explicit_nonce
            && matches!(
                record_type,
                TLS_CONTENT_APPLICATION_DATA | TLS_CONTENT_ALERT
            )
            && fragment.len() >= 8
        {
            let be = self.explicit_be_counter.to_be_bytes();
            fragment[0..8].copy_from_slice(&be);
            self.explicit_be_counter = self.explicit_be_counter.wrapping_add(1);
        }
    }

    /// Seal an injected covert payload into a `0x17` TLS record fragment, rewriting the TLS 1.2
    /// explicit 8B BE nonce (if active), applying pre-existing sequence watermark (if already armed),
    /// and arming the outbound sequence watermark for all subsequent records (`server/conn.go:258-292`).
    pub fn seal_covert_record(&mut self, plaintext: &[u8], legacy_version: u16) -> V2Result<CarrierTlsRecord> {
        let exp_len = self.explicit_nonce_len();
        let mut fragment = Vec::with_capacity(exp_len + plaintext.len() + 16);
        if exp_len > 0 {
            fragment.extend_from_slice(&[0u8; 8]);
        }

        let mut ct = plaintext.to_vec();
        let nonce = self.build_nonce(self.seq_le);
        self.aead.seal_in_place(&nonce, &mut ct)?;
        self.seq_le = self.seq_le.wrapping_add(1);
        fragment.extend_from_slice(&ct);

        self.rewrite_explicit_nonce_if_needed(TLS_CONTENT_APPLICATION_DATA, &mut fragment);
        // Note: In Go `onS2CMessageTx` (`server/conn.go:269-290`), if watermark was already armed it XORs
        // the trailing 16B first, and if `InsertedMessage && watermark == nil` it arms watermark right AFTER
        // the first inserted message!
        self.apply_watermark_tail(TLS_CONTENT_APPLICATION_DATA, &mut fragment);
        if !self.watermark_armed {
            self.watermark_armed = true;
        }

        Ok(CarrierTlsRecord {
            record_type: TLS_CONTENT_APPLICATION_DATA,
            legacy_version,
            fragment,
        })
    }

    /// Process a pass-through carrier record on the transmit side: rewrites TLS 1.2 explicit 8B BE
    /// counter (keeping sequence monotonic with injected records!) and applies trailing 16B XChaCha20
    /// watermark if armed.
    pub fn transform_outbound_carrier_record(&mut self, record: &mut CarrierTlsRecord) {
        self.rewrite_explicit_nonce_if_needed(record.record_type, &mut record.fragment);
        self.apply_watermark_tail(record.record_type, &mut record.fragment);
    }

    /// Process an inbound TLS record on the receive side (`server/conn.go:173-250`):
    /// 1. If watermark is armed, un-XORs trailing 16B on `0x17` / `0x15` records;
    /// 2. For `0x17` records, runs AEAD trial decryption using current `seq_le`:
    ///    - If authentic: advances `seq_le += 1`, arms inbound watermark, and returns `Some(plaintext)`
    ///      (record is swallowed and delivered to V2Ray!).
    ///    - If authentication fails: **does NOT increment `seq_le`**, returns `None`
    ///      (genuine carrier record is forwarded untouched to origin/client!).
    pub fn process_inbound_record(&mut self, record: &mut CarrierTlsRecord) -> Option<Vec<u8>> {
        self.apply_watermark_tail(record.record_type, &mut record.fragment);

        let exp_len = self.explicit_nonce_len();
        if record.record_type != TLS_CONTENT_APPLICATION_DATA
            || record.fragment.len() < exp_len + 16
        {
            return None;
        }

        let candidate_nonce = self.build_nonce(self.seq_le);
        let mut trial = record.fragment[exp_len..].to_vec();
        if self.aead.open_in_place(&candidate_nonce, &mut trial).is_ok() {
            self.seq_le = self.seq_le.wrapping_add(1);
            self.watermark_armed = true;
            Some(trial)
        } else {
            None
        }
    }
}

// ============================================================================
// 4. Real Pure-Rust Carrier TLS Handshake & Mirror Relay (`TlsMirrorEngine`)
// ============================================================================

fn parse_primary_key(cfg: &TlsMirrorConfig) -> V2Result<[u8; 32]> {
    <[u8; 32]>::try_from(cfg.primary_key.as_slice()).map_err(|_| {
        V2Error::config(format!(
            "TLSMirror primary_key must be exactly 32 bytes, got {}",
            cfg.primary_key.len()
        ))
    })
}

fn build_carrier_tls_client_config(cfg: &TlsMirrorConfig) -> V2Result<Arc<rustls::ClientConfig>> {
    if let Some(tg) = &cfg.embedded_traffic_generator {
        if let Some(sec_any) = &tg.security_settings {
            if let Ok(tls_cfg) = unpack_any::<TlsConfig>(sec_any) {
                return Ok(Arc::new(tls::build_rustls_client_config(
                    &tls_cfg,
                    Some(tls::pure_rust_crypto_provider()),
                )?));
            }
        }
    }
    let tls_cfg = TlsConfig {
        allow_insecure: true,
        disable_system_root: true,
        next_protocol: vec!["http/1.1".into()],
        ..Default::default()
    };
    Ok(Arc::new(tls::build_rustls_client_config(
        &tls_cfg,
        Some(tls::pure_rust_crypto_provider()),
    )?))
}

fn standalone_carrier_tls_server_config() -> V2Result<Arc<rustls::ServerConfig>> {
    static SRV_CFG: OnceLock<Arc<rustls::ServerConfig>> = OnceLock::new();
    if let Some(existing) = SRV_CFG.get() {
        return Ok(Arc::clone(existing));
    }
    let tls_cfg = TlsConfig {
        next_protocol: vec!["http/1.1".into()],
        ..Default::default()
    };
    let built = Arc::new(tls::build_rustls_server_config(
        &tls_cfg,
        Some("tlsmirror.internal.v2fly.org"),
    )?);
    Ok(Arc::clone(SRV_CFG.get_or_init(|| built)))
}

/// Async stream adapter encoding/decoding covert V2Ray bytes over TLSMirror `0x17` records.
struct TlsMirrorChannelStream {
    tx: Option<mpsc::Sender<Vec<u8>>>,
    rx: mpsc::Receiver<Vec<u8>>,
    rx_buf: BytesMut,
    eof: bool,
}

impl Drop for TlsMirrorChannelStream {
    fn drop(&mut self) {
        self.tx = None;
    }
}

impl AsyncRead for TlsMirrorChannelStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        loop {
            if !this.rx_buf.is_empty() {
                let take = buf.remaining().min(this.rx_buf.len());
                let chunk = this.rx_buf.split_to(take);
                buf.put_slice(&chunk);
                return Poll::Ready(Ok(()));
            }
            if this.eof {
                return Poll::Ready(Ok(()));
            }
            match this.rx.poll_recv(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    this.eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(chunk)) => {
                    if !chunk.is_empty() {
                        this.rx_buf.extend_from_slice(&chunk);
                    }
                }
            }
        }
    }
}

impl AsyncWrite for TlsMirrorChannelStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let Some(tx) = &self.tx else {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "TLSMirror channel shut down",
            )));
        };
        let chunk = buf[..buf.len().min(8192)].to_vec();
        let n = chunk.len();
        match tx.try_send(chunk) {
            Ok(()) => Poll::Ready(Ok(n)),
            Err(mpsc::error::TrySendError::Closed(_)) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "TLSMirror channel closed",
            ))),
            Err(mpsc::error::TrySendError::Full(_)) => {
                let w = cx.waker().clone();
                tokio::spawn(async move {
                    tokio::task::yield_now().await;
                    w.wake();
                });
                Poll::Pending
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.tx = None;
        Poll::Ready(Ok(()))
    }
}

/// Negotiated carrier TLS handshake parameters captured concurrently from genuine C2S `ClientHello`
/// and non-HRR S2C `ServerHello` records (matching Go `mirrorbase/conn.go` concurrent workers).
#[derive(Debug, Clone, Copy)]
struct CapturedHandshake {
    client_random: [u8; 32],
    server_random: [u8; 32],
    cipher_suite: u16,
    legacy_version: u16,
}

/// Shared lock-free-friendly handshake collector bridging concurrent C2S and S2C workers so
/// multi-record handshakes and TLS 1.3 `HelloRetryRequest` roundtrips flow without deadlock!
/// When `enrollment_processor` is configured on a server session, enrolls the carrier connection
/// synchronously as soon as `ServerHello` arrives (BEFORE forwarding `ServerHello` to the client!)
/// and holds the RAII `EnrollmentGuard` until all carrier tasks drop.
struct HandshakeCollector {
    state: parking_lot::Mutex<(Option<[u8; 32]>, Option<([u8; 32], u16, u16)>)>,
    tx: tokio::sync::watch::Sender<Option<CapturedHandshake>>,
    enrollment_processor: Option<Arc<enrollment::ServerEnrollmentProcessor>>,
    enrollment_guard: parking_lot::Mutex<Option<enrollment::EnrollmentGuard>>,
}

impl HandshakeCollector {
    fn new() -> (Arc<Self>, tokio::sync::watch::Receiver<Option<CapturedHandshake>>) {
        Self::with_enrollment(None)
    }

    fn with_enrollment(
        enrollment_processor: Option<Arc<enrollment::ServerEnrollmentProcessor>>,
    ) -> (Arc<Self>, tokio::sync::watch::Receiver<Option<CapturedHandshake>>) {
        let (tx, rx) = tokio::sync::watch::channel(None);
        (
            Arc::new(Self {
                state: parking_lot::Mutex::new((None, None)),
                tx,
                enrollment_processor,
                enrollment_guard: parking_lot::Mutex::new(None),
            }),
            rx,
        )
    }

    fn maybe_enroll(&self, cr: &[u8; 32], sr: &[u8; 32]) {
        let Some(ref proc) = self.enrollment_processor else {
            return;
        };
        let mut guard_slot = self.enrollment_guard.lock();
        if guard_slot.is_none() {
            match proc.register_connection(cr, sr) {
                Ok(guard) => *guard_slot = Some(guard),
                Err(e) => {
                    tracing::warn!("TLSMirror server failed to enroll carrier connection: {e}");
                }
            }
        }
    }

    fn record_client_random(&self, cr: [u8; 32]) {
        let captured = {
            let mut g = self.state.lock();
            g.0 = Some(cr);
            match *g {
                (Some(client_random), Some((server_random, cipher_suite, legacy_version))) => {
                    Some(CapturedHandshake {
                        client_random,
                        server_random,
                        cipher_suite,
                        legacy_version,
                    })
                }
                _ => None,
            }
        };
        if let Some(hs) = captured {
            self.maybe_enroll(&hs.client_random, &hs.server_random);
            let _ = self.tx.send(Some(hs));
        }
    }

    fn record_server_hello(&self, sr: [u8; 32], cipher_suite: u16, legacy_version: u16) {
        if sr == HELLO_RETRY_REQUEST_RANDOM {
            return;
        }
        let captured = {
            let mut g = self.state.lock();
            g.1 = Some((sr, cipher_suite, legacy_version));
            match *g {
                (Some(client_random), Some((server_random, suite, ver))) => {
                    Some(CapturedHandshake {
                        client_random,
                        server_random,
                        cipher_suite: suite,
                        legacy_version: ver,
                    })
                }
                _ => None,
            }
        };
        if let Some(hs) = captured {
            self.maybe_enroll(&hs.client_random, &hs.server_random);
            let _ = self.tx.send(Some(hs));
        }
    }
}

/// Spawn a dedicated cancel-safe TLS record reader feeding complete `CarrierTlsRecord`s into a
/// bounded `mpsc::Receiver` (so `tokio::select!` in mux loops NEVER drops a partial `read_exact`!).
fn spawn_carrier_record_reader<R: AsyncRead + Unpin + Send + 'static>(
    mut reader: R,
) -> mpsc::Receiver<CarrierTlsRecord> {
    let (tx, rx) = mpsc::channel::<CarrierTlsRecord>(64);
    tokio::spawn(async move {
        while let Ok(Some(rec)) = CarrierTlsRecord::read_from(&mut reader).await {
            if tx.send(rec).await.is_err() {
                break;
            }
        }
    });
    rx
}

/// Drive the client-side TLSMirror relay between an embedded real `tokio-rustls` carrier TLS client
/// and the remote TLSMirror server (`remote_conn`). Runs concurrent C2S and S2C record workers
/// (supporting TLS 1.3 `HelloRetryRequest` and TLS 1.2), waits for the real carrier TLS handshake
/// to complete, and keeps the covert `:c2s`/`:s2c` tunnel alive even if the carrier closes early!
async fn run_real_carrier_client_handshake(
    remote_conn: BoxedTransportStream,
    mut meta: ConnectionMeta,
    cfg: &TlsMirrorConfig,
    server_name_fallback: Option<&str>,
    env: &TransportEnv,
    instance: &InstanceHandle,
) -> V2Result<(BoxedTransportStream, ConnectionMeta)> {
    let primary_key = parse_primary_key(cfg)?;
    let padding_enabled = cfg
        .transport_layer_padding
        .as_ref()
        .is_some_and(|p| p.enabled);
    let watermark_enabled = cfg.sequence_watermarking_enabled;
    let explicit_suites = cfg.explicit_nonce_ciphersuites.clone();
    let client_tls_cfg = build_carrier_tls_client_config(cfg)?;
    let sni_str = server_name_fallback
        .filter(|s| !s.is_empty())
        .or_else(|| {
            if !cfg.forward_address.is_empty() {
                Some(cfg.forward_address.as_str())
            } else {
                None
            }
        })
        .unwrap_or("localhost")
        .to_owned();
    let server_name = tls::make_server_name(Some(&sni_str))?;

    let (carrier_tls_io, mirror_local_io) = tokio::io::duplex(65536);
    let (hs_done_tx, hs_done_rx) = oneshot::channel::<V2Result<Option<String>>>();

    // Drive REAL pure-Rust carrier TLS client handshake via `tokio-rustls` + `pure_rust_crypto_provider()`!
    let connector = TlsConnector::from(client_tls_cfg);
    tokio::spawn(async move {
        match connector.connect(server_name, carrier_tls_io).await {
            Ok(mut tls_stream) => {
                let alpn = tls_stream
                    .get_ref()
                    .1
                    .alpn_protocol()
                    .and_then(|b| std::str::from_utf8(b).ok())
                    .map(ToOwned::to_owned);
                let _ = hs_done_tx.send(Ok(alpn));
                // Drain any genuine carrier HTTPS response records cleanly without blocking mirror;
                // early carrier EOF simply ends this background task while covert tunnel stays alive!
                let mut sink = [0u8; 4096];
                while let Ok(n) = tls_stream.read(&mut sink).await {
                    if n == 0 {
                        break;
                    }
                }
            }
            Err(e) => {
                let _ = hs_done_tx.send(Err(V2Error::crypto(format!(
                    "TLSMirror carrier TLS client handshake failed: {e}"
                ))));
            }
        }
    });

    let (local_read, mut local_write) = tokio::io::split(mirror_local_io);
    let (mut remote_read, mut remote_write) = tokio::io::split(remote_conn);
    let (hs_collector, mut hs_rx_c2s) = HandshakeCollector::new();
    let mut hs_rx_s2c = hs_rx_c2s.clone();
    let hs_rx_enroll = hs_rx_c2s.clone();

    let session_cancel = CancellationToken::new();
    let c2s_cancel = session_cancel.clone();
    let s2c_cancel = session_cancel.clone();

    let (app_tx, mut app_tx_rx) = mpsc::channel::<Vec<u8>>(128);
    let (app_rx_tx, app_rx) = mpsc::channel::<Vec<u8>>(128);
    let mut local_carrier_rx = spawn_carrier_record_reader(local_read);

    // Concurrent C2S mux: observes ClientHello (including HRR retries), forwards genuine carrier
    // records, and once handshake keys are derived injects covert `:c2s` records!
    let c2s_collector = Arc::clone(&hs_collector);
    let c2s_explicit_suites = explicit_suites.clone();
    tokio::spawn(async move {
        let mut c2s_tx_crypto: Option<(TlsMirrorDirectionCrypto, u16)> = None;
        let mut carrier_eof = false;
        loop {
            if c2s_cancel.is_cancelled() {
                break;
            }
            if c2s_tx_crypto.is_none() {
                if let Some(hs) = *hs_rx_c2s.borrow_and_update() {
                    let exp = is_tls12_explicit_nonce_suite(hs.cipher_suite, &c2s_explicit_suites);
                    c2s_tx_crypto = Some((
                        TlsMirrorDirectionCrypto::derive(
                            &primary_key,
                            &hs.client_random,
                            &hs.server_random,
                            ":c2s",
                            watermark_enabled,
                            exp,
                        ),
                        hs.legacy_version,
                    ));
                }
            }
            let crypto_ready = c2s_tx_crypto.is_some();

            tokio::select! {
                biased;
                _ = c2s_cancel.cancelled() => break,
                _ = hs_rx_c2s.changed(), if !crypto_ready => {}
                carrier_res = local_carrier_rx.recv(), if !carrier_eof => {
                    match carrier_res {
                        Some(mut rec) => {
                            if rec.record_type == TLS_CONTENT_HANDSHAKE {
                                if let Ok(cr) = extract_client_hello_random(&rec.fragment) {
                                    c2s_collector.record_client_random(cr);
                                }
                            }
                            if let Some((ref mut crypto, _)) = c2s_tx_crypto {
                                crypto.transform_outbound_carrier_record(&mut rec);
                            }
                            if remote_write.write_all(&rec.encode()).await.is_err() {
                                break;
                            }
                            let _ = remote_write.flush().await;
                        }
                        None => {
                            // Carrier TLS client closed/EOF — keep covert tunnel alive!
                            carrier_eof = true;
                        }
                    }
                }
                maybe_covert = app_tx_rx.recv(), if crypto_ready => {
                    let Some(plain) = maybe_covert else { break; };
                    let (ref mut crypto, legacy_ver) = c2s_tx_crypto.as_mut().unwrap();
                    let payload = if padding_enabled {
                        pack_padded(&plain, 0)
                    } else {
                        plain
                    };
                    let Ok(rec) = crypto.seal_covert_record(&payload, *legacy_ver) else {
                        break;
                    };
                    if remote_write.write_all(&rec.encode()).await.is_err() {
                        break;
                    }
                    let _ = remote_write.flush().await;
                }
            }
        }
        let _ = remote_write.shutdown().await;
    });

    // Concurrent S2C demux: observes real ServerHello (ignoring HelloRetryRequest), trial-decrypts
    // covert `:s2c` records into V2Ray, and forwards genuine carrier records to carrier TLS client!
    let s2c_collector = hs_collector;
    tokio::spawn(async move {
        let mut s2c_rx_crypto: Option<TlsMirrorDirectionCrypto> = None;
        let mut local_write_closed = false;
        loop {
            let rec_opt = tokio::select! {
                _ = s2c_cancel.cancelled() => break,
                res = CarrierTlsRecord::read_from(&mut remote_read) => match res {
                    Ok(opt) => opt,
                    Err(_) => break,
                }
            };
            let Some(mut rec) = rec_opt else { break; };
            if rec.record_type == TLS_CONTENT_HANDSHAKE {
                if let Ok((sr, suite)) = extract_server_hello_random_and_suite(&rec.fragment) {
                    s2c_collector.record_server_hello(sr, suite, rec.legacy_version);
                }
            }
            if s2c_rx_crypto.is_none() {
                if let Some(hs) = *hs_rx_s2c.borrow_and_update() {
                    let exp = is_tls12_explicit_nonce_suite(hs.cipher_suite, &explicit_suites);
                    s2c_rx_crypto = Some(TlsMirrorDirectionCrypto::derive(
                        &primary_key,
                        &hs.client_random,
                        &hs.server_random,
                        ":s2c",
                        watermark_enabled,
                        exp,
                    ));
                }
            }

            if let Some(ref mut crypto) = s2c_rx_crypto {
                if let Some(decrypted) = crypto.process_inbound_record(&mut rec) {
                    let data = if padding_enabled {
                        let Some(unpacked) = unpack_padded(&decrypted) else {
                            continue;
                        };
                        unpacked.to_vec()
                    } else {
                        decrypted
                    };
                    if !data.is_empty() && app_rx_tx.send(data).await.is_err() {
                        break;
                    }
                    continue;
                }
            }
            if !local_write_closed
                && (local_write.write_all(&rec.encode()).await.is_err()
                    || local_write.flush().await.is_err())
            {
                local_write_closed = true;
            }
        }
        let _ = local_write.shutdown().await;
    });

    // Wait for the REAL pure-Rust carrier TLS handshake to complete before exposing the covert stream!
    let negotiated_alpn = match hs_done_rx.await {
        Ok(Ok(alpn)) => alpn,
        Ok(Err(e)) => {
            session_cancel.cancel();
            return Err(e);
        }
        Err(_) => {
            session_cancel.cancel();
            return Err(V2Error::crypto(
                "TLSMirror carrier TLS client task terminated",
            ));
        }
    };

    // If connection enrollment is configured, verify that the server enrolled this carrier
    // connection BEFORE exposing the covert stream (`tlsmirror/server/client.go:217-233`).
    if let Some(enrol_cfg) = &cfg.connection_enrolment {
        let hs = (*hs_rx_enroll.borrow()).ok_or_else(|| {
            session_cancel.cancel();
            V2Error::crypto("missing captured carrier TLS handshake randoms for enrollment")
        })?;
        let confirmor =
            match enrollment::get_or_create_client_confirmor(&primary_key, enrol_cfg, env, instance)
                .await
            {
                Ok(c) => c,
                Err(e) => {
                    session_cancel.cancel();
                    return Err(e);
                }
            };
        let resp = match confirmor.confirm(&hs.client_random, &hs.server_random).await {
            Ok(r) => r,
            Err(e) => {
                session_cancel.cancel();
                return Err(e);
            }
        };
        if !resp.enrolled {
            session_cancel.cancel();
            return Err(V2Error::protocol(
                "TLSMirror connection enrollment rejected by server",
            ));
        }
    }

    meta.sni = Some(Arc::from(sni_str));
    if let Some(alpn) = negotiated_alpn {
        meta.negotiated_alpn = Some(Arc::from(alpn));
    }

    Ok((
        Box::new(TlsMirrorChannelStream {
            tx: Some(app_tx),
            rx: app_rx,
            rx_buf: BytesMut::new(),
            eof: false,
        }),
        meta,
    ))
}

/// Drive the standalone server-side TLSMirror relay backed by a real in-process `tokio-rustls`
/// carrier TLS server (`SecurityEngine::wrap_server` / direct listener without `forward_address`).
async fn run_real_carrier_standalone_server_handshake(
    client_conn: BoxedTransportStream,
    mut meta: ConnectionMeta,
    cfg: &TlsMirrorConfig,
    enrollment_processor: Option<Arc<enrollment::ServerEnrollmentProcessor>>,
) -> V2Result<(BoxedTransportStream, ConnectionMeta)> {
    let primary_key = parse_primary_key(cfg)?;
    let padding_enabled = cfg
        .transport_layer_padding
        .as_ref()
        .is_some_and(|p| p.enabled);
    let watermark_enabled = cfg.sequence_watermarking_enabled;
    let explicit_suites = cfg.explicit_nonce_ciphersuites.clone();
    let srv_tls_cfg = standalone_carrier_tls_server_config()?;

    let (carrier_srv_io, mirror_srv_io) = tokio::io::duplex(65536);
    let (hs_done_tx, hs_done_rx) =
        oneshot::channel::<V2Result<(Option<String>, Option<String>)>>();

    let acceptor = TlsAcceptor::from(srv_tls_cfg);
    tokio::spawn(async move {
        match acceptor.accept(carrier_srv_io).await {
            Ok(mut tls_stream) => {
                let (_, srv_conn) = tls_stream.get_ref();
                let sni = srv_conn.server_name().map(ToOwned::to_owned);
                let alpn = srv_conn
                    .alpn_protocol()
                    .and_then(|b| std::str::from_utf8(b).ok())
                    .map(ToOwned::to_owned);
                let _ = hs_done_tx.send(Ok((sni, alpn)));
                // Drain any genuine carrier data cleanly without disturbing the covert tunnel
                let mut sink = [0u8; 4096];
                while let Ok(n) = tls_stream.read(&mut sink).await {
                    if n == 0 {
                        break;
                    }
                }
            }
            Err(e) => {
                let _ = hs_done_tx.send(Err(V2Error::crypto(format!(
                    "TLSMirror carrier TLS server handshake failed: {e}"
                ))));
            }
        }
    });

    let (mut c_read, mut c_write) = tokio::io::split(client_conn);
    let (o_read, mut o_write) = tokio::io::split(mirror_srv_io);
    let (hs_collector, mut hs_rx_s2c) = HandshakeCollector::with_enrollment(enrollment_processor);
    let mut hs_rx_c2s = hs_rx_s2c.clone();

    let (app_tx, mut app_tx_rx) = mpsc::channel::<Vec<u8>>(128);
    let (app_rx_tx, app_rx) = mpsc::channel::<Vec<u8>>(128);
    let mut origin_carrier_rx = spawn_carrier_record_reader(o_read);

    // Concurrent S2C mux: observes real ServerHello, forwards genuine origin records, and injects
    // covert `:s2c` records — surviving carrier origin early EOF!
    let s2c_collector = Arc::clone(&hs_collector);
    let s2c_explicit_suites = explicit_suites.clone();
    tokio::spawn(async move {
        let mut s2c_tx_crypto: Option<(TlsMirrorDirectionCrypto, u16)> = None;
        let mut origin_eof = false;
        loop {
            if s2c_tx_crypto.is_none() {
                if let Some(hs) = *hs_rx_s2c.borrow_and_update() {
                    let exp = is_tls12_explicit_nonce_suite(hs.cipher_suite, &s2c_explicit_suites);
                    s2c_tx_crypto = Some((
                        TlsMirrorDirectionCrypto::derive(
                            &primary_key,
                            &hs.client_random,
                            &hs.server_random,
                            ":s2c",
                            watermark_enabled,
                            exp,
                        ),
                        hs.legacy_version,
                    ));
                }
            }
            let crypto_ready = s2c_tx_crypto.is_some();

            tokio::select! {
                biased;
                _ = hs_rx_s2c.changed(), if !crypto_ready => {}
                orig_res = origin_carrier_rx.recv(), if !origin_eof => {
                    match orig_res {
                        Some(mut rec) => {
                            if rec.record_type == TLS_CONTENT_HANDSHAKE {
                                if let Ok((sr, suite)) = extract_server_hello_random_and_suite(&rec.fragment) {
                                    s2c_collector.record_server_hello(sr, suite, rec.legacy_version);
                                }
                            }
                            if let Some((ref mut crypto, _)) = s2c_tx_crypto {
                                crypto.transform_outbound_carrier_record(&mut rec);
                            }
                            if c_write.write_all(&rec.encode()).await.is_err() {
                                break;
                            }
                            let _ = c_write.flush().await;
                        }
                        None => {
                            origin_eof = true;
                        }
                    }
                }
                maybe_covert = app_tx_rx.recv(), if crypto_ready => {
                    let Some(plain) = maybe_covert else { break; };
                    let (ref mut crypto, legacy_ver) = s2c_tx_crypto.as_mut().unwrap();
                    let payload = if padding_enabled {
                        pack_padded(&plain, 0)
                    } else {
                        plain
                    };
                    let Ok(rec) = crypto.seal_covert_record(&payload, *legacy_ver) else {
                        break;
                    };
                    if c_write.write_all(&rec.encode()).await.is_err() {
                        break;
                    }
                    let _ = c_write.flush().await;
                }
            }
        }
        let _ = c_write.shutdown().await;
    });

    // Concurrent C2S demux: observes ClientHello, trial-decrypts `:c2s` covert records, and
    // forwards genuine carrier records to the carrier TLS server (surviving carrier close!).
    let c2s_collector = hs_collector;
    tokio::spawn(async move {
        let mut c2s_rx_crypto: Option<TlsMirrorDirectionCrypto> = None;
        let mut origin_write_closed = false;
        while let Ok(Some(mut rec)) = CarrierTlsRecord::read_from(&mut c_read).await {
            if rec.record_type == TLS_CONTENT_HANDSHAKE {
                if let Ok(cr) = extract_client_hello_random(&rec.fragment) {
                    c2s_collector.record_client_random(cr);
                }
            }
            if c2s_rx_crypto.is_none() {
                if let Some(hs) = *hs_rx_c2s.borrow_and_update() {
                    let exp = is_tls12_explicit_nonce_suite(hs.cipher_suite, &explicit_suites);
                    c2s_rx_crypto = Some(TlsMirrorDirectionCrypto::derive(
                        &primary_key,
                        &hs.client_random,
                        &hs.server_random,
                        ":c2s",
                        watermark_enabled,
                        exp,
                    ));
                }
            }

            if let Some(ref mut crypto) = c2s_rx_crypto {
                if let Some(decrypted) = crypto.process_inbound_record(&mut rec) {
                    let data = if padding_enabled {
                        let Some(u) = unpack_padded(&decrypted) else {
                            continue;
                        };
                        u.to_vec()
                    } else {
                        decrypted
                    };
                    if !data.is_empty() && app_rx_tx.send(data).await.is_err() {
                        break;
                    }
                    continue;
                }
            }
            if !origin_write_closed
                && (o_write.write_all(&rec.encode()).await.is_err()
                    || o_write.flush().await.is_err())
            {
                origin_write_closed = true;
            }
        }
        let _ = o_write.shutdown().await;
    });

    let (sni, alpn) = hs_done_rx
        .await
        .map_err(|_| V2Error::crypto("TLSMirror carrier TLS server task terminated"))??;
    if let Some(s) = sni {
        meta.sni = Some(Arc::from(s));
    }
    if let Some(a) = alpn {
        meta.negotiated_alpn = Some(Arc::from(a));
    }

    Ok((
        Box::new(TlsMirrorChannelStream {
            tx: Some(app_tx),
            rx: app_rx,
            rx_buf: BytesMut::new(),
            eof: false,
        }),
        meta,
    ))
}

pub struct TlsMirrorEngine;

#[async_trait]
impl SecurityEngine for TlsMirrorEngine {
    fn protocol_name(&self) -> &'static str {
        "tlsmirror"
    }

    async fn wrap_client(
        &self,
        conn: BoxedTransportStream,
        meta: ConnectionMeta,
        security_settings: &Any,
        server_name_fallback: Option<&str>,
        env: &TransportEnv,
        instance: &InstanceHandle,
    ) -> V2Result<(BoxedTransportStream, ConnectionMeta)> {
        let cfg = unpack_any::<TlsMirrorConfig>(security_settings)?;
        run_real_carrier_client_handshake(conn, meta, &cfg, server_name_fallback, env, instance)
            .await
    }

    async fn wrap_server(
        &self,
        conn: BoxedTransportStream,
        meta: ConnectionMeta,
        security_settings: &Any,
        _env: &TransportEnv,
        _instance: &InstanceHandle,
    ) -> V2Result<(BoxedTransportStream, ConnectionMeta)> {
        let cfg = unpack_any::<TlsMirrorConfig>(security_settings)?;
        run_real_carrier_standalone_server_handshake(conn, meta, &cfg, None).await
    }
}

fn extract_tlsmirror_config(stream_config: Option<&StreamConfig>) -> V2Result<TlsMirrorConfig> {
    if let Some(cfg) =
        internet::extract_transport_settings::<TlsMirrorConfig>(stream_config, &["tlsmirror"])?
    {
        return Ok(cfg);
    }
    if let Some(sc) = stream_config {
        if let Some(sec_any) = sc.security_settings.first() {
            if let Ok(cfg) = unpack_any::<TlsMirrorConfig>(sec_any) {
                return Ok(cfg);
            }
        }
    }
    Err(V2Error::config("missing TLSMirror configuration"))
}

/// Transparent carrier MITM server handler (`tlsmirror/server/conn.go` + `mirrorbase/conn.go`):
/// Passively forwards real TLS handshake (including TLS 1.3 `HelloRetryRequest`) & carrier
/// `application_data` between `client_conn` and `origin_conn`, extracts `ClientRandom` + `ServerRandom`,
/// swallows covert `:c2s` records into V2Ray, and injects covert `:s2c` records back to the client —
/// keeping the covert tunnel alive even if the carrier origin sends EOF early!
async fn run_carrier_mitm_server_session(
    client_conn: BoxedTransportStream,
    origin_conn: BoxedTransportStream,
    meta: ConnectionMeta,
    cfg: TlsMirrorConfig,
    on_conn: OnInboundConnection,
    enrollment_processor: Option<Arc<enrollment::ServerEnrollmentProcessor>>,
) -> V2Result<()> {
    let primary_key = parse_primary_key(&cfg)?;
    let padding_enabled = cfg
        .transport_layer_padding
        .as_ref()
        .is_some_and(|p| p.enabled);
    let watermark_enabled = cfg.sequence_watermarking_enabled;
    let explicit_suites = cfg.explicit_nonce_ciphersuites.clone();

    let (mut c_read, mut c_write) = tokio::io::split(client_conn);
    let (o_read, mut o_write) = tokio::io::split(origin_conn);
    let (hs_collector, mut hs_rx_s2c) = HandshakeCollector::with_enrollment(enrollment_processor);
    let mut hs_rx_c2s = hs_rx_s2c.clone();

    let (app_tx, mut app_tx_rx) = mpsc::channel::<Vec<u8>>(128);
    let (app_rx_tx, app_rx) = mpsc::channel::<Vec<u8>>(128);
    let activated_flag = Arc::new(AtomicBool::new(false));
    let activated_s2c = Arc::clone(&activated_flag);

    let mut origin_carrier_rx = spawn_carrier_record_reader(o_read);

    // Concurrent S2C mux task: observes real ServerHello, forwards real origin records, AND injects
    // covert `:s2c` records — surviving carrier origin early EOF cleanly!
    let s2c_collector = Arc::clone(&hs_collector);
    let s2c_explicit_suites = explicit_suites.clone();
    tokio::spawn(async move {
        let mut s2c_tx_crypto: Option<(TlsMirrorDirectionCrypto, u16)> = None;
        let mut origin_eof = false;
        let mut covert_closed = false;
        loop {
            if origin_eof && covert_closed {
                break;
            }
            if s2c_tx_crypto.is_none() {
                if let Some(hs) = *hs_rx_s2c.borrow_and_update() {
                    let exp = is_tls12_explicit_nonce_suite(hs.cipher_suite, &s2c_explicit_suites);
                    s2c_tx_crypto = Some((
                        TlsMirrorDirectionCrypto::derive(
                            &primary_key,
                            &hs.client_random,
                            &hs.server_random,
                            ":s2c",
                            watermark_enabled,
                            exp,
                        ),
                        hs.legacy_version,
                    ));
                }
            }
            let crypto_ready = s2c_tx_crypto.is_some();

            tokio::select! {
                biased;
                _ = hs_rx_s2c.changed(), if !crypto_ready => {}
                orig_res = origin_carrier_rx.recv(), if !origin_eof => {
                    match orig_res {
                        Some(mut rec) => {
                            if rec.record_type == TLS_CONTENT_HANDSHAKE {
                                if let Ok((sr, suite)) = extract_server_hello_random_and_suite(&rec.fragment) {
                                    s2c_collector.record_server_hello(sr, suite, rec.legacy_version);
                                }
                            }
                            if let Some((ref mut crypto, _)) = s2c_tx_crypto {
                                crypto.transform_outbound_carrier_record(&mut rec);
                            }
                            if c_write.write_all(&rec.encode()).await.is_err() {
                                break;
                            }
                            let _ = c_write.flush().await;
                        }
                        None => {
                            // Origin sent EOF early; keep covert tunnel alive!
                            origin_eof = true;
                        }
                    }
                }
                maybe_covert = app_tx_rx.recv(), if !covert_closed && crypto_ready => {
                    match maybe_covert {
                        Some(plain) => {
                            let (ref mut crypto, legacy_ver) = s2c_tx_crypto.as_mut().unwrap();
                            let payload = if padding_enabled {
                                pack_padded(&plain, 0)
                            } else {
                                plain
                            };
                            let Ok(rec) = crypto.seal_covert_record(&payload, *legacy_ver) else {
                                break;
                            };
                            if c_write.write_all(&rec.encode()).await.is_err() {
                                break;
                            }
                            let _ = c_write.flush().await;
                        }
                        None => {
                            covert_closed = true;
                            if origin_eof || activated_s2c.load(Ordering::Acquire) {
                                break;
                            }
                        }
                    }
                }
            }
        }
        let _ = c_write.shutdown().await;
    });

    // Concurrent C2S demux task: observes ClientHello, trial-decrypts `:c2s` records into V2Ray
    // (activating `on_conn` on the first authentic covert frame!), and forwards genuine carrier
    // records to `o_write` while surviving origin early close!
    let mut c2s_rx_crypto: Option<TlsMirrorDirectionCrypto> = None;
    let mut pending_stream = Some(Box::new(TlsMirrorChannelStream {
        tx: Some(app_tx),
        rx: app_rx,
        rx_buf: BytesMut::new(),
        eof: false,
    }) as BoxedTransportStream);
    let mut origin_write_closed = false;

    while let Ok(Some(mut rec)) = CarrierTlsRecord::read_from(&mut c_read).await {
        if rec.record_type == TLS_CONTENT_HANDSHAKE {
            if let Ok(cr) = extract_client_hello_random(&rec.fragment) {
                hs_collector.record_client_random(cr);
            }
        }
        if c2s_rx_crypto.is_none() {
            if let Some(hs) = *hs_rx_c2s.borrow_and_update() {
                let exp = is_tls12_explicit_nonce_suite(hs.cipher_suite, &explicit_suites);
                c2s_rx_crypto = Some(TlsMirrorDirectionCrypto::derive(
                    &primary_key,
                    &hs.client_random,
                    &hs.server_random,
                    ":c2s",
                    watermark_enabled,
                    exp,
                ));
            }
        }

        if let Some(ref mut crypto) = c2s_rx_crypto {
            if let Some(decrypted) = crypto.process_inbound_record(&mut rec) {
                if !activated_flag.swap(true, Ordering::AcqRel) {
                    if let Some(s) = pending_stream.take() {
                        on_conn(s, meta.clone());
                    }
                }
                let data = if padding_enabled {
                    let Some(u) = unpack_padded(&decrypted) else {
                        continue;
                    };
                    u.to_vec()
                } else {
                    decrypted
                };
                if !data.is_empty() && app_rx_tx.send(data).await.is_err() {
                    break;
                }
                continue;
            }
        }
        if !origin_write_closed
            && (o_write.write_all(&rec.encode()).await.is_err()
                || o_write.flush().await.is_err())
        {
            // Origin closed early — stop writing carrier records to origin, keep covert C2S alive!
            origin_write_closed = true;
        }
    }
    let _ = o_write.shutdown().await;
    Ok(())
}

struct TlsMirrorListener {
    local_addr: Option<SocketAddr>,
    cancel: CancellationToken,
    enrollment: Option<Arc<enrollment::ServerEnrollmentRuntime>>,
}

#[async_trait]
impl TransportListener for TlsMirrorListener {
    fn local_addr(&self) -> Option<SocketAddr> {
        self.local_addr
    }

    async fn close(&self) -> V2Result<()> {
        self.cancel.cancel();
        if let Some(ref rt) = self.enrollment {
            rt.shutdown().await;
        }
        Ok(())
    }
}

#[async_trait]
impl TransportPlugin for TlsMirrorEngine {
    fn protocol_name(&self) -> &'static str {
        "tlsmirror"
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
        let cfg = extract_tlsmirror_config(stream_config)?;
        let dial_ctx = if cfg.connection_enrolment.is_some() {
            let primary_key = parse_primary_key(&cfg)?;
            let server_id = enrollment::derive_enrollment_server_identifier(&primary_key)?;
            enrollment::check_and_prepare_dial_context(ctx, &server_id)?
        } else {
            ctx.clone()
        };
        let sock_cfg = stream_config.and_then(|sc| sc.socket_settings.as_ref());
        let (raw_conn, meta) =
            tagged::dial_system_stream(&dial_ctx, dest.clone(), sock_cfg, instance).await?;
        run_real_carrier_client_handshake(
            raw_conn,
            meta,
            &cfg,
            dest.address.as_domain(),
            env,
            instance,
        )
        .await
    }

    async fn listen_stream(
        &self,
        bind_addr: Destination,
        stream_config: Option<&StreamConfig>,
        env: &TransportEnv,
        instance: &InstanceHandle,
        on_conn: OnInboundConnection,
    ) -> V2Result<BoxedTransportListener> {
        let cfg = extract_tlsmirror_config(stream_config)?;
        let sock_cfg = stream_config.and_then(|sc| sc.socket_settings.as_ref());
        let sa = tcp::bind_destination_to_socket_addr(&bind_addr);
        let listener = sockopt::listen_tcp_with_sockopt(sa, sock_cfg)?;
        let local_addr = listener.local_addr().ok();

        let cancel = env.instance_cancel().child_token();

        let enrollment_runtime = if let Some(ref enrol_cfg) = cfg.connection_enrolment {
            let primary_key = parse_primary_key(&cfg)?;
            Some(Arc::new(
                enrollment::ServerEnrollmentRuntime::start(
                    &primary_key,
                    enrol_cfg,
                    env,
                    instance,
                    cancel.child_token(),
                )
                .await?,
            ))
        } else {
            None
        };
        let enrollment_processor = enrollment_runtime
            .as_ref()
            .map(|rt| Arc::clone(rt.processor()));

        let loop_cancel = cancel.clone();
        let inst_cloned = instance.clone();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = loop_cancel.cancelled() => break,
                    res = listener.accept() => {
                        let Ok((raw_tcp, peer_addr)) = res else { continue; };
                        let mcfg = cfg.clone();
                        let inst_c = inst_cloned.clone();
                        let cb = Arc::clone(&on_conn);
                        let enrol_proc = enrollment_processor.clone();

                        tokio::spawn(async move {
                            let _ = raw_tcp.set_nodelay(true);
                            let meta = ConnectionMeta {
                                local_addr: raw_tcp.local_addr().ok(),
                                remote_addr: Some(peer_addr),
                                ..Default::default()
                            };
                            let client_conn: BoxedTransportStream = Box::new(raw_tcp);

                            // If `forward_address` + `forward_port` are configured, operate as full
                            // transparent carrier MITM relay to the real HTTPS origin!
                            if !mcfg.forward_address.is_empty() && mcfg.forward_port > 0 {
                                let fwd_dest = Destination::tcp(
                                    Address::parse(&mcfg.forward_address),
                                    mcfg.forward_port as u16,
                                );
                                let mut fwd_ctx = SessionContext::new();
                                if !mcfg.forward_tag.is_empty() {
                                    tagged::set_transport_layer_proxy_tag(&mut fwd_ctx, &mcfg.forward_tag);
                                }
                                if let Ok((origin_conn, _)) =
                                    tagged::dial_system_stream(&fwd_ctx, fwd_dest, None, &inst_c).await
                                {
                                    let _ = run_carrier_mitm_server_session(
                                        client_conn,
                                        origin_conn,
                                        meta,
                                        mcfg,
                                        cb,
                                        enrol_proc,
                                    )
                                    .await;
                                }
                            } else {
                                // Standalone direct mode backed by real in-process carrier TLS server
                                if let Ok((s, m)) = run_real_carrier_standalone_server_handshake(
                                    client_conn,
                                    meta,
                                    &mcfg,
                                    enrol_proc,
                                )
                                .await
                                {
                                    cb(s, m);
                                }
                            }
                        });
                    }
                }
            }
        });

        Ok(Box::new(TlsMirrorListener {
            local_addr,
            cancel,
            enrollment: enrollment_runtime,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use v2ray_common::Network;
    use v2ray_proto::pack_any;
    use v2ray_proto::v2ray::core::transport::internet::{
        tlsmirror::server::TransportLayerPadding, TransportConfig,
    };

    #[test]
    fn test_tlsmirror_96b_expand_only_hkdf_trial_decrypt_and_xchacha20_watermark() {
        let primary_key = [0x42u8; 32];
        let client_random = [0x11u8; 32];
        let server_random = [0x22u8; 32];

        // 1. Verify Expand-only HKDF (from_prk) produces DIFFERENT key than Extract+Expand!
        let mut combined = [0u8; 96];
        combined[0..32].copy_from_slice(&primary_key);
        combined[32..64].copy_from_slice(&client_random);
        combined[64..96].copy_from_slice(&server_random);
        let (_, extracted_hk) = Hkdf::<Sha256>::extract(None, &combined);
        let expand_only_hk = Hkdf::<Sha256>::from_prk(&combined).unwrap();

        let info = b"v2ray-sp76YMKM-EkGrFUNL-rTJRJMkU:tlsmirror-encryption:c2s";
        let mut k_extract = [0u8; 16];
        let mut k_expand_only = [0u8; 16];
        extracted_hk.expand(info, &mut k_extract).unwrap();
        expand_only_hk.expand(info, &mut k_expand_only).unwrap();
        assert_ne!(k_extract, k_expand_only);

        // 2. Test TLS 1.2 explicit 8B BE nonce rewrite + trial decryption non-increment + XChaCha20 watermark!
        let mut sender = TlsMirrorDirectionCrypto::derive(
            &primary_key,
            &client_random,
            &server_random,
            ":c2s",
            true, // enable XChaCha20 sequence watermark
            true, // enable TLS 1.2 8B BE explicit nonce rewrite
        );
        let mut receiver = TlsMirrorDirectionCrypto::derive(
            &primary_key,
            &client_random,
            &server_random,
            ":c2s",
            true,
            true,
        );

        // Genuine carrier HTTPS record arrives BEFORE any covert frame:
        // Trial decryption MUST fail and MUST NOT increment `receiver.seq_le` (stays 0)!
        let orig_carrier_bytes = vec![0xAAu8; 40];
        let mut carrier_rec_1 = CarrierTlsRecord {
            record_type: TLS_CONTENT_APPLICATION_DATA,
            legacy_version: TLS_LEGACY_VERSION_12,
            fragment: orig_carrier_bytes.clone(),
        };
        assert!(receiver.process_inbound_record(&mut carrier_rec_1).is_none());
        assert_eq!(receiver.current_seq_le(), 0);
        assert_eq!(carrier_rec_1.fragment, orig_carrier_bytes);

        // First covert record (`seq_le == 0`, TLS 1.2 explicit BE counter == `1`!):
        let mut covert_1 = sender
            .seal_covert_record(b"secret-covert-1", TLS_LEGACY_VERSION_12)
            .unwrap();
        assert_eq!(&covert_1.fragment[0..8], &1u64.to_be_bytes());
        assert_eq!(sender.current_seq_le(), 1);

        let got_1 = receiver.process_inbound_record(&mut covert_1).unwrap();
        assert_eq!(got_1, b"secret-covert-1");
        assert_eq!(receiver.current_seq_le(), 1);

        // Now watermark IS ARMED on both sides!
        // Send a genuine carrier record through `sender.transform_outbound_carrier_record`:
        // - Explicit 8B BE nonce is rewritten to `2`!
        // - Trailing 16 bytes are XORed with 24-byte-nonce XChaCha20 keystream!
        let mut carrier_rec_2 = CarrierTlsRecord {
            record_type: TLS_CONTENT_APPLICATION_DATA,
            legacy_version: TLS_LEGACY_VERSION_12,
            fragment: vec![0x55u8; 32],
        };
        sender.transform_outbound_carrier_record(&mut carrier_rec_2);
        assert_eq!(&carrier_rec_2.fragment[0..8], &2u64.to_be_bytes());
        assert_ne!(&carrier_rec_2.fragment[16..32], &[0x55u8; 16]); // Watermarked on wire!

        // Receiver un-XORs the trailing 16B watermark cleanly, trial decrypts (fails without advancing
        // `seq_le`!), and restores original `[0x55; 16]` trailing bytes for the real HTTPS server!
        assert!(receiver.process_inbound_record(&mut carrier_rec_2).is_none());
        assert_eq!(receiver.current_seq_le(), 1); // STILL 1!
        assert_eq!(&carrier_rec_2.fragment[16..32], &[0x55u8; 16]); // Restored!

        // Second covert record (`seq_le == 1`, explicit BE counter == `3`) STILL decrypts cleanly!
        let mut covert_2 = sender
            .seal_covert_record(b"secret-covert-2", TLS_LEGACY_VERSION_12)
            .unwrap();
        assert_eq!(&covert_2.fragment[0..8], &3u64.to_be_bytes());
        let got_2 = receiver.process_inbound_record(&mut covert_2).unwrap();
        assert_eq!(got_2, b"secret-covert-2");
        assert_eq!(receiver.current_seq_le(), 2);
    }

    #[tokio::test]
    async fn test_tlsmirror_loopback_stream_with_padding_and_watermark() {
        let mut reg = v2ray_core::ComponentRegistry::new();
        crate::register(&mut reg);
        let inst = v2ray_core::Instance::new(Default::default(), Arc::new(reg))
            .await
            .unwrap();
        let env = TransportEnv::standalone();

        let mirror_cfg = TlsMirrorConfig {
            primary_key: vec![0x77u8; 32],
            sequence_watermarking_enabled: true,
            transport_layer_padding: Some(TransportLayerPadding { enabled: true }),
            ..Default::default()
        };
        let sc = StreamConfig {
            protocol_name: "tlsmirror".into(),
            transport_settings: vec![TransportConfig {
                protocol_name: "tlsmirror".into(),
                settings: Some(pack_any(&mirror_cfg)),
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
                    let mut buf = [0u8; 15];
                    stream.read_exact(&mut buf).await.unwrap();
                    stream.write_all(&buf).await.unwrap();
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

        client.write_all(b"tlsmirror-live!").await.unwrap();
        let mut echoed = [0u8; 15];
        client.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"tlsmirror-live!");
        client.shutdown().await.unwrap();
        assert!(client.write(b"x").await.is_err());
        listener.close().await.unwrap();
    }

    #[tokio::test]
    async fn test_tlsmirror_real_carrier_mitm_and_origin_early_eof_survival() {
        let mut reg = v2ray_core::ComponentRegistry::new();
        crate::register(&mut reg);
        let inst = v2ray_core::Instance::new(Default::default(), Arc::new(reg))
            .await
            .unwrap();
        let env = TransportEnv::standalone();

        // 1. Real pure-Rust HTTPS origin server that completes a genuine TLS 1.3 handshake,
        //    sends an encrypted HTTPS greeting, and IMMEDIATELY closes (early EOF)!
        let origin_tls_cfg = tls::build_rustls_server_config(
            &TlsConfig {
                next_protocol: vec!["http/1.1".into()],
                ..Default::default()
            },
            Some("carrier.origin.test"),
        )
        .unwrap();
        let origin_acceptor = TlsAcceptor::from(Arc::new(origin_tls_cfg));
        let origin_ln = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin_ln.local_addr().unwrap();
        let origin_handshake_done = Arc::new(AtomicBool::new(false));
        let origin_eof_sent = Arc::new(tokio::sync::Notify::new());
        let hs_flag = Arc::clone(&origin_handshake_done);
        let eof_notify = Arc::clone(&origin_eof_sent);

        let origin_task = tokio::spawn(async move {
            let (tcp, _) = origin_ln.accept().await.unwrap();
            let mut tls_srv = origin_acceptor
                .accept(tcp)
                .await
                .expect("origin must complete REAL TLS handshake with carrier client");
            hs_flag.store(true, Ordering::Release);
            tls_srv
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
                .await
                .unwrap();
            tls_srv.flush().await.unwrap();
            // Immediately close origin TLS + TCP socket (early EOF!)
            let _ = tls_srv.shutdown().await;
            drop(tls_srv);
            eof_notify.notify_waiters();
        });

        // 2. TLSMirror MITM server forwarding carrier traffic to the real origin
        let srv_mirror_cfg = TlsMirrorConfig {
            primary_key: vec![0x99u8; 32],
            forward_address: "127.0.0.1".into(),
            forward_port: u32::from(origin_addr.port()),
            sequence_watermarking_enabled: true,
            transport_layer_padding: Some(TransportLayerPadding { enabled: true }),
            ..Default::default()
        };
        let srv_sc = StreamConfig {
            protocol_name: "tlsmirror".into(),
            transport_settings: vec![TransportConfig {
                protocol_name: "tlsmirror".into(),
                settings: Some(pack_any(&srv_mirror_cfg)),
                ..Default::default()
            }],
            ..Default::default()
        };

        let mitm_ln = internet::listen_stream(
            Destination::tcp(Address::localhost_v4(), 0),
            Some(&srv_sc),
            &env,
            &inst.handle(),
            Arc::new(|mut stream, _meta| {
                tokio::spawn(async move {
                    let mut buf = [0u8; 16];
                    for _ in 0..2 {
                        stream.read_exact(&mut buf).await.unwrap();
                        stream.write_all(&buf).await.unwrap();
                    }
                    stream.shutdown().await.unwrap();
                });
            }),
        )
        .await
        .unwrap();

        let mitm_addr = mitm_ln.local_addr().unwrap();

        // 3. Client dials TLSMirror MITM server (drives real tokio-rustls carrier handshake!)
        let cli_mirror_cfg = TlsMirrorConfig {
            primary_key: vec![0x99u8; 32],
            sequence_watermarking_enabled: true,
            transport_layer_padding: Some(TransportLayerPadding { enabled: true }),
            ..Default::default()
        };
        let cli_sc = StreamConfig {
            protocol_name: "tlsmirror".into(),
            transport_settings: vec![TransportConfig {
                protocol_name: "tlsmirror".into(),
                settings: Some(pack_any(&cli_mirror_cfg)),
                ..Default::default()
            }],
            ..Default::default()
        };

        let (mut client, cli_meta) = internet::dial_stream(
            &SessionContext::new(),
            Destination::from_socket_addr(Network::Tcp, mitm_addr),
            Some(&cli_sc),
            &env,
            &inst.handle(),
        )
        .await
        .unwrap();

        // Wait for the real origin to finish its handshake and send early EOF!
        origin_task.await.unwrap();
        assert!(origin_handshake_done.load(Ordering::Acquire));
        assert_eq!(cli_meta.negotiated_alpn.as_deref(), Some("http/1.1"));
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;

        // 4. Covert tunnel MUST stay alive and exchange multiple bidirectional frames even after origin EOF!
        for msg in [b"after-origin-eof", b"round-two-alive!"] {
            client.write_all(msg).await.unwrap();
            let mut reply = [0u8; 16];
            tokio::time::timeout(
                std::time::Duration::from_secs(3),
                client.read_exact(&mut reply),
            )
            .await
            .expect("covert tunnel must survive early origin EOF")
            .unwrap();
            assert_eq!(&reply, msg);
        }

        // Clean EOF after server shutdown
        let mut tail = [0u8; 4];
        let n = tokio::time::timeout(std::time::Duration::from_secs(2), client.read(&mut tail))
            .await
            .expect("peer shutdown must deliver EOF")
            .unwrap();
        assert_eq!(n, 0);

        client.shutdown().await.unwrap();
        mitm_ln.close().await.unwrap();
    }

    #[tokio::test]
    async fn test_tlsmirror_carrier_handshake_enrollment_accepted_and_rejected() {
        use std::collections::HashMap;
        use v2ray_core::features::{Feature, OutboundHandler, OutboundManager};
        use v2ray_proto::v2ray::core::transport::internet::{
            request::roundtripper::httprt::{
                ClientConfig as HttpRtClientConfig, HttpConfig as HttpRtHttpConfig,
                ServerConfig as HttpRtServerConfig,
            },
            tlsmirror::mirrorenrollment::{
                roundtripperenrollmentconfirmation::{
                    ClientConfig as RttClientConfig, ServerConfig as RttServerConfig,
                },
                Config as EnrollmentConfig,
            },
        };

        struct MapOutboundManager {
            handlers: parking_lot::Mutex<HashMap<String, Arc<dyn OutboundHandler>>>,
        }
        impl Feature for MapOutboundManager {
            fn name(&self) -> &'static str {
                "map-om"
            }
        }
        #[async_trait]
        impl OutboundManager for MapOutboundManager {
            fn get_handler(&self, tag: &str) -> Option<Arc<dyn OutboundHandler>> {
                self.handlers.lock().get(tag).cloned()
            }
            fn get_default_handler(&self) -> Option<Arc<dyn OutboundHandler>> {
                None
            }
            async fn add_handler(&self, h: Arc<dyn OutboundHandler>) -> V2Result<()> {
                self.handlers.lock().insert(h.tag().to_owned(), h);
                Ok(())
            }
            async fn remove_handler(&self, tag: &str) -> V2Result<()> {
                self.handlers.lock().remove(tag);
                Ok(())
            }
            fn select(&self, _selectors: &[String]) -> Vec<Arc<str>> {
                Vec::new()
            }
        }

        let mut reg = v2ray_core::ComponentRegistry::new();
        crate::register(&mut reg);
        let inst = v2ray_core::Instance::new(Default::default(), Arc::new(reg))
            .await
            .unwrap();
        let handle = inst.handle();
        let om = Arc::new(MapOutboundManager {
            handlers: parking_lot::Mutex::new(HashMap::new()),
        });
        handle
            .add_feature::<dyn OutboundManager>(Arc::clone(&om) as _, om)
            .unwrap();

        let env = TransportEnv::standalone();
        let pk = vec![0x88u8; 32];
        let sid = enrollment::derive_enrollment_server_identifier(&pk).unwrap();

        // --- Case A: Enrollment ACCEPTED via Primary h2c (`PrimaryIngressOutbound`) ---
        let srv_cfg = TlsMirrorConfig {
            primary_key: pk.clone(),
            connection_enrolment: Some(EnrollmentConfig {
                primary_ingress_outbound: "mirror-enroll-in".into(),
                ..Default::default()
            }),
            ..Default::default()
        };
        let srv_sc = StreamConfig {
            protocol_name: "tlsmirror".into(),
            transport_settings: vec![TransportConfig {
                protocol_name: "tlsmirror".into(),
                settings: Some(pack_any(&srv_cfg)),
                ..Default::default()
            }],
            ..Default::default()
        };

        let ln = internet::listen_stream(
            Destination::tcp(Address::localhost_v4(), 0),
            Some(&srv_sc),
            &env,
            &handle,
            Arc::new(|mut stream, _meta| {
                tokio::spawn(async move {
                    let mut buf = [0u8; 12];
                    if stream.read_exact(&mut buf).await.is_ok() {
                        let _ = stream.write_all(&buf).await;
                    }
                });
            }),
        )
        .await
        .unwrap();
        let srv_addr = ln.local_addr().unwrap();

        let cli_cfg_ok = TlsMirrorConfig {
            primary_key: pk.clone(),
            connection_enrolment: Some(EnrollmentConfig {
                primary_egress_outbound: "mirror-enroll-in".into(),
                ..Default::default()
            }),
            ..Default::default()
        };
        let cli_sc_ok = StreamConfig {
            protocol_name: "tlsmirror".into(),
            transport_settings: vec![TransportConfig {
                protocol_name: "tlsmirror".into(),
                settings: Some(pack_any(&cli_cfg_ok)),
                ..Default::default()
            }],
            ..Default::default()
        };

        let (mut client, _) = internet::dial_stream(
            &SessionContext::new(),
            Destination::from_socket_addr(Network::Tcp, srv_addr),
            Some(&cli_sc_ok),
            &env,
            &handle,
        )
        .await
        .expect("enrolled carrier connection must succeed");

        client.write_all(b"enrolled-ok!").await.unwrap();
        let mut echoed = [0u8; 12];
        client.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"enrolled-ok!");
        client.shutdown().await.unwrap();

        // --- Case B: Enrollment REJECTED (confirmor queries an unrelated bootstrap server with 0 enrolled connections) ---
        let decoy_cancel = CancellationToken::new();
        let decoy_proc = Arc::new(enrollment::ServerEnrollmentProcessor::new(&pk).unwrap());
        let decoy_srv_cfg = RttServerConfig {
            round_tripper_server: Some(pack_any(&HttpRtServerConfig {
                http: Some(HttpRtHttpConfig {
                    path: "/confirm".into(),
                    url_prefix: String::new(),
                }),
                no_decoding_session_tag: false,
            })),
            listen: "127.0.0.1:0".into(),
        };
        let decoy_addr = enrollment::start_roundtripper_bootstrap_server(
            &decoy_srv_cfg,
            decoy_proc,
            decoy_cancel.clone(),
        )
        .await
        .unwrap();

        let bootstrap_cli_cfg = RttClientConfig {
            round_tripper_client: Some(pack_any(&HttpRtClientConfig {
                http: Some(HttpRtHttpConfig {
                    path: "/confirm".into(),
                    url_prefix: format!("http://{decoy_addr}"),
                }),
                allow_http: true,
                h2_pool_size: 1,
            })),
            security_config: None,
            dest: decoy_addr.to_string(),
            outbound_tag: String::new(),
            server_identity: sid.to_vec(),
        };
        let bootstrap_link = enrollment::link_from_any(&pack_any(&bootstrap_cli_cfg));

        // Primary fails (non-existent outbound) -> falls back to decoy bootstrap -> enrolled: false -> rejected!
        let cli_cfg_reject = TlsMirrorConfig {
            primary_key: pk.clone(),
            connection_enrolment: Some(EnrollmentConfig {
                primary_egress_outbound: "nonexistent-primary".into(),
                bootstrap_egress_url: vec![bootstrap_link],
                ..Default::default()
            }),
            ..Default::default()
        };
        let cli_sc_reject = StreamConfig {
            protocol_name: "tlsmirror".into(),
            transport_settings: vec![TransportConfig {
                protocol_name: "tlsmirror".into(),
                settings: Some(pack_any(&cli_cfg_reject)),
                ..Default::default()
            }],
            ..Default::default()
        };

        let reject_res = internet::dial_stream(
            &SessionContext::new(),
            Destination::from_socket_addr(Network::Tcp, srv_addr),
            Some(&cli_sc_reject),
            &env,
            &handle,
        )
        .await;
        let err_msg = match reject_res {
            Ok(_) => panic!("unenrolled carrier connection must be rejected"),
            Err(e) => e.to_string(),
        };
        assert!(
            err_msg.contains("rejected"),
            "unexpected rejection error: {err_msg}"
        );

        decoy_cancel.cancel();
        ln.close().await.unwrap();
    }

    #[tokio::test]
    async fn test_tlsmirror_dial_stream_loopback_recursion_guard() {
        use v2ray_proto::v2ray::core::transport::internet::tlsmirror::mirrorenrollment::Config as EnrollmentConfig;

        let mut reg = v2ray_core::ComponentRegistry::new();
        crate::register(&mut reg);
        let inst = v2ray_core::Instance::new(Default::default(), Arc::new(reg))
            .await
            .unwrap();
        let env = TransportEnv::standalone();

        let pk = vec![0xABu8; 32];
        let sid = enrollment::derive_enrollment_server_identifier(&pk).unwrap();
        let cfg = TlsMirrorConfig {
            primary_key: pk,
            connection_enrolment: Some(EnrollmentConfig::default()),
            ..Default::default()
        };
        let sc = StreamConfig {
            protocol_name: "tlsmirror".into(),
            transport_settings: vec![TransportConfig {
                protocol_name: "tlsmirror".into(),
                settings: Some(pack_any(&cfg)),
                ..Default::default()
            }],
            ..Default::default()
        };

        let mut loop_ctx = SessionContext::new();
        enrollment::set_loopback_protection(&mut loop_ctx, &sid);

        let res = internet::dial_stream(
            &loop_ctx,
            Destination::tcp(Address::localhost_v4(), 1),
            Some(&sc),
            &env,
            &inst.handle(),
        )
        .await;
        let err = match res {
            Ok(_) => panic!("dial_stream must reject self-loopback context"),
            Err(e) => e.to_string(),
        };
        assert!(
            err.contains("loopback protection"),
            "expected loopback protection error, got: {err}"
        );
    }
}
