use crate::{internet, sockopt, tagged, tcp};
use aes_gcm::{
    aead::{AeadInPlace, KeyInit as _},
    Aes128Gcm, Aes256Gcm, Nonce,
};
use async_trait::async_trait;
use bytes::{BufMut, BytesMut};
use chacha20::{
    cipher::{KeyIvInit, StreamCipher},
    XChaCha20,
};
use hkdf::Hkdf;
use prost_types::Any;
use rand::RngCore;
use sha2::Sha256;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::mpsc;
use v2ray_common::{Address, ConnectionMeta, Destination, SessionContext, V2Error, V2Result};
use v2ray_core::{
    BoxedTransportListener, BoxedTransportStream, InstanceHandle, OnInboundConnection,
    SecurityEngine, TransportEnv, TransportPlugin,
};
use v2ray_proto::unpack_any;
use v2ray_proto::v2ray::core::transport::internet::{
    tlsmirror::server::Config as TlsMirrorConfig, StreamConfig,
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
// 4. Synthetic Carrier Handshake Builders + `TlsMirrorEngine`
// ============================================================================

fn build_synthetic_client_hello(client_random: &[u8; 32]) -> CarrierTlsRecord {
    // Minimal valid TLS 1.2/1.3 ClientHello carrying `client_random` + cipher suite `0x1301`
    let mut hs_body = Vec::with_capacity(44);
    hs_body.extend_from_slice(&TLS_LEGACY_VERSION_12.to_be_bytes());
    hs_body.extend_from_slice(client_random);
    hs_body.push(0); // session_id_len = 0
    hs_body.extend_from_slice(&2u16.to_be_bytes()); // cipher_suites_len = 2
    hs_body.extend_from_slice(&0x1301u16.to_be_bytes()); // TLS_AES_128_GCM_SHA256
    hs_body.push(1); // compression_methods_len = 1
    hs_body.push(0); // null compression
    hs_body.extend_from_slice(&0u16.to_be_bytes()); // extensions_len = 0

    let len24 = hs_body.len() as u32;
    let mut fragment = Vec::with_capacity(4 + hs_body.len());
    fragment.push(0x01); // ClientHello
    fragment.push(((len24 >> 16) & 0xff) as u8);
    fragment.push(((len24 >> 8) & 0xff) as u8);
    fragment.push((len24 & 0xff) as u8);
    fragment.extend_from_slice(&hs_body);

    CarrierTlsRecord {
        record_type: TLS_CONTENT_HANDSHAKE,
        legacy_version: 0x0301,
        fragment,
    }
}

fn build_synthetic_server_hello(server_random: &[u8; 32], suite: u16) -> CarrierTlsRecord {
    let mut hs_body = Vec::with_capacity(40);
    hs_body.extend_from_slice(&TLS_LEGACY_VERSION_12.to_be_bytes());
    hs_body.extend_from_slice(server_random);
    hs_body.push(0); // session_id_len = 0
    hs_body.extend_from_slice(&suite.to_be_bytes());
    hs_body.push(0); // compression_method = 0
    hs_body.extend_from_slice(&0u16.to_be_bytes()); // extensions_len = 0

    let len24 = hs_body.len() as u32;
    let mut fragment = Vec::with_capacity(4 + hs_body.len());
    fragment.push(0x02); // ServerHello
    fragment.push(((len24 >> 16) & 0xff) as u8);
    fragment.push(((len24 >> 8) & 0xff) as u8);
    fragment.push((len24 & 0xff) as u8);
    fragment.extend_from_slice(&hs_body);

    CarrierTlsRecord {
        record_type: TLS_CONTENT_HANDSHAKE,
        legacy_version: TLS_LEGACY_VERSION_12,
        fragment,
    }
}

fn parse_primary_key(cfg: &TlsMirrorConfig) -> V2Result<[u8; 32]> {
    <[u8; 32]>::try_from(cfg.primary_key.as_slice()).map_err(|_| {
        V2Error::config(format!(
            "TLSMirror primary_key must be exactly 32 bytes, got {}",
            cfg.primary_key.len()
        ))
    })
}

/// Async stream adapter encoding/decoding covert V2Ray bytes over TLSMirror `0x17` records.
struct TlsMirrorChannelStream {
    tx: mpsc::Sender<Vec<u8>>,
    rx: mpsc::Receiver<Vec<u8>>,
    rx_buf: BytesMut,
    eof: bool,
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
        let chunk = buf[..buf.len().min(8192)].to_vec();
        let n = chunk.len();
        match self.tx.try_send(chunk) {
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

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

fn spawn_direct_tlsmirror_stream(
    raw_conn: BoxedTransportStream,
    mut tx_crypto: TlsMirrorDirectionCrypto,
    mut rx_crypto: TlsMirrorDirectionCrypto,
    padding_enabled: bool,
) -> BoxedTransportStream {
    let (mut rhalf, mut whalf) = tokio::io::split(raw_conn);
    let (app_tx, mut app_tx_rx) = mpsc::channel::<Vec<u8>>(128);
    let (app_rx_tx, app_rx) = mpsc::channel::<Vec<u8>>(128);

    // Outbound covert record writer
    tokio::spawn(async move {
        while let Some(plain) = app_tx_rx.recv().await {
            let payload = if padding_enabled {
                pack_padded(&plain, 0)
            } else {
                plain
            };
            let Ok(rec) = tx_crypto.seal_covert_record(&payload, TLS_LEGACY_VERSION_12) else {
                break;
            };
            let mut wire = BytesMut::with_capacity(5 + rec.fragment.len());
            wire.put_u8(rec.record_type);
            wire.put_u16(rec.legacy_version);
            wire.put_u16(rec.fragment.len() as u16);
            wire.extend_from_slice(&rec.fragment);
            if whalf.write_all(&wire).await.is_err() {
                break;
            }
        }
        let _ = whalf.shutdown().await;
    });

    // Inbound covert record trial-decrypting reader
    tokio::spawn(async move {
        while let Ok(Some(mut rec)) = CarrierTlsRecord::read_from(&mut rhalf).await {
            if let Some(decrypted) = rx_crypto.process_inbound_record(&mut rec) {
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
            }
        }
    });

    Box::new(TlsMirrorChannelStream {
        tx: app_tx,
        rx: app_rx,
        rx_buf: BytesMut::new(),
        eof: false,
    })
}

pub struct TlsMirrorEngine;

#[async_trait]
impl SecurityEngine for TlsMirrorEngine {
    fn protocol_name(&self) -> &'static str {
        "tlsmirror"
    }

    async fn wrap_client(
        &self,
        mut conn: BoxedTransportStream,
        meta: ConnectionMeta,
        security_settings: &Any,
        _server_name_fallback: Option<&str>,
        _env: &TransportEnv,
        _instance: &InstanceHandle,
    ) -> V2Result<(BoxedTransportStream, ConnectionMeta)> {
        let cfg = unpack_any::<TlsMirrorConfig>(security_settings)?;
        let primary_key = parse_primary_key(&cfg)?;
        let padding_enabled = cfg
            .transport_layer_padding
            .as_ref()
            .is_some_and(|p| p.enabled);

        let mut client_random = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut client_random);
        let ch = build_synthetic_client_hello(&client_random);
        conn.write_all(&ch.encode()).await?;
        conn.flush().await?;

        let sh_rec = CarrierTlsRecord::read_from(&mut conn)
            .await?
            .ok_or_else(|| V2Error::protocol("EOF waiting for TLSMirror ServerHello"))?;
        let (server_random, suite) = extract_server_hello_random_and_suite(&sh_rec.fragment)?;
        let explicit_nonce =
            is_tls12_explicit_nonce_suite(suite, &cfg.explicit_nonce_ciphersuites);

        let tx_crypto = TlsMirrorDirectionCrypto::derive(
            &primary_key,
            &client_random,
            &server_random,
            ":c2s",
            cfg.sequence_watermarking_enabled,
            explicit_nonce,
        );
        let rx_crypto = TlsMirrorDirectionCrypto::derive(
            &primary_key,
            &client_random,
            &server_random,
            ":s2c",
            cfg.sequence_watermarking_enabled,
            explicit_nonce,
        );

        Ok((
            spawn_direct_tlsmirror_stream(conn, tx_crypto, rx_crypto, padding_enabled),
            meta,
        ))
    }

    async fn wrap_server(
        &self,
        mut conn: BoxedTransportStream,
        meta: ConnectionMeta,
        security_settings: &Any,
        _env: &TransportEnv,
        _instance: &InstanceHandle,
    ) -> V2Result<(BoxedTransportStream, ConnectionMeta)> {
        let cfg = unpack_any::<TlsMirrorConfig>(security_settings)?;
        let primary_key = parse_primary_key(&cfg)?;
        let padding_enabled = cfg
            .transport_layer_padding
            .as_ref()
            .is_some_and(|p| p.enabled);

        let ch_rec = CarrierTlsRecord::read_from(&mut conn)
            .await?
            .ok_or_else(|| V2Error::protocol("EOF waiting for TLSMirror ClientHello"))?;
        let client_random = extract_client_hello_random(&ch_rec.fragment)?;

        let mut server_random = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut server_random);
        let suite = 0x1301u16;
        let sh = build_synthetic_server_hello(&server_random, suite);
        conn.write_all(&sh.encode()).await?;
        conn.flush().await?;

        let explicit_nonce =
            is_tls12_explicit_nonce_suite(suite, &cfg.explicit_nonce_ciphersuites);

        let rx_crypto = TlsMirrorDirectionCrypto::derive(
            &primary_key,
            &client_random,
            &server_random,
            ":c2s",
            cfg.sequence_watermarking_enabled,
            explicit_nonce,
        );
        let tx_crypto = TlsMirrorDirectionCrypto::derive(
            &primary_key,
            &client_random,
            &server_random,
            ":s2c",
            cfg.sequence_watermarking_enabled,
            explicit_nonce,
        );

        Ok((
            spawn_direct_tlsmirror_stream(conn, tx_crypto, rx_crypto, padding_enabled),
            meta,
        ))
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
/// Passively forwards real TLS handshake & carrier `application_data` between `client_conn` and
/// `origin_conn`, extracts `ClientRandom` + `ServerRandom`, swallows covert `:c2s` records into V2Ray,
/// and injects covert `:s2c` records back to the client!
async fn run_carrier_mitm_server_session(
    client_conn: BoxedTransportStream,
    origin_conn: BoxedTransportStream,
    meta: ConnectionMeta,
    cfg: TlsMirrorConfig,
    on_conn: OnInboundConnection,
) -> V2Result<()> {
    let primary_key = parse_primary_key(&cfg)?;
    let padding_enabled = cfg
        .transport_layer_padding
        .as_ref()
        .is_some_and(|p| p.enabled);

    let (mut c_read, mut c_write) = tokio::io::split(client_conn);
    let (mut o_read, mut o_write) = tokio::io::split(origin_conn);

    // 1. Read & forward ClientHello -> extract 32B ClientRandom
    let ch_rec = CarrierTlsRecord::read_from(&mut c_read)
        .await?
        .ok_or_else(|| V2Error::protocol("EOF before carrier ClientHello"))?;
    let client_random = extract_client_hello_random(&ch_rec.fragment)?;
    o_write.write_all(&ch_rec.encode()).await?;
    o_write.flush().await?;

    // 2. Read & forward ServerHello -> extract 32B ServerRandom & negotiated CipherSuite
    let sh_rec = CarrierTlsRecord::read_from(&mut o_read)
        .await?
        .ok_or_else(|| V2Error::protocol("EOF before carrier ServerHello"))?;
    let (server_random, suite) = extract_server_hello_random_and_suite(&sh_rec.fragment)?;
    let explicit_nonce = is_tls12_explicit_nonce_suite(suite, &cfg.explicit_nonce_ciphersuites);
    let legacy_ver = sh_rec.legacy_version;
    c_write.write_all(&sh_rec.encode()).await?;
    c_write.flush().await?;

    let mut c2s_rx_crypto = TlsMirrorDirectionCrypto::derive(
        &primary_key,
        &client_random,
        &server_random,
        ":c2s",
        cfg.sequence_watermarking_enabled,
        explicit_nonce,
    );
    let mut s2c_tx_crypto = TlsMirrorDirectionCrypto::derive(
        &primary_key,
        &client_random,
        &server_random,
        ":s2c",
        cfg.sequence_watermarking_enabled,
        explicit_nonce,
    );

    let (app_tx, mut app_tx_rx) = mpsc::channel::<Vec<u8>>(128);
    let (app_rx_tx, app_rx) = mpsc::channel::<Vec<u8>>(128);

    // S2C mux task: forwards real origin records AND injects covert `:s2c` records!
    tokio::spawn(async move {
        loop {
            tokio::select! {
                maybe_covert = app_tx_rx.recv() => {
                    let Some(plain) = maybe_covert else { break; };
                    let payload = if padding_enabled {
                        pack_padded(&plain, 0)
                    } else {
                        plain
                    };
                    let Ok(rec) = s2c_tx_crypto.seal_covert_record(&payload, legacy_ver) else {
                        break;
                    };
                    if c_write.write_all(&rec.encode()).await.is_err() {
                        break;
                    }
                }
                orig_res = CarrierTlsRecord::read_from(&mut o_read) => {
                    match orig_res {
                        Ok(Some(mut rec)) => {
                            s2c_tx_crypto.transform_outbound_carrier_record(&mut rec);
                            if c_write.write_all(&rec.encode()).await.is_err() {
                                break;
                            }
                        }
                        _ => break,
                    }
                }
            }
        }
        let _ = c_write.shutdown().await;
    });

    // C2S demux task: trial-decrypts `:c2s` records; swallows covert records into V2Ray (activating
    // `on_conn` on the first authentic covert frame!) and forwards genuine carrier records to `o_write`!
    let mut activated = false;
    let mut pending_stream = Some(Box::new(TlsMirrorChannelStream {
        tx: app_tx,
        rx: app_rx,
        rx_buf: BytesMut::new(),
        eof: false,
    }) as BoxedTransportStream);

    while let Ok(Some(mut rec)) = CarrierTlsRecord::read_from(&mut c_read).await {
        if let Some(decrypted) = c2s_rx_crypto.process_inbound_record(&mut rec) {
            if !activated {
                activated = true;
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
        } else if o_write.write_all(&rec.encode()).await.is_err() {
            break;
        }
    }
    let _ = o_write.shutdown().await;
    Ok(())
}

#[async_trait]
impl TransportPlugin for TlsMirrorEngine {
    fn protocol_name(&self) -> &'static str {
        "tlsmirror"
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
        let sock_cfg = stream_config.and_then(|sc| sc.socket_settings.as_ref());
        let (raw_conn, meta) =
            tagged::dial_system_stream(ctx, dest.clone(), sock_cfg, instance).await?;
        let any = v2ray_proto::pack_any(&cfg);
        self.wrap_client(raw_conn, meta, &any, dest.address.as_domain(), env, instance)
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
        let loop_cancel = cancel.clone();
        let env_cloned = env.clone();
        let inst_cloned = instance.clone();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = loop_cancel.cancelled() => break,
                    res = listener.accept() => {
                        let Ok((raw_tcp, peer_addr)) = res else { continue; };
                        let mcfg = cfg.clone();
                        let env_c = env_cloned.clone();
                        let inst_c = inst_cloned.clone();
                        let cb = Arc::clone(&on_conn);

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
                                    )
                                    .await;
                                }
                            } else {
                                // Standalone direct mode
                                let any = v2ray_proto::pack_any(&mcfg);
                                if let Ok((s, m)) = TlsMirrorEngine
                                    .wrap_server(client_conn, meta, &any, &env_c, &inst_c)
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

        Ok(Box::new(internet::SimpleCancelListener {
            local_addr,
            cancel,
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
        listener.close().await.unwrap();
    }
}
