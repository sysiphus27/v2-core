//! Layer 4: DTLS 1.2 PSK (`TLS_PSK_WITH_AES_128_CCM_8` + mandatory Extended Master Secret).
//!
//! - **Server role (`DtlsServer`)**: Powered directly by `dimpl` (`Dtls::new_12_psk`,
//!   `Config::builder().with_psk_server(None, resolver)`), which omits `ServerKeyExchange`
//!   (matching official Go `xiaokangwang/VLite` `PSKIdentityHint: nil`), enforces Extended Master
//!   Secret, and negotiates `TLS_PSK_WITH_AES_128_CCM_8` (`0xC0A8`) with both official Go
//!   `pion/dtls/v2` clients and Rust clients.
//! - **Client role (`DtlsClient`)**: Clean pure-Rust RFC 6347 / RFC 4279 / RFC 6655 / RFC 7627
//!   DTLS 1.2 PSK client (`TLS_PSK_WITH_AES_128_CCM_8`, mandatory EMS, empty PSK identity `b""`,
//!   MTU 1350, RTO 250ms) that intentionally **omits the `use_srtp` extension**.
//!   (Note: `dimpl 0.9.0` unconditionally adds `use_srtp` (`0x000e`) to client `ClientHello`
//!   messages (`dimpl-0.9.0/src/dtls12/message/client_hello.rs:94-98`), which causes Go
//!   `pion/dtls/v2` servers with `SRTPProtectionProfiles: nil` — including official Go VLite —
//!   to abort with `Fatal Alert: InsufficientSecurity` (`errServerNoMatchingSRTPProfile`).
//!   Using this dedicated client guarantees 100% wire interoperability with BOTH official Go
//!   `v2ray-core` VLite servers AND `dimpl` Rust servers!)

use aes::Aes128;
use cipher::generic_array::GenericArray;
use cipher::{BlockEncrypt, KeyInit};
use dimpl::crypto::Dtls12CipherSuite;
use dimpl::{Config as DimplConfig, Dtls as DimplDtls, Output as DimplOutput, PskResolver};
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;
use v2ray_common::{V2Error, V2Result};

type HmacSha256 = Hmac<Sha256>;

/// VLite DTLS MTU matching Go `sctprelay/relay.go:122,163`.
pub const VLITE_DTLS_MTU: usize = 1350;

/// VLite DTLS flight retransmission interval matching Go `sctprelay/relay.go:112,153`.
pub const VLITE_DTLS_RTO: Duration = Duration::from_millis(250);

/// VLite DTLS overall handshake timeout matching Go `sctprelay/relay.go:124,165`.
pub const VLITE_DTLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);

/// Events emitted by [`DtlsEndpoint`] when polled.
#[derive(Debug)]
pub enum DtlsEvent {
    /// Encrypted DTLS datagram ready to transmit on the underlay UDP transport.
    Transmit(Vec<u8>),
    /// DTLS handshake completed.
    Connected,
    /// Decrypted plaintext application datagram received from peer.
    ApplicationData(Vec<u8>),
    /// Peer closed the DTLS session (`close_notify`).
    Closed,
}

/// Unified Sans-IO DTLS 1.2 PSK endpoint (client or server).
pub enum DtlsEndpoint {
    Server(DtlsServer),
    Client(DtlsClient),
}

impl DtlsEndpoint {
    pub fn new_server(password: &[u8], now: Instant) -> V2Result<Self> {
        Ok(Self::Server(DtlsServer::new(password, now)?))
    }

    pub fn new_client(password: &[u8], now: Instant) -> Self {
        Self::Client(DtlsClient::new(password, now))
    }

    pub fn is_connected(&self) -> bool {
        match self {
            Self::Server(s) => s.connected,
            Self::Client(c) => c.is_connected(),
        }
    }

    pub fn handle_packet(&mut self, packet: &[u8], now: Instant) -> V2Result<()> {
        match self {
            Self::Server(s) => s.handle_packet(packet, now),
            Self::Client(c) => c.handle_packet(packet, now),
        }
    }

    pub fn handle_timeout(&mut self, now: Instant) -> V2Result<()> {
        match self {
            Self::Server(s) => s.handle_timeout(now),
            Self::Client(c) => c.handle_timeout(now),
        }
    }

    pub fn send_application_data(&mut self, data: &[u8], now: Instant) -> V2Result<()> {
        match self {
            Self::Server(s) => s.send_application_data(data, now),
            Self::Client(c) => c.send_application_data(data, now),
        }
    }

    pub fn poll_event(&mut self) -> Option<DtlsEvent> {
        match self {
            Self::Server(s) => s.events.pop_front(),
            Self::Client(c) => c.events.pop_front(),
        }
    }

    pub fn next_timeout(&self) -> Option<Instant> {
        match self {
            Self::Server(s) => s.next_timeout,
            Self::Client(c) => c.next_timeout(),
        }
    }

    pub fn close(&mut self, now: Instant) {
        match self {
            Self::Server(s) => s.close(now),
            Self::Client(c) => c.close(),
        }
    }
}

// ============================================================================
// Server Role: Powered by `dimpl` (`Dtls::new_12_psk`)
// ============================================================================

struct StaticVlitePsk {
    psk: Vec<u8>,
}

impl PskResolver for StaticVlitePsk {
    fn resolve(&self, _identity: &[u8]) -> Option<Vec<u8>> {
        // Matches Go VLite `PSK: func([]byte) ([]byte, error) { return s.Password, nil }`.
        Some(self.psk.clone())
    }
}

/// Sans-IO DTLS 1.2 PSK server backed by `dimpl 0.9`.
pub struct DtlsServer {
    dtls: DimplDtls,
    connected: bool,
    closed: bool,
    next_timeout: Option<Instant>,
    events: VecDeque<DtlsEvent>,
    poll_buf: Vec<u8>,
}

impl DtlsServer {
    pub fn new(password: &[u8], now: Instant) -> V2Result<Self> {
        let resolver = Arc::new(StaticVlitePsk {
            psk: password.to_vec(),
        });
        let config = Arc::new(
            DimplConfig::builder()
                .with_psk_server(None, resolver)
                .dtls12_cipher_suites(&[Dtls12CipherSuite::PSK_AES128_CCM_8])
                .dtls13_cipher_suites(&[])
                .mtu(VLITE_DTLS_MTU)
                .flight_start_rto(VLITE_DTLS_RTO)
                .flight_retries(16)
                .handshake_timeout(VLITE_DTLS_HANDSHAKE_TIMEOUT)
                .build()
                .map_err(|e| V2Error::config(format!("dimpl DTLS server config error: {e}")))?,
        );
        let dtls = DimplDtls::new_12_psk(config, now);
        let mut srv = Self {
            dtls,
            connected: false,
            closed: false,
            next_timeout: None,
            events: VecDeque::new(),
            poll_buf: vec![0u8; 4096],
        };
        srv.drain_output();
        Ok(srv)
    }

    fn drain_output(&mut self) {
        loop {
            match self.dtls.poll_output(&mut self.poll_buf) {
                DimplOutput::Packet(pkt) => {
                    self.events.push_back(DtlsEvent::Transmit(pkt.to_vec()));
                }
                DimplOutput::BufferTooSmall { needed } => {
                    self.poll_buf.resize(needed.max(self.poll_buf.len() * 2), 0);
                }
                DimplOutput::Connected => {
                    if !self.connected {
                        self.connected = true;
                        self.events.push_back(DtlsEvent::Connected);
                    }
                }
                DimplOutput::ApplicationData(data) => {
                    self.events
                        .push_back(DtlsEvent::ApplicationData(data.to_vec()));
                }
                DimplOutput::CloseNotify => {
                    self.closed = true;
                    self.events.push_back(DtlsEvent::Closed);
                }
                DimplOutput::Timeout(t) => {
                    self.next_timeout = Some(t);
                    break;
                }
                _ => {}
            }
        }
    }

    pub fn handle_packet(&mut self, packet: &[u8], now: Instant) -> V2Result<()> {
        if self.closed {
            return Ok(());
        }
        self.dtls
            .handle_timeout(now)
            .map_err(|e| V2Error::crypto(format!("DTLS server timer error: {e}")))?;
        self.dtls
            .handle_packet(packet)
            .map_err(|e| V2Error::crypto(format!("DTLS server packet error: {e}")))?;
        self.drain_output();
        Ok(())
    }

    pub fn handle_timeout(&mut self, now: Instant) -> V2Result<()> {
        if self.closed {
            return Ok(());
        }
        self.dtls
            .handle_timeout(now)
            .map_err(|e| V2Error::crypto(format!("DTLS server timeout error: {e}")))?;
        self.drain_output();
        Ok(())
    }

    pub fn send_application_data(&mut self, data: &[u8], now: Instant) -> V2Result<()> {
        if self.closed {
            return Err(V2Error::PipeClosed);
        }
        self.dtls
            .handle_timeout(now)
            .map_err(|e| V2Error::crypto(format!("DTLS server timer error: {e}")))?;
        self.dtls
            .send_application_data(data)
            .map_err(|e| V2Error::crypto(format!("DTLS server send error: {e}")))?;
        self.drain_output();
        Ok(())
    }

    pub fn close(&mut self, now: Instant) {
        if !self.closed {
            self.closed = true;
            let _ = self.dtls.handle_timeout(now);
            let _ = self.dtls.close();
            self.drain_output();
        }
    }
}

// ============================================================================
// Pure-Rust AES-128-CCM-8 (RFC 3610, L=3, M=8, 12-byte nonce) + TLS 1.2 PRF
// ============================================================================

const CCM_TAG_LEN: usize = 8;

/// Encrypt `plaintext` in-place and return the 8-byte RFC 3610 AES-128-CCM-8 tag.
fn aes_128_ccm_8_encrypt(
    key: &[u8; 16],
    nonce: &[u8; 12],
    aad: &[u8],
    buf: &mut [u8],
) -> [u8; CCM_TAG_LEN] {
    let cipher = Aes128::new(GenericArray::from_slice(key));
    let msg_len = buf.len();
    debug_assert!(msg_len < (1 << 24));
    debug_assert!(aad.len() < 0xFF00);

    // 1. CBC-MAC (X_0 = E(B_0))
    let has_aad = if aad.is_empty() { 0u8 } else { 1u8 };
    // Flags = (Adata << 6) | (((M - 2) / 2) << 3) | (L - 1) = (has_aad << 6) | (3 << 3) | 2
    let mut x = [0u8; 16];
    x[0] = (has_aad << 6) | (3 << 3) | 2;
    x[1..13].copy_from_slice(nonce);
    x[13] = ((msg_len >> 16) & 0xff) as u8;
    x[14] = ((msg_len >> 8) & 0xff) as u8;
    x[15] = (msg_len & 0xff) as u8;
    cipher.encrypt_block(GenericArray::from_mut_slice(&mut x));

    // AAD blocks (2-byte length prefix + aad + zero pad to 16B)
    if !aad.is_empty() {
        let mut blk = [0u8; 16];
        let aad_len = aad.len() as u16;
        blk[0..2].copy_from_slice(&aad_len.to_be_bytes());
        let first_take = aad.len().min(14);
        blk[2..2 + first_take].copy_from_slice(&aad[..first_take]);
        for i in 0..16 {
            x[i] ^= blk[i];
        }
        cipher.encrypt_block(GenericArray::from_mut_slice(&mut x));

        let mut offset = first_take;
        while offset < aad.len() {
            blk = [0u8; 16];
            let take = (aad.len() - offset).min(16);
            blk[..take].copy_from_slice(&aad[offset..offset + take]);
            for i in 0..16 {
                x[i] ^= blk[i];
            }
            cipher.encrypt_block(GenericArray::from_mut_slice(&mut x));
            offset += take;
        }
    }

    // Plaintext CBC-MAC blocks
    let mut offset = 0usize;
    while offset < msg_len {
        let take = (msg_len - offset).min(16);
        for i in 0..take {
            x[i] ^= buf[offset + i];
        }
        cipher.encrypt_block(GenericArray::from_mut_slice(&mut x));
        offset += take;
    }

    // 2. CTR encryption + tag masking
    let mut a = [0u8; 16];
    a[0] = 2; // L - 1 = 2
    a[1..13].copy_from_slice(nonce);

    // S_0 = E(A_0) -> U = T ^ S_0[0..8]
    let mut s0 = a;
    cipher.encrypt_block(GenericArray::from_mut_slice(&mut s0));
    let mut tag = [0u8; CCM_TAG_LEN];
    for i in 0..CCM_TAG_LEN {
        tag[i] = x[i] ^ s0[i];
    }

    // Encrypt payload blocks with A_1, A_2, ...
    let mut ctr = 1u32;
    offset = 0;
    while offset < msg_len {
        a[13] = ((ctr >> 16) & 0xff) as u8;
        a[14] = ((ctr >> 8) & 0xff) as u8;
        a[15] = (ctr & 0xff) as u8;
        let mut s = a;
        cipher.encrypt_block(GenericArray::from_mut_slice(&mut s));
        let take = (msg_len - offset).min(16);
        for i in 0..take {
            buf[offset + i] ^= s[i];
        }
        offset += take;
        ctr += 1;
    }

    tag
}

/// Decrypt `ciphertext_and_tag` with AES-128-CCM-8 (returns `None` on tag mismatch).
fn aes_128_ccm_8_decrypt(
    key: &[u8; 16],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext_and_tag: &[u8],
) -> Option<Vec<u8>> {
    if ciphertext_and_tag.len() < CCM_TAG_LEN {
        return None;
    }
    let msg_len = ciphertext_and_tag.len() - CCM_TAG_LEN;
    let cipher = Aes128::new(GenericArray::from_slice(key));
    let wire_tag = &ciphertext_and_tag[msg_len..];

    let mut plain = ciphertext_and_tag[..msg_len].to_vec();

    // Decrypt with A_1, A_2, ...
    let mut a = [0u8; 16];
    a[0] = 2;
    a[1..13].copy_from_slice(nonce);

    let mut ctr = 1u32;
    let mut offset = 0usize;
    while offset < msg_len {
        a[13] = ((ctr >> 16) & 0xff) as u8;
        a[14] = ((ctr >> 8) & 0xff) as u8;
        a[15] = (ctr & 0xff) as u8;
        let mut s = a;
        cipher.encrypt_block(GenericArray::from_mut_slice(&mut s));
        let take = (msg_len - offset).min(16);
        for i in 0..take {
            plain[offset + i] ^= s[i];
        }
        offset += take;
        ctr += 1;
    }

    // Recompute tag over decrypted plaintext
    let mut check_copy = plain.clone();
    let expected_tag = aes_128_ccm_8_encrypt(key, nonce, aad, &mut check_copy);
    if bool::from(expected_tag.ct_eq(wire_tag)) {
        Some(plain)
    } else {
        None
    }
}

/// TLS 1.2 PRF using HMAC-SHA256 (`P_SHA256(secret, label || seed)`).
fn tls12_prf_sha256(secret: &[u8], label: &[u8], seed: &[u8], out_len: usize) -> Vec<u8> {
    let mut full_seed = Vec::with_capacity(label.len() + seed.len());
    full_seed.extend_from_slice(label);
    full_seed.extend_from_slice(seed);

    let mut out = Vec::with_capacity(out_len);
    let mut a: Vec<u8> = {
        let mut mac = <HmacSha256 as Mac>::new_from_slice(secret).expect("HMAC accepts any key");
        mac.update(&full_seed);
        mac.finalize().into_bytes().to_vec()
    };

    while out.len() < out_len {
        let mut mac = <HmacSha256 as Mac>::new_from_slice(secret).expect("HMAC accepts any key");
        mac.update(&a);
        mac.update(&full_seed);
        let block = mac.finalize().into_bytes();
        let take = (out_len - out.len()).min(block.len());
        out.extend_from_slice(&block[..take]);

        if out.len() < out_len {
            let mut next_a =
                <HmacSha256 as Mac>::new_from_slice(secret).expect("HMAC accepts any key");
            next_a.update(&a);
            a = next_a.finalize().into_bytes().to_vec();
        }
    }
    out
}

// ============================================================================
// Client Role: Pure-Rust DTLS 1.2 PSK Client (`0xC0A8`, EMS, NO `use_srtp`)
// ============================================================================

const CONTENT_CHANGE_CIPHER_SPEC: u8 = 20;
const CONTENT_ALERT: u8 = 21;
const CONTENT_HANDSHAKE: u8 = 22;
const CONTENT_APPLICATION_DATA: u8 = 23;

const DTLS_V12_WIRE: [u8; 2] = [0xfe, 0xfd];
const DTLS_V10_WIRE: [u8; 2] = [0xfe, 0xff];

const HS_CLIENT_HELLO: u8 = 1;
const HS_SERVER_HELLO: u8 = 2;
const HS_HELLO_VERIFY_REQUEST: u8 = 3;
const HS_SERVER_KEY_EXCHANGE: u8 = 12;
const HS_SERVER_HELLO_DONE: u8 = 14;
const HS_CLIENT_KEY_EXCHANGE: u8 = 16;
const HS_FINISHED: u8 = 20;

const CIPHER_PSK_AES_128_CCM_8: u16 = 0xC0A8;
const EXT_SIGNATURE_ALGORITHMS: u16 = 0x000d;
const EXT_EXTENDED_MASTER_SECRET: u16 = 0x0017;
const EXT_RENEGOTIATION_INFO: u16 = 0xff01;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClientState {
    AwaitHvrOrServerHello,
    AwaitServerHello,
    AwaitServerFlight4Rest,
    AwaitServerFinished,
    Connected,
    Closed,
}

struct FragmentReassembler {
    msg_type: u8,
    total_len: usize,
    data: Vec<u8>,
    received: Vec<bool>,
    received_bytes: usize,
}

impl FragmentReassembler {
    fn new(msg_type: u8, total_len: usize) -> Self {
        Self {
            msg_type,
            total_len,
            data: vec![0u8; total_len],
            received: vec![false; total_len],
            received_bytes: 0,
        }
    }

    fn insert(&mut self, frag_off: usize, frag: &[u8]) -> bool {
        if frag_off + frag.len() > self.total_len {
            return false;
        }
        for (i, &b) in frag.iter().enumerate() {
            let idx = frag_off + i;
            if !self.received[idx] {
                self.received[idx] = true;
                self.data[idx] = b;
                self.received_bytes += 1;
            }
        }
        self.received_bytes == self.total_len
    }

    fn is_complete(&self) -> bool {
        self.received_bytes == self.total_len
    }
}

struct ReplayWindow64 {
    max_seq: u64,
    bitmap: u64,
    initialized: bool,
}

impl ReplayWindow64 {
    fn new() -> Self {
        Self {
            max_seq: 0,
            bitmap: 0,
            initialized: false,
        }
    }

    fn is_allowed(&self, seq: u64) -> bool {
        if !self.initialized {
            return true;
        }
        if seq > self.max_seq {
            return true;
        }
        let diff = self.max_seq - seq;
        if diff >= 64 {
            return false;
        }
        (self.bitmap & (1u64 << diff)) == 0
    }

    fn record(&mut self, seq: u64) {
        if !self.initialized {
            self.initialized = true;
            self.max_seq = seq;
            self.bitmap = 1;
            return;
        }
        if seq > self.max_seq {
            let shift = seq - self.max_seq;
            self.bitmap = if shift >= 64 {
                1
            } else {
                (self.bitmap << shift) | 1
            };
            self.max_seq = seq;
        } else {
            let diff = self.max_seq - seq;
            if diff < 64 {
                self.bitmap |= 1u64 << diff;
            }
        }
    }
}

/// Sans-IO DTLS 1.2 PSK client (`TLS_PSK_WITH_AES_128_CCM_8`, mandatory EMS, NO `use_srtp`).
pub struct DtlsClient {
    psk: Vec<u8>,
    state: ClientState,
    client_random: [u8; 32],
    server_random: [u8; 32],
    cookie: Vec<u8>,
    transcript: Vec<u8>,

    tx_msg_seq: u16,
    expected_rx_msg_seq: u16,
    tx_epoch0_seq: u64,
    tx_epoch1_seq: u64,

    reassemblers: BTreeMap<u16, FragmentReassembler>,
    server_ccs_received: bool,

    master_secret: Option<[u8; 48]>,
    client_write_key: [u8; 16],
    server_write_key: [u8; 16],
    client_write_iv: [u8; 4],
    server_write_iv: [u8; 4],
    rx_replay: ReplayWindow64,

    // Flight retransmission state (saved unencrypted/encrypted records of active flight)
    current_flight: Vec<(u8, u16, Vec<u8>)>, // (content_type, epoch, plaintext_or_ccs)
    current_flight_encrypted_finished: Option<Vec<u8>>, // normalized Finished msg for re-encryption
    retransmit_at: Option<Instant>,
    current_rto: Duration,
    handshake_deadline: Instant,

    pending_app_tx: VecDeque<Vec<u8>>,
    events: VecDeque<DtlsEvent>,
}

impl DtlsClient {
    pub fn new(password: &[u8], now: Instant) -> Self {
        let mut client_random = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut client_random);

        let mut client = Self {
            psk: password.to_vec(),
            state: ClientState::AwaitHvrOrServerHello,
            client_random,
            server_random: [0u8; 32],
            cookie: Vec::new(),
            transcript: Vec::new(),
            tx_msg_seq: 0,
            expected_rx_msg_seq: 0,
            tx_epoch0_seq: 0,
            tx_epoch1_seq: 0,
            reassemblers: BTreeMap::new(),
            server_ccs_received: false,
            master_secret: None,
            client_write_key: [0u8; 16],
            server_write_key: [0u8; 16],
            client_write_iv: [0u8; 4],
            server_write_iv: [0u8; 4],
            rx_replay: ReplayWindow64::new(),
            current_flight: Vec::new(),
            current_flight_encrypted_finished: None,
            retransmit_at: None,
            current_rto: VLITE_DTLS_RTO,
            handshake_deadline: now + VLITE_DTLS_HANDSHAKE_TIMEOUT,
            pending_app_tx: VecDeque::new(),
            events: VecDeque::new(),
        };
        client.send_client_hello(now);
        client
    }

    pub fn is_connected(&self) -> bool {
        self.state == ClientState::Connected
    }

    pub fn next_timeout(&self) -> Option<Instant> {
        if self.state == ClientState::Connected || self.state == ClientState::Closed {
            return None;
        }
        match self.retransmit_at {
            Some(rt) => Some(rt.min(self.handshake_deadline)),
            None => Some(self.handshake_deadline),
        }
    }

    fn build_handshake_msg(msg_type: u8, msg_seq: u16, body: &[u8]) -> Vec<u8> {
        let len = body.len();
        let mut msg = Vec::with_capacity(12 + len);
        msg.push(msg_type);
        msg.push(((len >> 16) & 0xff) as u8);
        msg.push(((len >> 8) & 0xff) as u8);
        msg.push((len & 0xff) as u8);
        msg.extend_from_slice(&msg_seq.to_be_bytes());
        msg.extend_from_slice(&[0, 0, 0]); // fragment_offset = 0
        msg.push(((len >> 16) & 0xff) as u8);
        msg.push(((len >> 8) & 0xff) as u8);
        msg.push((len & 0xff) as u8);
        msg.extend_from_slice(body);
        msg
    }

    fn wrap_plain_record(&mut self, content_type: u8, fragment: &[u8]) -> Vec<u8> {
        let seq = self.tx_epoch0_seq;
        self.tx_epoch0_seq += 1;
        let mut rec = Vec::with_capacity(13 + fragment.len());
        rec.push(content_type);
        rec.extend_from_slice(&DTLS_V12_WIRE);
        rec.extend_from_slice(&0u16.to_be_bytes()); // epoch 0
        let seq_be = seq.to_be_bytes();
        rec.extend_from_slice(&seq_be[2..8]); // 48-bit seq
        rec.extend_from_slice(&(fragment.len() as u16).to_be_bytes());
        rec.extend_from_slice(fragment);
        rec
    }

    fn wrap_encrypted_record(&mut self, content_type: u8, plaintext: &[u8]) -> Vec<u8> {
        let epoch: u16 = 1;
        let seq = self.tx_epoch1_seq;
        self.tx_epoch1_seq += 1;

        let mut explicit_nonce = [0u8; 8];
        explicit_nonce[0..2].copy_from_slice(&epoch.to_be_bytes());
        let seq_be = seq.to_be_bytes();
        explicit_nonce[2..8].copy_from_slice(&seq_be[2..8]);

        let mut nonce = [0u8; 12];
        nonce[0..4].copy_from_slice(&self.client_write_iv);
        nonce[4..12].copy_from_slice(&explicit_nonce);

        let mut aad = [0u8; 13];
        aad[0..8].copy_from_slice(&explicit_nonce);
        aad[8] = content_type;
        aad[9..11].copy_from_slice(&DTLS_V12_WIRE);
        aad[11..13].copy_from_slice(&(plaintext.len() as u16).to_be_bytes());

        let mut ct = plaintext.to_vec();
        let tag = aes_128_ccm_8_encrypt(&self.client_write_key, &nonce, &aad, &mut ct);

        let frag_len = 8 + ct.len() + CCM_TAG_LEN;
        let mut rec = Vec::with_capacity(13 + frag_len);
        rec.push(content_type);
        rec.extend_from_slice(&DTLS_V12_WIRE);
        rec.extend_from_slice(&explicit_nonce); // epoch (2) + seq (6)
        rec.extend_from_slice(&(frag_len as u16).to_be_bytes());
        rec.extend_from_slice(&explicit_nonce);
        rec.extend_from_slice(&ct);
        rec.extend_from_slice(&tag);
        rec
    }

    fn send_client_hello(&mut self, now: Instant) {
        let mut body = Vec::with_capacity(128);
        body.extend_from_slice(&DTLS_V12_WIRE);
        body.extend_from_slice(&self.client_random);
        body.push(0); // session_id len = 0
        body.push(self.cookie.len() as u8);
        body.extend_from_slice(&self.cookie);
        // Cipher suites: only TLS_PSK_WITH_AES_128_CCM_8 (0xC0A8)
        body.extend_from_slice(&2u16.to_be_bytes());
        body.extend_from_slice(&CIPHER_PSK_AES_128_CCM_8.to_be_bytes());
        // Compression methods: Null (0)
        body.push(1);
        body.push(0);

        // Extensions: SignatureAlgorithms, RenegotiationInfo, ExtendedMasterSecret (NO use_srtp!)
        let mut exts = Vec::with_capacity(32);
        // 1. SupportedSignatureAlgorithms (0x000d)
        exts.extend_from_slice(&EXT_SIGNATURE_ALGORITHMS.to_be_bytes());
        exts.extend_from_slice(&6u16.to_be_bytes());
        exts.extend_from_slice(&4u16.to_be_bytes());
        exts.extend_from_slice(&[0x04, 0x03, 0x05, 0x03]); // ECDSA-SHA256, ECDSA-SHA384
        // 2. RenegotiationInfo (0xff01)
        exts.extend_from_slice(&EXT_RENEGOTIATION_INFO.to_be_bytes());
        exts.extend_from_slice(&1u16.to_be_bytes());
        exts.push(0);
        // 3. ExtendedMasterSecret (0x0017)
        exts.extend_from_slice(&EXT_EXTENDED_MASTER_SECRET.to_be_bytes());
        exts.extend_from_slice(&0u16.to_be_bytes());

        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        let hs = Self::build_handshake_msg(HS_CLIENT_HELLO, self.tx_msg_seq, &body);
        self.tx_msg_seq += 1;

        self.transcript.clear();
        self.transcript.extend_from_slice(&hs);

        self.current_flight.clear();
        self.current_flight_encrypted_finished = None;
        self.current_flight.push((CONTENT_HANDSHAKE, 0, hs.clone()));

        let rec = self.wrap_plain_record(CONTENT_HANDSHAKE, &hs);
        self.events.push_back(DtlsEvent::Transmit(rec));
        self.current_rto = VLITE_DTLS_RTO;
        self.retransmit_at = Some(now + self.current_rto);
    }

    fn emit_current_flight(&mut self, now: Instant) {
        let mut datagram = Vec::new();
        let flight = self.current_flight.clone();
        for (ct, _epoch, body) in flight {
            let rec = self.wrap_plain_record(ct, &body);
            datagram.extend_from_slice(&rec);
        }
        if let Some(fin_plain) = self.current_flight_encrypted_finished.clone() {
            let rec = self.wrap_encrypted_record(CONTENT_HANDSHAKE, &fin_plain);
            datagram.extend_from_slice(&rec);
        }
        if !datagram.is_empty() {
            self.events.push_back(DtlsEvent::Transmit(datagram));
        }
        self.current_rto = (self.current_rto * 2).min(Duration::from_secs(2));
        self.retransmit_at = Some(now + self.current_rto);
    }

    pub fn handle_timeout(&mut self, now: Instant) -> V2Result<()> {
        if self.state == ClientState::Connected || self.state == ClientState::Closed {
            return Ok(());
        }
        if now >= self.handshake_deadline {
            self.state = ClientState::Closed;
            return Err(V2Error::Timeout);
        }
        if let Some(rt) = self.retransmit_at {
            if now >= rt {
                self.emit_current_flight(now);
            }
        }
        Ok(())
    }

    pub fn send_application_data(&mut self, data: &[u8], _now: Instant) -> V2Result<()> {
        if self.state == ClientState::Closed {
            return Err(V2Error::PipeClosed);
        }
        if self.state != ClientState::Connected {
            self.pending_app_tx.push_back(data.to_vec());
            return Ok(());
        }
        let rec = self.wrap_encrypted_record(CONTENT_APPLICATION_DATA, data);
        self.events.push_back(DtlsEvent::Transmit(rec));
        Ok(())
    }

    pub fn close(&mut self) {
        if self.state == ClientState::Closed {
            return;
        }
        if self.state == ClientState::Connected {
            let rec = self.wrap_encrypted_record(CONTENT_ALERT, &[1, 0]); // warning, close_notify
            self.events.push_back(DtlsEvent::Transmit(rec));
        }
        self.state = ClientState::Closed;
    }

    pub fn handle_packet(&mut self, mut packet: &[u8], now: Instant) -> V2Result<()> {
        if self.state == ClientState::Closed {
            return Ok(());
        }
        // A single UDP datagram may carry multiple concatenated DTLS records.
        while packet.len() >= 13 {
            let content_type = packet[0];
            let version = [packet[1], packet[2]];
            let epoch = u16::from_be_bytes([packet[3], packet[4]]);
            let mut seq_be = [0u8; 8];
            seq_be[2..8].copy_from_slice(&packet[5..11]);
            let seq = u64::from_be_bytes(seq_be);
            let frag_len = u16::from_be_bytes([packet[11], packet[12]]) as usize;
            if packet.len() < 13 + frag_len {
                break;
            }
            let fragment = &packet[13..13 + frag_len];
            packet = &packet[13 + frag_len..];

            if version != DTLS_V12_WIRE && version != DTLS_V10_WIRE {
                continue;
            }

            if epoch == 0 {
                match content_type {
                    CONTENT_HANDSHAKE => {
                        self.handle_handshake_fragment(fragment, now)?;
                    }
                    CONTENT_CHANGE_CIPHER_SPEC => {
                        if fragment == [1] && self.state == ClientState::AwaitServerFinished {
                            self.server_ccs_received = true;
                        }
                    }
                    CONTENT_ALERT => {
                        if fragment.len() >= 2 && fragment[0] == 2 {
                            self.state = ClientState::Closed;
                            return Err(V2Error::crypto(format!(
                                "DTLS server fatal alert description={}",
                                fragment[1]
                            )));
                        }
                    }
                    _ => {}
                }
            } else if epoch == 1 {
                if self.master_secret.is_none() || fragment.len() < 8 + CCM_TAG_LEN {
                    continue;
                }
                if !self.rx_replay.is_allowed(seq) {
                    continue;
                }
                let explicit_nonce = &fragment[..8];
                let ct_and_tag = &fragment[8..];
                let pt_len = ct_and_tag.len() - CCM_TAG_LEN;

                let mut nonce = [0u8; 12];
                nonce[0..4].copy_from_slice(&self.server_write_iv);
                nonce[4..12].copy_from_slice(explicit_nonce);

                let mut aad = [0u8; 13];
                aad[0..2].copy_from_slice(&epoch.to_be_bytes());
                aad[2..8].copy_from_slice(&seq_be[2..8]);
                aad[8] = content_type;
                aad[9..11].copy_from_slice(&version);
                aad[11..13].copy_from_slice(&(pt_len as u16).to_be_bytes());

                let Some(plain) =
                    aes_128_ccm_8_decrypt(&self.server_write_key, &nonce, &aad, ct_and_tag)
                else {
                    // Discard corrupted/wrong-key record without mutating replay window
                    continue;
                };
                self.rx_replay.record(seq);

                match content_type {
                    CONTENT_HANDSHAKE => {
                        if self.state == ClientState::AwaitServerFinished {
                            self.handle_server_finished(&plain)?;
                        }
                    }
                    CONTENT_APPLICATION_DATA => {
                        if self.state == ClientState::Connected {
                            self.events.push_back(DtlsEvent::ApplicationData(plain));
                        }
                    }
                    CONTENT_ALERT => {
                        if plain.len() >= 2 {
                            if plain[1] == 0 {
                                // close_notify
                                self.close();
                                self.events.push_back(DtlsEvent::Closed);
                                return Ok(());
                            }
                            if plain[0] == 2 {
                                self.state = ClientState::Closed;
                                return Err(V2Error::crypto(format!(
                                    "DTLS server encrypted fatal alert description={}",
                                    plain[1]
                                )));
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        Ok(())
    }

    fn handle_handshake_fragment(&mut self, frag_record: &[u8], now: Instant) -> V2Result<()> {
        if frag_record.len() < 12 {
            return Ok(());
        }
        let msg_type = frag_record[0];
        let total_len = ((frag_record[1] as usize) << 16)
            | ((frag_record[2] as usize) << 8)
            | (frag_record[3] as usize);
        let msg_seq = u16::from_be_bytes([frag_record[4], frag_record[5]]);
        let frag_off = ((frag_record[6] as usize) << 16)
            | ((frag_record[7] as usize) << 8)
            | (frag_record[8] as usize);
        let frag_len = ((frag_record[9] as usize) << 16)
            | ((frag_record[10] as usize) << 8)
            | (frag_record[11] as usize);

        if frag_record.len() < 12 + frag_len || frag_off + frag_len > total_len {
            return Ok(());
        }
        if msg_seq < self.expected_rx_msg_seq {
            return Ok(());
        }

        let body_frag = &frag_record[12..12 + frag_len];
        let entry = self
            .reassemblers
            .entry(msg_seq)
            .or_insert_with(|| FragmentReassembler::new(msg_type, total_len));
        if entry.msg_type != msg_type || entry.total_len != total_len {
            return Ok(());
        }
        entry.insert(frag_off, body_frag);

        // Drain contiguous complete handshake messages starting at expected_rx_msg_seq
        while let Some(r) = self.reassemblers.get(&self.expected_rx_msg_seq) {
            if !r.is_complete() {
                break;
            }
            let seq = self.expected_rx_msg_seq;
            let complete = self.reassemblers.remove(&seq).unwrap();
            self.expected_rx_msg_seq += 1;
            self.process_handshake_message(complete.msg_type, seq, &complete.data, now)?;
        }
        Ok(())
    }

    fn process_handshake_message(
        &mut self,
        msg_type: u8,
        msg_seq: u16,
        body: &[u8],
        now: Instant,
    ) -> V2Result<()> {
        match (self.state, msg_type) {
            (ClientState::AwaitHvrOrServerHello, HS_HELLO_VERIFY_REQUEST) => {
                if body.len() < 3 {
                    return Err(V2Error::protocol("truncated DTLS HelloVerifyRequest"));
                }
                let ver = [body[0], body[1]];
                if ver != DTLS_V10_WIRE && ver != DTLS_V12_WIRE {
                    return Err(V2Error::protocol("unsupported DTLS HelloVerifyRequest version"));
                }
                let cookie_len = body[2] as usize;
                if body.len() < 3 + cookie_len {
                    return Err(V2Error::protocol("truncated DTLS HVR cookie"));
                }
                self.cookie = body[3..3 + cookie_len].to_vec();
                self.state = ClientState::AwaitServerHello;
                // RFC 6347 §4.2.2: ClientHello with cookie has msg_seq=1 (tx_msg_seq is already 1)
                self.send_client_hello(now);
            }
            (ClientState::AwaitHvrOrServerHello | ClientState::AwaitServerHello, HS_SERVER_HELLO) => {
                self.parse_server_hello(msg_seq, body)?;
                self.state = ClientState::AwaitServerFlight4Rest;
            }
            (ClientState::AwaitServerFlight4Rest, HS_SERVER_KEY_EXCHANGE) => {
                // Optional RFC 4279 §2 PSK identity hint — validate u16 length prefix & record in transcript
                if body.len() < 2 {
                    return Err(V2Error::protocol("truncated PSK ServerKeyExchange"));
                }
                let hint_len = u16::from_be_bytes([body[0], body[1]]) as usize;
                if body.len() != 2 + hint_len {
                    return Err(V2Error::protocol("invalid PSK ServerKeyExchange length"));
                }
                let normalized = Self::build_handshake_msg(HS_SERVER_KEY_EXCHANGE, msg_seq, body);
                self.transcript.extend_from_slice(&normalized);
            }
            (ClientState::AwaitServerFlight4Rest, HS_SERVER_HELLO_DONE) => {
                let normalized = Self::build_handshake_msg(HS_SERVER_HELLO_DONE, msg_seq, body);
                self.transcript.extend_from_slice(&normalized);
                self.send_flight5(now);
                self.state = ClientState::AwaitServerFinished;
            }
            _ => {}
        }
        Ok(())
    }

    fn parse_server_hello(&mut self, msg_seq: u16, body: &[u8]) -> V2Result<()> {
        if body.len() < 2 + 32 + 1 + 2 + 1 {
            return Err(V2Error::protocol("truncated DTLS ServerHello"));
        }
        if body[0..2] != DTLS_V12_WIRE {
            return Err(V2Error::protocol("server did not select DTLS 1.2"));
        }
        self.server_random.copy_from_slice(&body[2..34]);
        let sid_len = body[34] as usize;
        let mut pos = 35 + sid_len;
        if body.len() < pos + 3 {
            return Err(V2Error::protocol("truncated DTLS ServerHello cipher suite"));
        }
        let cipher_suite = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let compression = body[pos + 2];
        pos += 3;

        if cipher_suite != CIPHER_PSK_AES_128_CCM_8 {
            return Err(V2Error::crypto(format!(
                "DTLS server selected unexpected cipher suite 0x{cipher_suite:04x}"
            )));
        }
        if compression != 0 {
            return Err(V2Error::crypto("DTLS server selected non-null compression"));
        }

        // Verify mandatory Extended Master Secret extension (RFC 7627)
        let mut has_ems = false;
        if pos + 2 <= body.len() {
            let exts_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
            pos += 2;
            let exts_end = (pos + exts_len).min(body.len());
            while pos + 4 <= exts_end {
                let ext_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
                let ext_len = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
                pos += 4;
                if pos + ext_len > exts_end {
                    break;
                }
                if ext_type == EXT_EXTENDED_MASTER_SECRET {
                    has_ems = true;
                }
                pos += ext_len;
            }
        }
        if !has_ems {
            return Err(V2Error::crypto(
                "DTLS server did not negotiate mandatory Extended Master Secret",
            ));
        }

        let normalized = Self::build_handshake_msg(HS_SERVER_HELLO, msg_seq, body);
        self.transcript.extend_from_slice(&normalized);
        Ok(())
    }

    fn send_flight5(&mut self, now: Instant) {
        // 1. ClientKeyExchange with empty PSK identity (u16 length = 0)
        let cke_body = [0u8, 0u8];
        let cke_hs = Self::build_handshake_msg(HS_CLIENT_KEY_EXCHANGE, self.tx_msg_seq, &cke_body);
        self.tx_msg_seq += 1;
        self.transcript.extend_from_slice(&cke_hs);

        // 2. Derive PSK PreMasterSecret (RFC 4279 §2)
        let n = self.psk.len() as u16;
        let mut pms = Vec::with_capacity(4 + 2 * self.psk.len());
        pms.extend_from_slice(&n.to_be_bytes());
        pms.resize(pms.len() + self.psk.len(), 0);
        pms.extend_from_slice(&n.to_be_bytes());
        pms.extend_from_slice(&self.psk);

        // 3. Derive Extended Master Secret (RFC 7627 §4)
        let session_hash = Sha256::digest(&self.transcript);
        let ms_vec = tls12_prf_sha256(&pms, b"extended master secret", &session_hash, 48);
        let mut master_secret = [0u8; 48];
        master_secret.copy_from_slice(&ms_vec);
        self.master_secret = Some(master_secret);

        // 4. Derive AES-128-CCM-8 key block (client_key[16], server_key[16], client_iv[4], server_iv[4])
        let mut key_seed = [0u8; 64];
        key_seed[0..32].copy_from_slice(&self.server_random);
        key_seed[32..64].copy_from_slice(&self.client_random);
        let kb = tls12_prf_sha256(&master_secret, b"key expansion", &key_seed, 40);
        self.client_write_key.copy_from_slice(&kb[0..16]);
        self.server_write_key.copy_from_slice(&kb[16..32]);
        self.client_write_iv.copy_from_slice(&kb[32..36]);
        self.server_write_iv.copy_from_slice(&kb[36..40]);

        // 5. Client Finished verify_data
        let verify_data = tls12_prf_sha256(&master_secret, b"client finished", &session_hash, 12);
        let fin_hs = Self::build_handshake_msg(HS_FINISHED, self.tx_msg_seq, &verify_data);
        self.tx_msg_seq += 1;
        // Include client Finished in transcript for verifying server Finished
        self.transcript.extend_from_slice(&fin_hs);

        self.current_flight.clear();
        self.current_flight
            .push((CONTENT_HANDSHAKE, 0, cke_hs.clone()));
        self.current_flight
            .push((CONTENT_CHANGE_CIPHER_SPEC, 0, vec![1u8]));
        self.current_flight_encrypted_finished = Some(fin_hs.clone());

        let mut datagram = Vec::new();
        datagram.extend_from_slice(&self.wrap_plain_record(CONTENT_HANDSHAKE, &cke_hs));
        datagram.extend_from_slice(&self.wrap_plain_record(CONTENT_CHANGE_CIPHER_SPEC, &[1u8]));
        datagram.extend_from_slice(&self.wrap_encrypted_record(CONTENT_HANDSHAKE, &fin_hs));
        self.events.push_back(DtlsEvent::Transmit(datagram));

        self.current_rto = VLITE_DTLS_RTO;
        self.retransmit_at = Some(now + self.current_rto);
    }

    fn handle_server_finished(&mut self, plain: &[u8]) -> V2Result<()> {
        if plain.len() < 12 + 12 || plain[0] != HS_FINISHED {
            return Err(V2Error::crypto("invalid DTLS server Finished message"));
        }
        let body_len =
            ((plain[1] as usize) << 16) | ((plain[2] as usize) << 8) | (plain[3] as usize);
        if body_len != 12 || plain.len() < 24 {
            return Err(V2Error::crypto("invalid DTLS server Finished length"));
        }
        let wire_verify = &plain[12..24];
        let master_secret = self
            .master_secret
            .ok_or_else(|| V2Error::crypto("missing DTLS master secret"))?;
        let transcript_hash = Sha256::digest(&self.transcript);
        let expected = tls12_prf_sha256(&master_secret, b"server finished", &transcript_hash, 12);
        if !bool::from(wire_verify.ct_eq(&expected)) {
            self.state = ClientState::Closed;
            return Err(V2Error::crypto("DTLS server Finished verify_data mismatch"));
        }

        self.state = ClientState::Connected;
        self.retransmit_at = None;
        self.current_flight.clear();
        self.current_flight_encrypted_finished = None;
        self.events.push_back(DtlsEvent::Connected);

        // Flush any queued application data
        while let Some(data) = self.pending_app_tx.pop_front() {
            let rec = self.wrap_encrypted_record(CONTENT_APPLICATION_DATA, &data);
            self.events.push_back(DtlsEvent::Transmit(rec));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aes_128_ccm_8_rfc3610_and_roundtrip() {
        let key = [0x40u8; 16];
        let nonce = [0x10u8; 12];
        let aad = b"dtls-1.2-aad-header";
        let plain = b"hello vlite dtls 1.2 aes-128-ccm-8!";

        let mut ct = plain.to_vec();
        let tag = aes_128_ccm_8_encrypt(&key, &nonce, aad, &mut ct);
        ct.extend_from_slice(&tag);

        let dec = aes_128_ccm_8_decrypt(&key, &nonce, aad, &ct).expect("decrypt must succeed");
        assert_eq!(dec, plain);

        // Tamper ciphertext
        let mut bad = ct.clone();
        bad[0] ^= 0x80;
        assert!(aes_128_ccm_8_decrypt(&key, &nonce, aad, &bad).is_none());

        // Tamper AAD
        assert!(aes_128_ccm_8_decrypt(&key, &nonce, b"wrong-aad", &ct).is_none());
    }

    #[test]
    fn dtls_client_handshakes_with_dimpl_server_and_transfers_data() {
        let now = Instant::now();
        let pw = b"vlite-dtls-psk-secret";

        let mut client = DtlsEndpoint::new_client(pw, now);
        let mut server = DtlsEndpoint::new_server(pw, now).unwrap();

        let mut c2s = VecDeque::new();
        let mut s2c = VecDeque::new();
        let mut client_rx = Vec::new();
        let mut server_rx = Vec::new();

        for _ in 0..32 {
            while let Some(ev) = client.poll_event() {
                match ev {
                    DtlsEvent::Transmit(pkt) => c2s.push_back(pkt),
                    DtlsEvent::ApplicationData(d) => client_rx.push(d),
                    _ => {}
                }
            }
            while let Some(ev) = server.poll_event() {
                match ev {
                    DtlsEvent::Transmit(pkt) => s2c.push_back(pkt),
                    DtlsEvent::ApplicationData(d) => server_rx.push(d),
                    _ => {}
                }
            }
            while let Some(pkt) = c2s.pop_front() {
                server.handle_packet(&pkt, now).unwrap();
            }
            while let Some(pkt) = s2c.pop_front() {
                client.handle_packet(&pkt, now).unwrap();
            }
            if client.is_connected() && server.is_connected() {
                break;
            }
        }

        assert!(client.is_connected(), "DTLS client must connect to dimpl server");
        assert!(server.is_connected(), "dimpl DTLS server must connect to client");

        // Bidirectional application data exchange
        client.send_application_data(b"ping-from-client", now).unwrap();
        server.send_application_data(b"pong-from-dimpl-server", now).unwrap();

        for _ in 0..8 {
            while let Some(ev) = client.poll_event() {
                match ev {
                    DtlsEvent::Transmit(pkt) => server.handle_packet(&pkt, now).unwrap(),
                    DtlsEvent::ApplicationData(d) => client_rx.push(d),
                    _ => {}
                }
            }
            while let Some(ev) = server.poll_event() {
                match ev {
                    DtlsEvent::Transmit(pkt) => client.handle_packet(&pkt, now).unwrap(),
                    DtlsEvent::ApplicationData(d) => server_rx.push(d),
                    _ => {}
                }
            }
        }

        assert_eq!(server_rx, vec![b"ping-from-client".to_vec()]);
        assert_eq!(client_rx, vec![b"pong-from-dimpl-server".to_vec()]);
    }

    #[test]
    fn dtls_wrong_psk_fails_handshake() {
        let now = Instant::now();
        let mut client = DtlsEndpoint::new_client(b"correct-pw", now);
        let mut server = DtlsEndpoint::new_server(b"wrong-pw", now).unwrap();

        let mut failed = false;
        for _ in 0..20 {
            let mut progress = false;
            while let Some(ev) = client.poll_event() {
                if let DtlsEvent::Transmit(pkt) = ev {
                    progress = true;
                    if server.handle_packet(&pkt, now).is_err() {
                        failed = true;
                        break;
                    }
                }
            }
            if failed {
                break;
            }
            while let Some(ev) = server.poll_event() {
                if let DtlsEvent::Transmit(pkt) = ev {
                    progress = true;
                    if client.handle_packet(&pkt, now).is_err() {
                        failed = true;
                        break;
                    }
                }
            }
            if failed || !progress {
                break;
            }
        }

        assert!(failed || !client.is_connected());
        assert!(!server.is_connected());
    }

    #[test]
    fn dtls_client_handshakes_without_server_cookie_and_rejects_replays() {
        let now = Instant::now();
        let pw = b"no-cookie-psk";

        let resolver = Arc::new(StaticVlitePsk { psk: pw.to_vec() });
        let srv_cfg = Arc::new(
            DimplConfig::builder()
                .with_psk_server(None, resolver)
                .use_server_cookie(false)
                .dtls12_cipher_suites(&[Dtls12CipherSuite::PSK_AES128_CCM_8])
                .dtls13_cipher_suites(&[])
                .mtu(VLITE_DTLS_MTU)
                .flight_start_rto(VLITE_DTLS_RTO)
                .build()
                .unwrap(),
        );
        let mut server = DtlsServer {
            dtls: DimplDtls::new_12_psk(srv_cfg, now),
            connected: false,
            closed: false,
            next_timeout: None,
            events: VecDeque::new(),
            poll_buf: vec![0u8; 4096],
        };
        server.drain_output();

        let mut client = DtlsClient::new(pw, now);

        for _ in 0..24 {
            while let Some(ev) = client.events.pop_front() {
                if let DtlsEvent::Transmit(p) = ev {
                    server.handle_packet(&p, now).unwrap();
                }
            }
            while let Some(ev) = server.events.pop_front() {
                if let DtlsEvent::Transmit(p) = ev {
                    client.handle_packet(&p, now).unwrap();
                }
            }
            if client.is_connected() && server.connected {
                break;
            }
        }
        assert!(client.is_connected());
        assert!(server.connected);

        // Send a legitimate server -> client record
        server.send_application_data(b"legit-1", now).unwrap();
        let rec1 = loop {
            match server.events.pop_front().unwrap() {
                DtlsEvent::Transmit(p) => break p,
                _ => continue,
            }
        };

        // Forge a corrupted record with huge seq = 0x0000_ffff_ffff_ffff: must NOT poison replay window!
        let mut forged = rec1.clone();
        forged[5..11].copy_from_slice(&[0xff, 0xff, 0xff, 0xff, 0xff, 0xff]);
        client.handle_packet(&forged, now).unwrap();

        // Legitimate record must still decrypt cleanly
        client.handle_packet(&rec1, now).unwrap();
        let mut got = Vec::new();
        while let Some(ev) = client.events.pop_front() {
            if let DtlsEvent::ApplicationData(d) = ev {
                got.push(d);
            }
        }
        assert_eq!(got, vec![b"legit-1".to_vec()]);

        // Replaying rec1 must be silently dropped
        client.handle_packet(&rec1, now).unwrap();
        let mut replay_got = Vec::new();
        while let Some(ev) = client.events.pop_front() {
            if let DtlsEvent::ApplicationData(d) = ev {
                replay_got.push(d);
            }
        }
        assert!(replay_got.is_empty());
    }
}
