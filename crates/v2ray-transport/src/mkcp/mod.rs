use crate::{headers, internet, sockopt, tcp};
use aes_gcm::{
    aead::{AeadInPlace, KeyInit},
    Aes128Gcm, Nonce,
};
use async_trait::async_trait;
use bytes::BytesMut;
use dashmap::DashMap;
use parking_lot::Mutex;
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use v2ray_common::{ConnectionMeta, Destination, Network, SessionContext, V2Error, V2Result};
use v2ray_core::{
    BoxedTransportListener, BoxedTransportStream, InstanceHandle, OnInboundConnection,
    TransportEnv, TransportPlugin,
};
use v2ray_proto::v2ray::core::transport::internet::{kcp::Config as MkcpConfig, StreamConfig};

pub struct MkcpTransport;

static GLOBAL_CONV: AtomicU32 = AtomicU32::new(1);

// ============================================================================
// 1. V2Ray Custom Big-Endian mKCP Segment Codec (`transport/internet/kcp/segment.go`)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum MkcpCommand {
    Ack = 0,
    Data = 1,
    Terminate = 2,
    Ping = 3,
}

impl MkcpCommand {
    #[inline]
    pub fn from_byte(b: u8) -> Self {
        match b {
            0 => Self::Ack,
            1 => Self::Data,
            2 => Self::Terminate,
            _ => Self::Ping,
        }
    }
}

pub const SEGMENT_OPTION_CLOSE: u8 = 1;
pub const DATA_SEGMENT_OVERHEAD: usize = 18;
pub const CMD_ONLY_SEGMENT_SIZE: usize = 16;
pub const ACK_NUMBER_LIMIT: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataSegment {
    pub conv: u16,
    pub option: u8,
    pub timestamp: u32,
    pub number: u32,
    pub sending_next: u32,
    pub payload: Vec<u8>,
}

impl DataSegment {
    #[inline]
    pub fn byte_size(&self) -> usize {
        DATA_SEGMENT_OVERHEAD + self.payload.len()
    }

    pub fn serialize(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.conv.to_be_bytes());
        out.push(MkcpCommand::Data as u8);
        out.push(self.option);
        out.extend_from_slice(&self.timestamp.to_be_bytes());
        out.extend_from_slice(&self.number.to_be_bytes());
        out.extend_from_slice(&self.sending_next.to_be_bytes());
        out.extend_from_slice(&(self.payload.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.payload);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AckSegment {
    pub conv: u16,
    pub option: u8,
    pub receiving_window: u32,
    pub receiving_next: u32,
    pub timestamp: u32,
    pub number_list: Vec<u32>,
}

impl AckSegment {
    #[inline]
    pub fn byte_size(&self) -> usize {
        17 + self.number_list.len() * 4
    }

    pub fn put_timestamp(&mut self, ts: u32) {
        if ts.wrapping_sub(self.timestamp) < 0x7FFF_FFFF {
            self.timestamp = ts;
        }
    }

    pub fn serialize(&self, out: &mut Vec<u8>) {
        let count = self.number_list.len().min(ACK_NUMBER_LIMIT);
        out.extend_from_slice(&self.conv.to_be_bytes());
        out.push(MkcpCommand::Ack as u8);
        out.push(self.option);
        out.extend_from_slice(&self.receiving_window.to_be_bytes());
        out.extend_from_slice(&self.receiving_next.to_be_bytes());
        out.extend_from_slice(&self.timestamp.to_be_bytes());
        out.push(count as u8);
        for &num in &self.number_list[..count] {
            out.extend_from_slice(&num.to_be_bytes());
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CmdOnlySegment {
    pub conv: u16,
    pub cmd: MkcpCommand,
    pub option: u8,
    pub sending_next: u32,
    pub receiving_next: u32,
    pub peer_rto: u32,
}

impl CmdOnlySegment {
    #[inline]
    pub const fn byte_size(&self) -> usize {
        CMD_ONLY_SEGMENT_SIZE
    }

    pub fn serialize(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.conv.to_be_bytes());
        out.push(self.cmd as u8);
        out.push(self.option);
        out.extend_from_slice(&self.sending_next.to_be_bytes());
        out.extend_from_slice(&self.receiving_next.to_be_bytes());
        out.extend_from_slice(&self.peer_rto.to_be_bytes());
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MkcpSegment {
    Data(DataSegment),
    Ack(AckSegment),
    Cmd(CmdOnlySegment),
}

impl MkcpSegment {
    pub fn conversation(&self) -> u16 {
        match self {
            Self::Data(s) => s.conv,
            Self::Ack(s) => s.conv,
            Self::Cmd(s) => s.conv,
        }
    }

    pub fn byte_size(&self) -> usize {
        match self {
            Self::Data(s) => s.byte_size(),
            Self::Ack(s) => s.byte_size(),
            Self::Cmd(s) => s.byte_size(),
        }
    }

    pub fn serialize(&self, out: &mut Vec<u8>) {
        match self {
            Self::Data(s) => s.serialize(out),
            Self::Ack(s) => s.serialize(out),
            Self::Cmd(s) => s.serialize(out),
        }
    }

    /// Parse a single V2Ray big-endian mKCP segment from `buf`, returning `(segment, remaining_slice)`.
    pub fn parse(buf: &[u8]) -> Option<(Self, &[u8])> {
        if buf.len() < 4 {
            return None;
        }
        let conv = u16::from_be_bytes([buf[0], buf[1]]);
        let cmd = MkcpCommand::from_byte(buf[2]);
        let option = buf[3];
        let rest = &buf[4..];

        match cmd {
            MkcpCommand::Data => {
                if rest.len() < 14 {
                    return None;
                }
                let timestamp = u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]);
                let number = u32::from_be_bytes([rest[4], rest[5], rest[6], rest[7]]);
                let sending_next = u32::from_be_bytes([rest[8], rest[9], rest[10], rest[11]]);
                let data_len = u16::from_be_bytes([rest[12], rest[13]]) as usize;
                let after_hdr = &rest[14..];
                if after_hdr.len() < data_len {
                    return None;
                }
                let payload = after_hdr[..data_len].to_vec();
                Some((
                    Self::Data(DataSegment {
                        conv,
                        option,
                        timestamp,
                        number,
                        sending_next,
                        payload,
                    }),
                    &after_hdr[data_len..],
                ))
            }
            MkcpCommand::Ack => {
                if rest.len() < 13 {
                    return None;
                }
                let receiving_window = u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]);
                let receiving_next = u32::from_be_bytes([rest[4], rest[5], rest[6], rest[7]]);
                let timestamp = u32::from_be_bytes([rest[8], rest[9], rest[10], rest[11]]);
                let count = rest[12] as usize;
                let after_hdr = &rest[13..];
                if count > ACK_NUMBER_LIMIT || after_hdr.len() < count * 4 {
                    return None;
                }
                let mut number_list = Vec::with_capacity(count);
                for i in 0..count {
                    let off = i * 4;
                    number_list.push(u32::from_be_bytes([
                        after_hdr[off],
                        after_hdr[off + 1],
                        after_hdr[off + 2],
                        after_hdr[off + 3],
                    ]));
                }
                Some((
                    Self::Ack(AckSegment {
                        conv,
                        option,
                        receiving_window,
                        receiving_next,
                        timestamp,
                        number_list,
                    }),
                    &after_hdr[count * 4..],
                ))
            }
            MkcpCommand::Terminate | MkcpCommand::Ping => {
                if rest.len() < 12 {
                    return None;
                }
                let sending_next = u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]);
                let receiving_next = u32::from_be_bytes([rest[4], rest[5], rest[6], rest[7]]);
                let peer_rto = u32::from_be_bytes([rest[8], rest[9], rest[10], rest[11]]);
                Some((
                    Self::Cmd(CmdOnlySegment {
                        conv,
                        cmd,
                        option,
                        sending_next,
                        receiving_next,
                        peer_rto,
                    }),
                    &rest[12..],
                ))
            }
        }
    }
}

// ============================================================================
// 2. Packet Authenticators (`crypt.go` & `cryptreal.go`) + Header Framing (`io.go`)
// ============================================================================

#[inline]
pub fn fnv1a_32(data: &[u8]) -> u32 {
    let mut hash: u32 = 0x811c_9dc5;
    for &b in data {
        hash ^= u32::from(b);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}

/// Seal `plain` with V2Ray `SimpleAuthenticator`:
/// `[4B FNV1a-32 BE | 2B Len BE | plain...]`, padded to 4-byte boundary for 4B-stride rolling forward XOR,
/// then truncated back to `6 + plain.len()`.
pub fn mkcp_simple_seal(plain: &[u8]) -> Vec<u8> {
    let orig_len = 6 + plain.len();
    let padded_len = (orig_len + 3) & !3;
    let mut buf = Vec::with_capacity(padded_len);
    buf.extend_from_slice(&[0u8; 4]);
    buf.extend_from_slice(&(plain.len() as u16).to_be_bytes());
    buf.extend_from_slice(plain);

    let hash = fnv1a_32(&buf[4..]);
    buf[0..4].copy_from_slice(&hash.to_be_bytes());

    buf.resize(padded_len, 0);
    for i in 4..padded_len {
        buf[i] ^= buf[i - 4];
    }
    buf.truncate(orig_len);
    buf
}

/// Open `ciphertext` produced by V2Ray `SimpleAuthenticator`.
pub fn mkcp_simple_open(ciphertext: &[u8]) -> V2Result<Vec<u8>> {
    if ciphertext.len() < 6 {
        return Err(V2Error::crypto("mKCP SimpleAuthenticator packet too short"));
    }
    let orig_len = ciphertext.len();
    let padded_len = (orig_len + 3) & !3;
    let mut buf = Vec::with_capacity(padded_len);
    buf.extend_from_slice(ciphertext);
    buf.resize(padded_len, 0);

    for i in (4..padded_len).rev() {
        buf[i] ^= buf[i - 4];
    }
    buf.truncate(orig_len);

    let expected_fnv = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
    let declared_len = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    if declared_len + 6 != orig_len || fnv1a_32(&buf[4..]) != expected_fnv {
        return Err(V2Error::crypto("mKCP SimpleAuthenticator FNV1a auth failed"));
    }
    Ok(buf[6..].to_vec())
}

#[derive(Clone)]
pub enum MkcpAuthenticator {
    Simple,
    SeedAes128Gcm(Arc<Aes128Gcm>),
}

impl MkcpAuthenticator {
    pub fn from_config(cfg: &MkcpConfig) -> Self {
        if let Some(seed_msg) = &cfg.seed {
            Self::from_seed(&seed_msg.seed)
        } else {
            Self::Simple
        }
    }

    pub fn from_seed(seed: &str) -> Self {
        let digest = Sha256::digest(seed.as_bytes());
        let cipher = Aes128Gcm::new_from_slice(&digest[..16]).expect("16-byte AES-128 key");
        Self::SeedAes128Gcm(Arc::new(cipher))
    }

    #[inline]
    pub fn total_overhead(&self) -> usize {
        match self {
            Self::Simple => 6,
            Self::SeedAes128Gcm(_) => 12 + 16, // 12B nonce + 16B GCM tag
        }
    }

    pub fn seal_into(&self, plain: &[u8], out: &mut Vec<u8>) {
        match self {
            Self::Simple => {
                let sealed = mkcp_simple_seal(plain);
                out.extend_from_slice(&sealed);
            }
            Self::SeedAes128Gcm(aead) => {
                let mut nonce_bytes = [0u8; 12];
                rand::thread_rng().fill_bytes(&mut nonce_bytes);
                out.extend_from_slice(&nonce_bytes);
                let start = out.len();
                out.extend_from_slice(plain);
                let tag = aead
                    .encrypt_in_place_detached(
                        Nonce::from_slice(&nonce_bytes),
                        b"",
                        &mut out[start..],
                    )
                    .expect("AES-128-GCM encryption must succeed");
                out.extend_from_slice(&tag);
            }
        }
    }

    pub fn open(&self, wire: &[u8]) -> V2Result<Vec<u8>> {
        match self {
            Self::Simple => mkcp_simple_open(wire),
            Self::SeedAes128Gcm(aead) => {
                if wire.len() <= 12 + 16 {
                    return Err(V2Error::crypto("mKCP AES-GCM packet too short"));
                }
                let nonce = Nonce::from_slice(&wire[..12]);
                let mut buf = wire[12..].to_vec();
                aead.decrypt_in_place(nonce, b"", &mut buf)
                    .map_err(|_| V2Error::crypto("mKCP AES-GCM authentication failed"))?;
                Ok(buf)
            }
        }
    }
}

/// Complete mKCP UDP packet framer combining optional `PacketHeader` + `MkcpAuthenticator`.
pub struct MkcpPacketCodec {
    header: Mutex<Box<dyn headers::PacketHeader>>,
    header_size: usize,
    auth: MkcpAuthenticator,
}

impl MkcpPacketCodec {
    pub fn from_config(cfg: &MkcpConfig) -> V2Result<Self> {
        let header: Box<dyn headers::PacketHeader> = if let Some(h_any) = &cfg.header_config {
            headers::create_packet_header(h_any)?
        } else {
            Box::new(headers::NoopPacketHeader)
        };
        let header_size = header.size();
        let auth = MkcpAuthenticator::from_config(cfg);
        Ok(Self {
            header: Mutex::new(header),
            header_size,
            auth,
        })
    }

    #[inline]
    pub fn overhead(&self) -> usize {
        self.header_size + self.auth.total_overhead()
    }

    pub fn encode_segments(&self, segments: &[MkcpSegment]) -> Vec<u8> {
        let raw_len: usize = segments.iter().map(MkcpSegment::byte_size).sum();
        let mut raw = Vec::with_capacity(raw_len);
        for seg in segments {
            seg.serialize(&mut raw);
        }

        let mut wire = Vec::with_capacity(self.overhead() + raw.len());
        if self.header_size > 0 {
            wire.resize(self.header_size, 0);
            self.header.lock().serialize(&mut wire[..self.header_size]);
        }
        self.auth.seal_into(&raw, &mut wire);
        wire
    }

    pub fn decode_segments(&self, packet: &[u8]) -> V2Result<Vec<MkcpSegment>> {
        if packet.len() <= self.header_size {
            return Err(V2Error::protocol("mKCP packet shorter than header"));
        }
        let body = &packet[self.header_size..];
        let plain = self.auth.open(body)?;
        let mut out = Vec::new();
        let mut cur = plain.as_slice();
        while !cur.is_empty() {
            let Some((seg, rest)) = MkcpSegment::parse(cur) else {
                break;
            };
            out.push(seg);
            cur = rest;
        }
        Ok(out)
    }
}

// ============================================================================
// 3. Async mKCP ARQ Session (`MkcpStream` + `spawn_mkcp_session`)
// ============================================================================

#[derive(Debug, Clone)]
pub struct MkcpTuning {
    pub mtu: usize,
    pub tti_ms: u64,
    pub send_wnd: usize,
    pub recv_wnd: usize,
    pub congestion: bool,
}

impl MkcpTuning {
    pub fn from_config(cfg: &MkcpConfig) -> Self {
        let mtu = cfg
            .mtu
            .as_ref()
            .map_or(1350, |m| m.value)
            .clamp(576, 1500) as usize;
        let tti = cfg.tti.as_ref().map_or(50, |t| t.value).clamp(10, 100) as u64;
        let up_mb = cfg.uplink_capacity.as_ref().map_or(5, |u| u.value).max(1) as usize;
        let down_mb = cfg
            .downlink_capacity
            .as_ref()
            .map_or(20, |d| d.value)
            .max(1) as usize;
        let ticks_per_sec = (1000 / tti).max(1) as usize;
        let send_wnd = ((up_mb * 1024 * 1024) / mtu / ticks_per_sec).clamp(32, 4096);
        let recv_wnd = ((down_mb * 1024 * 1024) / mtu / ticks_per_sec).clamp(64, 4096);
        Self {
            mtu,
            tti_ms: tti,
            send_wnd,
            recv_wnd,
            congestion: cfg.congestion,
        }
    }
}

struct InFlightEntry {
    seg: DataSegment,
    sent_at_ms: u32,
    deadline_ms: u32,
    rto_ms: u32,
    transmits: u32,
    skips: u32,
}

enum AppWriteCmd {
    Data(Vec<u8>),
    Close,
}

/// Bidirectional `AsyncRead + AsyncWrite` byte stream backed by an mKCP ARQ background task.
pub struct MkcpStream {
    app_tx: mpsc::Sender<AppWriteCmd>,
    app_rx: mpsc::Receiver<Vec<u8>>,
    rx_buf: BytesMut,
    eof: bool,
    closed_write: bool,
}

impl Drop for MkcpStream {
    fn drop(&mut self) {
        if !self.closed_write {
            let _ = self.app_tx.try_send(AppWriteCmd::Close);
        }
    }
}

impl AsyncRead for MkcpStream {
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
            match this.app_rx.poll_recv(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    this.eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(data)) => {
                    if data.is_empty() {
                        this.eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    this.rx_buf.extend_from_slice(&data);
                }
            }
        }
    }
}

impl AsyncWrite for MkcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.closed_write {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "mKCP stream closed",
            )));
        }
        // Use PollSender-equivalent non-blocking reserve via `try_send`, registering waker via yield if full.
        match self.app_tx.try_send(AppWriteCmd::Data(buf.to_vec())) {
            Ok(()) => Poll::Ready(Ok(buf.len())),
            Err(mpsc::error::TrySendError::Closed(_)) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "mKCP session terminated",
            ))),
            Err(mpsc::error::TrySendError::Full(_)) => {
                let waker = cx.waker().clone();
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(2)).await;
                    waker.wake();
                });
                Poll::Pending
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.closed_write {
            self.closed_write = true;
            let _ = self.app_tx.try_send(AppWriteCmd::Close);
        }
        Poll::Ready(Ok(()))
    }
}

#[inline]
fn sn_lt(a: u32, b: u32) -> bool {
    let diff = b.wrapping_sub(a);
    diff > 0 && diff < 0x7FFF_FFFF
}

#[derive(Debug, Clone, Copy)]
struct AckEntry {
    sn: u32,
    ts: u32,
    next_flush_ms: u32,
}

const MKCP_IDLE_TIMEOUT_MS: u32 = 30_000;
const MAX_ACKLIST_LEN: usize = 1024;

/// Spawn a standalone V2Ray big-endian mKCP ARQ session over any raw datagram sender callback!
/// Returns `(MkcpStream, inbound_segments_tx)` so both real UDP (`MkcpTransport`) and HTTP-polled
/// virtual `PacketConn` (`request` `mekya` stereotype) can drive the exact same ARQ engine.
pub fn spawn_mkcp_session(
    conv: u16,
    cfg: &MkcpConfig,
    codec: Arc<MkcpPacketCodec>,
    send_datagram: Arc<dyn Fn(Vec<u8>) + Send + Sync + 'static>,
    parent_cancel: CancellationToken,
) -> (MkcpStream, mpsc::Sender<Vec<MkcpSegment>>) {
    let tuning = MkcpTuning::from_config(cfg);
    let max_payload = tuning
        .mtu
        .saturating_sub(codec.overhead() + DATA_SEGMENT_OVERHEAD)
        .max(64);

    let (app_tx, mut app_rx) = mpsc::channel::<AppWriteCmd>(512);
    let (inbound_app_tx, inbound_app_rx) = mpsc::channel::<Vec<u8>>(512);
    let (seg_in_tx, mut seg_in_rx) = mpsc::channel::<Vec<MkcpSegment>>(512);

    let session_cancel = parent_cancel.child_token();
    let loop_cancel = session_cancel.clone();

    tokio::spawn(async move {
        let epoch = Instant::now();
        let now_ms = || -> u32 { epoch.elapsed().as_millis() as u32 };

        let mut next_sn: u32 = 0;
        let mut send_una: u32 = 0;
        let mut send_una_updated = false;
        let mut recv_next: u32 = 0;
        let mut peer_close_sn: Option<u32> = None;
        let mut peer_terminated = false;
        let mut delivered_eof = false;

        let mut srtt_ms: u32 = 0;
        let mut rttvar_ms: u32 = 0;
        let mut rto_ms: u32 = 100;
        let mut cwnd: usize = tuning.send_wnd;

        let mut write_queue: VecDeque<Vec<u8>> = VecDeque::new();
        let mut local_closing = false;
        let mut sent_terminate = false;

        let mut in_flight: BTreeMap<u32, InFlightEntry> = BTreeMap::new();
        let mut recv_buf: BTreeMap<u32, (Vec<u8>, u8)> = BTreeMap::new();
        let mut acklist: Vec<AckEntry> = Vec::with_capacity(128);
        let mut ack_dirty = false;
        let mut last_ping_ms: u32 = 0;
        let mut last_incoming_ms: u32 = now_ms();

        let recompute_send_una =
            |in_flight: &BTreeMap<u32, InFlightEntry>, next_sn: u32, send_una: &mut u32| -> bool {
                let prev = *send_una;
                *send_una = in_flight.keys().next().copied().unwrap_or(next_sn);
                *send_una != prev
            };

        let clear_acklist = |acklist: &mut Vec<AckEntry>, una: u32, ack_dirty: &mut bool| {
            let before = acklist.len();
            acklist.retain(|e| !sn_lt(e.sn, una));
            if acklist.len() != before {
                *ack_dirty = true;
            }
        };

        let flush_packets = |segments: &[MkcpSegment]| {
            if segments.is_empty() {
                return;
            }
            let mut batch: Vec<MkcpSegment> = Vec::new();
            let mut batch_bytes = 0usize;
            let limit = tuning.mtu.saturating_sub(codec.overhead()).max(256);

            for seg in segments {
                let sz = seg.byte_size();
                if !batch.is_empty() && batch_bytes + sz > limit {
                    (send_datagram)(codec.encode_segments(&batch));
                    batch.clear();
                    batch_bytes = 0;
                }
                batch.push(seg.clone());
                batch_bytes += sz;
            }
            if !batch.is_empty() {
                (send_datagram)(codec.encode_segments(&batch));
            }
        };

        let mut ticker = tokio::time::interval(Duration::from_millis(tuning.tti_ms));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                _ = loop_cancel.cancelled() => break,
                maybe_cmd = app_rx.recv(), if !local_closing => {
                    match maybe_cmd {
                        Some(AppWriteCmd::Data(bytes)) => {
                            for chunk in bytes.chunks(max_payload) {
                                write_queue.push_back(chunk.to_vec());
                            }
                        }
                        Some(AppWriteCmd::Close) | None => {
                            local_closing = true;
                        }
                    }
                }
                maybe_segs = seg_in_rx.recv() => {
                    let Some(segs) = maybe_segs else { break; };
                    let cur_ms = now_ms();
                    last_incoming_ms = cur_ms;
                    for seg in segs {
                        if seg.conversation() != conv {
                            continue;
                        }
                        match seg {
                            MkcpSegment::Data(d) => {
                                // REV-P0-31: Peer's `DataSegment.sending_next` is the PEER's oldest
                                // unacknowledged sequence number (`firstUnacknowledged`), matching Go
                                // `receiving.go:174`. It prunes our `acklist` and NEVER deletes our
                                // own `in_flight` sending window!
                                clear_acklist(&mut acklist, d.sending_next, &mut ack_dirty);

                                let rel = d.number.wrapping_sub(recv_next);
                                let within_wnd = rel < (tuning.recv_wnd as u32).saturating_mul(2);
                                if within_wnd || sn_lt(d.number, recv_next) {
                                    if let Some(existing) = acklist.iter_mut().find(|e| e.sn == d.number) {
                                        existing.ts = d.timestamp;
                                        existing.next_flush_ms = 0;
                                    } else {
                                        if acklist.len() >= MAX_ACKLIST_LEN {
                                            acklist.remove(0);
                                        }
                                        acklist.push(AckEntry {
                                            sn: d.number,
                                            ts: d.timestamp,
                                            next_flush_ms: 0,
                                        });
                                    }
                                    ack_dirty = true;
                                }

                                if (d.option & SEGMENT_OPTION_CLOSE) != 0 {
                                    peer_close_sn = Some(d.number.wrapping_add(1));
                                }

                                if within_wnd {
                                    recv_buf.entry(d.number).or_insert((d.payload, d.option));
                                }

                                while let Some((payload, opt)) = recv_buf.remove(&recv_next) {
                                    recv_next = recv_next.wrapping_add(1);
                                    if !payload.is_empty()
                                        && inbound_app_tx.send(payload).await.is_err()
                                    {
                                        return;
                                    }
                                    if (opt & SEGMENT_OPTION_CLOSE) != 0 {
                                        peer_close_sn = Some(recv_next);
                                    }
                                }
                            }
                            MkcpSegment::Ack(ack) => {
                                let rtt_sample = cur_ms.wrapping_sub(ack.timestamp);
                                if ack.timestamp != 0 && rtt_sample < 30_000 {
                                    if srtt_ms == 0 {
                                        srtt_ms = rtt_sample;
                                        rttvar_ms = rtt_sample / 2;
                                    } else {
                                        let delta = srtt_ms.abs_diff(rtt_sample);
                                        rttvar_ms = (3 * rttvar_ms + delta) / 4;
                                        srtt_ms = (7 * srtt_ms + rtt_sample) / 8;
                                    }
                                    rto_ms = (srtt_ms + (4 * rttvar_ms).max(tuning.tti_ms as u32))
                                        .clamp(30, 2000);
                                }

                                let mut max_acked: Option<u32> = None;
                                in_flight.retain(|&sn, _| !sn_lt(sn, ack.receiving_next));
                                for &num in &ack.number_list {
                                    if in_flight.remove(&num).is_some() {
                                        max_acked = Some(max_acked.map_or(num, |m| {
                                            if sn_lt(m, num) { num } else { m }
                                        }));
                                        if tuning.congestion && cwnd < tuning.send_wnd {
                                            cwnd += 1;
                                        }
                                    }
                                }
                                if recompute_send_una(&in_flight, next_sn, &mut send_una) {
                                    send_una_updated = true;
                                }

                                // Fast retransmit on 2 SACK skips (`fastResend = 2`)
                                if let Some(highest) = max_acked {
                                    let mut fast_retx = Vec::new();
                                    for (&sn, entry) in in_flight.iter_mut() {
                                        if sn_lt(sn, highest) {
                                            entry.skips += 1;
                                            if entry.skips >= 2 {
                                                entry.skips = 0;
                                                entry.transmits += 1;
                                                entry.sent_at_ms = cur_ms;
                                                entry.deadline_ms = cur_ms.wrapping_add(entry.rto_ms);
                                                entry.seg.timestamp = cur_ms;
                                                // REV-P0-31: `sending_next` == our `send_una`!
                                                entry.seg.sending_next = send_una;
                                                fast_retx.push(MkcpSegment::Data(entry.seg.clone()));
                                            }
                                        }
                                    }
                                    if !fast_retx.is_empty() {
                                        send_una_updated = false;
                                        flush_packets(&fast_retx);
                                    }
                                }
                            }
                            MkcpSegment::Cmd(cmd) => {
                                // Match Go `connection.go:599-600`:
                                // `sendingWorker.ProcessReceivingNext(cmd.ReceivingNext)`
                                // `receivingWorker.ProcessSendingNext(cmd.SendingNext)`
                                in_flight.retain(|&sn, _| !sn_lt(sn, cmd.receiving_next));
                                if recompute_send_una(&in_flight, next_sn, &mut send_una) {
                                    send_una_updated = true;
                                }
                                clear_acklist(&mut acklist, cmd.sending_next, &mut ack_dirty);

                                if cmd.cmd == MkcpCommand::Terminate {
                                    peer_terminated = true;
                                    peer_close_sn = Some(cmd.sending_next);
                                }
                            }
                        }
                    }

                    let reached_close_sn = peer_close_sn
                        .is_some_and(|close_sn| !sn_lt(recv_next, close_sn));
                    if !delivered_eof && (reached_close_sn || (peer_terminated && recv_buf.is_empty())) {
                        delivered_eof = true;
                        let _ = inbound_app_tx.send(Vec::new()).await;
                    }
                }
                _ = ticker.tick() => {}
            }

            let cur_ms = now_ms();

            // REV-P1-06: 30-second idle session timeout matching Go `connection.go:614`
            if cur_ms.wrapping_sub(last_incoming_ms) >= MKCP_IDLE_TIMEOUT_MS {
                break;
            }

            let mut outgoing: Vec<MkcpSegment> = Vec::new();

            // 1. Pump queued application chunks into send window immediately!
            let effective_wnd = cwnd.max(8);
            while in_flight.len() < effective_wnd {
                let Some(payload) = write_queue.pop_front() else {
                    break;
                };
                let sn = next_sn;
                next_sn = next_sn.wrapping_add(1);
                let opt = if local_closing && write_queue.is_empty() {
                    SEGMENT_OPTION_CLOSE
                } else {
                    0
                };
                let seg = DataSegment {
                    conv,
                    option: opt,
                    timestamp: cur_ms,
                    number: sn,
                    // REV-P0-31: `sending_next` MUST be `send_una` (`firstUnacknowledged`), matching Go `sending.go:281`!
                    sending_next: send_una,
                    payload,
                };
                outgoing.push(MkcpSegment::Data(seg.clone()));
                send_una_updated = false;
                in_flight.insert(
                    sn,
                    InFlightEntry {
                        seg,
                        sent_at_ms: cur_ms,
                        deadline_ms: cur_ms.wrapping_add(rto_ms),
                        rto_ms,
                        transmits: 1,
                        skips: 0,
                    },
                );
            }

            // 2. Flush AckList (retaining entries until peer advances `sending_next`, throttled by `rto/2`,
            //    matching Go `receiving.go:90-129`)
            if ack_dirty || !acklist.is_empty() {
                let ack_timeout = (rto_ms / 2).max(20);
                let mut due_indices = Vec::new();
                let mut candidates = Vec::new();
                for (i, entry) in acklist.iter().enumerate() {
                    let is_due = entry.next_flush_ms == 0
                        || cur_ms.wrapping_sub(entry.next_flush_ms) < 0x7FFF_FFFF;
                    if is_due {
                        due_indices.push(i);
                    } else if candidates.len() < ACK_NUMBER_LIMIT {
                        candidates.push(entry.sn);
                    }
                }

                if !due_indices.is_empty() || ack_dirty {
                    let mut seg_ack = AckSegment {
                        conv,
                        option: if local_closing { SEGMENT_OPTION_CLOSE } else { 0 },
                        receiving_window: recv_next.wrapping_add(tuning.recv_wnd as u32),
                        receiving_next: recv_next,
                        timestamp: 0,
                        number_list: Vec::with_capacity(due_indices.len().min(ACK_NUMBER_LIMIT)),
                    };

                    for idx in due_indices {
                        let entry = &mut acklist[idx];
                        seg_ack.number_list.push(entry.sn);
                        seg_ack.put_timestamp(entry.ts);
                        entry.next_flush_ms = cur_ms.wrapping_add(ack_timeout);

                        if seg_ack.number_list.len() >= ACK_NUMBER_LIMIT {
                            outgoing.push(MkcpSegment::Ack(seg_ack));
                            seg_ack = AckSegment {
                                conv,
                                option: if local_closing { SEGMENT_OPTION_CLOSE } else { 0 },
                                receiving_window: recv_next.wrapping_add(tuning.recv_wnd as u32),
                                receiving_next: recv_next,
                                timestamp: 0,
                                number_list: Vec::new(),
                            };
                            ack_dirty = false;
                        }
                    }

                    if ack_dirty || !seg_ack.number_list.is_empty() {
                        for sn in candidates {
                            if seg_ack.number_list.len() >= ACK_NUMBER_LIMIT {
                                break;
                            }
                            seg_ack.number_list.push(sn);
                        }
                        outgoing.push(MkcpSegment::Ack(seg_ack));
                        ack_dirty = false;
                    }
                }
            }

            // 3. RTO timeout retransmission (1.5x without congestion, 2.0x with congestion)
            let mut lost_any = false;
            for entry in in_flight.values_mut() {
                if cur_ms.wrapping_sub(entry.deadline_ms) < 0x7FFF_FFFF {
                    lost_any = true;
                    entry.transmits += 1;
                    entry.rto_ms = if tuning.congestion {
                        (entry.rto_ms * 2).min(4000)
                    } else {
                        (entry.rto_ms * 3 / 2).min(2000)
                    };
                    entry.sent_at_ms = cur_ms;
                    entry.deadline_ms = cur_ms.wrapping_add(entry.rto_ms);
                    entry.seg.timestamp = cur_ms;
                    // REV-P0-31: `sending_next` == `send_una`!
                    entry.seg.sending_next = send_una;
                    send_una_updated = false;
                    outgoing.push(MkcpSegment::Data(entry.seg.clone()));
                }
            }
            if lost_any && tuning.congestion {
                cwnd = (cwnd / 2).max(8);
            }

            // 4. Ping heartbeat (every 3s matching Go `connection.go:642`, or immediately when
            //    `send_una_updated` and no outgoing data carried it so peer can prune its acklist!)
            if (!local_closing && cur_ms.wrapping_sub(last_ping_ms) >= 3_000)
                || (send_una_updated && !local_closing)
            {
                last_ping_ms = cur_ms;
                send_una_updated = false;
                outgoing.push(MkcpSegment::Cmd(CmdOnlySegment {
                    conv,
                    cmd: MkcpCommand::Ping,
                    option: 0,
                    sending_next: send_una,
                    receiving_next: recv_next,
                    peer_rto: rto_ms,
                }));
            }

            // 5. Graceful connection termination (`CommandTerminate`)
            if local_closing && write_queue.is_empty() && in_flight.is_empty() && !sent_terminate {
                sent_terminate = true;
                outgoing.push(MkcpSegment::Cmd(CmdOnlySegment {
                    conv,
                    cmd: MkcpCommand::Terminate,
                    option: SEGMENT_OPTION_CLOSE,
                    sending_next: send_una,
                    receiving_next: recv_next,
                    peer_rto: rto_ms,
                }));
            }

            flush_packets(&outgoing);

            if sent_terminate && delivered_eof {
                break;
            }
        }
    });

    let stream = MkcpStream {
        app_tx,
        app_rx: inbound_app_rx,
        rx_buf: BytesMut::new(),
        eof: false,
        closed_write: false,
    };
    (stream, seg_in_tx)
}

fn extract_mkcp_config(stream_config: Option<&StreamConfig>) -> V2Result<MkcpConfig> {
    Ok(
        internet::extract_transport_settings::<MkcpConfig>(stream_config, &["mkcp", "kcp"])?
            .unwrap_or_default(),
    )
}

#[async_trait]
impl TransportPlugin for MkcpTransport {
    fn protocol_name(&self) -> &'static str {
        "mkcp"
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
        let kcp_cfg = extract_mkcp_config(stream_config)?;
        let codec = Arc::new(MkcpPacketCodec::from_config(&kcp_cfg)?);
        let sock_cfg = stream_config.and_then(|sc| sc.socket_settings.as_ref());

        let udp_dest = Destination::new(Network::Udp, dest.address.clone(), dest.port);
        let addrs = sockopt::resolve_destination_addrs_with_ctx(ctx, &udp_dest, instance).await?;
        let target = *addrs
            .first()
            .ok_or_else(|| V2Error::NotFound(format!("unable to resolve `{udp_dest}`")))?;

        let local_bind = if target.is_ipv6() {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
        } else {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        };
        let udp = Arc::new(sockopt::bind_udp_with_sockopt(
            local_bind,
            false,
            sock_cfg,
            ctx.sockopt.mark,
        )?);
        udp.connect(target).await?;

        let meta = ConnectionMeta {
            local_addr: udp.local_addr().ok(),
            remote_addr: Some(target),
            ..Default::default()
        };

        let conv = (GLOBAL_CONV.fetch_add(1, Ordering::Relaxed) & 0xFFFF) as u16;
        let tx_sock = Arc::clone(&udp);
        let send_cb: Arc<dyn Fn(Vec<u8>) + Send + Sync> = Arc::new(move |pkt| {
            let s = Arc::clone(&tx_sock);
            if s.try_send(&pkt).is_err() {
                tokio::spawn(async move {
                    let _ = s.send(&pkt).await;
                });
            }
        });

        let session_cancel = env.instance_cancel().child_token();
        let (mkcp_stream, seg_in_tx) = spawn_mkcp_session(
            conv,
            &kcp_cfg,
            Arc::clone(&codec),
            send_cb,
            session_cancel.clone(),
        );

        let rx_sock = Arc::clone(&udp);
        let rx_codec = Arc::clone(&codec);
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65536];
            loop {
                tokio::select! {
                    _ = session_cancel.cancelled() => break,
                    res = rx_sock.recv(&mut buf) => {
                        let Ok(n) = res else { break; };
                        if let Ok(segs) = rx_codec.decode_segments(&buf[..n]) {
                            if !segs.is_empty() && seg_in_tx.send(segs).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            }
        });

        internet::wrap_security_client(
            Box::new(mkcp_stream),
            meta,
            stream_config,
            dest.address.as_domain(),
            None,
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
        let kcp_cfg = extract_mkcp_config(stream_config)?;
        let codec = Arc::new(MkcpPacketCodec::from_config(&kcp_cfg)?);
        let sock_cfg = stream_config.and_then(|sc| sc.socket_settings.as_ref());

        let sa = tcp::bind_destination_to_socket_addr(&bind_addr);
        let udp = Arc::new(sockopt::bind_udp_with_sockopt(sa, true, sock_cfg, 0)?);
        let local_addr = udp.local_addr().ok();

        let cancel = env.instance_cancel().child_token();
        let loop_cancel = cancel.clone();
        let sc_cloned = stream_config.cloned();
        let env_cloned = env.clone();
        let inst_cloned = instance.clone();

        let sessions: Arc<DashMap<(SocketAddr, u16), mpsc::Sender<Vec<MkcpSegment>>>> =
            Arc::new(DashMap::new());

        tokio::spawn(async move {
            let mut buf = vec![0u8; 65536];
            let mut sweep = tokio::time::interval(Duration::from_secs(5));
            sweep.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    _ = loop_cancel.cancelled() => break,
                    _ = sweep.tick() => {
                        // REV-P1-06: garbage-collect terminated / 30s idle-expired sessions
                        sessions.retain(|_, tx| !tx.is_closed());
                    }
                    res = udp.recv_from(&mut buf) => {
                        let Ok((n, peer_addr)) = res else { continue; };
                        let Ok(mut segs) = codec.decode_segments(&buf[..n]) else { continue; };
                        if segs.is_empty() {
                            continue;
                        }
                        let conv = segs[0].conversation();
                        let key = (peer_addr, conv);

                        if let Some(existing) = sessions.get(&key) {
                            match existing.try_send(segs) {
                                Ok(()) => continue,
                                Err(mpsc::error::TrySendError::Full(_)) => {
                                    // REV-P1-06: Drop packet under backpressure; NEVER evict active session!
                                    continue;
                                }
                                Err(mpsc::error::TrySendError::Closed(returned_segs)) => {
                                    drop(existing);
                                    sessions.remove(&key);
                                    segs = returned_segs;
                                }
                            }
                        }

                        // Only establish a new server session if the packet carries Data or Ping (not stray Terminate)
                        if segs.iter().all(|s| matches!(s, MkcpSegment::Cmd(c) if c.cmd == MkcpCommand::Terminate)) {
                            continue;
                        }

                        let tx_udp = Arc::clone(&udp);
                        let send_cb: Arc<dyn Fn(Vec<u8>) + Send + Sync> = Arc::new(move |pkt| {
                            let u = Arc::clone(&tx_udp);
                            if u.try_send_to(&pkt, peer_addr).is_err() {
                                tokio::spawn(async move {
                                    let _ = u.send_to(&pkt, peer_addr).await;
                                });
                            }
                        });

                        let (mkcp_stream, seg_tx) = spawn_mkcp_session(
                            conv,
                            &kcp_cfg,
                            Arc::clone(&codec),
                            send_cb,
                            loop_cancel.clone(),
                        );
                        let _ = seg_tx.try_send(segs);
                        sessions.insert(key, seg_tx);

                        let meta = ConnectionMeta {
                            local_addr,
                            remote_addr: Some(peer_addr),
                            ..Default::default()
                        };
                        let sc = sc_cloned.clone();
                        let env_c = env_cloned.clone();
                        let inst_c = inst_cloned.clone();
                        let cb = Arc::clone(&on_conn);

                        tokio::spawn(async move {
                            if let Ok((stream, final_meta)) = internet::wrap_security_server(
                                Box::new(mkcp_stream),
                                meta,
                                sc.as_ref(),
                                &env_c,
                                &inst_c,
                            )
                            .await
                            {
                                cb(stream, final_meta);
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
    use v2ray_common::{Address, Network};
    use v2ray_proto::pack_any;
    use v2ray_proto::v2ray::core::transport::internet::{
        headers::wechat::VideoConfig as WechatVideoConfig, kcp::EncryptionSeed, TransportConfig,
    };

    #[test]
    fn test_mkcp_big_endian_segments_and_authenticators_roundtrip() {
        // 1. DataSegment (18B BE header + payload)
        let data_seg = MkcpSegment::Data(DataSegment {
            conv: 0x1234,
            option: 0,
            timestamp: 0x0102_0304,
            number: 7,
            sending_next: 3,
            payload: b"hello".to_vec(),
        });
        let mut raw = Vec::new();
        data_seg.serialize(&mut raw);
        assert_eq!(raw.len(), 18 + 5);
        assert_eq!(&raw[0..2], &[0x12, 0x34]); // Big-Endian conv!
        assert_eq!(raw[2], 1); // CommandData
        assert_eq!(&raw[16..18], &[0x00, 0x05]); // Big-Endian payload len!

        // 2. AckSegment (17 + 4*2 = 25B BE)
        let ack_seg = MkcpSegment::Ack(AckSegment {
            conv: 0x1234,
            option: 0,
            receiving_window: 128,
            receiving_next: 5,
            timestamp: 999,
            number_list: vec![6, 8],
        });
        ack_seg.serialize(&mut raw);

        // 3. CmdOnlySegment (16B BE)
        let cmd_seg = MkcpSegment::Cmd(CmdOnlySegment {
            conv: 0x1234,
            cmd: MkcpCommand::Ping,
            option: 0,
            sending_next: 8,
            receiving_next: 5,
            peer_rto: 100,
        });
        cmd_seg.serialize(&mut raw);

        // Parse all 3 back sequentially
        let (s1, r1) = MkcpSegment::parse(&raw).unwrap();
        let (s2, r2) = MkcpSegment::parse(r1).unwrap();
        let (s3, r3) = MkcpSegment::parse(r2).unwrap();
        assert!(r3.is_empty());
        assert_eq!(s1, data_seg);
        assert_eq!(s2, ack_seg);
        assert_eq!(s3, cmd_seg);

        // 4. SimpleAuthenticator (4B rolling XOR + FNV-1a) non-multiple-of-4 length test!
        let odd_plain = b"1234567";
        let sealed = mkcp_simple_seal(odd_plain);
        assert_eq!(sealed.len(), 6 + odd_plain.len());
        let opened = mkcp_simple_open(&sealed).unwrap();
        assert_eq!(opened, odd_plain);

        // Tamper detection
        let mut tampered = sealed.clone();
        tampered[5] ^= 0x01;
        assert!(mkcp_simple_open(&tampered).is_err());

        // 5. SeedAuthenticator (SHA256(seed)[..16] AES-128-GCM)
        let seed_auth = MkcpAuthenticator::from_seed("my-secret-seed");
        let mut wire = Vec::new();
        seed_auth.seal_into(b"aes-gcm-mkcp", &mut wire);
        assert_eq!(wire.len(), 12 + 12 + 16);
        assert_eq!(seed_auth.open(&wire).unwrap(), b"aes-gcm-mkcp");
    }

    #[tokio::test]
    async fn test_mkcp_loopback_stream_with_seed_and_wechat_header() {
        let mut reg = v2ray_core::ComponentRegistry::new();
        crate::register(&mut reg);
        let inst = v2ray_core::Instance::new(Default::default(), Arc::new(reg))
            .await
            .unwrap();
        let env = TransportEnv::standalone();

        let kcp_cfg = MkcpConfig {
            header_config: Some(pack_any(&WechatVideoConfig::default())),
            seed: Some(EncryptionSeed {
                seed: "unit-test-kcp-seed".into(),
            }),
            congestion: true,
            ..Default::default()
        };
        let sc = StreamConfig {
            protocol_name: "mkcp".into(),
            transport_settings: vec![TransportConfig {
                protocol_name: "mkcp".into(),
                settings: Some(pack_any(&kcp_cfg)),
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
                    let mut buf = vec![0u8; 8192]; // Multi-segment ARQ transfer!
                    stream.read_exact(&mut buf).await.unwrap();
                    stream.write_all(&buf).await.unwrap();
                    stream.shutdown().await.unwrap();
                });
            }),
        )
        .await
        .unwrap();

        let listen_addr = listener.local_addr().unwrap();
        let (mut client, _) = internet::dial_stream(
            &SessionContext::new(),
            Destination::from_socket_addr(Network::Tcp, listen_addr),
            Some(&sc),
            &env,
            &inst.handle(),
        )
        .await
        .unwrap();

        let payload: Vec<u8> = (0..8192).map(|i| (i * 7 % 253) as u8).collect();
        client.write_all(&payload).await.unwrap();
        let mut reply = vec![0u8; 8192];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, payload);
        listener.close().await.unwrap();
    }

    #[tokio::test]
    async fn test_mkcp_sending_next_is_send_una_and_recovers_under_packet_loss() {
        // Direct in-memory mKCP ARQ loopback with 20% simulated packet loss AND wire inspection
        // proving `DataSegment.sending_next` == sender's `send_una` (NEVER deleting receiver's in_flight!)
        let kcp_cfg = MkcpConfig {
            tti: Some(v2ray_proto::v2ray::core::transport::internet::kcp::Tti { value: 10 }),
            ..Default::default()
        };
        let codec = Arc::new(MkcpPacketCodec::from_config(&kcp_cfg).unwrap());
        let cancel = CancellationToken::new();

        let (a_to_b_tx, mut a_to_b_rx) = mpsc::channel::<Vec<u8>>(512);
        let (b_to_a_tx, mut b_to_a_rx) = mpsc::channel::<Vec<u8>>(512);

        let a_send: Arc<dyn Fn(Vec<u8>) + Send + Sync> = Arc::new(move |pkt| {
            let _ = a_to_b_tx.try_send(pkt);
        });
        let b_send: Arc<dyn Fn(Vec<u8>) + Send + Sync> = Arc::new(move |pkt| {
            let _ = b_to_a_tx.try_send(pkt);
        });

        let (stream_a, seg_in_a) =
            spawn_mkcp_session(7, &kcp_cfg, Arc::clone(&codec), a_send, cancel.clone());
        let (stream_b, seg_in_b) =
            spawn_mkcp_session(7, &kcp_cfg, Arc::clone(&codec), b_send, cancel.clone());

        let codec_ab = Arc::clone(&codec);
        let codec_ba = Arc::clone(&codec);
        let observed_first_sending_next = Arc::new(AtomicU32::new(u32::MAX));
        let obs_clone = Arc::clone(&observed_first_sending_next);

        // Relay A -> B dropping every 5th datagram (20% loss)
        tokio::spawn(async move {
            let mut idx = 0u32;
            while let Some(pkt) = a_to_b_rx.recv().await {
                idx += 1;
                if let Ok(segs) = codec_ab.decode_segments(&pkt) {
                    for s in &segs {
                        if let MkcpSegment::Data(d) = s {
                            let _ = obs_clone.compare_exchange(
                                u32::MAX,
                                d.sending_next,
                                Ordering::SeqCst,
                                Ordering::SeqCst,
                            );
                        }
                    }
                    if idx % 5 == 2 {
                        continue; // simulated loss!
                    }
                    if seg_in_b.send(segs).await.is_err() {
                        break;
                    }
                }
            }
        });

        // Relay B -> A dropping every 5th datagram (20% loss)
        tokio::spawn(async move {
            let mut idx = 0u32;
            while let Some(pkt) = b_to_a_rx.recv().await {
                idx += 1;
                if idx % 5 == 3 {
                    continue; // simulated loss!
                }
                if let Ok(segs) = codec_ba.decode_segments(&pkt) {
                    if seg_in_a.send(segs).await.is_err() {
                        break;
                    }
                }
            }
        });

        // Send bidirectional payloads simultaneously while packets are dropped!
        let payload_ab: Vec<u8> = (0..16384).map(|i| ((i * 5 + 3) % 251) as u8).collect();
        let payload_ba: Vec<u8> = (0..16384).map(|i| ((i * 11 + 17) % 241) as u8).collect();
        let ab_copy = payload_ab.clone();
        let ba_copy = payload_ba.clone();

        let task_b = tokio::spawn(async move {
            let mut got = vec![0u8; ab_copy.len()];
            let (mut br, mut bw) = tokio::io::split(stream_b);
            let w_fut = async {
                bw.write_all(&ba_copy).await.unwrap();
                bw.shutdown().await.unwrap();
            };
            let r_fut = async {
                br.read_exact(&mut got).await.unwrap();
            };
            tokio::join!(w_fut, r_fut);
            assert_eq!(got, ab_copy);
        });

        let (mut ar, mut aw) = tokio::io::split(stream_a);
        let mut got_ba = vec![0u8; payload_ba.len()];
        let w_fut = async {
            aw.write_all(&payload_ab).await.unwrap();
            aw.shutdown().await.unwrap();
        };
        let r_fut = async {
            ar.read_exact(&mut got_ba).await.unwrap();
        };
        tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(w_fut, r_fut);
            task_b.await.unwrap();
        })
        .await
        .expect("mKCP ARQ must recover bidirectional traffic under 20% packet loss without stalling");

        assert_eq!(got_ba, payload_ba);
        assert_eq!(observed_first_sending_next.load(Ordering::SeqCst), 0);
        cancel.cancel();
    }
}
