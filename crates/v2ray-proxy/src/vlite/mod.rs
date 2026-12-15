//! Official 7-Layer VLite High-Loss UDP Tunnel Proxy (`proxy/vlite/{inbound,outbound}`),
//! gated behind `#[cfg(feature = "protocol-vlite")]`.
//!
//! 100% pure-Rust wire-compatible replication of `xiaokangwang/VLite` as integrated into
//! `v2fly/v2ray-core` v5.57.2 (`vliteu`):
//! - **Layer 2 (`masking.rs`)**: `scramble_packet` (`PolyXor` with Go `math/rand` LFG +
//!   `CRC64-ECMA` + `ConstantXor` 64 KiB `cSHAKE128("XORMaskingSeed")` mask).
//! - **Layer 3 (`siv.rs`, `udpuni.rs`)**: `enable_stabilization` (`UdpUni` 124B `headerHolder`
//!   token + directional AES-256-SIV-CMAC `PacketArmor` padded to `handshake_masking_padding_size`
//!   + `UnifiedConnection` `ConnID` session stabilization & NAT rebinding).
//! - **Layer 4 (`dtls_layer.rs`)**: DTLS 1.2 PSK (`TLS_PSK_WITH_AES_128_CCM_8` + mandatory
//!   Extended Master Secret, MTU 1350, RTO 250ms; `dimpl` server + Go-compatible PSK client).
//! - **Layer 5 (`fec.rs`)**: `enable_fec` Dynamic Reed-Solomon `GF(2^8)` FEC (`reed-solomon-erasure`)
//!   with exact 80-entry `ParityLookupTable`, 35ms TX chunker, zero-HoL RX, and `Seq == 0` pass-through.
//! - **Layer 6 (`sctp_layer.rs`)**: `FilteredConn` (`[Channel: u16 BE][Payload]`) + `sctp-proto`
//!   (ports 5000<->5000, Stream 0 unordered reliable PPID=53 control, Stream 1 `smux` v2 NOP responder).
//! - **Layer 7 (`protocol.rs`)**: VLite UDP Relay Control Protocol (`Send`/`SendV6`,
//!   `Associate`/`AssociateV6`, `AssociateDone`/`AssociateDoneV6`, `ChannelDestroy`, `Ping`/`Pong`)
//!   switching to direct fast-path UDP channels (`1..=65535`).

pub mod dtls_layer;
pub mod fec;
pub mod masking;
pub mod protocol;
pub mod sctp_layer;
pub mod siv;
pub mod udpuni;

use self::dtls_layer::{DtlsEndpoint, DtlsEvent};
use self::fec::{FecRxReassembler, FecTxChunker, TX_EPOCH_DURATION};
use self::masking::PacketScrambler;
use self::protocol::{
    ClientDeliveredDatagram, ClientTxAction, VliteClientProtocol, VliteServerProtocol,
};
use self::sctp_layer::{SctpLayer, SctpLayerEvent};
use self::udpuni::{
    AntiReplaySet, HeaderHolderCodec, HttpHeaderHolder, PacketArmor,
    PACKET_ARMOR_MIN_TOKEN_LEN, UDP_UNI_DUPLICATE_FILTER_PACKETS,
};
use crate::common::{InboundUdpRelay, PacketAddrLinkAdapter};
use async_trait::async_trait;
use parking_lot::Mutex;
use prost_types::Any;
use rand::RngCore;
use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, Mutex as AsyncMutex};
use tokio_util::sync::CancellationToken;
use v2ray_common::{
    ActivityTimer, Address, ConnectionMeta, Destination, InboundSessionInfo, IoBuffer, Link,
    MultiBuffer, Network, SessionContext, V2Error, V2Result,
};
use v2ray_core::{
    BoxedPacketConn, BoxedTransportStream, ComponentRegistry, Dialer, Dispatcher, InboundProxy,
    InstanceHandle, OutboundProxy, PolicyManager, ProxyEnv, SessionPolicy,
};
use v2ray_proto::unpack_any;
use v2ray_proto::v2ray::core::net::packetaddr::PacketAddrType;
use v2ray_proto::v2ray::core::proxy::vlite::inbound::UdpProtocolConfig as InboundUdpProtocolConfig;
use v2ray_proto::v2ray::core::proxy::vlite::outbound::UdpProtocolConfig as OutboundUdpProtocolConfig;

const VLITE_DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(600);
const VLITE_UDPUNI_RETRY_INTERVAL: Duration = Duration::from_millis(250);
const VLITE_UDPUNI_MAX_RETRIES: usize = 300;
const VLITE_PING_INTERVAL: Duration = Duration::from_secs(5);
const VLITE_SMUX_NOP_INTERVAL: Duration = Duration::from_secs(30);
const VLITE_MAX_PACKET_SIZE: usize = 65_535;
const VLITE_MAX_UNI_SESSIONS: usize = 1024;
const VLITE_MAX_CLIENT_RELAYS_PER_SESSION: usize = 1024;

// ============================================================================
// Unified Sans-IO Carrier (Layers 4 + 5 + 6: DTLS 1.2 PSK + Dynamic FEC + SCTP)
// ============================================================================

/// Application-facing events emitted by [`VliteCarrier`].
#[derive(Debug)]
pub enum CarrierAppEvent {
    Connected,
    ControlMessage(Vec<u8>),
    FastPathData { channel: u16, payload: Vec<u8> },
    Closed,
}

/// Sans-IO composition of Layer 4 (DTLS 1.2 PSK), Layer 5 (optional Dynamic RS FEC),
/// and Layer 6 (`FilteredConn` + `sctp-proto`).
pub struct VliteCarrier {
    is_client: bool,
    dtls: DtlsEndpoint,
    fec: Option<(FecTxChunker, FecRxReassembler)>,
    sctp: Option<SctpLayer>,
    pending_ctl_before_sctp: VecDeque<Vec<u8>>,
    underlay_tx: VecDeque<Vec<u8>>,
    app_events: VecDeque<CarrierAppEvent>,
}

impl VliteCarrier {
    pub fn new_client(password: &[u8], enable_fec: bool, now: Instant) -> Self {
        let dtls = DtlsEndpoint::new_client(password, now);
        let fec = enable_fec.then(|| (FecTxChunker::new(), FecRxReassembler::new()));
        let mut carrier = Self {
            is_client: true,
            dtls,
            fec,
            sctp: None,
            pending_ctl_before_sctp: VecDeque::new(),
            underlay_tx: VecDeque::new(),
            app_events: VecDeque::new(),
        };
        carrier.drain_all(now);
        carrier
    }

    pub fn new_server(password: &[u8], enable_fec: bool, now: Instant) -> V2Result<Self> {
        let dtls = DtlsEndpoint::new_server(password, now)?;
        let fec = enable_fec.then(|| (FecTxChunker::new(), FecRxReassembler::new()));
        let mut carrier = Self {
            is_client: false,
            dtls,
            fec,
            sctp: Some(SctpLayer::new_server()),
            pending_ctl_before_sctp: VecDeque::new(),
            underlay_tx: VecDeque::new(),
            app_events: VecDeque::new(),
        };
        carrier.drain_all(now);
        Ok(carrier)
    }

    pub fn is_dtls_connected(&self) -> bool {
        self.dtls.is_connected()
    }

    pub fn is_sctp_connected(&self) -> bool {
        self.sctp.as_ref().is_some_and(SctpLayer::is_connected)
    }

    pub fn packet_stats(&self) -> (u64, u64) {
        self.sctp.as_ref().map_or((0, 0), SctpLayer::packet_stats)
    }

    pub fn next_dtls_timeout(&self) -> Option<Instant> {
        self.dtls.next_timeout()
    }

    pub fn next_sctp_timeout(&self) -> Option<Instant> {
        self.sctp.as_ref().and_then(SctpLayer::poll_timeout)
    }

    pub fn on_underlay_rx(&mut self, raw_dtls: &[u8], now: Instant) -> V2Result<()> {
        self.dtls.handle_packet(raw_dtls, now)?;
        self.drain_all(now);
        Ok(())
    }

    pub fn on_dtls_timeout(&mut self, now: Instant) -> V2Result<()> {
        self.dtls.handle_timeout(now)?;
        self.drain_all(now);
        Ok(())
    }

    pub fn on_sctp_timeout(&mut self, now: Instant) {
        if let Some(ref mut sctp) = self.sctp {
            sctp.handle_timeout(now);
        }
        self.drain_all(now);
    }

    pub fn on_fec_tick(&mut self, now: Instant) {
        if !self.dtls.is_connected() {
            return;
        }
        let parities = match self.fec {
            Some((ref mut tx, _)) => tx.on_epoch_tick().unwrap_or_default(),
            None => return,
        };
        for shard in parities {
            let _ = self.dtls.send_application_data(&shard, now);
        }
        self.drain_all(now);
    }

    pub fn send_control(&mut self, msg: Vec<u8>, now: Instant) {
        if let Some(ref mut sctp) = self.sctp {
            sctp.send_control(msg, now);
        } else {
            self.pending_ctl_before_sctp.push_back(msg);
        }
        self.drain_all(now);
    }

    pub fn send_fast_path(&mut self, channel: u16, payload: &[u8], now: Instant) {
        if let Some(ref mut sctp) = self.sctp {
            sctp.send_fast_path(channel, payload);
        }
        self.drain_all(now);
    }

    pub fn send_smux_nop(&mut self, now: Instant) {
        if let Some(ref mut sctp) = self.sctp {
            sctp.send_smux_nop(now);
        }
        self.drain_all(now);
    }

    pub fn close(&mut self, now: Instant) {
        self.dtls.close(now);
        self.drain_all(now);
    }

    pub fn poll_underlay_tx(&mut self) -> Option<Vec<u8>> {
        self.underlay_tx.pop_front()
    }

    pub fn poll_app_event(&mut self) -> Option<CarrierAppEvent> {
        self.app_events.pop_front()
    }

    fn send_filtered_down(&mut self, filtered_pkt: Vec<u8>, now: Instant) {
        if let Some((ref mut fec_tx, _)) = self.fec {
            if let Ok(frames) = fec_tx.push_data(&filtered_pkt) {
                for frame in frames {
                    let _ = self.dtls.send_application_data(&frame, now);
                }
            }
        } else {
            let _ = self.dtls.send_application_data(&filtered_pkt, now);
        }
    }

    fn drain_all(&mut self, now: Instant) {
        loop {
            let mut progressed = false;

            // 1. Drain DTLS events
            while let Some(ev) = self.dtls.poll_event() {
                progressed = true;
                match ev {
                    DtlsEvent::Transmit(pkt) => {
                        self.underlay_tx.push_back(pkt);
                    }
                    DtlsEvent::Connected => {
                        if self.is_client && self.sctp.is_none() {
                            if let Ok(mut sctp) = SctpLayer::new_client(now) {
                                while let Some(msg) = self.pending_ctl_before_sctp.pop_front() {
                                    sctp.send_control(msg, now);
                                }
                                self.sctp = Some(sctp);
                            }
                        }
                    }
                    DtlsEvent::ApplicationData(plain) => {
                        let filtered_pkts = if let Some((_, ref mut fec_rx)) = self.fec {
                            fec_rx.push_packet(&plain, now).unwrap_or_default()
                        } else {
                            vec![plain]
                        };
                        if let Some(ref mut sctp) = self.sctp {
                            for fp in filtered_pkts {
                                sctp.handle_filtered_packet(&fp, now);
                            }
                        }
                    }
                    DtlsEvent::Closed => {
                        self.app_events.push_back(CarrierAppEvent::Closed);
                    }
                }
            }

            // 2. Drain SCTP events
            let mut to_send_down = Vec::new();
            if let Some(ref mut sctp) = self.sctp {
                while let Some(ev) = sctp.poll_event() {
                    progressed = true;
                    match ev {
                        SctpLayerEvent::TransmitFiltered(pkt) => {
                            to_send_down.push(pkt);
                        }
                        SctpLayerEvent::Connected => {
                            self.app_events.push_back(CarrierAppEvent::Connected);
                        }
                        SctpLayerEvent::ControlMessage(msg) => {
                            self.app_events.push_back(CarrierAppEvent::ControlMessage(msg));
                        }
                        SctpLayerEvent::FastPathData { channel, payload } => {
                            self.app_events
                                .push_back(CarrierAppEvent::FastPathData { channel, payload });
                        }
                        SctpLayerEvent::Closed => {
                            self.app_events.push_back(CarrierAppEvent::Closed);
                        }
                    }
                }
            }
            for pkt in to_send_down {
                self.send_filtered_down(pkt, now);
            }

            if !progressed {
                break;
            }
        }
    }
}

// ============================================================================
// Raw UDP / Stream Framing Helpers (identical to `UdpSessionStream` contract)
// ============================================================================

async fn write_framed_datagram<W: tokio::io::AsyncWrite + Unpin>(
    writer: &mut W,
    pkt: &[u8],
) -> V2Result<()> {
    if pkt.len() > VLITE_MAX_PACKET_SIZE {
        return Err(V2Error::protocol("VLite UDP datagram exceeds 65535 bytes"));
    }
    let len = pkt.len() as u16;
    let mut frame = Vec::with_capacity(2 + pkt.len());
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(pkt);
    writer.write_all(&frame).await?;
    writer.flush().await?;
    Ok(())
}

async fn read_framed_datagram<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut R,
) -> V2Result<Option<Vec<u8>>> {
    let mut len_b = [0u8; 2];
    match reader.read_exact(&mut len_b).await {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(V2Error::Io(e)),
    }
    let len = u16::from_be_bytes(len_b) as usize;
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).await?;
    Ok(Some(buf))
}

async fn write_wire_packet<W: tokio::io::AsyncWrite + Unpin>(
    writer: &mut W,
    mut pkt: Vec<u8>,
    scrambler: Option<&PacketScrambler>,
    raw_udp: bool,
) -> V2Result<()> {
    if let Some(sc) = scrambler {
        sc.mask_in_place(&mut pkt);
    }
    if raw_udp {
        writer.write_all(&pkt).await?;
        writer.flush().await?;
        Ok(())
    } else {
        write_framed_datagram(writer, &pkt).await
    }
}

async fn read_wire_packet<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut [u8],
    scrambler: Option<&PacketScrambler>,
    raw_udp: bool,
) -> V2Result<Option<Vec<u8>>> {
    let mut pkt = if raw_udp {
        let n = reader.read(buf).await?;
        if n == 0 {
            return Ok(None);
        }
        buf[..n].to_vec()
    } else {
        let Some(p) = read_framed_datagram(reader).await? else {
            return Ok(None);
        };
        p
    };
    if let Some(sc) = scrambler {
        sc.unmask_in_place(&mut pkt);
    }
    Ok(Some(pkt))
}

// ============================================================================
// Server-Side Session Runner (Layers 4..7 + Per-Client-Src `InboundUdpRelay`)
// ============================================================================

#[derive(Clone)]
struct ServerSessionConfig {
    password: Vec<u8>,
    enable_fec: bool,
    enable_renegotiation: bool,
    idle_timeout: Duration,
}

enum ServerUnderlayMsg {
    /// Incoming DTLS datagram (already unmasked and past Layer 3 UdpUni filter).
    RxPacket(Vec<u8>),
    /// Attach/replace the active underlay TX sender (for `enable_stabilization` NAT rebinding).
    AttachTx {
        tx: mpsc::Sender<Vec<u8>>,
        full_rehandshake: bool,
    },
    /// Underlay EOF (only closes the session if `!enable_stabilization`).
    UnderlayClosed,
}

struct PerClientRelayHandle {
    relay: InboundUdpRelay,
    last_seen: Instant,
}

/// Shared `UnifiedConnection` server session handle stored per `ConnID[24]`.
struct UnifiedServerSession {
    cmd_tx: mpsc::Sender<ServerUnderlayMsg>,
    replay: Mutex<AntiReplaySet>,
    last_iter: Mutex<i32>,
    last_seen: Mutex<Instant>,
}

async fn run_server_session(
    cfg: ServerSessionConfig,
    ctx: SessionContext,
    dispatcher: Arc<dyn Dispatcher>,
    mut cmd_rx: mpsc::Receiver<ServerUnderlayMsg>,
    mut underlay_tx: mpsc::Sender<Vec<u8>>,
    stabilized: bool,
    initial_packet: Option<Vec<u8>>,
) -> V2Result<()> {
    let mut carrier = VliteCarrier::new_server(&cfg.password, cfg.enable_fec, Instant::now())?;
    let mut proto = VliteServerProtocol::new();
    let (reply_tx, mut reply_rx) = mpsc::channel::<(SocketAddr, SocketAddr, Vec<u8>)>(512);
    let mut relays: HashMap<SocketAddr, PerClientRelayHandle> = HashMap::new();

    if let Some(pkt) = initial_packet {
        let _ = carrier.on_underlay_rx(&pkt, Instant::now());
    }

    let mut fec_interval = tokio::time::interval(TX_EPOCH_DURATION);
    fec_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let mut last_activity = Instant::now();
    let mut closed = false;

    loop {
        // Flush any pending DTLS packets to active underlay
        while let Some(pkt) = carrier.poll_underlay_tx() {
            if underlay_tx.try_send(pkt).is_err() && !stabilized {
                closed = true;
                break;
            }
        }
        if closed {
            break;
        }

        // Drain application events from SCTP/FilteredConn into Layer 7 server protocol
        while let Some(ev) = carrier.poll_app_event() {
            let now = Instant::now();
            match ev {
                CarrierAppEvent::Connected => {}
                CarrierAppEvent::Closed => {
                    closed = true;
                    break;
                }
                CarrierAppEvent::ControlMessage(raw) => {
                    let (sent, recv) = carrier.packet_stats();
                    if let Ok(step) = proto.on_control_message(&raw, sent, recv) {
                        for reply_ctl in step.control_tx {
                            carrier.send_control(reply_ctl, now);
                        }
                        if let Some((client_src, remote_dst, payload)) = step.dispatch {
                            dispatch_server_udp(
                                &ctx,
                                &dispatcher,
                                &mut relays,
                                &reply_tx,
                                client_src,
                                remote_dst,
                                &payload,
                            )
                            .await;
                        }
                    }
                }
                CarrierAppEvent::FastPathData { channel, payload } => {
                    if let Some((client_src, remote_dst, payload)) =
                        proto.on_fast_path(channel, payload)
                    {
                        dispatch_server_udp(
                            &ctx,
                            &dispatcher,
                            &mut relays,
                            &reply_tx,
                            client_src,
                            remote_dst,
                            &payload,
                        )
                        .await;
                    }
                }
            }
        }
        // Flush any packets generated by Layer 7 processing
        while let Some(pkt) = carrier.poll_underlay_tx() {
            if underlay_tx.try_send(pkt).is_err() && !stabilized {
                closed = true;
                break;
            }
        }
        if closed {
            break;
        }

        // Compute nearest deadline across DTLS, SCTP, and session idle timeout
        let idle_deadline = last_activity + cfg.idle_timeout;
        let next_dtls = carrier.next_dtls_timeout();
        let next_sctp = carrier.next_sctp_timeout();
        let nearest = [Some(idle_deadline), next_dtls, next_sctp]
            .into_iter()
            .flatten()
            .min()
            .unwrap_or(idle_deadline);
        let sleep_dur = nearest.saturating_duration_since(Instant::now());

        tokio::select! {
            () = ctx.cancel.cancelled() => {
                carrier.close(Instant::now());
                while let Some(pkt) = carrier.poll_underlay_tx() {
                    let _ = underlay_tx.try_send(pkt);
                }
                break;
            }
            maybe_cmd = cmd_rx.recv() => {
                let Some(cmd) = maybe_cmd else {
                    break;
                };
                let now = Instant::now();
                match cmd {
                    ServerUnderlayMsg::RxPacket(pkt) => {
                        last_activity = now;
                        if carrier.on_underlay_rx(&pkt, now).is_err() {
                            if !stabilized {
                                break;
                            }
                        }
                    }
                    ServerUnderlayMsg::AttachTx { tx, full_rehandshake } => {
                        last_activity = now;
                        underlay_tx = tx;
                        if full_rehandshake && cfg.enable_renegotiation {
                            if let Ok(fresh) = VliteCarrier::new_server(&cfg.password, cfg.enable_fec, now) {
                                carrier = fresh;
                            }
                        }
                    }
                    ServerUnderlayMsg::UnderlayClosed => {
                        if !stabilized {
                            break;
                        }
                    }
                }
            }
            maybe_reply = reply_rx.recv() => {
                if let Some((client_src, remote_src, payload)) = maybe_reply {
                    let now = Instant::now();
                    last_activity = now;
                    if let Ok(out) = proto.encode_reply(client_src, remote_src, payload) {
                        for ctl in out.control_tx {
                            carrier.send_control(ctl, now);
                        }
                        if let Some((channel, data)) = out.fast_path_tx {
                            carrier.send_fast_path(channel, &data, now);
                        }
                    }
                }
            }
            _ = fec_interval.tick(), if cfg.enable_fec => {
                carrier.on_fec_tick(Instant::now());
            }
            () = tokio::time::sleep(sleep_dur) => {
                let now = Instant::now();
                if now >= idle_deadline {
                    break;
                }
                if next_dtls.is_some_and(|t| now >= t) {
                    if carrier.on_dtls_timeout(now).is_err() && !stabilized {
                        break;
                    }
                }
                if next_sctp.is_some_and(|t| now >= t) {
                    carrier.on_sctp_timeout(now);
                }
                // Reap stale per-client-src relays and notify client with ChannelDestroy
                let expired: Vec<SocketAddr> = relays
                    .iter()
                    .filter_map(|(&src, h)| {
                        (now.saturating_duration_since(h.last_seen) >= cfg.idle_timeout)
                            .then_some(src)
                    })
                    .collect();
                for src in expired {
                    if let Some(h) = relays.remove(&src) {
                        h.relay.close_uplinks().await;
                    }
                    for destroy_msg in proto.destroy_client_src(src) {
                        carrier.send_control(destroy_msg, now);
                    }
                }
            }
        }
    }

    for (_, h) in relays {
        h.relay.close_uplinks().await;
    }
    Ok(())
}

async fn dispatch_server_udp(
    ctx: &SessionContext,
    dispatcher: &Arc<dyn Dispatcher>,
    relays: &mut HashMap<SocketAddr, PerClientRelayHandle>,
    reply_tx: &mpsc::Sender<(SocketAddr, SocketAddr, Vec<u8>)>,
    client_src: SocketAddr,
    remote_dst: SocketAddr,
    payload: &[u8],
) {
    let now = Instant::now();
    if !relays.contains_key(&client_src) {
        if relays.len() >= VLITE_MAX_CLIENT_RELAYS_PER_SESSION {
            if let Some(oldest) = relays
                .iter()
                .min_by_key(|(_, h)| h.last_seen)
                .map(|(&k, _)| k)
            {
                if let Some(removed) = relays.remove(&oldest) {
                    removed.relay.close_uplinks().await;
                }
            }
        }
        let (relay, mut resp_rx) = InboundUdpRelay::new_bounded(
            ctx.clone(),
            Arc::clone(dispatcher),
            PacketAddrType::Packet,
        );
        let rtx = reply_tx.clone();
        tokio::spawn(async move {
            while let Some((src_dest, data)) = resp_rx.recv().await {
                if let Some(remote_sa) = src_dest.to_socket_addr() {
                    if rtx.send((client_src, remote_sa, data)).await.is_err() {
                        break;
                    }
                }
            }
        });
        relays.insert(
            client_src,
            PerClientRelayHandle {
                relay,
                last_seen: now,
            },
        );
    }

    if let Some(handle) = relays.get_mut(&client_src) {
        handle.last_seen = now;
        let dest = Destination::from_socket_addr(Network::Udp, remote_dst);
        let _ = handle.relay.dispatch_packet(dest, payload).await;
    }
}

// ============================================================================
// `VliteInbound` (`v2ray.core.proxy.vlite.inbound.UDPProtocolConfig`)
// ============================================================================

pub struct VliteInbound {
    password: Vec<u8>,
    scrambler: Option<PacketScrambler>,
    header_codec: HeaderHolderCodec,
    packet_armor: Option<PacketArmor>,
    enable_fec: bool,
    enable_stabilization: bool,
    enable_renegotiation: bool,
    uni_sessions: Arc<Mutex<HashMap<[u8; 24], Arc<UnifiedServerSession>>>>,
    instance: InstanceHandle,
}

impl VliteInbound {
    pub fn new(cfg: &InboundUdpProtocolConfig, instance: InstanceHandle) -> V2Result<Self> {
        if cfg.password.is_empty() {
            return Err(V2Error::config("VLite inbound password must not be empty"));
        }
        if cfg.enable_stabilization
            && cfg.handshake_masking_padding_size != 0
            && (cfg.handshake_masking_padding_size as usize) < PACKET_ARMOR_MIN_TOKEN_LEN
        {
            return Err(V2Error::config(format!(
                "VLite handshake_masking_padding_size ({}) must be 0 or >= {}",
                cfg.handshake_masking_padding_size, PACKET_ARMOR_MIN_TOKEN_LEN
            )));
        }
        let scrambler = cfg
            .scramble_packet
            .then(|| PacketScrambler::new(&cfg.password));
        let packet_armor = (cfg.enable_stabilization && cfg.handshake_masking_padding_size != 0)
            .then(|| PacketArmor::new(&cfg.password, false));

        Ok(Self {
            password: cfg.password.as_bytes().to_vec(),
            scrambler,
            header_codec: HeaderHolderCodec::new(&cfg.password),
            packet_armor,
            enable_fec: cfg.enable_fec,
            enable_stabilization: cfg.enable_stabilization,
            enable_renegotiation: cfg.enable_renegotiation,
            uni_sessions: Arc::new(Mutex::new(HashMap::new())),
            instance,
        })
    }

    fn policy(&self) -> SessionPolicy {
        self.instance
            .get_feature::<dyn PolicyManager>()
            .map_or_else(SessionPolicy::default, |pm| pm.for_level(0))
    }

    fn get_or_spawn_uni_session(
        &self,
        holder: &HttpHeaderHolder,
        ctx: SessionContext,
        dispatcher: Arc<dyn Dispatcher>,
        tx: mpsc::Sender<Vec<u8>>,
        idle_timeout: Duration,
    ) -> Option<(Arc<UnifiedServerSession>, bool)> {
        let mut guard = self.uni_sessions.lock();
        let now = Instant::now();

        if guard.len() >= VLITE_MAX_UNI_SESSIONS && !guard.contains_key(&holder.conn_id) {
            guard.retain(|_, s| {
                !s.cmd_tx.is_closed()
                    && now.saturating_duration_since(*s.last_seen.lock()) < idle_timeout
            });
        }

        let mut iter = holder.conn_iter;
        let mut full_rehandshake = false;
        if iter < -1 {
            iter = -iter;
            full_rehandshake = true;
        }

        if let Some(existing) = guard.get(&holder.conn_id) {
            if !existing.cmd_tx.is_closed() {
                if !existing.replay.lock().check_and_insert(holder.rand) {
                    return None;
                }
                *existing.last_seen.lock() = now;
                let mut last_iter = existing.last_iter.lock();
                if iter > *last_iter {
                    *last_iter = iter;
                    let _ = existing.cmd_tx.try_send(ServerUnderlayMsg::AttachTx {
                        tx,
                        full_rehandshake,
                    });
                }
                return Some((Arc::clone(existing), false));
            }
        }

        let mut replay = AntiReplaySet::new(Duration::from_secs(120));
        if !replay.check_and_insert(holder.rand) {
            return None;
        }

        let (cmd_tx, cmd_rx) = mpsc::channel(256);
        let session = Arc::new(UnifiedServerSession {
            cmd_tx,
            replay: Mutex::new(replay),
            last_iter: Mutex::new(iter),
            last_seen: Mutex::new(now),
        });
        guard.insert(holder.conn_id, Arc::clone(&session));
        drop(guard);

        let session_cfg = ServerSessionConfig {
            password: self.password.clone(),
            enable_fec: self.enable_fec,
            enable_renegotiation: self.enable_renegotiation,
            idle_timeout,
        };
        let sessions_ref = Arc::clone(&self.uni_sessions);
        let cid = holder.conn_id;
        tokio::spawn(async move {
            let _ = run_server_session(session_cfg, ctx, dispatcher, cmd_rx, tx, true, None).await;
            sessions_ref.lock().remove(&cid);
        });

        Some((session, true))
    }
}

#[async_trait]
impl InboundProxy for VliteInbound {
    fn supported_networks(&self) -> &'static [Network] {
        &[Network::Udp]
    }

    async fn process(
        &self,
        mut ctx: SessionContext,
        network: Network,
        conn: BoxedTransportStream,
        meta: ConnectionMeta,
        dispatcher: Arc<dyn Dispatcher>,
    ) -> V2Result<()> {
        if ctx.inbound.is_none() {
            let mut info = InboundSessionInfo::new("vlite-in");
            info.source = meta
                .remote_addr
                .map(|sa| Destination::from_socket_addr(network, sa));
            ctx.inbound = Some(info);
        }

        let raw_udp = network == Network::Udp;
        let policy = self.policy();
        let idle_timeout = policy
            .timeouts
            .connection_idle
            .max(VLITE_DEFAULT_IDLE_TIMEOUT);

        let (mut reader, mut writer) = tokio::io::split(conn);
        let mut rx_buf = vec![0u8; 65_536];

        // Read packet #1 (unmasking Layer 2 if scramble_packet is enabled).
        // Unlike Go v2ray-core, we do NOT lose packet #1 when `!enable_stabilization`!
        let Some(first_pkt) =
            read_wire_packet(&mut reader, &mut rx_buf, self.scrambler.as_ref(), raw_udp).await?
        else {
            return Ok(());
        };

        let (tx_out, mut tx_out_rx) = mpsc::channel::<Vec<u8>>(256);
        let scrambler_tx = self.scrambler.clone();
        let writer_cancel = CancellationToken::new();
        let writer_cancel_child = writer_cancel.clone();
        let writer_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    () = writer_cancel_child.cancelled() => break,
                    maybe_pkt = tx_out_rx.recv() => {
                        let Some(pkt) = maybe_pkt else { break; };
                        if write_wire_packet(&mut writer, pkt, scrambler_tx.as_ref(), raw_udp).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });

        let result = if !self.enable_stabilization {
            let (cmd_tx, cmd_rx) = mpsc::channel(256);
            let session_cfg = ServerSessionConfig {
                password: self.password.clone(),
                enable_fec: self.enable_fec,
                enable_renegotiation: self.enable_renegotiation,
                idle_timeout,
            };
            let sess_ctx = ctx.clone();
            let sess_handle = tokio::spawn(run_server_session(
                session_cfg,
                sess_ctx,
                dispatcher,
                cmd_rx,
                tx_out,
                false,
                Some(first_pkt),
            ));

            loop {
                tokio::select! {
                    () = ctx.cancel.cancelled() => break,
                    res = read_wire_packet(&mut reader, &mut rx_buf, self.scrambler.as_ref(), raw_udp) => {
                        match res {
                            Ok(Some(pkt)) => {
                                if cmd_tx.send(ServerUnderlayMsg::RxPacket(pkt)).await.is_err() {
                                    break;
                                }
                            }
                            Ok(None) | Err(_) => {
                                let _ = cmd_tx.send(ServerUnderlayMsg::UnderlayClosed).await;
                                break;
                            }
                        }
                    }
                }
            }
            drop(cmd_tx);
            let _ = sess_handle.await;
            Ok(())
        } else {
            // Layer 3 `UdpUni` handshake validation on packet #1
            let init_token = if let Some(ref armor) = self.packet_armor {
                match armor.unpack(&first_pkt) {
                    Ok(t) => t,
                    Err(_) => {
                        writer_cancel.cancel();
                        let _ = writer_task.await;
                        return Err(V2Error::crypto("VLite UdpUni PacketArmor unpack failed"));
                    }
                }
            } else {
                first_pkt.clone()
            };

            let Some(holder) = self.header_codec.open(&init_token) else {
                writer_cancel.cancel();
                let _ = writer_task.await;
                return Err(V2Error::crypto("VLite UdpUni token validation failed"));
            };

            let Some((session, _is_new)) = self.get_or_spawn_uni_session(
                &holder,
                ctx.clone(),
                dispatcher,
                tx_out.clone(),
                idle_timeout,
            ) else {
                writer_cancel.cancel();
                let _ = writer_task.await;
                return Err(V2Error::crypto("VLite UdpUni replayed handshake rejected"));
            };

            // Immediately echo back the validated token so both Rust and Go clients finish
            // UdpUni in 1 RTT without waiting for the 250ms retransmit!
            let echo_pkt = if let Some(ref armor) = self.packet_armor {
                armor.pack(&init_token, first_pkt.len())?
            } else {
                init_token.clone()
            };
            let _ = tx_out.send(echo_pkt).await;

            // Forward subsequent packets, echoing & swallowing duplicate handshake tokens
            // within the first 300 packets (matching Go `udpunis.go:107-128`).
            let mut recv_count = 0usize;
            loop {
                tokio::select! {
                    () = ctx.cancel.cancelled() => break,
                    res = read_wire_packet(&mut reader, &mut rx_buf, self.scrambler.as_ref(), raw_udp) => {
                        let pkt = match res {
                            Ok(Some(p)) => p,
                            Ok(None) | Err(_) => {
                                let _ = session.cmd_tx.send(ServerUnderlayMsg::UnderlayClosed).await;
                                break;
                            }
                        };
                        recv_count = recv_count.saturating_add(1);
                        if recv_count <= UDP_UNI_DUPLICATE_FILTER_PACKETS {
                            if let Some(ref armor) = self.packet_armor {
                                if let Ok(unpacked) = armor.unpack(&pkt) {
                                    if unpacked == init_token {
                                        if let Ok(re_echo) = armor.pack(&unpacked, pkt.len()) {
                                            let _ = tx_out.try_send(re_echo);
                                        }
                                        continue;
                                    }
                                }
                            } else if pkt == init_token {
                                let _ = tx_out.try_send(init_token.clone());
                                continue;
                            }
                        }
                        *session.last_seen.lock() = Instant::now();
                        if session.cmd_tx.send(ServerUnderlayMsg::RxPacket(pkt)).await.is_err() {
                            break;
                        }
                    }
                }
            }
            Ok(())
        };

        writer_cancel.cancel();
        let _ = writer_task.await;
        result
    }
}

// ============================================================================
// `VliteOutbound` (`v2ray.core.proxy.vlite.outbound.UDPProtocolConfig`)
// ============================================================================

enum VliteUnderlay {
    Datagram(BoxedPacketConn, Destination),
    RawUdpStream(BoxedTransportStream),
}

enum ClientTunnelCmd {
    SendUdp {
        local_port: u16,
        dest: SocketAddr,
        payload: Vec<u8>,
    },
    RegisterFlow {
        local_port: u16,
        rx_tx: mpsc::Sender<(SocketAddr, Vec<u8>)>,
    },
    UnregisterFlow {
        local_port: u16,
    },
}

struct ActiveClientTunnel {
    cmd_tx: mpsc::Sender<ClientTunnelCmd>,
    dead: Arc<AtomicBool>,
}

pub struct VliteOutbound {
    server_dest: Destination,
    password: Vec<u8>,
    scrambler: Option<PacketScrambler>,
    header_codec: HeaderHolderCodec,
    packet_armor: Option<PacketArmor>,
    handshake_padding_size: usize,
    enable_fec: bool,
    enable_stabilization: bool,
    enable_renegotiation: bool,
    next_local_port: AtomicU16,
    tunnel: AsyncMutex<Option<Arc<ActiveClientTunnel>>>,
    instance: InstanceHandle,
}

impl VliteOutbound {
    pub fn new(cfg: &OutboundUdpProtocolConfig, instance: InstanceHandle) -> V2Result<Self> {
        let pb_addr = cfg
            .address
            .as_ref()
            .ok_or_else(|| V2Error::config("VLite outbound requires server address"))?;
        let addr = Address::from_proto(pb_addr)?;
        let port = u16::try_from(cfg.port)
            .map_err(|_| V2Error::config("VLite outbound port out of u16 range"))?;
        if port == 0 {
            return Err(V2Error::config("VLite outbound port must be non-zero"));
        }
        if cfg.password.is_empty() {
            return Err(V2Error::config("VLite outbound password must not be empty"));
        }
        if cfg.enable_stabilization
            && cfg.handshake_masking_padding_size != 0
            && (cfg.handshake_masking_padding_size as usize) < PACKET_ARMOR_MIN_TOKEN_LEN
        {
            return Err(V2Error::config(format!(
                "VLite handshake_masking_padding_size ({}) must be 0 or >= {}",
                cfg.handshake_masking_padding_size, PACKET_ARMOR_MIN_TOKEN_LEN
            )));
        }

        let scrambler = cfg
            .scramble_packet
            .then(|| PacketScrambler::new(&cfg.password));
        let packet_armor = (cfg.enable_stabilization && cfg.handshake_masking_padding_size != 0)
            .then(|| PacketArmor::new(&cfg.password, true));

        Ok(Self {
            server_dest: Destination::udp(addr, port),
            password: cfg.password.as_bytes().to_vec(),
            scrambler,
            header_codec: HeaderHolderCodec::new(&cfg.password),
            packet_armor,
            handshake_padding_size: cfg.handshake_masking_padding_size as usize,
            enable_fec: cfg.enable_fec,
            enable_stabilization: cfg.enable_stabilization,
            enable_renegotiation: cfg.enable_renegotiation,
            next_local_port: AtomicU16::new(1000),
            tunnel: AsyncMutex::new(None),
            instance,
        })
    }

    fn policy(&self) -> SessionPolicy {
        self.instance
            .get_feature::<dyn PolicyManager>()
            .map_or_else(SessionPolicy::default, |pm| pm.for_level(0))
    }

    fn alloc_virtual_port(&self) -> u16 {
        loop {
            let p = self.next_local_port.fetch_add(1, Ordering::Relaxed);
            if p != 0 {
                return p;
            }
        }
    }

    async fn open_underlay(
        &self,
        ctx: &SessionContext,
        dialer: &dyn Dialer,
    ) -> V2Result<VliteUnderlay> {
        if let Ok(pc) = dialer.dial_udp(ctx).await {
            return Ok(VliteUnderlay::Datagram(pc, self.server_dest.clone()));
        }
        let (stream, _meta) = dialer.dial(ctx, self.server_dest.clone()).await?;
        Ok(VliteUnderlay::RawUdpStream(stream))
    }

    async fn ensure_tunnel(
        &self,
        ctx: &SessionContext,
        dialer: &dyn Dialer,
    ) -> V2Result<Arc<ActiveClientTunnel>> {
        let mut guard = self.tunnel.lock().await;
        if let Some(ref existing) = *guard {
            if !existing.dead.load(Ordering::Acquire) && !existing.cmd_tx.is_closed() {
                return Ok(Arc::clone(existing));
            }
        }

        let underlay = self.open_underlay(ctx, dialer).await?;
        let (wire_tx, mut wire_tx_rx) = mpsc::channel::<Vec<u8>>(256);
        let (wire_rx_tx, mut wire_rx) = mpsc::channel::<Vec<u8>>(256);
        let scrambler = self.scrambler.clone();

        // Spawn underlay I/O tasks bridging Datagram or RawUdpStream to masked packet channels
        match underlay {
            VliteUnderlay::Datagram(pc, srv_dest) => {
                let pc = Arc::new(pc);
                let pc_tx = Arc::clone(&pc);
                let sc_tx = scrambler.clone();
                tokio::spawn(async move {
                    while let Some(mut pkt) = wire_tx_rx.recv().await {
                        if let Some(ref sc) = sc_tx {
                            sc.mask_in_place(&mut pkt);
                        }
                        if pc_tx.send_to(&pkt, &srv_dest).await.is_err() {
                            break;
                        }
                    }
                });
                let sc_rx = scrambler.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 65_536];
                    loop {
                        match pc.recv_from(&mut buf).await {
                            Ok((0, _)) | Err(_) => break,
                            Ok((n, _)) => {
                                let mut pkt = buf[..n].to_vec();
                                if let Some(ref sc) = sc_rx {
                                    sc.unmask_in_place(&mut pkt);
                                }
                                if wire_rx_tx.send(pkt).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
            VliteUnderlay::RawUdpStream(stream) => {
                let (mut s_read, mut s_write) = tokio::io::split(stream);
                let sc_tx = scrambler.clone();
                tokio::spawn(async move {
                    while let Some(pkt) = wire_tx_rx.recv().await {
                        if write_wire_packet(&mut s_write, pkt, sc_tx.as_ref(), true)
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                });
                let sc_rx = scrambler.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 65_536];
                    while let Ok(Some(pkt)) =
                        read_wire_packet(&mut s_read, &mut buf, sc_rx.as_ref(), true).await
                    {
                        if wire_rx_tx.send(pkt).await.is_err() {
                            break;
                        }
                    }
                });
            }
        }

        // Perform Layer 3 `UdpUni` handshake if `enable_stabilization` is enabled!
        let mut init_buf: Option<Vec<u8>> = None;
        let mut filter_token: Option<Vec<u8>> = None;
        if self.enable_stabilization {
            let mut conn_id = [0u8; 24];
            rand::thread_rng().fill_bytes(&mut conn_id);
            let holder = HttpHeaderHolder::new_now(conn_id, -1);
            let token_bytes = self.header_codec.seal(&holder).into_bytes();
            filter_token = Some(token_bytes.clone());

            let make_hs_pkt = |armor: &Option<PacketArmor>, pad: usize, tok: &[u8]| -> V2Result<Vec<u8>> {
                if let Some(ref a) = armor {
                    a.pack(tok, pad)
                } else {
                    Ok(tok.to_vec())
                }
            };

            let first_hs = make_hs_pkt(&self.packet_armor, self.handshake_padding_size, &token_bytes)?;
            wire_tx
                .send(first_hs)
                .await
                .map_err(|_| V2Error::PipeClosed)?;

            let mut retry_tick = tokio::time::interval(VLITE_UDPUNI_RETRY_INTERVAL);
            retry_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            retry_tick.tick().await; // consume immediate tick

            let mut retries = 0usize;
            let mut done = false;
            while retries < VLITE_UDPUNI_MAX_RETRIES {
                tokio::select! {
                    _ = retry_tick.tick() => {
                        retries += 1;
                        let pkt = make_hs_pkt(&self.packet_armor, self.handshake_padding_size, &token_bytes)?;
                        if wire_tx.send(pkt).await.is_err() {
                            return Err(V2Error::PipeClosed);
                        }
                    }
                    maybe_rx = wire_rx.recv() => {
                        let Some(rx_pkt) = maybe_rx else {
                            return Err(V2Error::PipeClosed);
                        };
                        if let Some(ref armor) = self.packet_armor {
                            match armor.unpack(&rx_pkt) {
                                Ok(_unpacked) => {
                                    done = true;
                                    break;
                                }
                                Err(_) => continue,
                            }
                        } else {
                            if rx_pkt != token_bytes {
                                init_buf = Some(rx_pkt);
                            }
                            done = true;
                            break;
                        }
                    }
                }
            }
            if !done {
                return Err(V2Error::Timeout);
            }
        }

        let (cmd_tx, cmd_rx) = mpsc::channel(256);
        let dead = Arc::new(AtomicBool::new(false));
        let active = Arc::new(ActiveClientTunnel {
            cmd_tx,
            dead: Arc::clone(&dead),
        });

        let password = self.password.clone();
        let enable_fec = self.enable_fec;
        let _enable_reneg = self.enable_renegotiation;
        let armor_filter = self.packet_armor.clone();
        let idle_timeout = self
            .policy()
            .timeouts
            .connection_idle
            .max(VLITE_DEFAULT_IDLE_TIMEOUT);

        tokio::spawn(async move {
            run_client_tunnel(
                password,
                enable_fec,
                idle_timeout,
                cmd_rx,
                wire_tx,
                wire_rx,
                init_buf,
                filter_token,
                armor_filter,
            )
            .await;
            dead.store(true, Ordering::Release);
        });

        *guard = Some(Arc::clone(&active));
        Ok(active)
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_client_tunnel(
    password: Vec<u8>,
    enable_fec: bool,
    idle_timeout: Duration,
    mut cmd_rx: mpsc::Receiver<ClientTunnelCmd>,
    wire_tx: mpsc::Sender<Vec<u8>>,
    mut wire_rx: mpsc::Receiver<Vec<u8>>,
    init_buf: Option<Vec<u8>>,
    filter_token: Option<Vec<u8>>,
    armor_filter: Option<PacketArmor>,
) {
    let now = Instant::now();
    let mut carrier = VliteCarrier::new_client(&password, enable_fec, now);
    let mut proto = VliteClientProtocol::new();
    let mut flows: HashMap<u16, mpsc::Sender<(SocketAddr, Vec<u8>)>> = HashMap::new();
    let mut pending_udp: VecDeque<(u16, SocketAddr, Vec<u8>)> = VecDeque::new();
    let mut rx_filter_count = 0usize;

    if let Some(pkt) = init_buf {
        let _ = carrier.on_underlay_rx(&pkt, Instant::now());
    }

    let mut fec_interval = tokio::time::interval(TX_EPOCH_DURATION);
    fec_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let mut ping_interval = tokio::time::interval(VLITE_PING_INTERVAL);
    ping_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    ping_interval.tick().await;

    let mut smux_nop_interval = tokio::time::interval(VLITE_SMUX_NOP_INTERVAL);
    smux_nop_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    smux_nop_interval.tick().await;

    let mut last_activity = Instant::now();
    let mut closed = false;

    loop {
        // Flush queued UDP once SCTP is established
        if carrier.is_sctp_connected() {
            let now = Instant::now();
            while let Some((local_port, dest, payload)) = pending_udp.pop_front() {
                if let Ok(action) = proto.encode_outgoing(local_port, dest, payload) {
                    match action {
                        ClientTxAction::Control(ctl) => carrier.send_control(ctl, now),
                        ClientTxAction::FastPath { channel, payload } => {
                            carrier.send_fast_path(channel, &payload, now);
                        }
                    }
                }
            }
        }

        // Flush DTLS packets to underlay
        while let Some(pkt) = carrier.poll_underlay_tx() {
            if wire_tx.try_send(pkt).is_err() {
                closed = true;
                break;
            }
        }
        if closed {
            break;
        }

        // Drain SCTP / FilteredConn events into Layer 7 client protocol
        while let Some(ev) = carrier.poll_app_event() {
            let now = Instant::now();
            match ev {
                CarrierAppEvent::Connected => {}
                CarrierAppEvent::Closed => {
                    closed = true;
                    break;
                }
                CarrierAppEvent::ControlMessage(raw) => {
                    if let Ok((reply_opt, delivered_opt)) = proto.on_control_message(&raw) {
                        if let Some(reply) = reply_opt {
                            carrier.send_control(reply, now);
                        }
                        if let Some(d) = delivered_opt {
                            deliver_to_client_flow(&mut flows, d);
                        }
                    }
                }
                CarrierAppEvent::FastPathData { channel, payload } => {
                    if let Some(d) = proto.on_fast_path(channel, payload) {
                        deliver_to_client_flow(&mut flows, d);
                    }
                }
            }
        }

        while let Some(pkt) = carrier.poll_underlay_tx() {
            if wire_tx.try_send(pkt).is_err() {
                closed = true;
                break;
            }
        }
        if closed {
            break;
        }

        let idle_deadline = last_activity + idle_timeout;
        let next_dtls = carrier.next_dtls_timeout();
        let next_sctp = carrier.next_sctp_timeout();
        let nearest = [Some(idle_deadline), next_dtls, next_sctp]
            .into_iter()
            .flatten()
            .min()
            .unwrap_or(idle_deadline);
        let sleep_dur = nearest.saturating_duration_since(Instant::now());

        tokio::select! {
            maybe_cmd = cmd_rx.recv() => {
                let Some(cmd) = maybe_cmd else {
                    carrier.close(Instant::now());
                    while let Some(pkt) = carrier.poll_underlay_tx() {
                        let _ = wire_tx.try_send(pkt);
                    }
                    break;
                };
                let now = Instant::now();
                last_activity = now;
                match cmd {
                    ClientTunnelCmd::RegisterFlow { local_port, rx_tx } => {
                        flows.insert(local_port, rx_tx);
                    }
                    ClientTunnelCmd::UnregisterFlow { local_port } => {
                        flows.remove(&local_port);
                    }
                    ClientTunnelCmd::SendUdp { local_port, dest, payload } => {
                        if carrier.is_sctp_connected() {
                            if let Ok(action) = proto.encode_outgoing(local_port, dest, payload) {
                                match action {
                                    ClientTxAction::Control(ctl) => carrier.send_control(ctl, now),
                                    ClientTxAction::FastPath { channel, payload } => {
                                        carrier.send_fast_path(channel, &payload, now);
                                    }
                                }
                            }
                        } else if pending_udp.len() < 256 {
                            pending_udp.push_back((local_port, dest, payload));
                        }
                    }
                }
            }
            maybe_rx = wire_rx.recv() => {
                let Some(pkt) = maybe_rx else { break; };
                let now = Instant::now();
                last_activity = now;
                // Filter late duplicate UdpUni handshake echoes (matching Go `udpunic.go:170-181`)
                if filter_token.is_some() && rx_filter_count < UDP_UNI_DUPLICATE_FILTER_PACKETS {
                    rx_filter_count += 1;
                    if let Some(ref armor) = armor_filter {
                        if armor.unpack(&pkt).is_ok() {
                            continue;
                        }
                    } else if filter_token.as_deref() == Some(pkt.as_slice()) {
                        continue;
                    }
                }
                if carrier.on_underlay_rx(&pkt, now).is_err() {
                    break;
                }
            }
            _ = fec_interval.tick(), if enable_fec => {
                carrier.on_fec_tick(Instant::now());
            }
            _ = ping_interval.tick() => {
                if carrier.is_sctp_connected() {
                    let now = Instant::now();
                    let (sent, recv) = carrier.packet_stats();
                    let ping = proto.build_ping(sent, recv);
                    carrier.send_control(ping, now);
                }
            }
            _ = smux_nop_interval.tick() => {
                if carrier.is_sctp_connected() {
                    carrier.send_smux_nop(Instant::now());
                }
            }
            () = tokio::time::sleep(sleep_dur) => {
                let now = Instant::now();
                if now >= idle_deadline {
                    break;
                }
                if next_dtls.is_some_and(|t| now >= t) {
                    if carrier.on_dtls_timeout(now).is_err() {
                        break;
                    }
                }
                if next_sctp.is_some_and(|t| now >= t) {
                    carrier.on_sctp_timeout(now);
                }
            }
        }
    }
}

fn deliver_to_client_flow(
    flows: &mut HashMap<u16, mpsc::Sender<(SocketAddr, Vec<u8>)>>,
    d: ClientDeliveredDatagram,
) {
    if let Some(tx) = flows.get(&d.local_port) {
        if tx.try_send((d.remote_source, d.payload)).is_err() && tx.is_closed() {
            flows.remove(&d.local_port);
        }
    }
}

async fn resolve_dest_socket_addr(dest: &Destination) -> V2Result<SocketAddr> {
    if let Some(sa) = dest.to_socket_addr() {
        return Ok(sa);
    }
    match &dest.address {
        Address::Domain(host) => {
            let host_str: &str = host.as_ref();
            let mut addrs = tokio::net::lookup_host((host_str, dest.port))
                .await
                .map_err(|e| {
                    V2Error::protocol(format!("VLite failed to resolve domain {host_str}: {e}"))
                })?;
            addrs.next().ok_or_else(|| {
                V2Error::protocol(format!("VLite resolved no IP addresses for {host_str}"))
            })
        }
        Address::Ip(ip) => Ok(SocketAddr::new(*ip, dest.port)),
    }
}

#[async_trait]
impl OutboundProxy for VliteOutbound {
    async fn process(
        &self,
        ctx: &mut SessionContext,
        link: Link,
        dialer: &dyn Dialer,
    ) -> V2Result<()> {
        let target = ctx
            .outbound
            .as_ref()
            .map(|o| o.target.clone())
            .ok_or_else(|| V2Error::protocol("VLite outbound missing target destination"))?;

        let packet_addr_adapter = PacketAddrLinkAdapter::try_from_link(&link, &target);
        if packet_addr_adapter.is_none() && target.network != Network::Udp {
            return Err(V2Error::Unsupported(
                "VLite UDP protocol outbound only supports PacketAddr or UDP destinations".into(),
            ));
        }

        let tunnel = self.ensure_tunnel(ctx, dialer).await?;
        let local_port = self.alloc_virtual_port();
        let (flow_rx_tx, mut flow_rx) = mpsc::channel::<(SocketAddr, Vec<u8>)>(256);
        tunnel
            .cmd_tx
            .send(ClientTunnelCmd::RegisterFlow {
                local_port,
                rx_tx: flow_rx_tx,
            })
            .await
            .map_err(|_| V2Error::PipeClosed)?;

        let policy = self.policy();
        let idle_timeout = policy
            .timeouts
            .connection_idle
            .max(VLITE_DEFAULT_IDLE_TIMEOUT);
        let cancel = CancellationToken::new();
        let timer = ActivityTimer::spawn(idle_timeout, cancel.clone());
        let half_closed = Arc::new(AtomicBool::new(false));

        let cmd_tx_up = tunnel.cmd_tx.clone();
        let t_up = timer.clone();
        let hc_up = Arc::clone(&half_closed);
        let reader = link.reader.clone();
        let target_clone = target.clone();
        let is_pa = packet_addr_adapter.is_some();
        let pa_down = packet_addr_adapter.clone();
        let pa_up = packet_addr_adapter;
        let downlink_only = policy.timeouts.downlink_only;

        let uplink = async move {
            if let Some(ref pa) = pa_up {
                while let Some((dst_sa, payload)) = pa.recv_packet().await? {
                    t_up.update();
                    cmd_tx_up
                        .send(ClientTunnelCmd::SendUdp {
                            local_port,
                            dest: dst_sa,
                            payload,
                        })
                        .await
                        .map_err(|_| V2Error::PipeClosed)?;
                }
            } else {
                while let Some(mb) = reader.read_multi_buffer().await? {
                    t_up.update();
                    for b in mb {
                        if b.is_empty() {
                            continue;
                        }
                        let dst = b
                            .endpoint
                            .clone()
                            .unwrap_or_else(|| target_clone.clone());
                        let dst_sa = resolve_dest_socket_addr(&dst).await?;
                        cmd_tx_up
                            .send(ClientTunnelCmd::SendUdp {
                                local_port,
                                dest: dst_sa,
                                payload: b.as_slice().to_vec(),
                            })
                            .await
                            .map_err(|_| V2Error::PipeClosed)?;
                    }
                }
            }
            hc_up.store(true, Ordering::Release);
            t_up.set_timeout(downlink_only);
            Ok::<(), V2Error>(())
        };

        let t_down = timer.clone();
        let hc_down = Arc::clone(&half_closed);
        let writer = link.writer.clone();
        let uplink_only = policy.timeouts.uplink_only;

        let downlink = async move {
            while let Some((remote_sa, payload)) = flow_rx.recv().await {
                t_down.update();
                if is_pa {
                    if let Some(ref pa) = pa_down {
                        pa.send_packet(remote_sa, &payload).await?;
                    }
                } else {
                    let mut ib = IoBuffer::from_slice(&payload);
                    ib.endpoint = Some(Destination::from_socket_addr(Network::Udp, remote_sa));
                    let mut mb = MultiBuffer::new();
                    mb.push(ib);
                    writer.write_multi_buffer(mb).await?;
                }
            }
            writer.close();
            hc_down.store(true, Ordering::Release);
            t_down.set_timeout(uplink_only);
            Ok::<(), V2Error>(())
        };

        let outcome = tokio::select! {
            () = ctx.cancel.cancelled() => Err(V2Error::Canceled),
            () = cancel.cancelled() => {
                if half_closed.load(Ordering::Acquire) {
                    Ok(())
                } else {
                    Err(V2Error::Timeout)
                }
            }
            res = async { tokio::try_join!(uplink, downlink) } => res.map(|_| ()),
        };

        let _ = tunnel
            .cmd_tx
            .try_send(ClientTunnelCmd::UnregisterFlow { local_port });
        timer.cancel();
        if outcome.is_err() {
            link.reader.interrupt();
            link.writer.interrupt();
        } else {
            link.writer.close();
            link.reader.interrupt();
        }
        outcome
    }
}

pub fn register(reg: &mut ComponentRegistry) {
    reg.register_inbound_proxy(
        <InboundUdpProtocolConfig as prost::Name>::full_name(),
        |any: &Any, _env: ProxyEnv, handle: InstanceHandle| {
            let cfg: InboundUdpProtocolConfig = unpack_any(any)?;
            Ok(Arc::new(VliteInbound::new(&cfg, handle)?))
        },
    );

    reg.register_outbound_proxy(
        <OutboundUdpProtocolConfig as prost::Name>::full_name(),
        |any: &Any, _env: ProxyEnv, handle: InstanceHandle| {
            let cfg: OutboundUdpProtocolConfig = unpack_any(any)?;
            Ok(Arc::new(VliteOutbound::new(&cfg, handle)?))
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::{decode_packet_addr_packet, encode_packet_addr_packet};
    use std::sync::atomic::AtomicU64;
    use v2ray_common::packetaddr::packet_addr_destination;
    use v2ray_common::{link_pair, OutboundSessionInfo, PipeOptions};
    use v2ray_core::Feature;
    use v2ray_proto::v2ray::core::common::net::{ip_or_domain, IpOrDomain};

    struct VliteEchoDispatcher;
    impl Feature for VliteEchoDispatcher {
        fn name(&self) -> &'static str {
            "vlite-echo-disp"
        }
    }

    #[async_trait]
    impl Dispatcher for VliteEchoDispatcher {
        async fn dispatch(&self, _ctx: SessionContext, dest: Destination) -> V2Result<Link> {
            let (c_link, s_link) = link_pair(PipeOptions::default());
            assert!(v2ray_common::packetaddr::is_packet_addr_destination(&dest));
            tokio::spawn(async move {
                while let Ok(Some(mb)) = s_link.reader.read_multi_buffer().await {
                    let mut out = MultiBuffer::new();
                    for b in mb {
                        let (sa, data) = decode_packet_addr_packet(b.as_slice()).unwrap();
                        let mut echoed = format!("VLITE[{sa}]:").into_bytes();
                        echoed.extend_from_slice(data);
                        out.push(IoBuffer::from_slice(&encode_packet_addr_packet(
                            sa, &echoed,
                        )));
                    }
                    if s_link.writer.write_multi_buffer(out).await.is_err() {
                        break;
                    }
                }
                s_link.writer.close();
            });
            Ok(c_link)
        }
    }

    struct MemDatagramStream {
        rx: mpsc::Receiver<Vec<u8>>,
        tx: mpsc::Sender<Vec<u8>>,
    }

    impl tokio::io::AsyncRead for MemDatagramStream {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            match self.rx.poll_recv(cx) {
                std::task::Poll::Pending => std::task::Poll::Pending,
                std::task::Poll::Ready(None) => std::task::Poll::Ready(Ok(())),
                std::task::Poll::Ready(Some(pkt)) => {
                    let take = pkt.len().min(buf.remaining());
                    buf.put_slice(&pkt[..take]);
                    std::task::Poll::Ready(Ok(()))
                }
            }
        }
    }

    impl tokio::io::AsyncWrite for MemDatagramStream {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<io::Result<usize>> {
            match self.tx.try_send(buf.to_vec()) {
                Ok(()) => std::task::Poll::Ready(Ok(buf.len())),
                Err(mpsc::error::TrySendError::Full(_)) => std::task::Poll::Ready(Ok(buf.len())),
                Err(mpsc::error::TrySendError::Closed(_)) => std::task::Poll::Ready(Err(
                    io::Error::new(io::ErrorKind::BrokenPipe, "closed"),
                )),
            }
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    struct MemPacketConn {
        c2s_tx: mpsc::Sender<Vec<u8>>,
        s2c_rx: AsyncMutex<mpsc::Receiver<Vec<u8>>>,
        drop_every_nth: u64,
        tx_count: AtomicU64,
    }

    #[async_trait]
    impl v2ray_core::PacketConn for MemPacketConn {
        async fn send_to(&self, payload: &[u8], _dest: &Destination) -> V2Result<usize> {
            let n = self.tx_count.fetch_add(1, Ordering::Relaxed) + 1;
            // Optionally drop every Nth data packet after initial handshake to test FEC/SCTP recovery
            if self.drop_every_nth > 0 && n > 10 && n % self.drop_every_nth == 0 {
                return Ok(payload.len());
            }
            let _ = self.c2s_tx.send(payload.to_vec()).await;
            Ok(payload.len())
        }

        async fn recv_from(&self, buf: &mut [u8]) -> V2Result<(usize, Destination)> {
            let mut rx = self.s2c_rx.lock().await;
            let Some(pkt) = rx.recv().await else {
                return Ok((0, Destination::udp(Address::localhost_v4(), 19000)));
            };
            let take = pkt.len().min(buf.len());
            buf[..take].copy_from_slice(&pkt[..take]);
            Ok((take, Destination::udp(Address::localhost_v4(), 19000)))
        }
    }

    struct MemVliteDialer {
        inbound: Arc<VliteInbound>,
        drop_every_nth: u64,
    }

    #[async_trait]
    impl Dialer for MemVliteDialer {
        async fn dial(
            &self,
            _ctx: &SessionContext,
            _dest: Destination,
        ) -> V2Result<(BoxedTransportStream, ConnectionMeta)> {
            Err(V2Error::Unsupported("use dial_udp".into()))
        }

        async fn dial_udp(&self, _ctx: &SessionContext) -> V2Result<BoxedPacketConn> {
            let (c2s_tx, c2s_rx) = mpsc::channel::<Vec<u8>>(512);
            let (s2c_tx, s2c_rx) = mpsc::channel::<Vec<u8>>(512);
            let srv_stream = MemDatagramStream {
                rx: c2s_rx,
                tx: s2c_tx,
            };
            let inb = Arc::clone(&self.inbound);
            tokio::spawn(async move {
                let _ = inb
                    .process(
                        SessionContext::with_inbound_tag("vlite-in"),
                        Network::Udp,
                        Box::new(srv_stream),
                        ConnectionMeta::default(),
                        Arc::new(VliteEchoDispatcher),
                    )
                    .await;
            });
            Ok(Box::new(MemPacketConn {
                c2s_tx,
                s2c_rx: AsyncMutex::new(s2c_rx),
                drop_every_nth: self.drop_every_nth,
                tx_count: AtomicU64::new(0),
            }))
        }
    }

    async fn run_full_loopback_combo(
        scramble_packet: bool,
        enable_fec: bool,
        enable_stabilization: bool,
        enable_renegotiation: bool,
        handshake_masking_padding_size: u32,
        drop_every_nth: u64,
    ) {
        let inst = v2ray_core::Instance::new(
            v2ray_proto::v2ray::core::Config::default(),
            Arc::new(ComponentRegistry::new()),
        )
        .await
        .unwrap();
        let handle = inst.handle();

        let inbound = Arc::new(
            VliteInbound::new(
                &InboundUdpProtocolConfig {
                    password: "vlite-official-pw".into(),
                    scramble_packet,
                    enable_fec,
                    enable_stabilization,
                    enable_renegotiation,
                    handshake_masking_padding_size,
                },
                handle.clone(),
            )
            .unwrap(),
        );

        let outbound = VliteOutbound::new(
            &OutboundUdpProtocolConfig {
                address: Some(IpOrDomain {
                    address: Some(ip_or_domain::Address::Ip(vec![127, 0, 0, 1])),
                }),
                port: 19000,
                password: "vlite-official-pw".into(),
                scramble_packet,
                enable_fec,
                enable_stabilization,
                enable_renegotiation,
                handshake_masking_padding_size,
            },
            handle,
        )
        .unwrap();

        let dialer = MemVliteDialer {
            inbound,
            drop_every_nth,
        };
        let (app_l, proxy_l) = link_pair(PipeOptions::default());
        let mut ctx = SessionContext::new();
        ctx.outbound = Some(OutboundSessionInfo::new(packet_addr_destination()));
        let cancel_tok = ctx.cancel.clone();
        let fut = tokio::spawn(async move { outbound.process(&mut ctx, proxy_l, &dialer).await });

        let sa1: SocketAddr = "1.1.1.1:53".parse().unwrap();
        let sa2: SocketAddr = "9.9.9.9:5353".parse().unwrap();
        let sa3: SocketAddr = "[2001:4860:4860::8888]:53".parse().unwrap();

        // Phase 1: Initial packets trigger SCTP Stream 0 `Send`/`SendV6` + server `Associate` + client `AssociateDone`
        let mut mb1 = MultiBuffer::new();
        mb1.push(IoBuffer::from_slice(&encode_packet_addr_packet(
            sa1,
            b"dns-query-1",
        )));
        mb1.push(IoBuffer::from_slice(&encode_packet_addr_packet(
            sa2,
            b"dns-query-2",
        )));
        mb1.push(IoBuffer::from_slice(&encode_packet_addr_packet(
            sa3,
            b"dns-query-v6",
        )));
        app_l.writer.write_multi_buffer(mb1).await.unwrap();

        let mut received = Vec::new();
        tokio::time::timeout(Duration::from_secs(10), async {
            while received.len() < 3 {
                let rmb = app_l.reader.read_multi_buffer().await.unwrap().unwrap();
                for b in rmb {
                    let (src, data) = decode_packet_addr_packet(b.as_slice()).unwrap();
                    received.push((src, data.to_vec()));
                }
            }
        })
        .await
        .expect("Phase 1 initial UDP echo timed out");

        assert!(received.contains(&(sa1, b"VLITE[1.1.1.1:53]:dns-query-1".to_vec())));
        assert!(received.contains(&(sa2, b"VLITE[9.9.9.9:5353]:dns-query-2".to_vec())));
        assert!(received.contains(&(
            sa3,
            b"VLITE[[2001:4860:4860::8888]:53]:dns-query-v6".to_vec()
        )));

        // Phase 2: Send follow-up datagrams exercising fast-path Layer 6 channels (1..=65535)
        // after Associate/AssociateDone completed!
        tokio::time::sleep(Duration::from_millis(60)).await;
        let mut mb2 = MultiBuffer::new();
        mb2.push(IoBuffer::from_slice(&encode_packet_addr_packet(
            sa1,
            b"fast-path-1",
        )));
        mb2.push(IoBuffer::from_slice(&encode_packet_addr_packet(
            sa2,
            b"fast-path-2",
        )));
        app_l.writer.write_multi_buffer(mb2).await.unwrap();

        let mut received2 = Vec::new();
        tokio::time::timeout(Duration::from_secs(10), async {
            while received2.len() < 2 {
                let rmb = app_l.reader.read_multi_buffer().await.unwrap().unwrap();
                for b in rmb {
                    let (src, data) = decode_packet_addr_packet(b.as_slice()).unwrap();
                    received2.push((src, data.to_vec()));
                }
            }
        })
        .await
        .expect("Phase 2 fast-path UDP echo timed out");

        assert!(received2.contains(&(sa1, b"VLITE[1.1.1.1:53]:fast-path-1".to_vec())));
        assert!(received2.contains(&(sa2, b"VLITE[9.9.9.9:5353]:fast-path-2".to_vec())));

        cancel_tok.cancel();
        let _ = fut.await;
    }

    #[tokio::test]
    async fn vlite_7layer_loopback_plain() {
        run_full_loopback_combo(false, false, false, false, 0, 0).await;
    }

    #[tokio::test]
    async fn vlite_7layer_loopback_scramble_packet() {
        run_full_loopback_combo(true, false, false, false, 0, 0).await;
    }

    #[tokio::test]
    async fn vlite_7layer_loopback_enable_fec_with_loss() {
        run_full_loopback_combo(false, true, false, false, 0, 4).await;
    }

    #[tokio::test]
    async fn vlite_7layer_loopback_stabilization_unarmored() {
        run_full_loopback_combo(true, false, true, false, 0, 0).await;
    }

    #[tokio::test]
    async fn vlite_7layer_loopback_all_features_padded_256_with_loss() {
        run_full_loopback_combo(true, true, true, true, 256, 5).await;
    }

    #[test]
    fn vlite_carrier_ping_pong_and_smux_v2_nop_roundtrip() {
        let now = Instant::now();
        let mut c = VliteCarrier::new_client(b"carrier-pw", true, now);
        let mut s = VliteCarrier::new_server(b"carrier-pw", true, now).unwrap();
        let mut c_proto = VliteClientProtocol::new();
        let mut s_proto = VliteServerProtocol::new();

        let mut pong_received = false;

        for step in 0..32 {
            while let Some(p) = c.poll_underlay_tx() {
                s.on_underlay_rx(&p, now).unwrap();
            }
            while let Some(p) = s.poll_underlay_tx() {
                c.on_underlay_rx(&p, now).unwrap();
            }
            if step == 8 && c.is_sctp_connected() {
                let (sent, recv) = c.packet_stats();
                c.send_control(c_proto.build_ping(sent, recv), now);
                c.send_smux_nop(now);
            }
            while let Some(ev) = s.poll_app_event() {
                if let CarrierAppEvent::ControlMessage(raw) = ev {
                    let (sent, recv) = s.packet_stats();
                    let out = s_proto.on_control_message(&raw, sent, recv).unwrap();
                    for reply in out.control_tx {
                        s.send_control(reply, now);
                    }
                }
            }
            while let Some(ev) = c.poll_app_event() {
                if let CarrierAppEvent::ControlMessage(raw) = ev {
                    if let Ok(protocol::ControlMessage::Pong { seq_copy, .. }) =
                        protocol::ControlMessage::decode(&raw)
                    {
                        assert_eq!(seq_copy, 1);
                        pong_received = true;
                    }
                    let _ = c_proto.on_control_message(&raw);
                }
            }
            if pong_received {
                break;
            }
        }
        assert!(c.is_sctp_connected() && s.is_sctp_connected());
        assert!(pong_received, "expected Ping->Pong roundtrip over DTLS+FEC+SCTP");
    }

    struct OsUdpPacketConn {
        sock: Arc<tokio::net::UdpSocket>,
    }

    #[async_trait]
    impl v2ray_core::PacketConn for OsUdpPacketConn {
        async fn send_to(&self, payload: &[u8], dest: &Destination) -> V2Result<usize> {
            let sa = dest.to_socket_addr().unwrap();
            Ok(self.sock.send_to(payload, sa).await?)
        }

        async fn recv_from(&self, buf: &mut [u8]) -> V2Result<(usize, Destination)> {
            let (n, sa) = self.sock.recv_from(buf).await?;
            Ok((n, Destination::from_socket_addr(Network::Udp, sa)))
        }
    }

    struct OsUdpDialer;

    #[async_trait]
    impl Dialer for OsUdpDialer {
        async fn dial(
            &self,
            _ctx: &SessionContext,
            _dest: Destination,
        ) -> V2Result<(BoxedTransportStream, ConnectionMeta)> {
            Err(V2Error::Unsupported("use dial_udp".into()))
        }

        async fn dial_udp(&self, _ctx: &SessionContext) -> V2Result<BoxedPacketConn> {
            let sock = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await?);
            Ok(Box::new(OsUdpPacketConn { sock }))
        }
    }

    #[tokio::test]
    async fn vlite_7layer_real_os_udp_socket_loopback() {
        let inst = v2ray_core::Instance::new(
            v2ray_proto::v2ray::core::Config::default(),
            Arc::new(ComponentRegistry::new()),
        )
        .await
        .unwrap();
        let handle = inst.handle();

        let srv_sock = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let srv_addr = srv_sock.local_addr().unwrap();

        let inbound = Arc::new(
            VliteInbound::new(
                &InboundUdpProtocolConfig {
                    password: "os-udp-pw".into(),
                    scramble_packet: true,
                    enable_fec: true,
                    enable_stabilization: true,
                    enable_renegotiation: true,
                    handshake_masking_padding_size: 256,
                },
                handle.clone(),
            )
            .unwrap(),
        );

        let outbound = VliteOutbound::new(
            &OutboundUdpProtocolConfig {
                address: Some(IpOrDomain {
                    address: Some(ip_or_domain::Address::Ip(vec![127, 0, 0, 1])),
                }),
                port: u32::from(srv_addr.port()),
                password: "os-udp-pw".into(),
                scramble_packet: true,
                enable_fec: true,
                enable_stabilization: true,
                enable_renegotiation: true,
                handshake_masking_padding_size: 256,
            },
            handle,
        )
        .unwrap();

        // Bridge real OS UdpSocket into VliteInbound (mimicking UdpWorker)
        let srv_cancel = CancellationToken::new();
        let srv_cancel_bg = srv_cancel.clone();
        let srv_sock_bg = Arc::clone(&srv_sock);
        let inb_bg = Arc::clone(&inbound);
        tokio::spawn(async move {
            let mut clients: HashMap<SocketAddr, mpsc::Sender<Vec<u8>>> = HashMap::new();
            let mut buf = vec![0u8; 65_536];
            loop {
                tokio::select! {
                    () = srv_cancel_bg.cancelled() => break,
                    res = srv_sock_bg.recv_from(&mut buf) => {
                        let Ok((n, peer)) = res else { break; };
                        let pkt = buf[..n].to_vec();
                        if let Some(tx) = clients.get(&peer) {
                            let _ = tx.try_send(pkt);
                            continue;
                        }
                        let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(256);
                        let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(256);
                        let _ = in_tx.try_send(pkt);
                        clients.insert(peer, in_tx);

                        let sock_tx = Arc::clone(&srv_sock_bg);
                        tokio::spawn(async move {
                            while let Some(p) = out_rx.recv().await {
                                let _ = sock_tx.send_to(&p, peer).await;
                            }
                        });
                        let inb_sess = Arc::clone(&inb_bg);
                        let mut sctx = SessionContext::with_inbound_tag("vlite-os-udp");
                        sctx.cancel = srv_cancel_bg.child_token();
                        tokio::spawn(async move {
                            let stream = MemDatagramStream { rx: in_rx, tx: out_tx };
                            let _ = inb_sess
                                .process(
                                    sctx,
                                    Network::Udp,
                                    Box::new(stream),
                                    ConnectionMeta {
                                        remote_addr: Some(peer),
                                        ..ConnectionMeta::default()
                                    },
                                    Arc::new(VliteEchoDispatcher),
                                )
                                .await;
                        });
                    }
                }
            }
        });

        let dialer = OsUdpDialer;
        let (app_l, proxy_l) = link_pair(PipeOptions::default());
        let mut ctx = SessionContext::new();
        ctx.outbound = Some(OutboundSessionInfo::new(packet_addr_destination()));
        let cli_cancel = ctx.cancel.clone();
        let cli_fut = tokio::spawn(async move { outbound.process(&mut ctx, proxy_l, &dialer).await });

        let target: SocketAddr = "8.8.4.4:53".parse().unwrap();
        let mut mb = MultiBuffer::new();
        mb.push(IoBuffer::from_slice(&encode_packet_addr_packet(
            target,
            b"real-udp-socket-hello",
        )));
        app_l.writer.write_multi_buffer(mb).await.unwrap();

        let rmb = tokio::time::timeout(Duration::from_secs(10), app_l.reader.read_multi_buffer())
            .await
            .expect("OS UDP loopback timed out")
            .unwrap()
            .unwrap();
        let b = rmb.into_iter().next().unwrap();
        let (src, data) = decode_packet_addr_packet(b.as_slice()).unwrap();
        assert_eq!(src, target);
        assert_eq!(data, b"VLITE[8.8.4.4:53]:real-udp-socket-hello");

        cli_cancel.cancel();
        srv_cancel.cancel();
        let _ = cli_fut.await;
    }
}
