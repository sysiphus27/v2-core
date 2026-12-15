//! Layer 6: `FilteredConn` (2-byte channel mux) + `sctp-proto` (SCTP over DTLS/FEC)
//! + Stream 1 `smux` v2 keepalive (`NOP`) responder.
//!
//! Wire-exact pure-Rust port of:
//! - `xiaokangwang/VLite/transport/filteredConn/conn.go` (`[Channel: u16 BE][Payload]`)
//! - `xiaokangwang/VLite/transport/packetsctp/sctprelay/relay.go` (`pion/sctp` ports 5000<->5000,
//!   Stream 0 unordered reliable PPID=53 for UDP relay control, Stream 1 ordered reliable PPID=53
//!   for `smux` v2 keepalive compatibility).

use bytes::Bytes;
use sctp_proto::{
    Association, ClientConfig, DatagramEvent, Endpoint, EndpointConfig, Event as AssocEvent,
    Payload as SctpPayload, PayloadProtocolIdentifier, ReliabilityType, ServerConfig, StreamEvent,
    StreamId, TransportConfig, DEFAULT_SCTP_PORT,
};
use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Instant;
use v2ray_common::{V2Error, V2Result};

/// SCTP stream ID 0: VLite UDP Relay Control Channel (unordered, reliable, PPID = 53).
pub const SCTP_STREAM_UDP_CTL: StreamId = 0;

/// SCTP stream ID 1: VLite TCP / `smux` v2 stream (ordered, reliable, PPID = 53).
pub const SCTP_STREAM_SMUX: StreamId = 1;

/// `smux` v2 NOP keepalive frame (`ver=2, cmd=3 (cmdNOP), len=0, sid=0`).
pub const SMUX_V2_NOP_FRAME: [u8; 8] = [0x02, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];

const SMUX_CMD_SYN: u8 = 0;
const SMUX_CMD_FIN: u8 = 1;
const SMUX_CMD_NOP: u8 = 3;

const VIRTUAL_PEER_ADDR: SocketAddr =
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), DEFAULT_SCTP_PORT);

/// Frame a Layer 6 `FilteredConn` packet: `[channel: u16 BE][payload]`.
#[inline]
pub fn encode_filtered_packet(channel: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + payload.len());
    out.extend_from_slice(&channel.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// Split a Layer 6 `FilteredConn` packet into `(channel, payload)`.
#[inline]
pub fn decode_filtered_packet(raw: &[u8]) -> Option<(u16, &[u8])> {
    if raw.len() < 2 {
        return None;
    }
    let channel = u16::from_be_bytes([raw[0], raw[1]]);
    Some((channel, &raw[2..]))
}

/// Events produced by [`SctpLayer`] (Layer 6) for Layer 5/4 (outbound) and Layer 7 (inbound).
#[derive(Debug)]
pub enum SctpLayerEvent {
    /// Complete Layer 6 packet (`[channel: u16 BE][payload]`) ready to transmit over Layer 5/4.
    TransmitFiltered(Vec<u8>),
    /// SCTP association established and Stream 0 ready.
    Connected,
    /// Control message received on SCTP Stream 0 (`channel == 0`).
    ControlMessage(Vec<u8>),
    /// Fast-path raw UDP datagram received on `FilteredConn` (`channel >= 1`).
    FastPathData { channel: u16, payload: Vec<u8> },
    /// SCTP association lost / closed.
    Closed,
}

/// Minimal `smux` v2 parser for SCTP Stream 1 so official Go VLite clients/servers never stall
/// or reset Stream 1 due to unanswered `smux` v2 `NOP` keepalives or `SYN` probes.
#[derive(Default)]
struct SmuxStreamDrain {
    buf: Vec<u8>,
}

impl SmuxStreamDrain {
    /// Feed bytes read from SCTP Stream 1 and return any response frames (e.g. `NOP` or `FIN`).
    fn feed(&mut self, data: &[u8]) -> Vec<u8> {
        self.buf.extend_from_slice(data);
        let mut reply = Vec::new();
        loop {
            if self.buf.len() < 8 {
                break;
            }
            let ver = self.buf[0];
            let cmd = self.buf[1];
            let payload_len = u16::from_le_bytes([self.buf[2], self.buf[3]]) as usize;
            let sid = u32::from_le_bytes([self.buf[4], self.buf[5], self.buf[6], self.buf[7]]);
            if self.buf.len() < 8 + payload_len {
                break;
            }
            self.buf.drain(..8 + payload_len);

            if ver == 2 {
                if cmd == SMUX_CMD_NOP {
                    reply.extend_from_slice(&SMUX_V2_NOP_FRAME);
                } else if cmd == SMUX_CMD_SYN {
                    // `vliteu` is UDP-only; immediately close any opened smux TCP stream cleanly
                    let mut fin = [0u8; 8];
                    fin[0] = 2;
                    fin[1] = SMUX_CMD_FIN;
                    fin[4..8].copy_from_slice(&sid.to_le_bytes());
                    reply.extend_from_slice(&fin);
                }
            }
        }
        reply
    }
}

/// Pure Sans-IO Layer 6 (`FilteredConn` + `sctp-proto` + Stream 1 `smux` v2 handler).
pub struct SctpLayer {
    is_client: bool,
    endpoint: Endpoint,
    assoc_handle: Option<sctp_proto::AssociationHandle>,
    assoc: Option<Association>,
    connected: bool,
    ctl_stream_open: bool,
    smux_stream_open: bool,
    smux_drain: SmuxStreamDrain,
    pending_ctl_tx: VecDeque<Vec<u8>>,
    events: VecDeque<SctpLayerEvent>,
    packet_sent: u64,
    packet_recv: u64,
}

fn vlite_transport_config() -> Arc<TransportConfig> {
    Arc::new(
        TransportConfig::default()
            .with_max_receive_buffer_size(65_536)
            .with_local_port(DEFAULT_SCTP_PORT)
            .with_remote_port(DEFAULT_SCTP_PORT)
            .with_rto_initial_ms(500)
            .with_rto_min_ms(200)
            .with_rto_max_ms(10_000)
            .with_max_init_retransmits(None)
            .with_max_data_retransmits(None),
    )
}

impl SctpLayer {
    pub fn new_client(now: Instant) -> V2Result<Self> {
        let transport = vlite_transport_config();
        let mut endpoint = Endpoint::new(Arc::new(EndpointConfig::new()), None);
        let mut client_cfg = ClientConfig::default();
        client_cfg.transport = transport;
        let (handle, assoc) = endpoint
            .connect(client_cfg, VIRTUAL_PEER_ADDR)
            .map_err(|e| V2Error::protocol(format!("SCTP client connect error: {e}")))?;

        let mut layer = Self {
            is_client: true,
            endpoint,
            assoc_handle: Some(handle),
            assoc: Some(assoc),
            connected: false,
            ctl_stream_open: false,
            smux_stream_open: false,
            smux_drain: SmuxStreamDrain::default(),
            pending_ctl_tx: VecDeque::new(),
            events: VecDeque::new(),
            packet_sent: 0,
            packet_recv: 0,
        };
        layer.drive(now);
        Ok(layer)
    }

    pub fn new_server() -> Self {
        let transport = vlite_transport_config();
        let mut server_cfg = ServerConfig::default();
        server_cfg.transport = transport;
        let server_cfg = Arc::new(server_cfg);
        let endpoint = Endpoint::new(Arc::new(EndpointConfig::new()), Some(server_cfg));
        Self {
            is_client: false,
            endpoint,
            assoc_handle: None,
            assoc: None,
            connected: false,
            ctl_stream_open: false,
            smux_stream_open: false,
            smux_drain: SmuxStreamDrain::default(),
            pending_ctl_tx: VecDeque::new(),
            events: VecDeque::new(),
            packet_sent: 0,
            packet_recv: 0,
        }
    }

    pub fn is_connected(&self) -> bool {
        self.connected
    }

    /// Return `(packets_sent, packets_recv)` counters (matches `FilteredConn::GetPacketStatus()`).
    pub fn packet_stats(&self) -> (u64, u64) {
        (self.packet_sent, self.packet_recv)
    }

    /// Queue a Layer 7 control message to be transmitted on SCTP Stream 0.
    pub fn send_control(&mut self, msg: Vec<u8>, now: Instant) {
        self.pending_ctl_tx.push_back(msg);
        self.flush_pending_control();
        self.drive(now);
    }

    /// Emit a fast-path raw UDP datagram directly on `FilteredConn` (`channel >= 1`), bypassing SCTP.
    pub fn send_fast_path(&mut self, channel: u16, payload: &[u8]) {
        debug_assert!(channel != 0);
        self.packet_sent += 1;
        self.events
            .push_back(SctpLayerEvent::TransmitFiltered(encode_filtered_packet(
                channel, payload,
            )));
    }

    /// Send a `smux` v2 `NOP` keepalive on Stream 1 (if open) to keep Go peers happy.
    pub fn send_smux_nop(&mut self, now: Instant) {
        if self.smux_stream_open {
            if let Some(ref mut assoc) = self.assoc {
                if let Ok(mut st) = assoc.stream(SCTP_STREAM_SMUX) {
                    let _ = st.write_with_ppi(&SMUX_V2_NOP_FRAME, PayloadProtocolIdentifier::Binary);
                }
            }
            self.drive(now);
        }
    }

    /// Feed a decrypted Layer 6 (`FilteredConn`) datagram from Layer 5/4.
    pub fn handle_filtered_packet(&mut self, raw: &[u8], now: Instant) {
        self.packet_recv += 1;
        let Some((channel, payload)) = decode_filtered_packet(raw) else {
            return;
        };
        if channel != 0 {
            self.events.push_back(SctpLayerEvent::FastPathData {
                channel,
                payload: payload.to_vec(),
            });
            return;
        }

        // Channel 0 -> SCTP packet
        let bytes = Bytes::copy_from_slice(payload);
        if let Some((ch, ev)) = self
            .endpoint
            .handle(now, VIRTUAL_PEER_ADDR, None, None, bytes)
        {
            match ev {
                DatagramEvent::NewAssociation(assoc) => {
                    self.assoc_handle = Some(ch);
                    self.assoc = Some(assoc);
                }
                DatagramEvent::AssociationEvent(assoc_ev) => {
                    if self.assoc_handle == Some(ch) {
                        if let Some(ref mut assoc) = self.assoc {
                            assoc.handle_event(assoc_ev);
                        }
                    }
                }
            }
        }
        self.drive(now);
    }

    /// Process SCTP retransmission / SACK / heartbeat timers.
    pub fn handle_timeout(&mut self, now: Instant) {
        if let Some(ref mut assoc) = self.assoc {
            assoc.handle_timeout(now);
        }
        self.drive(now);
    }

    /// Next SCTP timer instant, if any.
    pub fn poll_timeout(&self) -> Option<Instant> {
        self.assoc.as_ref().and_then(Association::poll_timeout)
    }

    /// Pop the next Layer 6 event.
    pub fn poll_event(&mut self) -> Option<SctpLayerEvent> {
        self.events.pop_front()
    }

    fn open_client_streams(&mut self) {
        let Some(ref mut assoc) = self.assoc else {
            return;
        };
        if !self.ctl_stream_open {
            if let Ok(mut s0) =
                assoc.open_stream(SCTP_STREAM_UDP_CTL, PayloadProtocolIdentifier::Binary)
            {
                let _ = s0.set_reliability_params(true, ReliabilityType::Reliable, 0);
                self.ctl_stream_open = true;
            }
        }
        if !self.smux_stream_open {
            if let Ok(mut s1) =
                assoc.open_stream(SCTP_STREAM_SMUX, PayloadProtocolIdentifier::Binary)
            {
                let _ = s1.set_reliability_params(false, ReliabilityType::Reliable, 0);
                let _ = s1.write_with_ppi(&SMUX_V2_NOP_FRAME, PayloadProtocolIdentifier::Binary);
                self.smux_stream_open = true;
            }
        }
    }

    fn flush_pending_control(&mut self) {
        if !self.connected || !self.ctl_stream_open {
            return;
        }
        let Some(ref mut assoc) = self.assoc else {
            return;
        };
        while let Some(msg) = self.pending_ctl_tx.front() {
            let Ok(mut st) = assoc.stream(SCTP_STREAM_UDP_CTL) else {
                break;
            };
            if st
                .write_with_ppi(msg, PayloadProtocolIdentifier::Binary)
                .is_ok()
            {
                self.pending_ctl_tx.pop_front();
            } else {
                break;
            }
        }
    }

    fn drain_readable_stream(&mut self, id: StreamId) {
        let Some(ref mut assoc) = self.assoc else {
            return;
        };
        let Ok(mut st) = assoc.stream(id) else {
            return;
        };
        let mut smux_replies = Vec::new();
        while let Ok(Some(chunks)) = st.read_sctp() {
            let len = chunks.len();
            let mut buf = vec![0u8; len];
            if let Ok(n) = chunks.read(&mut buf) {
                buf.truncate(n);
                if id == SCTP_STREAM_UDP_CTL {
                    self.events.push_back(SctpLayerEvent::ControlMessage(buf));
                } else if id == SCTP_STREAM_SMUX {
                    let reply = self.smux_drain.feed(&buf);
                    if !reply.is_empty() {
                        smux_replies.push(reply);
                    }
                }
            }
        }
        for reply in smux_replies {
            let _ = st.write_with_ppi(&reply, PayloadProtocolIdentifier::Binary);
        }
    }

    fn drive(&mut self, now: Instant) {
        // 1. Drain endpoint-level transmits (e.g., INIT-ACK / ABORT before Association exists)
        while let Some(tx) = self.endpoint.poll_transmit() {
            self.emit_sctp_transmit(tx);
        }

        // 2. Drain association events + endpoint events + stream reads
        loop {
            let mut progressed = false;

            let mut accepted_ids = Vec::new();
            if let Some(ref mut assoc) = self.assoc {
                // Accept any newly opened remote streams
                while let Some(mut st) = assoc.accept_stream() {
                    let sid = st.stream_identifier();
                    if sid == SCTP_STREAM_UDP_CTL {
                        let _ = st.set_default_payload_type(PayloadProtocolIdentifier::Binary);
                        let _ = st.set_reliability_params(true, ReliabilityType::Reliable, 0);
                        self.ctl_stream_open = true;
                    } else if sid == SCTP_STREAM_SMUX {
                        let _ = st.set_default_payload_type(PayloadProtocolIdentifier::Binary);
                        let _ = st.set_reliability_params(false, ReliabilityType::Reliable, 0);
                        self.smux_stream_open = true;
                    }
                    accepted_ids.push(sid);
                    progressed = true;
                }
            }
            for sid in accepted_ids {
                self.drain_readable_stream(sid);
            }

            // Poll association events
            let mut assoc_events = Vec::new();
            if let Some(ref mut assoc) = self.assoc {
                while let Some(ev) = assoc.poll() {
                    assoc_events.push(ev);
                }
            }
            for ev in assoc_events {
                progressed = true;
                match ev {
                    AssocEvent::Connected => {
                        if !self.connected {
                            self.connected = true;
                            if self.is_client {
                                self.open_client_streams();
                            }
                            self.events.push_back(SctpLayerEvent::Connected);
                        }
                    }
                    AssocEvent::Stream(StreamEvent::Opened { id }) => {
                        if let Some(ref mut assoc) = self.assoc {
                            if let Ok(mut st) = assoc.stream(id) {
                                if id == SCTP_STREAM_UDP_CTL {
                                    let _ =
                                        st.set_default_payload_type(PayloadProtocolIdentifier::Binary);
                                    let _ = st.set_reliability_params(
                                        true,
                                        ReliabilityType::Reliable,
                                        0,
                                    );
                                    self.ctl_stream_open = true;
                                } else if id == SCTP_STREAM_SMUX {
                                    let _ =
                                        st.set_default_payload_type(PayloadProtocolIdentifier::Binary);
                                    let _ = st.set_reliability_params(
                                        false,
                                        ReliabilityType::Reliable,
                                        0,
                                    );
                                    self.smux_stream_open = true;
                                }
                            }
                        }
                        self.drain_readable_stream(id);
                    }
                    AssocEvent::Stream(StreamEvent::Readable { id }) => {
                        self.drain_readable_stream(id);
                    }
                    AssocEvent::HandshakeFailed { .. } | AssocEvent::AssociationLost { .. } => {
                        self.events.push_back(SctpLayerEvent::Closed);
                    }
                    _ => {}
                }
            }

            // On server side, if connected and we have pending control messages before Stream 0
            // arrived, ensure Stream 0 exists once connected.
            if self.connected && !self.ctl_stream_open {
                if let Some(ref mut assoc) = self.assoc {
                    if let Ok(mut st) =
                        assoc.open_stream(SCTP_STREAM_UDP_CTL, PayloadProtocolIdentifier::Binary)
                    {
                        let _ = st.set_reliability_params(true, ReliabilityType::Reliable, 0);
                        self.ctl_stream_open = true;
                        progressed = true;
                    }
                }
            }

            self.flush_pending_control();

            // Forward association -> endpoint events
            if let (Some(ch), Some(ref mut assoc)) = (self.assoc_handle, &mut self.assoc) {
                while let Some(ep_ev) = assoc.poll_endpoint_event() {
                    progressed = true;
                    if let Some(back) = self.endpoint.handle_event(ch, ep_ev) {
                        assoc.handle_event(back);
                    }
                }
            }

            // Drain outgoing SCTP transmits
            while let Some(tx) = self.endpoint.poll_transmit() {
                progressed = true;
                self.emit_sctp_transmit(tx);
            }
            while let Some(tx) = self.assoc.as_mut().and_then(|a| a.poll_transmit(now)) {
                progressed = true;
                self.emit_sctp_transmit(tx);
            }

            if !progressed {
                break;
            }
        }
    }

    fn emit_sctp_transmit(&mut self, tx: sctp_proto::Transmit) {
        if let SctpPayload::RawEncode(pkts) = tx.payload {
            for pkt in pkts {
                self.packet_sent += 1;
                self.events
                    .push_back(SctpLayerEvent::TransmitFiltered(encode_filtered_packet(
                        0, &pkt,
                    )));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sctp_filtered_conn_handshake_control_smux_nop_and_fast_path() {
        let now = Instant::now();
        let mut client = SctpLayer::new_client(now).unwrap();
        let mut server = SctpLayer::new_server();

        let mut c_ctl_rx = Vec::new();
        let mut s_ctl_rx = Vec::new();
        let mut c_fast_rx = Vec::new();
        let mut s_fast_rx = Vec::new();

        let pump = |client: &mut SctpLayer,
                    server: &mut SctpLayer,
                    c_ctl: &mut Vec<Vec<u8>>,
                    s_ctl: &mut Vec<Vec<u8>>,
                    c_fast: &mut Vec<(u16, Vec<u8>)>,
                    s_fast: &mut Vec<(u16, Vec<u8>)>| {
            for _ in 0..16 {
                let mut moved = false;
                while let Some(ev) = client.poll_event() {
                    moved = true;
                    match ev {
                        SctpLayerEvent::TransmitFiltered(pkt) => {
                            server.handle_filtered_packet(&pkt, now);
                        }
                        SctpLayerEvent::ControlMessage(m) => c_ctl.push(m),
                        SctpLayerEvent::FastPathData { channel, payload } => {
                            c_fast.push((channel, payload));
                        }
                        _ => {}
                    }
                }
                while let Some(ev) = server.poll_event() {
                    moved = true;
                    match ev {
                        SctpLayerEvent::TransmitFiltered(pkt) => {
                            client.handle_filtered_packet(&pkt, now);
                        }
                        SctpLayerEvent::ControlMessage(m) => s_ctl.push(m),
                        SctpLayerEvent::FastPathData { channel, payload } => {
                            s_fast.push((channel, payload));
                        }
                        _ => {}
                    }
                }
                if !moved {
                    break;
                }
            }
        };

        pump(
            &mut client,
            &mut server,
            &mut c_ctl_rx,
            &mut s_ctl_rx,
            &mut c_fast_rx,
            &mut s_fast_rx,
        );
        assert!(client.is_connected());
        assert!(server.is_connected());

        // Control messages over SCTP Stream 0
        client.send_control(b"ctl-c2s".to_vec(), now);
        server.send_control(b"ctl-s2c".to_vec(), now);
        // Fast-path messages over FilteredConn channel 7 (bypassing SCTP)
        client.send_fast_path(7, b"fast-c2s");
        server.send_fast_path(7, b"fast-s2c");

        pump(
            &mut client,
            &mut server,
            &mut c_ctl_rx,
            &mut s_ctl_rx,
            &mut c_fast_rx,
            &mut s_fast_rx,
        );

        assert_eq!(s_ctl_rx, vec![b"ctl-c2s".to_vec()]);
        assert_eq!(c_ctl_rx, vec![b"ctl-s2c".to_vec()]);
        assert_eq!(s_fast_rx, vec![(7, b"fast-c2s".to_vec())]);
        assert_eq!(c_fast_rx, vec![(7, b"fast-s2c".to_vec())]);
        assert!(client.packet_stats().0 > 0);
        assert!(server.packet_stats().1 > 0);
    }
}
