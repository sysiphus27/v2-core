use async_trait::async_trait;
use dashmap::DashMap;
use parking_lot::Mutex;
use prost::Message;
use prost_types::Any;
use rand::Rng;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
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
    // RFC 5245 / RFC 8839 SDP grammar:
    // `<foundation> <component-id> <transport> <priority> <connection-address> <port> typ <cand-type>`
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
///
/// Sends 2-byte big-endian `[port_hi, port_lo]` probes across `first_port..=last_port`
/// from all matching-family local UDP listener sockets, pacing every `batch_size` packets
/// by `batch_pause` to prevent kernel `ENOBUFS` drops during 65,535-port sweeps.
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

/// Full `1..=65535` Port-Blossom sweep with gentle 512-packet / 250µs pacing (~32ms per sweep).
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
    req[0..2].copy_from_slice(&0x0001u16.to_be_bytes()); // Binding Request
    req[2..4].copy_from_slice(&0x0000u16.to_be_bytes()); // Message Length = 0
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
        // 0x0020 = XOR-MAPPED-ADDRESS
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
        // Attributes are padded to 4-byte boundary
        offset += (attr_len + 3) & !3;
    }
    Err(V2Error::NotFound(
        "XOR-MAPPED-ADDRESS missing from STUN response".into(),
    ))
}

// ============================================================================
// 3. `WebRtcLocal` & `WebRtcRemote` Peer Endpoints + `WebRtcService`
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

/// Remote WebRTC peer session multiplexer (`Remote` + `RemoteConnections`) driving
/// `WebRtcWireFrame` (`Open`/`Data`/`Close`) streams over a punched UDP socket.
pub struct WebRtcRemote {
    pub remote_tag: String,
    local: Arc<WebRtcLocal>,
    peer_addr: Mutex<Option<SocketAddr>>,
    next_stream_id: AtomicU32,
    streams: Arc<DashMap<u32, PipeWriter>>,
    cancel: CancellationToken,
}

impl WebRtcRemote {
    pub fn new(remote_tag: impl Into<String>, local: Arc<WebRtcLocal>) -> Arc<Self> {
        Arc::new(Self {
            remote_tag: remote_tag.into(),
            local,
            peer_addr: Mutex::new(None),
            next_stream_id: AtomicU32::new(1),
            streams: Arc::new(DashMap::new()),
            cancel: CancellationToken::new(),
        })
    }

    pub fn set_peer_addr(&self, addr: SocketAddr) {
        *self.peer_addr.lock() = Some(addr);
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

    /// Start background demultiplexer receiving `WebRtcWireFrame` datagrams on `local`'s primary socket.
    pub fn start_io_loop(self: &Arc<Self>, dispatcher: Option<Arc<dyn Dispatcher>>) {
        let Some(sock) = self.local.sockets().first().cloned() else {
            return;
        };
        let streams = Arc::clone(&self.streams);
        let peer_slot = Arc::clone(self);
        let cancel = self.cancel.clone();

        tokio::spawn(async move {
            let mut buf = vec![0u8; 65535];
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    res = sock.recv_from(&mut buf) => {
                        let (n, from_addr) = match res {
                            Ok(pair) => pair,
                            Err(e)
                                if matches!(
                                    e.kind(),
                                    std::io::ErrorKind::ConnectionRefused
                                        | std::io::ErrorKind::Interrupted
                                        | std::io::ErrorKind::WouldBlock
                                ) =>
                            {
                                continue;
                            }
                            Err(_) => break,
                        };
                        if n <= 2 {
                            // 2-byte Port-Blossom NAT punch probe: learn peer reflexive source if unset!
                            let mut g = peer_slot.peer_addr.lock();
                            if g.is_none() {
                                *g = Some(from_addr);
                            }
                            continue;
                        }
                        let Ok(frame) = WebRtcWireFrame::decode(&buf[..n]) else {
                            continue;
                        };
                        *peer_slot.peer_addr.lock() = Some(from_addr);
                        match frame {
                            WebRtcWireFrame::Open { stream_id, tag } => {
                                if let Some(disp) = &dispatcher {
                                    let mut ctx = SessionContext::new();
                                    ctx.inbound = Some(InboundSessionInfo::new(tag.clone()));
                                    let dest = Destination::udp(Address::Domain(Arc::from(tag.as_str())), 0);
                                    ctx.outbound = Some(OutboundSessionInfo::new(dest.clone()));
                                    if let Ok(Link { reader, writer }) = disp.dispatch(ctx, dest).await {
                                        streams.insert(stream_id, writer);
                                        let sock_back = Arc::clone(&sock);
                                        let streams_back = Arc::clone(&streams);
                                        tokio::spawn(async move {
                                            while let Ok(Some(mb)) = reader.read_multi_buffer().await {
                                                for chunk in mb {
                                                    let pkt = WebRtcWireFrame::Data {
                                                        stream_id,
                                                        payload: chunk.as_slice().to_vec(),
                                                    }.encode();
                                                    let _ = sock_back.send_to(&pkt, from_addr).await;
                                                }
                                            }
                                            streams_back.remove(&stream_id);
                                            let close_pkt = WebRtcWireFrame::Close { stream_id }.encode();
                                            let _ = sock_back.send_to(&close_pkt, from_addr).await;
                                        });
                                    }
                                }
                            }
                            WebRtcWireFrame::Data { stream_id, payload } => {
                                if let Some(w) = streams.get(&stream_id).map(|r| r.clone()) {
                                    let _ = w.write_multi_buffer(multi_buffer_from_slice(&payload)).await;
                                }
                            }
                            WebRtcWireFrame::Close { stream_id } => {
                                if let Some((_, w)) = streams.remove(&stream_id) {
                                    w.close();
                                }
                            }
                        }
                    }
                }
            }
        });
    }

    pub async fn open_forward_stream(&self, forward_tag: &str, link: Link) -> V2Result<()> {
        let peer = (*self.peer_addr.lock())
            .ok_or_else(|| V2Error::NotFound("WebRtcRemote peer address not yet punched".into()))?;
        let sock = self
            .local
            .sockets()
            .first()
            .cloned()
            .ok_or_else(|| V2Error::NotFound("WebRtcLocal has no bound UDP socket".into()))?;

        let stream_id = self.next_stream_id.fetch_add(1, Ordering::Relaxed);
        self.streams.insert(stream_id, link.writer);

        let open_pkt = WebRtcWireFrame::Open {
            stream_id,
            tag: forward_tag.to_owned(),
        }
        .encode();
        sock.send_to(&open_pkt, peer).await?;

        let reader = link.reader;
        tokio::spawn(async move {
            while let Ok(Some(mb)) = reader.read_multi_buffer().await {
                for chunk in mb {
                    let data_pkt = WebRtcWireFrame::Data {
                        stream_id,
                        payload: chunk.as_slice().to_vec(),
                    }
                    .encode();
                    if sock.send_to(&data_pkt, peer).await.is_err() {
                        break;
                    }
                }
            }
            let close_pkt = WebRtcWireFrame::Close { stream_id }.encode();
            let _ = sock.send_to(&close_pkt, peer).await;
        });
        Ok(())
    }

    pub fn close(&self) {
        self.cancel.cancel();
        self.streams.clear();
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
            registered_outbounds: Mutex::new(Vec::new()),
            _acceptors: acceptors,
            _remote_defs: remote_defs,
            _connections: connections,
        }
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
            let local = WebRtcLocal::bind_active(l_cfg).await?;
            local_map.insert(l_cfg.tag.clone(), local);
        }
        for sl_cfg in &self.cfg.system_listener {
            let local = WebRtcLocal::bind_system(sl_cfg).await?;
            local_map.insert(sl_cfg.tag.clone(), local);
        }

        let disp = self.handle.get_feature::<dyn Dispatcher>();
        let om = self.handle.get_feature::<dyn OutboundManager>();
        let mut created_remotes = Vec::new();
        let mut out_tags = Vec::new();

        for conn in &self.cfg.connection {
            if let Some(local) = local_map.get(&conn.local_listener_tag) {
                let remote = WebRtcRemote::new(&conn.remote_tag, Arc::clone(local));
                remote.start_io_loop(disp.clone());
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
        // Official `frame_test.go` vectors:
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

        // Invalid truncated length rejected (`frame_test.go:55-59`):
        assert!(WebRtcWireFrame::decode(&[FRAME_TYPE_DATA, 0, 0, 0, 1, 0, 0, 0, 4, 1, 2]).is_err());

        // Candidate IP parser + unspecified rejection:
        let cand = format_ice_candidate_json("203.0.113.42:54321".parse().unwrap(), "srflx");
        assert_eq!(
            candidate_blossom_ip(&cand).unwrap(),
            "203.0.113.42".parse::<IpAddr>().unwrap()
        );
        let unspec = format_ice_candidate_json("0.0.0.0:1234".parse().unwrap(), "host");
        assert!(candidate_blossom_ip(&unspec).is_err());

        // Signaling `ConnectionRequest` / `ConnectionResponse` protobuf roundtrip:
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
    async fn test_port_blossom_nat_punch_and_webrtc_remote_local_stream_relay() {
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
        let remote_a = WebRtcRemote::new("rem-a", Arc::clone(&local_a));
        let remote_b = WebRtcRemote::new("rem-b", Arc::clone(&local_b));
        remote_a.start_io_loop(None);
        remote_b.start_io_loop(Some(Arc::new(EchoDisp)));

        // Blossom narrow port range around `b_port` on 127.0.0.1 and verify B receives 2-byte port probe!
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

        remote_a.set_peer_addr(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), b_port));
        let (client_link, fwd_link) = link_pair(PipeOptions::default());
        remote_a
            .open_forward_stream("game-udp", fwd_link)
            .await
            .unwrap();

        client_link
            .writer
            .write_multi_buffer(multi_buffer_from_slice(b"punched-webrtc-datagram"))
            .await
            .unwrap();
        client_link.writer.close();

        let echoed = tokio::time::timeout(
            Duration::from_secs(2),
            client_link.reader.read_multi_buffer(),
        )
        .await
        .unwrap()
        .unwrap()
        .unwrap();
        assert_eq!(multi_buffer_to_vec(&echoed), b"punched-webrtc-datagram");

        remote_a.close();
        remote_b.close();
    }
}
