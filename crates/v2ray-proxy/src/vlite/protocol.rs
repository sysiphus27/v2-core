//! Layer 7: VLite UDP Relay Control Protocol (`proto/wire.go` + `workers/{client,server}`).
//!
//! Wire-exact pure-Rust port of:
//! - `xiaokangwang/VLite/proto/wire.go` (all 9 `CommandByte` big-endian message codecs)
//! - `xiaokangwang/VLite/workers/channelNumberFinder/channelNumberFinder.go`
//! - `xiaokangwang/VLite/workers/client/clientWorker.go`
//! - `xiaokangwang/VLite/workers/server/serverWorker.go`

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use v2ray_common::{V2Error, V2Result};

pub const CMD_SEND: u8 = 1;
pub const CMD_SEND_V6: u8 = 2;
pub const CMD_ASSOCIATE: u8 = 3;
pub const CMD_ASSOCIATE_V6: u8 = 4;
pub const CMD_ASSOCIATE_DONE: u8 = 5;
pub const CMD_ASSOCIATE_DONE_V6: u8 = 6;
pub const CMD_CHANNEL_DESTROY: u8 = 7;
pub const CMD_PING: u8 = 8;
pub const CMD_PONG: u8 = 9;

/// Parsed Layer 7 control message exchanged on SCTP Stream 0 (`channel == 0`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ControlMessage {
    Send {
        source: SocketAddr,
        dest: SocketAddr,
        payload: Vec<u8>,
    },
    Associate {
        source: SocketAddr,
        dest: SocketAddr,
        channel: u16,
    },
    AssociateDone {
        source: SocketAddr,
        dest: SocketAddr,
        channel: u16,
    },
    ChannelDestroy {
        channel: u16,
    },
    Ping {
        seq: u64,
        seq2: u64,
        sent_packet: u64,
        recv_packet: u64,
    },
    Pong {
        seq_copy: u64,
        seq2_copy: u64,
        sent_packet: u64,
        recv_packet: u64,
    },
}

#[inline]
fn to_ipv6_octets(ip: IpAddr) -> [u8; 16] {
    match ip {
        IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
        IpAddr::V6(v6) => v6.octets(),
    }
}

#[inline]
fn normalize_v6_ip(octets: [u8; 16]) -> IpAddr {
    let v6 = Ipv6Addr::from(octets);
    if let Some(v4) = v6.to_ipv4_mapped() {
        IpAddr::V4(v4)
    } else {
        IpAddr::V6(v6)
    }
}

impl ControlMessage {
    /// Encode to exact `xiaokangwang/VLite/proto/wire.go` big-endian wire format.
    pub fn encode(&self) -> V2Result<Vec<u8>> {
        match self {
            Self::Send {
                source,
                dest,
                payload,
            } => {
                if payload.len() > u16::MAX as usize {
                    return Err(V2Error::protocol("VLite Send payload exceeds u16::MAX"));
                }
                match (source.ip(), dest.ip()) {
                    (IpAddr::V4(s4), IpAddr::V4(d4)) => {
                        let mut out = Vec::with_capacity(1 + 4 + 4 + 2 + 2 + 2 + payload.len());
                        out.push(CMD_SEND);
                        out.extend_from_slice(&s4.octets());
                        out.extend_from_slice(&d4.octets());
                        out.extend_from_slice(&source.port().to_be_bytes());
                        out.extend_from_slice(&dest.port().to_be_bytes());
                        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
                        out.extend_from_slice(payload);
                        Ok(out)
                    }
                    (sip, dip) => {
                        let mut out = Vec::with_capacity(1 + 16 + 16 + 2 + 2 + 2 + payload.len());
                        out.push(CMD_SEND_V6);
                        out.extend_from_slice(&to_ipv6_octets(sip));
                        out.extend_from_slice(&to_ipv6_octets(dip));
                        out.extend_from_slice(&source.port().to_be_bytes());
                        out.extend_from_slice(&dest.port().to_be_bytes());
                        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
                        out.extend_from_slice(payload);
                        Ok(out)
                    }
                }
            }
            Self::Associate {
                source,
                dest,
                channel,
            } => Ok(encode_associate(
                CMD_ASSOCIATE,
                CMD_ASSOCIATE_V6,
                *source,
                *dest,
                *channel,
            )),
            Self::AssociateDone {
                source,
                dest,
                channel,
            } => Ok(encode_associate(
                CMD_ASSOCIATE_DONE,
                CMD_ASSOCIATE_DONE_V6,
                *source,
                *dest,
                *channel,
            )),
            Self::ChannelDestroy { channel } => {
                let mut out = Vec::with_capacity(3);
                out.push(CMD_CHANNEL_DESTROY);
                out.extend_from_slice(&channel.to_be_bytes());
                Ok(out)
            }
            Self::Ping {
                seq,
                seq2,
                sent_packet,
                recv_packet,
            } => {
                let mut out = Vec::with_capacity(33);
                out.push(CMD_PING);
                out.extend_from_slice(&seq.to_be_bytes());
                out.extend_from_slice(&seq2.to_be_bytes());
                out.extend_from_slice(&sent_packet.to_be_bytes());
                out.extend_from_slice(&recv_packet.to_be_bytes());
                Ok(out)
            }
            Self::Pong {
                seq_copy,
                seq2_copy,
                sent_packet,
                recv_packet,
            } => {
                let mut out = Vec::with_capacity(33);
                out.push(CMD_PONG);
                out.extend_from_slice(&seq_copy.to_be_bytes());
                out.extend_from_slice(&seq2_copy.to_be_bytes());
                out.extend_from_slice(&sent_packet.to_be_bytes());
                out.extend_from_slice(&recv_packet.to_be_bytes());
                Ok(out)
            }
        }
    }

    /// Decode from exact `xiaokangwang/VLite/proto/wire.go` big-endian wire format.
    pub fn decode(raw: &[u8]) -> V2Result<Self> {
        if raw.is_empty() {
            return Err(V2Error::protocol("empty VLite Layer 7 control message"));
        }
        let cmd = raw[0];
        let body = &raw[1..];
        match cmd {
            CMD_SEND => {
                if body.len() < 14 {
                    return Err(V2Error::protocol("truncated VLite SendHeader"));
                }
                let src_ip = Ipv4Addr::new(body[0], body[1], body[2], body[3]);
                let dst_ip = Ipv4Addr::new(body[4], body[5], body[6], body[7]);
                let src_port = u16::from_be_bytes([body[8], body[9]]);
                let dst_port = u16::from_be_bytes([body[10], body[11]]);
                let payload_len = u16::from_be_bytes([body[12], body[13]]) as usize;
                if body.len() < 14 + payload_len {
                    return Err(V2Error::protocol("truncated VLite SendHeader payload"));
                }
                Ok(Self::Send {
                    source: SocketAddr::new(IpAddr::V4(src_ip), src_port),
                    dest: SocketAddr::new(IpAddr::V4(dst_ip), dst_port),
                    payload: body[14..14 + payload_len].to_vec(),
                })
            }
            CMD_SEND_V6 => {
                if body.len() < 38 {
                    return Err(V2Error::protocol("truncated VLite SendV6Header"));
                }
                let src_octets: [u8; 16] = body[0..16].try_into().unwrap();
                let dst_octets: [u8; 16] = body[16..32].try_into().unwrap();
                let src_port = u16::from_be_bytes([body[32], body[33]]);
                let dst_port = u16::from_be_bytes([body[34], body[35]]);
                let payload_len = u16::from_be_bytes([body[36], body[37]]) as usize;
                if body.len() < 38 + payload_len {
                    return Err(V2Error::protocol("truncated VLite SendV6Header payload"));
                }
                Ok(Self::Send {
                    source: SocketAddr::new(normalize_v6_ip(src_octets), src_port),
                    dest: SocketAddr::new(normalize_v6_ip(dst_octets), dst_port),
                    payload: body[38..38 + payload_len].to_vec(),
                })
            }
            CMD_ASSOCIATE | CMD_ASSOCIATE_DONE => {
                if body.len() < 14 {
                    return Err(V2Error::protocol("truncated VLite AssociateHeader"));
                }
                let src_ip = Ipv4Addr::new(body[0], body[1], body[2], body[3]);
                let dst_ip = Ipv4Addr::new(body[4], body[5], body[6], body[7]);
                let src_port = u16::from_be_bytes([body[8], body[9]]);
                let dst_port = u16::from_be_bytes([body[10], body[11]]);
                let channel = u16::from_be_bytes([body[12], body[13]]);
                let source = SocketAddr::new(IpAddr::V4(src_ip), src_port);
                let dest = SocketAddr::new(IpAddr::V4(dst_ip), dst_port);
                if cmd == CMD_ASSOCIATE {
                    Ok(Self::Associate {
                        source,
                        dest,
                        channel,
                    })
                } else {
                    Ok(Self::AssociateDone {
                        source,
                        dest,
                        channel,
                    })
                }
            }
            CMD_ASSOCIATE_V6 | CMD_ASSOCIATE_DONE_V6 => {
                if body.len() < 38 {
                    return Err(V2Error::protocol("truncated VLite AssociateV6Header"));
                }
                let src_octets: [u8; 16] = body[0..16].try_into().unwrap();
                let dst_octets: [u8; 16] = body[16..32].try_into().unwrap();
                let src_port = u16::from_be_bytes([body[32], body[33]]);
                let dst_port = u16::from_be_bytes([body[34], body[35]]);
                let channel = u16::from_be_bytes([body[36], body[37]]);
                let source = SocketAddr::new(normalize_v6_ip(src_octets), src_port);
                let dest = SocketAddr::new(normalize_v6_ip(dst_octets), dst_port);
                if cmd == CMD_ASSOCIATE_V6 {
                    Ok(Self::Associate {
                        source,
                        dest,
                        channel,
                    })
                } else {
                    Ok(Self::AssociateDone {
                        source,
                        dest,
                        channel,
                    })
                }
            }
            CMD_CHANNEL_DESTROY => {
                if body.len() < 2 {
                    return Err(V2Error::protocol("truncated VLite ChannelDestroy"));
                }
                Ok(Self::ChannelDestroy {
                    channel: u16::from_be_bytes([body[0], body[1]]),
                })
            }
            CMD_PING => {
                if body.len() < 32 {
                    return Err(V2Error::protocol("truncated VLite PingHeader"));
                }
                Ok(Self::Ping {
                    seq: u64::from_be_bytes(body[0..8].try_into().unwrap()),
                    seq2: u64::from_be_bytes(body[8..16].try_into().unwrap()),
                    sent_packet: u64::from_be_bytes(body[16..24].try_into().unwrap()),
                    recv_packet: u64::from_be_bytes(body[24..32].try_into().unwrap()),
                })
            }
            CMD_PONG => {
                if body.len() < 32 {
                    return Err(V2Error::protocol("truncated VLite PongHeader"));
                }
                Ok(Self::Pong {
                    seq_copy: u64::from_be_bytes(body[0..8].try_into().unwrap()),
                    seq2_copy: u64::from_be_bytes(body[8..16].try_into().unwrap()),
                    sent_packet: u64::from_be_bytes(body[16..24].try_into().unwrap()),
                    recv_packet: u64::from_be_bytes(body[24..32].try_into().unwrap()),
                })
            }
            other => Err(V2Error::protocol(format!(
                "unknown VLite Layer 7 CommandByte {other}"
            ))),
        }
    }
}

fn encode_associate(
    v4_cmd: u8,
    v6_cmd: u8,
    source: SocketAddr,
    dest: SocketAddr,
    channel: u16,
) -> Vec<u8> {
    match (source.ip(), dest.ip()) {
        (IpAddr::V4(s4), IpAddr::V4(d4)) => {
            let mut out = Vec::with_capacity(15);
            out.push(v4_cmd);
            out.extend_from_slice(&s4.octets());
            out.extend_from_slice(&d4.octets());
            out.extend_from_slice(&source.port().to_be_bytes());
            out.extend_from_slice(&dest.port().to_be_bytes());
            out.extend_from_slice(&channel.to_be_bytes());
            out
        }
        (sip, dip) => {
            let mut out = Vec::with_capacity(39);
            out.push(v6_cmd);
            out.extend_from_slice(&to_ipv6_octets(sip));
            out.extend_from_slice(&to_ipv6_octets(dip));
            out.extend_from_slice(&source.port().to_be_bytes());
            out.extend_from_slice(&dest.port().to_be_bytes());
            out.extend_from_slice(&channel.to_be_bytes());
            out
        }
    }
}

/// Allocates unused channel IDs in `1..=65535` (channel 0 is reserved for SCTP control).
#[derive(Default)]
pub struct ChannelAllocator {
    next: u16,
}

impl ChannelAllocator {
    pub fn allocate(&mut self, used: &HashSet<u16>) -> Option<u16> {
        for _ in 0..65_535u32 {
            self.next = self.next.wrapping_add(1);
            if self.next == 0 {
                self.next = 1;
            }
            if !used.contains(&self.next) {
                return Some(self.next);
            }
        }
        None
    }
}

// ============================================================================
// Layer 7 Client UDP Relay State (`workers/client/clientWorker.go`)
// ============================================================================

/// Outgoing transmission produced by [`VliteClientProtocol`].
#[derive(Debug, PartialEq, Eq)]
pub enum ClientTxAction {
    Control(Vec<u8>),
    FastPath { channel: u16, payload: Vec<u8> },
}

/// Incoming application UDP datagram delivered by [`VliteClientProtocol`].
#[derive(Debug, PartialEq, Eq)]
pub struct ClientDeliveredDatagram {
    /// Local virtual port identifying which `VliteOutbound::process` flow owns this packet.
    pub local_port: u16,
    /// Remote internet sender address (full-cone NAT source).
    pub remote_source: SocketAddr,
    pub payload: Vec<u8>,
}

/// Layer 7 client state machine (`UDPClientContext`).
pub struct VliteClientProtocol {
    by_tuple: HashMap<(SocketAddr, SocketAddr), u16>,
    by_channel: HashMap<u16, (SocketAddr, SocketAddr)>,
    ping_seq: u64,
    pub last_pong_recv: Instant,
}

impl Default for VliteClientProtocol {
    fn default() -> Self {
        Self::new()
    }
}

impl VliteClientProtocol {
    pub fn new() -> Self {
        Self {
            by_tuple: HashMap::new(),
            by_channel: HashMap::new(),
            ping_seq: 0,
            last_pong_recv: Instant::now(),
        }
    }

    /// Build the virtual client source address matching Go `ass/udpconn2tun/udp.go:84-96`.
    #[inline]
    pub fn virtual_source(local_port: u16, dest: SocketAddr) -> SocketAddr {
        match dest {
            SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), local_port),
            SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), local_port),
        }
    }

    /// Encode an outgoing client UDP datagram: uses fast-path if associated, else SCTP Stream 0 `Send`.
    pub fn encode_outgoing(
        &self,
        local_port: u16,
        dest: SocketAddr,
        payload: Vec<u8>,
    ) -> V2Result<ClientTxAction> {
        let source = Self::virtual_source(local_port, dest);
        if let Some(&channel) = self.by_tuple.get(&(source, dest)) {
            Ok(ClientTxAction::FastPath { channel, payload })
        } else {
            let msg = ControlMessage::Send {
                source,
                dest,
                payload,
            };
            Ok(ClientTxAction::Control(msg.encode()?))
        }
    }

    /// Build a Layer 7 `Ping` control message.
    pub fn build_ping(&mut self, sent_packet: u64, recv_packet: u64) -> Vec<u8> {
        self.ping_seq = self.ping_seq.wrapping_add(1);
        let seq2 = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos() as u64);
        ControlMessage::Ping {
            seq: self.ping_seq,
            seq2,
            sent_packet,
            recv_packet,
        }
        .encode()
        .expect("Ping encode infallible")
    }

    /// Process a Layer 7 control message received on SCTP Stream 0.
    /// Returns `(optional_control_reply, optional_delivered_udp)`.
    pub fn on_control_message(
        &mut self,
        raw: &[u8],
    ) -> V2Result<(Option<Vec<u8>>, Option<ClientDeliveredDatagram>)> {
        match ControlMessage::decode(raw)? {
            ControlMessage::Send {
                source,
                dest,
                payload,
            } => Ok((
                None,
                Some(ClientDeliveredDatagram {
                    local_port: dest.port(),
                    remote_source: source,
                    payload,
                }),
            )),
            ControlMessage::Associate {
                source,
                dest,
                channel,
            } => {
                if channel != 0 {
                    if let Some(old_tuple) = self.by_channel.insert(channel, (source, dest)) {
                        if old_tuple != (source, dest) {
                            self.by_tuple.remove(&old_tuple);
                        }
                    }
                    self.by_tuple.insert((source, dest), channel);
                }
                let ack = ControlMessage::AssociateDone {
                    source,
                    dest,
                    channel,
                }
                .encode()?;
                Ok((Some(ack), None))
            }
            ControlMessage::ChannelDestroy { channel } => {
                if let Some(tuple) = self.by_channel.remove(&channel) {
                    self.by_tuple.remove(&tuple);
                }
                Ok((None, None))
            }
            ControlMessage::Pong { .. } => {
                self.last_pong_recv = Instant::now();
                Ok((None, None))
            }
            _ => Ok((None, None)),
        }
    }

    /// Process a fast-path `FilteredConn` packet (`channel >= 1`) from server.
    pub fn on_fast_path(
        &self,
        channel: u16,
        payload: Vec<u8>,
    ) -> Option<ClientDeliveredDatagram> {
        let &(client_src, remote_dst) = self.by_channel.get(&channel)?;
        Some(ClientDeliveredDatagram {
            local_port: client_src.port(),
            remote_source: remote_dst,
            payload,
        })
    }

    /// Returns whether `(local_port, dest)` currently has a confirmed fast-path channel.
    #[cfg(test)]
    pub fn associated_channel(&self, local_port: u16, dest: SocketAddr) -> Option<u16> {
        let source = Self::virtual_source(local_port, dest);
        self.by_tuple.get(&(source, dest)).copied()
    }
}

// ============================================================================
// Layer 7 Server UDP Relay State (`workers/server/serverWorker.go`)
// ============================================================================

struct ServerAssoc {
    channel: u16,
    confirmed: bool,
}

/// Result of feeding a client message into [`VliteServerProtocol`].
#[derive(Debug, Default)]
pub struct ServerStepOutput {
    /// Control messages to transmit back to client on SCTP Stream 0 (`Associate`, `Pong`, etc.).
    pub control_tx: Vec<Vec<u8>>,
    /// Outbound UDP datagram to dispatch to the internet via V2Ray `Dispatcher`.
    pub dispatch: Option<(SocketAddr, SocketAddr, Vec<u8>)>, // (client_src, remote_dst, payload)
}

/// Outgoing server->client packet produced when an internet UDP reply arrives.
#[derive(Debug)]
pub struct ServerReplyOutput {
    /// Optional `Associate` control message if this `(client_src, remote_src)` is new.
    pub control_tx: Vec<Vec<u8>>,
    /// Optional fast-path `(channel, payload)` if already confirmed via `AssociateDone`.
    pub fast_path_tx: Option<(u16, Vec<u8>)>,
}

/// Layer 7 server state machine (`UDPServerContext`).
pub struct VliteServerProtocol {
    by_tuple: HashMap<(SocketAddr, SocketAddr), ServerAssoc>,
    by_channel: HashMap<u16, (SocketAddr, SocketAddr)>,
    used_channels: HashSet<u16>,
    allocator: ChannelAllocator,
}

impl Default for VliteServerProtocol {
    fn default() -> Self {
        Self::new()
    }
}

impl VliteServerProtocol {
    pub fn new() -> Self {
        Self {
            by_tuple: HashMap::new(),
            by_channel: HashMap::new(),
            used_channels: HashSet::new(),
            allocator: ChannelAllocator::default(),
        }
    }

    fn ensure_tracked(
        &mut self,
        client_src: SocketAddr,
        remote_dst: SocketAddr,
        control_tx: &mut Vec<Vec<u8>>,
    ) -> Option<(u16, bool)> {
        if let Some(assoc) = self.by_tuple.get(&(client_src, remote_dst)) {
            return Some((assoc.channel, assoc.confirmed));
        }
        let channel = self.allocator.allocate(&self.used_channels)?;
        self.used_channels.insert(channel);
        self.by_channel.insert(channel, (client_src, remote_dst));
        self.by_tuple.insert(
            (client_src, remote_dst),
            ServerAssoc {
                channel,
                confirmed: false,
            },
        );
        if let Ok(msg) = (ControlMessage::Associate {
            source: client_src,
            dest: remote_dst,
            channel,
        })
        .encode()
        {
            control_tx.push(msg);
        }
        Some((channel, false))
    }

    /// Process a client control message arriving on SCTP Stream 0.
    pub fn on_control_message(
        &mut self,
        raw: &[u8],
        sent_packet: u64,
        recv_packet: u64,
    ) -> V2Result<ServerStepOutput> {
        let mut out = ServerStepOutput::default();
        match ControlMessage::decode(raw)? {
            ControlMessage::Send {
                source,
                dest,
                payload,
            } => {
                self.ensure_tracked(source, dest, &mut out.control_tx);
                out.dispatch = Some((source, dest, payload));
            }
            ControlMessage::AssociateDone {
                source,
                dest,
                channel,
            } => {
                if let Some(assoc) = self.by_tuple.get_mut(&(source, dest)) {
                    if assoc.channel == channel {
                        assoc.confirmed = true;
                    }
                }
            }
            ControlMessage::Ping { seq, seq2, .. } => {
                out.control_tx.push(
                    ControlMessage::Pong {
                        seq_copy: seq,
                        seq2_copy: seq2,
                        sent_packet,
                        recv_packet,
                    }
                    .encode()?,
                );
            }
            _ => {}
        }
        Ok(out)
    }

    /// Process a client fast-path datagram arriving on `FilteredConn` (`channel >= 1`).
    pub fn on_fast_path(&self, channel: u16, payload: Vec<u8>) -> Option<(SocketAddr, SocketAddr, Vec<u8>)> {
        let &(client_src, remote_dst) = self.by_channel.get(&channel)?;
        Some((client_src, remote_dst, payload))
    }

    /// Encode a reply received from `remote_src` destined for `client_src`.
    pub fn encode_reply(
        &mut self,
        client_src: SocketAddr,
        remote_src: SocketAddr,
        payload: Vec<u8>,
    ) -> V2Result<ServerReplyOutput> {
        let mut control_tx = Vec::new();
        if let Some((channel, true)) = self.ensure_tracked(client_src, remote_src, &mut control_tx) {
            return Ok(ServerReplyOutput {
                control_tx,
                fast_path_tx: Some((channel, payload)),
            });
        }
        // Not yet confirmed via AssociateDone -> send via SCTP Stream 0 `Send`/`SendV6`
        // (Matches Go `serverWorker.go:403-431`: Source = remote_src, Dest = client_src!)
        let send_msg = ControlMessage::Send {
            source: remote_src,
            dest: client_src,
            payload,
        }
        .encode()?;
        control_tx.push(send_msg);
        Ok(ServerReplyOutput {
            control_tx,
            fast_path_tx: None,
        })
    }

    /// Destroy all channels associated with an expired `client_src` and return `ChannelDestroy`
    /// control messages to notify the client.
    pub fn destroy_client_src(&mut self, client_src: SocketAddr) -> Vec<Vec<u8>> {
        let channels: Vec<u16> = self
            .by_channel
            .iter()
            .filter_map(|(&ch, &(src, _))| (src == client_src).then_some(ch))
            .collect();
        let mut msgs = Vec::with_capacity(channels.len());
        for ch in channels {
            if let Some(tuple) = self.by_channel.remove(&ch) {
                self.by_tuple.remove(&tuple);
            }
            self.used_channels.remove(&ch);
            if let Ok(m) = (ControlMessage::ChannelDestroy { channel: ch }).encode() {
                msgs.push(m);
            }
        }
        msgs
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_message_wire_roundtrip_all_9_commands() {
        let v4_src: SocketAddr = "0.0.0.0:12345".parse().unwrap();
        let v4_dst: SocketAddr = "8.8.8.8:53".parse().unwrap();
        let v6_src: SocketAddr = "[::]:23456".parse().unwrap();
        let v6_dst: SocketAddr = "[2001:4860:4860::8888]:53".parse().unwrap();

        let cases = vec![
            ControlMessage::Send {
                source: v4_src,
                dest: v4_dst,
                payload: b"dns-v4".to_vec(),
            },
            ControlMessage::Send {
                source: v6_src,
                dest: v6_dst,
                payload: b"dns-v6".to_vec(),
            },
            ControlMessage::Associate {
                source: v4_src,
                dest: v4_dst,
                channel: 42,
            },
            ControlMessage::Associate {
                source: v6_src,
                dest: v6_dst,
                channel: 43,
            },
            ControlMessage::AssociateDone {
                source: v4_src,
                dest: v4_dst,
                channel: 42,
            },
            ControlMessage::AssociateDone {
                source: v6_src,
                dest: v6_dst,
                channel: 43,
            },
            ControlMessage::ChannelDestroy { channel: 42 },
            ControlMessage::Ping {
                seq: 1,
                seq2: 999,
                sent_packet: 10,
                recv_packet: 20,
            },
            ControlMessage::Pong {
                seq_copy: 1,
                seq2_copy: 999,
                sent_packet: 30,
                recv_packet: 40,
            },
        ];

        for (i, msg) in cases.iter().enumerate() {
            let wire = msg.encode().unwrap();
            assert_eq!(wire[0], (i as u8) + 1, "command byte mismatch for {msg:?}");
            let decoded = ControlMessage::decode(&wire).unwrap();
            assert_eq!(&decoded, msg);
        }
    }

    #[test]
    fn client_server_send_associate_done_switches_to_fast_path() {
        let mut client = VliteClientProtocol::new();
        let mut server = VliteServerProtocol::new();
        let dst: SocketAddr = "1.1.1.1:53".parse().unwrap();

        // Packet 1: not associated -> Control Send
        let act1 = client.encode_outgoing(5001, dst, b"q1".to_vec()).unwrap();
        let ctl1 = match act1 {
            ClientTxAction::Control(b) => b,
            other => panic!("expected Control, got {other:?}"),
        };

        // Server receives Send -> dispatches + emits Associate(channel=1)
        let step1 = server.on_control_message(&ctl1, 0, 1).unwrap();
        assert_eq!(step1.dispatch.unwrap().2, b"q1");
        assert_eq!(step1.control_tx.len(), 1);

        // Client receives Associate -> records channel=1 + emits AssociateDone
        let (ack_opt, delivered) = client.on_control_message(&step1.control_tx[0]).unwrap();
        assert!(delivered.is_none());
        assert_eq!(client.associated_channel(5001, dst), Some(1));
        let ack = ack_opt.expect("must emit AssociateDone");

        // Server receives AssociateDone -> marks channel=1 confirmed!
        let step2 = server.on_control_message(&ack, 1, 2).unwrap();
        assert!(step2.control_tx.is_empty());

        // Packet 2 from client now uses fast-path channel 1!
        let act2 = client.encode_outgoing(5001, dst, b"q2".to_vec()).unwrap();
        assert_eq!(
            act2,
            ClientTxAction::FastPath {
                channel: 1,
                payload: b"q2".to_vec()
            }
        );

        // Server reply now uses fast-path channel 1!
        let client_src = VliteClientProtocol::virtual_source(5001, dst);
        let reply = server.encode_reply(client_src, dst, b"a2".to_vec()).unwrap();
        assert!(reply.control_tx.is_empty());
        assert_eq!(reply.fast_path_tx, Some((1, b"a2".to_vec())));

        let delivered = client.on_fast_path(1, b"a2".to_vec()).unwrap();
        assert_eq!(delivered.local_port, 5001);
        assert_eq!(delivered.remote_source, dst);
        assert_eq!(delivered.payload, b"a2");
    }
}
