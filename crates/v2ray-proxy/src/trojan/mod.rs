//! Trojan Inbound & Outbound Proxy Protocol (`proxy/trojan/**`).
//!
//! Wire format:
//! - Request Header: `[56B lowercase hex SHA224(password)][\r\n][1B cmd][SOCKS5 Addr BEFORE Port (2B BE)][\r\n]`
//!   - `cmd = 0x01` (TCP), `0x03` (UDP / Go `v2ray-core` PacketAddr), `0x7f` (Explicit `PacketAddr` UDP extension)
//! - Response Header: None (0 bytes)
//! - UDP Frame: `[SOCKS5 Addr][Port 2B BE][Length 2B BE][\r\n][Payload]`
//! - 2D `[alpn][path]` fallback router on authentication mismatch without losing initial bytes.

use crate::common::{
    read_socks_address_port, relay_stream_and_link, try_read_first_payload,
    write_socks_address_port, InboundUdpRelay, PacketAddrLinkAdapter, PeekableStream,
    RoundRobinPicker, FIRST_PAYLOAD_TIMEOUT,
};
use crate::fallback::{FallbackRouter, FallbackRule};
use arc_swap::ArcSwap;
use async_trait::async_trait;
use parking_lot::Mutex;
use prost_types::Any;
use sha2::{Digest, Sha224};
use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;
use v2ray_common::{
    ActivityTimer, Address, ConnectionMeta, Destination, InboundSessionInfo, IoBuffer, Link,
    MultiBuffer, Network, SessionContext, V2Error, V2Result,
};
use v2ray_core::{
    BoxedTransportStream, ComponentRegistry, Dialer, Dispatcher, InboundProxy, InstanceHandle,
    OutboundProxy, PolicyManager, ProxyEnv, SessionPolicy, UserManager,
};
use v2ray_proto::v2ray::core::common::protocol::{ServerEndpoint, User as ProtoUser};
use v2ray_proto::v2ray::core::net::packetaddr::PacketAddrType;
use v2ray_proto::v2ray::core::proxy::trojan::{
    simplified::{
        ClientConfig as SimplifiedClientConfig, ServerConfig as SimplifiedServerConfig,
    },
    Account as TrojanProtoAccount, ClientConfig, Fallback as ProtoFallback, ServerConfig,
};
use v2ray_proto::{pack_any, unpack_any};

pub const CMD_TCP: u8 = 0x01;
pub const CMD_UDP: u8 = 0x03;
/// Extended `PacketAddr` UDP command byte (`0x7f`) accepted by `TrojanInbound` alongside standard `0x03`.
pub const CMD_PACKET_ADDR: u8 = 0x7f;

const CRLF: [u8; 2] = [b'\r', b'\n'];
const SUPPORTED_NETWORKS: &[Network] = &[Network::Tcp, Network::Unix];

/// Compute the 56-byte lowercase ASCII hex `SHA224(password)` Trojan key.
pub fn trojan_password_hash(password: &str) -> [u8; 56] {
    let digest = Sha224::digest(password.as_bytes());
    let hex_str = hex::encode(digest);
    let mut out = [0u8; 56];
    out.copy_from_slice(hex_str.as_bytes());
    out
}

#[derive(Debug, Clone)]
pub struct TrojanUserEntry {
    pub email: String,
    pub level: u32,
    pub key_56b: [u8; 56],
}

impl TrojanUserEntry {
    pub fn from_proto_user(user: &ProtoUser) -> V2Result<Self> {
        let acc_any = user
            .account
            .as_ref()
            .ok_or_else(|| V2Error::config("Trojan User missing account Any"))?;
        let acc: TrojanProtoAccount = unpack_any(acc_any)?;
        Ok(Self {
            email: user.email.clone(),
            level: user.level,
            key_56b: trojan_password_hash(&acc.password),
        })
    }
}

pub struct TrojanValidator {
    snapshot: ArcSwap<HashMap<[u8; 56], Arc<TrojanUserEntry>>>,
    write_lock: Mutex<()>,
}

impl Default for TrojanValidator {
    fn default() -> Self {
        Self::new()
    }
}

impl TrojanValidator {
    pub fn new() -> Self {
        Self {
            snapshot: ArcSwap::from_pointee(HashMap::new()),
            write_lock: Mutex::new(()),
        }
    }

    #[inline]
    pub fn get(&self, key: &[u8; 56]) -> Option<Arc<TrojanUserEntry>> {
        self.snapshot.load().get(key).cloned()
    }

    pub fn add(&self, entry: TrojanUserEntry) -> V2Result<()> {
        let _guard = self.write_lock.lock();
        let cur = self.snapshot.load_full();
        if cur.contains_key(&entry.key_56b) {
            return Err(V2Error::config("Trojan user password hash already exists"));
        }
        if !entry.email.is_empty()
            && cur
                .values()
                .any(|u| u.email.eq_ignore_ascii_case(&entry.email))
        {
            return Err(V2Error::config(format!(
                "Trojan user email `{}` already exists",
                entry.email
            )));
        }
        let mut next = (*cur).clone();
        next.insert(entry.key_56b, Arc::new(entry));
        self.snapshot.store(Arc::new(next));
        Ok(())
    }

    pub fn remove_by_email(&self, email: &str) -> V2Result<()> {
        if email.is_empty() {
            return Err(V2Error::config("Trojan email must not be empty"));
        }
        let _guard = self.write_lock.lock();
        let cur = self.snapshot.load_full();
        let mut next = (*cur).clone();
        let before = next.len();
        next.retain(|_, u| !u.email.eq_ignore_ascii_case(email));
        if next.len() == before {
            return Err(V2Error::NotFound(format!("Trojan user `{email}` not found")));
        }
        self.snapshot.store(Arc::new(next));
        Ok(())
    }
}

// ============================================================================
// Wire Header & UDP Datagram Framing
// ============================================================================

pub fn encode_trojan_request_header(
    key_56b: &[u8; 56],
    cmd: u8,
    target: &Destination,
) -> V2Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(96);
    buf.extend_from_slice(key_56b);
    buf.extend_from_slice(&CRLF);
    buf.push(cmd);
    write_socks_address_port(&mut buf, &target.address, target.port)?;
    buf.extend_from_slice(&CRLF);
    Ok(buf)
}

pub fn encode_trojan_udp_frame(dest: &Destination, payload: &[u8]) -> V2Result<Vec<u8>> {
    if payload.len() > u16::MAX as usize {
        return Err(V2Error::protocol("Trojan UDP payload exceeds 65535 bytes"));
    }
    let mut buf = Vec::with_capacity(28 + payload.len());
    write_socks_address_port(&mut buf, &dest.address, dest.port)?;
    buf.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    buf.extend_from_slice(&CRLF);
    buf.extend_from_slice(payload);
    Ok(buf)
}

pub async fn read_trojan_udp_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> V2Result<Option<(Destination, Vec<u8>)>> {
    let mut first_atyp = [0u8; 1];
    match reader.read_exact(&mut first_atyp).await {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(V2Error::Io(e)),
    }
    let mut chained = PeekableStream::new(vec![first_atyp[0]], reader);
    let (addr, port) = read_socks_address_port(&mut chained, false).await?;
    let mut len_and_crlf = [0u8; 4];
    chained.read_exact(&mut len_and_crlf).await?;
    let payload_len = u16::from_be_bytes([len_and_crlf[0], len_and_crlf[1]]) as usize;
    if [len_and_crlf[2], len_and_crlf[3]] != CRLF {
        return Err(V2Error::protocol("invalid CRLF in Trojan UDP frame"));
    }
    let mut payload = vec![0u8; payload_len];
    chained.read_exact(&mut payload).await?;
    Ok(Some((Destination::udp(addr, port), payload)))
}

// ============================================================================
// TrojanInbound & TrojanOutbound
// ============================================================================

pub struct TrojanInbound {
    validator: TrojanValidator,
    fallbacks: Option<FallbackRouter>,
    packet_encoding: PacketAddrType,
    instance: InstanceHandle,
}

impl TrojanInbound {
    pub fn new(cfg: &ServerConfig, instance: InstanceHandle) -> V2Result<Self> {
        let validator = TrojanValidator::new();
        for u in &cfg.users {
            validator.add(TrojanUserEntry::from_proto_user(u)?)?;
        }
        let fb_rules: Vec<FallbackRule> = cfg.fallbacks.iter().map(proto_fb_to_rule).collect();
        let packet_encoding =
            PacketAddrType::try_from(cfg.packet_encoding).unwrap_or(PacketAddrType::None);
        Ok(Self {
            validator,
            fallbacks: FallbackRouter::new(fb_rules),
            packet_encoding,
            instance,
        })
    }

    fn policy_for(&self, level: u32) -> SessionPolicy {
        self.instance
            .get_feature::<dyn PolicyManager>()
            .map_or_else(SessionPolicy::default, |pm| pm.for_level(level))
    }
}

fn proto_fb_to_rule(fb: &ProtoFallback) -> FallbackRule {
    FallbackRule {
        alpn: fb.alpn.clone(),
        path: fb.path.clone(),
        dest_type: fb.r#type.clone(),
        dest: fb.dest.clone(),
        xver: fb.xver,
    }
}

impl UserManager for TrojanInbound {
    fn add_user(&self, user: &ProtoUser) -> V2Result<()> {
        self.validator.add(TrojanUserEntry::from_proto_user(user)?)
    }

    fn remove_user(&self, email: &str) -> V2Result<()> {
        self.validator.remove_by_email(email)
    }
}

fn prefix_looks_like_trojan_hex(bytes: &[u8]) -> bool {
    let check_len = bytes.len().min(56);
    bytes[..check_len]
        .iter()
        .all(|&b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[async_trait]
impl InboundProxy for TrojanInbound {
    fn supported_networks(&self) -> &'static [Network] {
        SUPPORTED_NETWORKS
    }

    fn user_manager(&self) -> Option<&dyn UserManager> {
        Some(self)
    }

    async fn process(
        &self,
        mut ctx: SessionContext,
        _network: Network,
        mut conn: BoxedTransportStream,
        meta: ConnectionMeta,
        dispatcher: Arc<dyn Dispatcher>,
    ) -> V2Result<()> {
        let initial_policy = self.policy_for(0);
        let mut first = Vec::with_capacity(256);
        let mut tmp = [0u8; 2048];

        let n = tokio::time::timeout(initial_policy.timeouts.handshake, conn.read(&mut tmp))
            .await
            .map_err(|_| V2Error::Timeout)??;
        if n == 0 {
            return Ok(());
        }
        first.extend_from_slice(&tmp[..n]);

        // Only continue reading toward 58 bytes if the prefix so far is valid lowercase hex
        // (HTTP requests like `GET /...` contain spaces and fail immediately on read #1!).
        while first.len() < 58 && prefix_looks_like_trojan_hex(&first) {
            let more = tokio::time::timeout(
                initial_policy.timeouts.handshake,
                conn.read(&mut tmp[..58 - first.len()]),
            )
            .await
            .map_err(|_| V2Error::Timeout)??;
            if more == 0 {
                break;
            }
            first.extend_from_slice(&tmp[..more]);
        }

        let matched_user = if first.len() >= 58 && first[56] == b'\r' && first[57] == b'\n' {
            let key_arr: [u8; 56] = first[..56].try_into().unwrap();
            self.validator.get(&key_arr)
        } else {
            None
        };

        let Some(user) = matched_user else {
            if let Some(fb_router) = &self.fallbacks {
                return fb_router
                    .execute(&ctx, first, conn, &meta, initial_policy)
                    .await;
            }
            return Err(V2Error::crypto("invalid Trojan protocol header or password"));
        };

        // Strict single-way boundary: password matched, never fall back after this point!
        let remaining_prefix = first.split_off(58);
        let mut stream = PeekableStream::new(remaining_prefix, conn);

        let (cmd, target) = tokio::time::timeout(initial_policy.timeouts.handshake, async {
            let mut cmd_b = [0u8; 1];
            stream.read_exact(&mut cmd_b).await?;
            let (addr, port) = read_socks_address_port(&mut stream, false).await?;
            let mut crlf = [0u8; 2];
            stream.read_exact(&mut crlf).await?;
            if crlf != CRLF {
                return Err(V2Error::protocol("missing trailing CRLF in Trojan header"));
            }
            let net = match cmd_b[0] {
                CMD_TCP => Network::Tcp,
                CMD_UDP | CMD_PACKET_ADDR => Network::Udp,
                other => {
                    return Err(V2Error::protocol(format!(
                        "unsupported Trojan command byte: 0x{other:02x}"
                    )))
                }
            };
            Ok::<(u8, Destination), V2Error>((cmd_b[0], Destination::new(net, addr, port)))
        })
        .await
        .map_err(|_| V2Error::Timeout)??;

        let inb = ctx
            .inbound
            .get_or_insert_with(|| InboundSessionInfo::new(""));
        if inb.source.is_none() {
            inb.source = meta
                .remote_addr
                .map(|sa| Destination::from_socket_addr(Network::Tcp, sa));
        }
        inb.user_level = user.level;
        if !user.email.is_empty() {
            inb.user_email = Some(Arc::from(user.email.as_str()));
        }

        let policy = self.policy_for(user.level);
        if cmd == CMD_TCP {
            let link = dispatcher.dispatch(ctx.clone(), target).await?;
            return relay_stream_and_link(&ctx, stream, link, policy, true).await;
        }

        // UDP (`0x03`) or explicit `PacketAddr` (`0x7f`)
        let effective_encoding = if cmd == CMD_PACKET_ADDR && self.packet_encoding == PacketAddrType::None {
            PacketAddrType::Packet
        } else {
            self.packet_encoding
        };

        let cancel = CancellationToken::new();
        let timer = ActivityTimer::spawn(policy.timeouts.connection_idle, cancel.clone());
        let half_closed = Arc::new(AtomicBool::new(false));
        let (mut s_read, mut s_write) = tokio::io::split(stream);

        let (udp_relay, mut resp_rx) =
            InboundUdpRelay::new_bounded(ctx.clone(), dispatcher, effective_encoding);

        let t1 = timer.clone();
        let hc1 = Arc::clone(&half_closed);
        let uplink = async {
            while let Some((pkt_dest, payload)) = read_trojan_udp_frame(&mut s_read).await? {
                t1.update();
                udp_relay.dispatch_packet(pkt_dest, &payload).await?;
            }
            udp_relay.close_uplinks().await;
            hc1.store(true, Ordering::Release);
            t1.set_timeout(policy.timeouts.downlink_only);
            Ok::<(), V2Error>(())
        };

        let t2 = timer.clone();
        let hc2 = Arc::clone(&half_closed);
        let downlink = async {
            while let Some((src_dest, data)) = resp_rx.recv().await {
                t2.update();
                if let Ok(frame) = encode_trojan_udp_frame(&src_dest, &data) {
                    s_write.write_all(&frame).await?;
                    s_write.flush().await?;
                }
            }
            hc2.store(true, Ordering::Release);
            t2.set_timeout(policy.timeouts.uplink_only);
            Ok::<(), V2Error>(())
        };

        let res = tokio::select! {
            () = ctx.cancel.cancelled() => Err(V2Error::Canceled),
            () = cancel.cancelled() => {
                if half_closed.load(Ordering::Acquire) {
                    Ok(())
                } else {
                    Err(V2Error::Timeout)
                }
            }
            r = async { tokio::try_join!(uplink, downlink) } => r.map(|_| ()),
        };
        timer.cancel();
        drop(udp_relay);
        res
    }
}

struct TrojanServerSpec {
    dest: Destination,
    users: RoundRobinPicker<TrojanUserEntry>,
}

pub struct TrojanOutbound {
    servers: RoundRobinPicker<TrojanServerSpec>,
    /// Use `0x7f` instead of `0x03` for outbound `PacketAddr` streams (default `false` = `0x03` for Go `v2ray-core` server parity).
    packet_addr_cmd_7f: bool,
    instance: InstanceHandle,
}

impl TrojanOutbound {
    pub fn new(cfg: &ClientConfig, instance: InstanceHandle) -> V2Result<Self> {
        let mut specs = Vec::with_capacity(cfg.server.len());
        for ep in &cfg.server {
            specs.push(parse_trojan_endpoint(ep)?);
        }
        Ok(Self {
            servers: RoundRobinPicker::new(specs)?,
            packet_addr_cmd_7f: false,
            instance,
        })
    }

    pub fn with_packet_addr_cmd_7f(mut self, enable: bool) -> Self {
        self.packet_addr_cmd_7f = enable;
        self
    }

    fn policy_for(&self, level: u32) -> SessionPolicy {
        self.instance
            .get_feature::<dyn PolicyManager>()
            .map_or_else(SessionPolicy::default, |pm| pm.for_level(level))
    }
}

fn parse_trojan_endpoint(ep: &ServerEndpoint) -> V2Result<TrojanServerSpec> {
    let addr = match &ep.address {
        Some(a) => Address::from_proto(a)?,
        None => return Err(V2Error::config("Trojan ServerEndpoint missing address")),
    };
    let port =
        u16::try_from(ep.port).map_err(|_| V2Error::config("Trojan server port out of range"))?;
    let mut users = Vec::with_capacity(ep.user.len());
    for u in &ep.user {
        users.push(TrojanUserEntry::from_proto_user(u)?);
    }
    Ok(TrojanServerSpec {
        dest: Destination::tcp(addr, port),
        users: RoundRobinPicker::new(users)?,
    })
}

#[async_trait]
impl OutboundProxy for TrojanOutbound {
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
            .ok_or_else(|| V2Error::protocol("Trojan outbound target not specified"))?;

        let server = self.servers.pick();
        let user = server.users.pick();
        let (conn, _meta) = dialer.dial(ctx, server.dest.clone()).await?;
        let policy = self.policy_for(user.level);

        // 1. Full-Cone `PacketAddr` UDP handling (`trojan/client.go:90-133`)
        if let Some(pa) = PacketAddrLinkAdapter::try_from_link(&link, &target) {
            let cancel = CancellationToken::new();
            let timer = ActivityTimer::spawn(policy.timeouts.connection_idle, cancel.clone());
            let half_closed = Arc::new(AtomicBool::new(false));
            let (mut c_read, mut c_write) = tokio::io::split(conn);
            let pa_cmd = if self.packet_addr_cmd_7f {
                CMD_PACKET_ADDR
            } else {
                CMD_UDP
            };
            let key_56b = user.key_56b;

            let t1 = timer.clone();
            let t2 = timer.clone();
            let hc1 = Arc::clone(&half_closed);
            let hc2 = Arc::clone(&half_closed);
            let pa_for_down = pa.clone();

            let uplink = async {
                if let Some((first_sa, first_payload)) = pa.recv_packet().await? {
                    t1.update();
                    let first_dest = Destination::from_socket_addr(Network::Udp, first_sa);
                    let mut batch = encode_trojan_request_header(&key_56b, pa_cmd, &first_dest)?;
                    batch.extend_from_slice(&encode_trojan_udp_frame(&first_dest, &first_payload)?);
                    c_write.write_all(&batch).await?;
                    c_write.flush().await?;

                    while let Some((sa, payload)) = pa.recv_packet().await? {
                        t1.update();
                        let d = Destination::from_socket_addr(Network::Udp, sa);
                        let frame = encode_trojan_udp_frame(&d, &payload)?;
                        c_write.write_all(&frame).await?;
                        c_write.flush().await?;
                    }
                    c_write.flush().await?;
                }
                hc1.store(true, Ordering::Release);
                t1.set_timeout(policy.timeouts.downlink_only);
                Ok::<(), V2Error>(())
            };

            let downlink = async {
                while let Some((src_dest, payload)) = read_trojan_udp_frame(&mut c_read).await? {
                    t2.update();
                    if let Some(src_sa) = src_dest.to_socket_addr() {
                        pa_for_down.send_packet(src_sa, &payload).await?;
                    }
                }
                link.writer.close();
                hc2.store(true, Ordering::Release);
                t2.set_timeout(policy.timeouts.uplink_only);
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
                r = async { tokio::try_join!(uplink, downlink) } => r.map(|_| ()),
            };
            timer.cancel();
            if outcome.is_err() {
                link.reader.interrupt();
                link.writer.interrupt();
            } else {
                link.writer.close();
                link.reader.interrupt();
            }
            return outcome;
        }

        // 2. Standard TCP or single-destination UDP flow
        let is_udp = target.network == Network::Udp;
        let cmd = if is_udp { CMD_UDP } else { CMD_TCP };
        let mut req_wire = encode_trojan_request_header(&user.key_56b, cmd, &target)?;

        let cancel = CancellationToken::new();
        let timer = ActivityTimer::spawn(policy.timeouts.connection_idle, cancel.clone());
        let half_closed = Arc::new(AtomicBool::new(false));
        let (mut c_read, mut c_write) = tokio::io::split(conn);
        let l_reader = link.reader.clone();
        let l_writer = link.writer.clone();

        let t1 = timer.clone();
        let hc1 = Arc::clone(&half_closed);
        let target_clone = target.clone();
        let uplink = async {
            if !is_udp {
                if let Some(first) =
                    try_read_first_payload(&l_reader, FIRST_PAYLOAD_TIMEOUT).await?
                {
                    req_wire.extend_from_slice(&first);
                }
                c_write.write_all(&req_wire).await?;
                c_write.flush().await?;
                crate::common::copy_pipe_to_async_write(&l_reader, &mut c_write, &t1).await?;
            } else {
                let mut hdr_sent = false;
                if let Ok(Ok(Some(mb))) =
                    tokio::time::timeout(FIRST_PAYLOAD_TIMEOUT, l_reader.read_multi_buffer()).await
                {
                    for b in mb {
                        if !b.is_empty() {
                            let d = b.endpoint.as_ref().unwrap_or(&target_clone);
                            req_wire.extend_from_slice(&encode_trojan_udp_frame(d, b.as_slice())?);
                        }
                    }
                    c_write.write_all(&req_wire).await?;
                    c_write.flush().await?;
                    hdr_sent = true;
                }
                if !hdr_sent {
                    c_write.write_all(&req_wire).await?;
                    c_write.flush().await?;
                }
                while let Some(mb) = l_reader.read_multi_buffer().await? {
                    t1.update();
                    for b in mb {
                        if !b.is_empty() {
                            let d = b.endpoint.as_ref().unwrap_or(&target_clone);
                            let frame = encode_trojan_udp_frame(d, b.as_slice())?;
                            c_write.write_all(&frame).await?;
                        }
                    }
                    c_write.flush().await?;
                }
            }
            c_write.flush().await?;
            hc1.store(true, Ordering::Release);
            t1.set_timeout(policy.timeouts.downlink_only);
            Ok::<(), V2Error>(())
        };

        let t2 = timer.clone();
        let hc2 = Arc::clone(&half_closed);
        let downlink = async {
            if !is_udp {
                crate::common::copy_async_read_to_pipe(&mut c_read, &l_writer, &t2).await?;
            } else {
                while let Some((src_dest, payload)) = read_trojan_udp_frame(&mut c_read).await? {
                    t2.update();
                    let mut io_buf = IoBuffer::from_slice(&payload);
                    io_buf.endpoint = Some(src_dest);
                    let mut mb = MultiBuffer::new();
                    mb.push(io_buf);
                    l_writer.write_multi_buffer(mb).await?;
                }
            }
            l_writer.close();
            hc2.store(true, Ordering::Release);
            t2.set_timeout(policy.timeouts.uplink_only);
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
            r = async { tokio::try_join!(uplink, downlink) } => r.map(|_| ()),
        };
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
        <ServerConfig as prost::Name>::full_name(),
        |any: &Any, _env: ProxyEnv, handle: InstanceHandle| {
            let cfg: ServerConfig = unpack_any(any)?;
            Ok(Arc::new(TrojanInbound::new(&cfg, handle)?))
        },
    );

    reg.register_outbound_proxy(
        <ClientConfig as prost::Name>::full_name(),
        |any: &Any, _env: ProxyEnv, handle: InstanceHandle| {
            let cfg: ClientConfig = unpack_any(any)?;
            Ok(Arc::new(TrojanOutbound::new(&cfg, handle)?))
        },
    );

    reg.register_simplified_converter(
        <SimplifiedServerConfig as prost::Name>::full_name(),
        |any: &Any| {
            let sim: SimplifiedServerConfig = unpack_any(any)?;
            let users = sim
                .users
                .into_iter()
                .map(|password| ProtoUser {
                    level: 0,
                    email: String::new(),
                    account: Some(pack_any(&TrojanProtoAccount { password })),
                })
                .collect();
            Ok(pack_any(&ServerConfig {
                users,
                fallbacks: Vec::new(),
                packet_encoding: sim.packet_encoding,
            }))
        },
    );

    reg.register_simplified_converter(
        <SimplifiedClientConfig as prost::Name>::full_name(),
        |any: &Any| {
            let sim: SimplifiedClientConfig = unpack_any(any)?;
            Ok(pack_any(&ClientConfig {
                server: vec![ServerEndpoint {
                    address: sim.address,
                    port: sim.port,
                    user: vec![ProtoUser {
                        level: 0,
                        email: String::new(),
                        account: Some(pack_any(&TrojanProtoAccount {
                            password: sim.password,
                        })),
                    }],
                }],
            }))
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::{decode_packet_addr_packet, encode_packet_addr_packet};
    use std::net::SocketAddr;
    use v2ray_common::packetaddr::packet_addr_destination;
    use v2ray_common::{link_pair, LinkAsyncStream, OutboundSessionInfo, PipeOptions};
    use v2ray_core::Feature;
    use v2ray_proto::v2ray::core::common::net::{ip_or_domain, IpOrDomain};

    struct TrojanTestDispatcher;
    impl Feature for TrojanTestDispatcher {
        fn name(&self) -> &'static str {
            "trojan-test-disp"
        }
    }
    #[async_trait]
    impl Dispatcher for TrojanTestDispatcher {
        async fn dispatch(&self, _ctx: SessionContext, dest: Destination) -> V2Result<Link> {
            let (c_link, s_link) = link_pair(PipeOptions::default());
            if v2ray_common::packetaddr::is_packet_addr_destination(&dest) {
                tokio::spawn(async move {
                    while let Ok(Some(mb)) = s_link.reader.read_multi_buffer().await {
                        let mut out = MultiBuffer::new();
                        for b in mb {
                            let (sa, data) = decode_packet_addr_packet(b.as_slice()).unwrap();
                            let mut echoed = format!("PA[{sa}]:").into_bytes();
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
            } else if dest.network == Network::Udp {
                tokio::spawn(async move {
                    while let Ok(Some(mb)) = s_link.reader.read_multi_buffer().await {
                        let mut out = MultiBuffer::new();
                        for b in mb {
                            let mut echoed = b"TUDP:".to_vec();
                            echoed.extend_from_slice(b.as_slice());
                            let mut ob = IoBuffer::from_slice(&echoed);
                            ob.endpoint = Some(dest.clone());
                            out.push(ob);
                        }
                        if s_link.writer.write_multi_buffer(out).await.is_err() {
                            break;
                        }
                    }
                    s_link.writer.close();
                });
            } else {
                tokio::spawn(async move {
                    let mut s = LinkAsyncStream::new(s_link);
                    let mut buf = vec![0u8; 4096];
                    while let Ok(n) = s.read(&mut buf).await {
                        if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                    let _ = s.shutdown().await;
                });
            }
            Ok(c_link)
        }
    }

    struct MemDialer {
        inbound: Arc<TrojanInbound>,
    }
    #[async_trait]
    impl Dialer for MemDialer {
        async fn dial(
            &self,
            _ctx: &SessionContext,
            _dest: Destination,
        ) -> V2Result<(BoxedTransportStream, ConnectionMeta)> {
            let (c, s) = tokio::io::duplex(65536);
            let inb = Arc::clone(&self.inbound);
            tokio::spawn(async move {
                let _ = inb
                    .process(
                        SessionContext::with_inbound_tag("trojan-in"),
                        Network::Tcp,
                        Box::new(s),
                        ConnectionMeta::default(),
                        Arc::new(TrojanTestDispatcher),
                    )
                    .await;
            });
            Ok((Box::new(c), ConnectionMeta::default()))
        }
    }

    #[tokio::test]
    async fn trojan_tcp_udp_and_packetaddr_7f_roundtrip() {
        assert_eq!(
            std::str::from_utf8(&trojan_password_hash("password123")).unwrap(),
            "3d45597256050bb1e93bd9c10aee4c8716f8774f5a48c995bf0cf860"
        );

        let inst = v2ray_core::Instance::new(
            v2ray_proto::v2ray::core::Config::default(),
            Arc::new(ComponentRegistry::new()),
        )
        .await
        .unwrap();
        let handle = inst.handle();

        let user = ProtoUser {
            level: 0,
            email: "trojan@v2fly.org".into(),
            account: Some(pack_any(&TrojanProtoAccount {
                password: "password123".into(),
            })),
        };
        let inbound = Arc::new(
            TrojanInbound::new(
                &ServerConfig {
                    users: vec![user.clone()],
                    fallbacks: Vec::new(),
                    packet_encoding: PacketAddrType::Packet as i32,
                },
                handle.clone(),
            )
            .unwrap(),
        );
        let client_cfg = ClientConfig {
            server: vec![ServerEndpoint {
                address: Some(IpOrDomain {
                    address: Some(ip_or_domain::Address::Ip(vec![127, 0, 0, 1])),
                }),
                port: 443,
                user: vec![user],
            }],
        };

        // 1. TCP roundtrip
        {
            let outbound = TrojanOutbound::new(&client_cfg, handle.clone()).unwrap();
            let dialer = MemDialer {
                inbound: Arc::clone(&inbound),
            };
            let (app_l, proxy_l) = link_pair(PipeOptions::default());
            let mut ctx = SessionContext::new();
            ctx.outbound = Some(OutboundSessionInfo::new(Destination::tcp(
                Address::parse("example.org"),
                80,
            )));
            let fut = tokio::spawn(async move { outbound.process(&mut ctx, proxy_l, &dialer).await });
            let mut s = LinkAsyncStream::new(app_l);
            s.write_all(b"trojan-tcp-test").await.unwrap();
            s.shutdown().await.unwrap();
            let mut out = Vec::new();
            s.read_to_end(&mut out).await.unwrap();
            fut.await.unwrap().unwrap();
            assert_eq!(out, b"trojan-tcp-test");
        }

        // 2. PacketAddr Full-Cone UDP roundtrip using `0x7f` command byte across two distinct targets!
        {
            let outbound = TrojanOutbound::new(&client_cfg, handle)
                .unwrap()
                .with_packet_addr_cmd_7f(true);
            let dialer = MemDialer { inbound };
            let (app_l, proxy_l) = link_pair(PipeOptions::default());
            let mut ctx = SessionContext::new();
            ctx.outbound = Some(OutboundSessionInfo::new(packet_addr_destination()));
            let fut = tokio::spawn(async move { outbound.process(&mut ctx, proxy_l, &dialer).await });

            let sa1: SocketAddr = "1.1.1.1:53".parse().unwrap();
            let sa2: SocketAddr = "8.8.4.4:5353".parse().unwrap();
            let mut mb = MultiBuffer::new();
            mb.push(IoBuffer::from_slice(&encode_packet_addr_packet(
                sa1, b"q1",
            )));
            mb.push(IoBuffer::from_slice(&encode_packet_addr_packet(
                sa2, b"q2",
            )));
            app_l.writer.write_multi_buffer(mb).await.unwrap();

            let mut got = Vec::new();
            while got.len() < 2 {
                let rmb = app_l.reader.read_multi_buffer().await.unwrap().unwrap();
                for b in rmb {
                    let (src, data) = decode_packet_addr_packet(b.as_slice()).unwrap();
                    got.push((src, data.to_vec()));
                }
            }
            app_l.writer.close();
            let _ = fut.await.unwrap();
            assert!(got.contains(&(sa1, b"PA[1.1.1.1:53]:q1".to_vec())));
            assert!(got.contains(&(sa2, b"PA[8.8.4.4:5353]:q2".to_vec())));
        }
    }
}
