//! VLESS Inbound & Outbound Proxy Protocol (`proxy/vless/**`).
//!
//! Features:
//! - Lock-free `O(1)` UUID lookup via `ArcSwap` + `UserManager` online hot-reload
//! - Port (2B BE) BEFORE Address (`0x01` IPv4, `0x02` Domain, `0x03` IPv6)
//! - 2B BE length-prefixed UDP datagram framing (`Addons`)
//! - Strict single-way 2D `[alpn][path]` fallback with PROXY Protocol v1/v2 injection

use crate::common::{
    copy_len16_stream_to_pipe, copy_pipe_to_len16_stream, read_port_then_address,
    try_read_first_payload, write_port_then_address, PeekableStream, RoundRobinPicker,
    FIRST_PAYLOAD_TIMEOUT,
};
use crate::fallback::{FallbackRouter, FallbackRule};
use arc_swap::ArcSwap;
use async_trait::async_trait;
use parking_lot::Mutex;
use prost::Message;
use prost_types::Any;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;
use v2ray_common::mux::MUX_COOL_DOMAIN;
use v2ray_common::{
    ActivityTimer, Address, ConnectionMeta, Destination, InboundSessionInfo, Link, Network,
    SessionContext, V2Error, V2Result,
};
use v2ray_core::{
    BoxedTransportStream, ComponentRegistry, Dialer, Dispatcher, InboundProxy, InstanceHandle,
    OutboundProxy, PolicyManager, ProxyEnv, SessionPolicy, UserManager,
};
use v2ray_proto::v2ray::core::common::protocol::{ServerEndpoint, User as ProtoUser};
use v2ray_proto::v2ray::core::proxy::vless::{
    encoding::Addons,
    inbound::{
        Config as InboundConfig, Fallback as ProtoFallback,
        SimplifiedConfig as InboundSimplifiedConfig,
    },
    outbound::{Config as OutboundConfig, SimplifiedConfig as OutboundSimplifiedConfig},
    Account as VlessProtoAccount,
};
use v2ray_proto::{pack_any, unpack_any};

pub const VLESS_VERSION: u8 = 0x00;
pub const CMD_TCP: u8 = 0x01;
pub const CMD_UDP: u8 = 0x02;
pub const CMD_MUX: u8 = 0x03;

const SUPPORTED_NETWORKS: &[Network] = &[Network::Tcp, Network::Unix];

#[derive(Debug, Clone)]
pub struct VlessUserEntry {
    pub email: String,
    pub level: u32,
    pub uuid: Uuid,
    pub uuid_bytes: [u8; 16],
    pub flow: String,
}

impl VlessUserEntry {
    pub fn from_proto_user(user: &ProtoUser) -> V2Result<Self> {
        let acc_any = user
            .account
            .as_ref()
            .ok_or_else(|| V2Error::config("VLESS User missing account Any"))?;
        let acc: VlessProtoAccount = unpack_any(acc_any)?;
        if !acc.flow.is_empty() {
            return Err(V2Error::config(format!(
                "VLESS XTLS flow `{}` is removed and unsupported in v2fly v5",
                acc.flow
            )));
        }
        if !acc.encryption.is_empty() && acc.encryption != "none" {
            return Err(V2Error::config(format!(
                "VLESS `encryption` only supports `\"none\"` or empty, got `{}`",
                acc.encryption
            )));
        }
        let uuid = Uuid::parse_str(acc.id.trim())
            .map_err(|e| V2Error::config(format!("invalid VLESS UUID `{}`: {e}", acc.id)))?;
        let uuid_bytes = *uuid.as_bytes();
        Ok(Self {
            email: user.email.clone(),
            level: user.level,
            uuid,
            uuid_bytes,
            flow: acc.flow,
        })
    }
}

pub struct VlessValidator {
    snapshot: ArcSwap<HashMap<[u8; 16], Arc<VlessUserEntry>>>,
    write_lock: Mutex<()>,
}

impl Default for VlessValidator {
    fn default() -> Self {
        Self::new()
    }
}

impl VlessValidator {
    pub fn new() -> Self {
        Self {
            snapshot: ArcSwap::from_pointee(HashMap::new()),
            write_lock: Mutex::new(()),
        }
    }

    #[inline]
    pub fn get(&self, id: &[u8; 16]) -> Option<Arc<VlessUserEntry>> {
        self.snapshot.load().get(id).cloned()
    }

    pub fn add(&self, entry: VlessUserEntry) -> V2Result<()> {
        let _guard = self.write_lock.lock();
        let cur = self.snapshot.load_full();
        if cur.contains_key(&entry.uuid_bytes) {
            return Err(V2Error::config("VLESS user UUID already exists"));
        }
        if !entry.email.is_empty()
            && cur
                .values()
                .any(|u| u.email.eq_ignore_ascii_case(&entry.email))
        {
            return Err(V2Error::config(format!(
                "VLESS user email `{}` already exists",
                entry.email
            )));
        }
        let mut next = (*cur).clone();
        next.insert(entry.uuid_bytes, Arc::new(entry));
        self.snapshot.store(Arc::new(next));
        Ok(())
    }

    pub fn remove_by_email(&self, email: &str) -> V2Result<()> {
        if email.is_empty() {
            return Err(V2Error::config("VLESS email must not be empty"));
        }
        let _guard = self.write_lock.lock();
        let cur = self.snapshot.load_full();
        let mut next = (*cur).clone();
        let before = next.len();
        next.retain(|_, u| !u.email.eq_ignore_ascii_case(email));
        if next.len() == before {
            return Err(V2Error::NotFound(format!("VLESS user `{email}` not found")));
        }
        self.snapshot.store(Arc::new(next));
        Ok(())
    }
}

// ============================================================================
// Wire Header Codecs
// ============================================================================

pub fn encode_vless_request_header(
    uuid_bytes: &[u8; 16],
    addons: Option<&Addons>,
    command: u8,
    target: &Destination,
) -> V2Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(64);
    buf.push(VLESS_VERSION);
    buf.extend_from_slice(uuid_bytes);

    match addons {
        Some(a) if !a.flow.is_empty() || !a.seed.is_empty() => {
            let encoded = a.encode_to_vec();
            if encoded.len() > 255 {
                return Err(V2Error::protocol("VLESS addons protobuf exceeds 255 bytes"));
            }
            buf.push(encoded.len() as u8);
            buf.extend_from_slice(&encoded);
        }
        _ => buf.push(0x00),
    }

    buf.push(command);
    if command != CMD_MUX {
        write_port_then_address(&mut buf, &target.address, target.port)?;
    }
    Ok(buf)
}

pub async fn decode_vless_addons<R: AsyncRead + Unpin>(reader: &mut R) -> V2Result<Addons> {
    let mut len_b = [0u8; 1];
    reader.read_exact(&mut len_b).await?;
    if len_b[0] == 0 {
        return Ok(Addons::default());
    }
    let mut raw = vec![0u8; len_b[0] as usize];
    reader.read_exact(&mut raw).await?;
    Addons::decode(raw.as_slice())
        .map_err(|e| V2Error::protocol(format!("invalid VLESS Addons protobuf: {e}")))
}

#[inline]
pub fn encode_vless_response_header() -> [u8; 2] {
    [VLESS_VERSION, 0x00]
}

pub async fn decode_vless_response_header<R: AsyncRead + Unpin>(reader: &mut R) -> V2Result<Addons> {
    let mut ver = [0u8; 1];
    reader.read_exact(&mut ver).await?;
    if ver[0] != VLESS_VERSION {
        return Err(V2Error::protocol(format!(
            "unexpected VLESS response version: 0x{:02x}",
            ver[0]
        )));
    }
    decode_vless_addons(reader).await
}

async fn decode_vless_command_and_dest<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> V2Result<(u8, Destination, Addons)> {
    let addons = decode_vless_addons(reader).await?;
    let mut cmd_b = [0u8; 1];
    reader.read_exact(&mut cmd_b).await?;
    let cmd = cmd_b[0];
    let dest = match cmd {
        CMD_MUX => Destination::tcp(Address::Domain(MUX_COOL_DOMAIN.into()), 0),
        CMD_TCP => {
            let (addr, port) = read_port_then_address(reader).await?;
            Destination::tcp(addr, port)
        }
        CMD_UDP => {
            let (addr, port) = read_port_then_address(reader).await?;
            Destination::udp(addr, port)
        }
        other => {
            return Err(V2Error::protocol(format!(
                "invalid VLESS command byte: 0x{other:02x}"
            )))
        }
    };
    Ok((cmd, dest, addons))
}

// ============================================================================
// VlessInbound & VlessOutbound
// ============================================================================

pub struct VlessInbound {
    validator: VlessValidator,
    fallbacks: Option<FallbackRouter>,
    instance: InstanceHandle,
}

impl VlessInbound {
    pub fn new(cfg: &InboundConfig, instance: InstanceHandle) -> V2Result<Self> {
        if !cfg.decryption.is_empty() && cfg.decryption != "none" {
            return Err(V2Error::config(format!(
                "VLESS inbound `decryption` only supports `\"none\"`, got `{}`",
                cfg.decryption
            )));
        }
        let validator = VlessValidator::new();
        for c in &cfg.clients {
            validator.add(VlessUserEntry::from_proto_user(c)?)?;
        }
        let fb_rules: Vec<FallbackRule> = cfg.fallbacks.iter().map(proto_fb_to_rule).collect();
        Ok(Self {
            validator,
            fallbacks: FallbackRouter::new(fb_rules),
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

impl UserManager for VlessInbound {
    fn add_user(&self, user: &ProtoUser) -> V2Result<()> {
        self.validator.add(VlessUserEntry::from_proto_user(user)?)
    }

    fn remove_user(&self, email: &str) -> V2Result<()> {
        self.validator.remove_by_email(email)
    }
}

#[async_trait]
impl InboundProxy for VlessInbound {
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

        // If byte 0 is VLESS version `0x00` (never an HTTP method!), complete reading the 17-byte `[ver][UUID]`
        // even if the underlying stream delivered a fragmented chunk.
        while first[0] == VLESS_VERSION && first.len() < 17 {
            let more = tokio::time::timeout(
                initial_policy.timeouts.handshake,
                conn.read(&mut tmp[..17 - first.len()]),
            )
            .await
            .map_err(|_| V2Error::Timeout)??;
            if more == 0 {
                break;
            }
            first.extend_from_slice(&tmp[..more]);
        }

        let matched_user = if first.len() >= 17 && first[0] == VLESS_VERSION {
            let uuid_arr: [u8; 16] = first[1..17].try_into().unwrap();
            self.validator.get(&uuid_arr)
        } else {
            None
        };

        let Some(user) = matched_user else {
            // Authentication failed on first 17 bytes -> trigger 2D Fallback if configured!
            if let Some(fb_router) = &self.fallbacks {
                return fb_router
                    .execute(&ctx, first, conn, &meta, initial_policy)
                    .await;
            }
            return Err(V2Error::crypto("invalid VLESS version or user UUID"));
        };

        // Strict single-way boundary (`isfb = false`): never fall back once UUID matched!
        let remaining_prefix = first.split_off(17);
        let mut stream = PeekableStream::new(remaining_prefix, conn);
        let (cmd, dest, _addons) = tokio::time::timeout(
            initial_policy.timeouts.handshake,
            decode_vless_command_and_dest(&mut stream),
        )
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
        let link = dispatcher.dispatch(ctx.clone(), dest).await?;
        relay_vless_inbound(&ctx, stream, link, cmd == CMD_UDP, policy).await
    }
}

async fn relay_vless_inbound<S: AsyncRead + AsyncWrite + Unpin>(
    ctx: &SessionContext,
    stream: S,
    link: Link,
    is_udp: bool,
    policy: SessionPolicy,
) -> V2Result<()> {
    let cancel = CancellationToken::new();
    let timer = ActivityTimer::spawn(policy.timeouts.connection_idle, cancel.clone());
    let half_closed = Arc::new(AtomicBool::new(false));
    let (mut s_read, mut s_write) = tokio::io::split(stream);
    let l_reader = link.reader.clone();
    let l_writer = link.writer.clone();

    let t1 = timer.clone();
    let hc1 = Arc::clone(&half_closed);
    let uplink = async {
        let res = if is_udp {
            copy_len16_stream_to_pipe(&mut s_read, &l_writer, &t1).await
        } else {
            crate::common::copy_async_read_to_pipe(&mut s_read, &l_writer, &t1).await
        };
        if res.is_ok() {
            l_writer.close();
            hc1.store(true, Ordering::Release);
            t1.set_timeout(policy.timeouts.downlink_only);
        }
        res
    };

    let t2 = timer.clone();
    let hc2 = Arc::clone(&half_closed);
    let downlink = async {
        let resp_hdr = encode_vless_response_header();
        // Coalesce the 2-byte response header `[0x00, 0x00]` with the first response payload!
        let mut hdr_sent = false;
        while let Some(mb) = l_reader.read_multi_buffer().await? {
            t2.update();
            if !hdr_sent {
                s_write.write_all(&resp_hdr).await?;
                hdr_sent = true;
            }
            for chunk in mb {
                let slice = chunk.as_slice();
                if slice.is_empty() {
                    continue;
                }
                if is_udp {
                    if slice.len() <= u16::MAX as usize {
                        s_write
                            .write_all(&(slice.len() as u16).to_be_bytes())
                            .await?;
                        s_write.write_all(slice).await?;
                    }
                } else {
                    s_write.write_all(slice).await?;
                }
            }
            s_write.flush().await?;
        }
        if !hdr_sent {
            s_write.write_all(&resp_hdr).await?;
        }
        s_write.flush().await?;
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

struct VlessServerSpec {
    dest: Destination,
    users: RoundRobinPicker<VlessUserEntry>,
}

pub struct VlessOutbound {
    servers: RoundRobinPicker<VlessServerSpec>,
    instance: InstanceHandle,
}

impl VlessOutbound {
    pub fn new(cfg: &OutboundConfig, instance: InstanceHandle) -> V2Result<Self> {
        let mut specs = Vec::with_capacity(cfg.vnext.len());
        for ep in &cfg.vnext {
            specs.push(parse_vless_endpoint(ep)?);
        }
        Ok(Self {
            servers: RoundRobinPicker::new(specs)?,
            instance,
        })
    }

    fn policy_for(&self, level: u32) -> SessionPolicy {
        self.instance
            .get_feature::<dyn PolicyManager>()
            .map_or_else(SessionPolicy::default, |pm| pm.for_level(level))
    }
}

fn parse_vless_endpoint(ep: &ServerEndpoint) -> V2Result<VlessServerSpec> {
    let addr = match &ep.address {
        Some(a) => Address::from_proto(a)?,
        None => return Err(V2Error::config("VLESS ServerEndpoint missing address")),
    };
    let port =
        u16::try_from(ep.port).map_err(|_| V2Error::config("VLESS server port out of range"))?;
    let mut users = Vec::with_capacity(ep.user.len());
    for u in &ep.user {
        users.push(VlessUserEntry::from_proto_user(u)?);
    }
    Ok(VlessServerSpec {
        dest: Destination::tcp(addr, port),
        users: RoundRobinPicker::new(users)?,
    })
}

#[async_trait]
impl OutboundProxy for VlessOutbound {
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
            .ok_or_else(|| V2Error::protocol("VLESS outbound target not specified"))?;

        let server = self.servers.pick();
        let user = server.users.pick();
        let (conn, _meta) = dialer.dial(ctx, server.dest.clone()).await?;

        let cmd = if target.address.as_domain() == Some(MUX_COOL_DOMAIN) {
            CMD_MUX
        } else if target.network == Network::Udp {
            CMD_UDP
        } else {
            CMD_TCP
        };
        let is_udp = cmd == CMD_UDP;
        let addons = Addons {
            flow: user.flow.clone(),
            seed: Vec::new(),
        };
        let mut req_wire =
            encode_vless_request_header(&user.uuid_bytes, Some(&addons), cmd, &target)?;

        let policy = self.policy_for(user.level);
        let cancel = CancellationToken::new();
        let timer = ActivityTimer::spawn(policy.timeouts.connection_idle, cancel.clone());
        let half_closed = Arc::new(AtomicBool::new(false));
        let (mut c_read, mut c_write) = tokio::io::split(conn);
        let l_reader = link.reader.clone();
        let l_writer = link.writer.clone();

        let t1 = timer.clone();
        let hc1 = Arc::clone(&half_closed);
        let uplink = async {
            if is_udp {
                match tokio::time::timeout(FIRST_PAYLOAD_TIMEOUT, l_reader.read_multi_buffer())
                    .await
                {
                    Ok(Ok(Some(mb))) => {
                        for chunk in mb {
                            let slice = chunk.as_slice();
                            if !slice.is_empty() && slice.len() <= u16::MAX as usize {
                                req_wire.extend_from_slice(&(slice.len() as u16).to_be_bytes());
                                req_wire.extend_from_slice(slice);
                            }
                        }
                    }
                    Ok(Ok(None)) | Err(_) => {}
                    Ok(Err(e)) => return Err(e),
                }
            } else if let Some(first) =
                try_read_first_payload(&l_reader, FIRST_PAYLOAD_TIMEOUT).await?
            {
                if !first.is_empty() {
                    req_wire.extend_from_slice(&first);
                }
            }
            c_write.write_all(&req_wire).await?;
            c_write.flush().await?;

            if is_udp {
                copy_pipe_to_len16_stream(&l_reader, &mut c_write, &t1).await?;
            } else {
                crate::common::copy_pipe_to_async_write(&l_reader, &mut c_write, &t1).await?;
            }
            c_write.flush().await?;
            hc1.store(true, Ordering::Release);
            t1.set_timeout(policy.timeouts.downlink_only);
            Ok::<(), V2Error>(())
        };

        let t2 = timer.clone();
        let hc2 = Arc::clone(&half_closed);
        let downlink = async {
            decode_vless_response_header(&mut c_read).await?;
            if is_udp {
                copy_len16_stream_to_pipe(&mut c_read, &l_writer, &t2).await?;
            } else {
                crate::common::copy_async_read_to_pipe(&mut c_read, &l_writer, &t2).await?;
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
        <InboundConfig as prost::Name>::full_name(),
        |any: &Any, _env: ProxyEnv, handle: InstanceHandle| {
            let cfg: InboundConfig = unpack_any(any)?;
            Ok(Arc::new(VlessInbound::new(&cfg, handle)?))
        },
    );

    reg.register_outbound_proxy(
        <OutboundConfig as prost::Name>::full_name(),
        |any: &Any, _env: ProxyEnv, handle: InstanceHandle| {
            let cfg: OutboundConfig = unpack_any(any)?;
            Ok(Arc::new(VlessOutbound::new(&cfg, handle)?))
        },
    );

    reg.register_simplified_converter(
        <InboundSimplifiedConfig as prost::Name>::full_name(),
        |any: &Any| {
            let sim: InboundSimplifiedConfig = unpack_any(any)?;
            let clients = sim
                .users
                .into_iter()
                .map(|id| ProtoUser {
                    level: 0,
                    email: String::new(),
                    account: Some(pack_any(&VlessProtoAccount {
                        id,
                        flow: String::new(),
                        encryption: String::new(),
                    })),
                })
                .collect();
            Ok(pack_any(&InboundConfig {
                clients,
                decryption: "none".into(),
                fallbacks: Vec::new(),
            }))
        },
    );

    reg.register_simplified_converter(
        <OutboundSimplifiedConfig as prost::Name>::full_name(),
        |any: &Any| {
            let sim: OutboundSimplifiedConfig = unpack_any(any)?;
            Ok(pack_any(&OutboundConfig {
                vnext: vec![ServerEndpoint {
                    address: sim.address,
                    port: sim.port,
                    user: vec![ProtoUser {
                        level: 0,
                        email: String::new(),
                        account: Some(pack_any(&VlessProtoAccount {
                            id: sim.uuid,
                            flow: String::new(),
                            encryption: "none".into(),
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
    use tokio::net::TcpListener;
    use v2ray_common::{
        link_pair, IoBuffer, LinkAsyncStream, MultiBuffer, OutboundSessionInfo, PipeOptions,
    };
    use v2ray_core::Feature;
    use v2ray_proto::v2ray::core::common::net::{ip_or_domain, IpOrDomain};

    struct TestEchoDispatcher;
    impl Feature for TestEchoDispatcher {
        fn name(&self) -> &'static str {
            "vless-test-disp"
        }
    }
    #[async_trait]
    impl Dispatcher for TestEchoDispatcher {
        async fn dispatch(&self, _ctx: SessionContext, dest: Destination) -> V2Result<Link> {
            let (c_link, s_link) = link_pair(PipeOptions::default());
            if dest.network == Network::Udp {
                tokio::spawn(async move {
                    while let Ok(Some(mb)) = s_link.reader.read_multi_buffer().await {
                        let mut out = MultiBuffer::new();
                        for b in mb {
                            let mut echoed = b"UDP:".to_vec();
                            echoed.extend_from_slice(b.as_slice());
                            out.push(IoBuffer::from_slice(&echoed));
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
        inbound: Arc<VlessInbound>,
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
                        SessionContext::with_inbound_tag("vless-in"),
                        Network::Tcp,
                        Box::new(s),
                        ConnectionMeta::default(),
                        Arc::new(TestEchoDispatcher),
                    )
                    .await;
            });
            Ok((Box::new(c), ConnectionMeta::default()))
        }
    }

    #[tokio::test]
    async fn vless_tcp_udp_and_2d_fallback_roundtrip() {
        let inst = v2ray_core::Instance::new(
            v2ray_proto::v2ray::core::Config::default(),
            Arc::new(ComponentRegistry::new()),
        )
        .await
        .unwrap();
        let handle = inst.handle();

        // Start a mock HTTP fallback backend listener.
        let fb_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fb_port = fb_listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = fb_listener.accept().await {
                let mut req = vec![0u8; 256];
                let n = sock.read(&mut req).await.unwrap_or(0);
                if req[..n].starts_with(b"GET /secret") {
                    let _ = sock.write_all(b"HTTP/1.1 200 OK\r\n\r\nFALLBACK_OK").await;
                }
                let _ = sock.shutdown().await;
            }
        });

        let uuid_str = "b831381d-6324-4d53-ad4f-8cda48b30811";
        let user = ProtoUser {
            level: 0,
            email: "bob@v2fly.org".into(),
            account: Some(pack_any(&VlessProtoAccount {
                id: uuid_str.into(),
                flow: String::new(),
                encryption: "none".into(),
            })),
        };
        let inbound = Arc::new(
            VlessInbound::new(
                &InboundConfig {
                    clients: vec![user.clone()],
                    decryption: "none".into(),
                    fallbacks: vec![ProtoFallback {
                        alpn: "http/1.1".into(),
                        path: "/secret".into(),
                        r#type: "tcp".into(),
                        dest: fb_port.to_string(),
                        xver: 0,
                    }],
                },
                handle.clone(),
            )
            .unwrap(),
        );
        let outbound = VlessOutbound::new(
            &OutboundConfig {
                vnext: vec![ServerEndpoint {
                    address: Some(IpOrDomain {
                        address: Some(ip_or_domain::Address::Ip(vec![127, 0, 0, 1])),
                    }),
                    port: 443,
                    user: vec![user],
                }],
            },
            handle,
        )
        .unwrap();

        let dialer = MemDialer {
            inbound: Arc::clone(&inbound),
        };

        // 1. TCP roundtrip
        {
            let (app_l, proxy_l) = link_pair(PipeOptions::default());
            let mut ctx = SessionContext::new();
            ctx.outbound = Some(OutboundSessionInfo::new(Destination::tcp(
                Address::parse("v2fly.org"),
                443,
            )));
            let fut = tokio::spawn(async move {
                let d = MemDialer {
                    inbound: Arc::clone(&dialer.inbound),
                };
                outbound.process(&mut ctx, proxy_l, &d).await
            });
            let mut s = LinkAsyncStream::new(app_l);
            s.write_all(b"vless-tcp-payload").await.unwrap();
            s.shutdown().await.unwrap();
            let mut out = Vec::new();
            s.read_to_end(&mut out).await.unwrap();
            fut.await.unwrap().unwrap();
            assert_eq!(out, b"vless-tcp-payload");
        }

        // 2. UDP 2B length-framed datagram roundtrip (boundaries preserved!)
        let outbound_udp = VlessOutbound::new(
            &OutboundConfig {
                vnext: vec![ServerEndpoint {
                    address: Some(IpOrDomain {
                        address: Some(ip_or_domain::Address::Ip(vec![127, 0, 0, 1])),
                    }),
                    port: 443,
                    user: vec![ProtoUser {
                        level: 0,
                        email: String::new(),
                        account: Some(pack_any(&VlessProtoAccount {
                            id: uuid_str.into(),
                            flow: String::new(),
                            encryption: "none".into(),
                        })),
                    }],
                }],
            },
            inst.handle(),
        )
        .unwrap();
        {
            let (app_l, proxy_l) = link_pair(PipeOptions::default());
            let mut ctx = SessionContext::new();
            ctx.outbound = Some(OutboundSessionInfo::new(Destination::udp(
                Address::parse("8.8.8.8"),
                53,
            )));
            let inb_c = Arc::clone(&inbound);
            let fut = tokio::spawn(async move {
                let d = MemDialer { inbound: inb_c };
                outbound_udp.process(&mut ctx, proxy_l, &d).await
            });
            let mut mb = MultiBuffer::new();
            mb.push(IoBuffer::from_slice(b"pkt1"));
            mb.push(IoBuffer::from_slice(b"pkt22"));
            app_l.writer.write_multi_buffer(mb).await.unwrap();
            app_l.writer.close();

            let mut replies = Vec::new();
            while let Some(rmb) = app_l.reader.read_multi_buffer().await.unwrap() {
                for b in rmb {
                    replies.push(b.as_slice().to_vec());
                }
            }
            fut.await.unwrap().unwrap();
            assert_eq!(replies, vec![b"UDP:pkt1".to_vec(), b"UDP:pkt22".to_vec()]);
        }

        // 3. 2D Fallback without losing initial HTTP bytes
        {
            let (mut probe_c, probe_s) = tokio::io::duplex(8192);
            let inb_c = Arc::clone(&inbound);
            let mut meta = ConnectionMeta::default();
            meta.negotiated_alpn = Some("http/1.1".into());
            let srv = tokio::spawn(async move {
                inb_c
                    .process(
                        SessionContext::with_inbound_tag("vless-in"),
                        Network::Tcp,
                        Box::new(probe_s),
                        meta,
                        Arc::new(TestEchoDispatcher),
                    )
                    .await
            });
            probe_c
                .write_all(b"GET /secret HTTP/1.1\r\nHost: v2fly.org\r\n\r\n")
                .await
                .unwrap();
            probe_c.shutdown().await.unwrap();
            let mut resp = Vec::new();
            probe_c.read_to_end(&mut resp).await.unwrap();
            srv.await.unwrap().unwrap();
            assert!(resp.ends_with(b"FALLBACK_OK"));
        }
    }

    #[test]
    fn vless_account_rejects_unsupported_encryption_and_allows_empty_or_none() {
        let mk = |enc: &str| ProtoUser {
            level: 0,
            email: "u@v2fly.org".into(),
            account: Some(pack_any(&VlessProtoAccount {
                id: "5783a3e7-e373-51cd-8642-c83782b807c5".into(),
                flow: String::new(),
                encryption: enc.into(),
            })),
        };
        assert!(VlessUserEntry::from_proto_user(&mk("")).is_ok());
        assert!(VlessUserEntry::from_proto_user(&mk("none")).is_ok());
        assert!(VlessUserEntry::from_proto_user(&mk("aes-128-gcm")).is_err());
    }
}
