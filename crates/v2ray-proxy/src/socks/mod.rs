//! SOCKS 4 / 4a / 5 Inbound & Outbound Proxy Protocol (`proxy/socks/**`).
//!
//! Features:
//! - Inbound SOCKS4, SOCKS4a, and SOCKS5 (`NO_AUTH` & RFC 1929 `PASSWORD` auth)
//! - `DeferLastReply` (delays sending final SOCKS handshake success/refused reply until `Dispatcher::dispatch` returns)
//! - `UDP ASSOCIATE` (`0x03`) + UDP datagram framing `[0, 0, 0][Addr][Port][Payload]` + `PacketAddr`
//! - Outbound SOCKS5 (TCP + UDP + `PacketAddr` + `delay_auth_write`), SOCKS4a, and SOCKS4 (via `DnsClient`)
//! - V5 `socks::simplified::{ServerConfig, ClientConfig}` converters

use crate::common::{
    parse_socks_address_port, read_socks_address_port, relay_stream_and_link,
    write_socks_address_port, InboundUdpRelay, PacketAddrLinkAdapter, RoundRobinPicker,
};
use async_trait::async_trait;
use prost_types::Any;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio_util::sync::CancellationToken;
use v2ray_common::{
    ActivityTimer, Address, ConnectionMeta, Destination, InboundSessionInfo, IoBuffer, Link,
    MultiBuffer, Network, SessionContext, V2Error, V2Result,
};
use v2ray_core::{
    BoxedTransportStream, ComponentRegistry, Dialer, Dispatcher, DnsClient, InboundProxy,
    InstanceHandle, IpOption, OutboundProxy, PolicyManager, ProxyEnv, SessionPolicy,
};
use v2ray_proto::v2ray::core::common::protocol::ServerEndpoint;
use v2ray_proto::v2ray::core::net::packetaddr::PacketAddrType;
use v2ray_proto::v2ray::core::proxy::socks::{
    simplified::{
        ClientConfig as SimplifiedClientConfig, ServerConfig as SimplifiedServerConfig,
    },
    Account as SocksProtoAccount, AuthType, ClientConfig, ServerConfig, Version,
};
use v2ray_proto::{pack_any, unpack_any};

const SOCKS4_VER: u8 = 0x04;
const SOCKS5_VER: u8 = 0x05;

const CMD_CONNECT: u8 = 0x01;
const CMD_BIND: u8 = 0x02;
const CMD_UDP_ASSOCIATE: u8 = 0x03;
const CMD_TOR_RESOLVE: u8 = 0xF0;
const CMD_TOR_RESOLVE_PTR: u8 = 0xF1;

const SOCKS4_GRANTED: u8 = 90;
const SOCKS4_REJECTED: u8 = 91;

const AUTH_NO_AUTH: u8 = 0x00;
const AUTH_PASSWORD: u8 = 0x02;
const AUTH_NO_ACCEPTABLE: u8 = 0xFF;

const REP_SUCCESS: u8 = 0x00;
const REP_CONN_REFUSED: u8 = 0x05;
const REP_CMD_NOT_SUPPORTED: u8 = 0x07;

const NET_TCP_ONLY: &[Network] = &[Network::Tcp];
const NET_TCP_UDP: &[Network] = &[Network::Tcp, Network::Udp];

// ============================================================================
// Wire Helpers
// ============================================================================

pub fn encode_socks5_udp_packet(dest: &Destination, payload: &[u8]) -> V2Result<Vec<u8>> {
    let mut out = Vec::with_capacity(28 + payload.len());
    out.extend_from_slice(&[0x00, 0x00, 0x00]); // RSV (2B) + FRAG=0 (1B)
    write_socks_address_port(&mut out, &dest.address, dest.port)?;
    out.extend_from_slice(payload);
    Ok(out)
}

pub fn decode_socks5_udp_packet(pkt: &[u8]) -> V2Result<(Destination, &[u8])> {
    if pkt.len() < 5 {
        return Err(V2Error::protocol("SOCKS5 UDP packet shorter than 5 bytes"));
    }
    if pkt[2] != 0 {
        return Err(V2Error::protocol(
            "fragmented SOCKS5 UDP datagrams are unsupported",
        ));
    }
    let ((addr, port), used) = parse_socks_address_port(&pkt[3..], false)?;
    Ok((Destination::udp(addr, port), &pkt[3 + used..]))
}

async fn read_until_nul<R: AsyncRead + Unpin>(reader: &mut R, max_len: usize) -> V2Result<String> {
    let mut out = Vec::with_capacity(32);
    let mut b = [0u8; 1];
    loop {
        reader.read_exact(&mut b).await?;
        if b[0] == 0x00 {
            return String::from_utf8(out)
                .map_err(|_| V2Error::protocol("invalid UTF-8 in SOCKS4 NUL-terminated string"));
        }
        if out.len() >= max_len {
            return Err(V2Error::protocol("SOCKS4 NUL-terminated field overrun"));
        }
        out.push(b[0]);
    }
}

async fn write_socks4_reply<W: AsyncWrite + Unpin>(
    writer: &mut W,
    code: u8,
    ip: Ipv4Addr,
    port: u16,
) -> V2Result<()> {
    let mut buf = [0u8; 8];
    buf[0] = 0x00;
    buf[1] = code;
    buf[2..4].copy_from_slice(&port.to_be_bytes());
    buf[4..8].copy_from_slice(&ip.octets());
    writer.write_all(&buf).await?;
    writer.flush().await?;
    Ok(())
}

async fn write_socks5_reply<W: AsyncWrite + Unpin>(
    writer: &mut W,
    rep: u8,
    bind_addr: &Address,
    bind_port: u16,
) -> V2Result<()> {
    let mut buf = Vec::with_capacity(24);
    buf.extend_from_slice(&[SOCKS5_VER, rep, 0x00]);
    write_socks_address_port(&mut buf, bind_addr, bind_port)?;
    writer.write_all(&buf).await?;
    writer.flush().await?;
    Ok(())
}

// ============================================================================
// SocksInbound
// ============================================================================

pub struct SocksInbound {
    auth_type: AuthType,
    accounts: HashMap<String, String>,
    configured_addr: Option<Address>,
    udp_enabled: bool,
    user_level: u32,
    timeout_override: Option<Duration>,
    packet_encoding: PacketAddrType,
    defer_last_reply: bool,
    instance: InstanceHandle,
}

impl SocksInbound {
    #[allow(deprecated)]
    pub fn new(cfg: &ServerConfig, instance: InstanceHandle) -> V2Result<Self> {
        let auth_type = AuthType::try_from(cfg.auth_type).unwrap_or(AuthType::NoAuth);
        let configured_addr = match &cfg.address {
            Some(a) => Some(Address::from_proto(a)?),
            None => None,
        };
        let timeout_override = if cfg.timeout > 0 && cfg.user_level == 0 {
            Some(Duration::from_secs(u64::from(cfg.timeout)))
        } else {
            None
        };
        let packet_encoding =
            PacketAddrType::try_from(cfg.packet_encoding).unwrap_or(PacketAddrType::None);
        Ok(Self {
            auth_type,
            accounts: cfg.accounts.clone(),
            configured_addr,
            udp_enabled: cfg.udp_enabled,
            user_level: cfg.user_level,
            timeout_override,
            packet_encoding,
            defer_last_reply: cfg.defer_last_reply,
            instance,
        })
    }

    fn policy(&self) -> SessionPolicy {
        let mut p = self
            .instance
            .get_feature::<dyn PolicyManager>()
            .map_or_else(SessionPolicy::default, |pm| pm.for_level(self.user_level));
        if let Some(to) = self.timeout_override {
            p.timeouts.connection_idle = to;
        }
        p
    }

    fn has_account(&self, user: &str, pass: &str) -> bool {
        self.accounts.get(user).is_some_and(|p| p == pass)
    }

    async fn process_tcp(
        &self,
        mut ctx: SessionContext,
        mut conn: BoxedTransportStream,
        meta: ConnectionMeta,
        dispatcher: Arc<dyn Dispatcher>,
    ) -> V2Result<()> {
        let policy = self.policy();
        let gateway_dest = ctx
            .inbound
            .as_ref()
            .and_then(|i| i.gateway.clone())
            .or_else(|| {
                meta.local_addr
                    .map(|sa| Destination::from_socket_addr(Network::Tcp, sa))
            })
            .unwrap_or_else(|| Destination::tcp(Address::localhost_v4(), 0));

        let client_ip = meta.remote_addr.map(|sa| sa.ip()).or_else(|| {
            ctx.inbound
                .as_ref()
                .and_then(|i| i.source.as_ref())
                .and_then(|s| s.address.as_ip())
        });

        let mut ver_cmd = [0u8; 2];
        tokio::time::timeout(policy.timeouts.handshake, conn.read_exact(&mut ver_cmd))
            .await
            .map_err(|_| V2Error::Timeout)??;

        match ver_cmd[0] {
            SOCKS4_VER => {
                if self.auth_type == AuthType::Password {
                    let _ = write_socks4_reply(
                        &mut conn,
                        SOCKS4_REJECTED,
                        Ipv4Addr::UNSPECIFIED,
                        0,
                    )
                    .await;
                    return Err(V2Error::crypto(
                        "SOCKS4 is disallowed when PASSWORD auth is enabled",
                    ));
                }
                let cmd = ver_cmd[1];
                let dest = tokio::time::timeout(policy.timeouts.handshake, async {
                    let mut head = [0u8; 6];
                    conn.read_exact(&mut head).await?;
                    let port = u16::from_be_bytes([head[0], head[1]]);
                    let ip4 = Ipv4Addr::new(head[2], head[3], head[4], head[5]);
                    let _userid = read_until_nul(&mut conn, 512).await?;
                    let addr = if head[2] == 0x00 && head[3] == 0x00 && head[4] == 0x00 && head[5] != 0x00
                    {
                        let domain = read_until_nul(&mut conn, 255).await?;
                        Address::parse(&domain)
                    } else {
                        Address::Ip(IpAddr::V4(ip4))
                    };
                    Ok::<Destination, V2Error>(Destination::tcp(addr, port))
                })
                .await
                .map_err(|_| V2Error::Timeout)??;

                if cmd != CMD_CONNECT {
                    let _ = write_socks4_reply(
                        &mut conn,
                        SOCKS4_REJECTED,
                        Ipv4Addr::UNSPECIFIED,
                        0,
                    )
                    .await;
                    return Err(V2Error::protocol(format!(
                        "unsupported SOCKS4 command: 0x{cmd:02x}"
                    )));
                }

                if !self.defer_last_reply {
                    write_socks4_reply(&mut conn, SOCKS4_GRANTED, Ipv4Addr::UNSPECIFIED, 0)
                        .await?;
                }
                let link = match dispatcher.dispatch(ctx.clone(), dest).await {
                    Ok(l) => {
                        if self.defer_last_reply {
                            if let Err(e) = write_socks4_reply(
                                &mut conn,
                                SOCKS4_GRANTED,
                                Ipv4Addr::UNSPECIFIED,
                                0,
                            )
                            .await
                            {
                                l.reader.interrupt();
                                l.writer.interrupt();
                                return Err(e);
                            }
                        }
                        l
                    }
                    Err(e) => {
                        if self.defer_last_reply {
                            let _ = write_socks4_reply(
                                &mut conn,
                                SOCKS4_REJECTED,
                                Ipv4Addr::UNSPECIFIED,
                                0,
                            )
                            .await;
                        }
                        return Err(e);
                    }
                };
                relay_stream_and_link(&ctx, conn, link, policy, true).await
            }
            SOCKS5_VER => {
                let n_methods = ver_cmd[1] as usize;
                let (authed_user, cmd, target_addr, target_port) =
                    tokio::time::timeout(policy.timeouts.handshake, async {
                        let mut methods = vec![0u8; n_methods];
                        conn.read_exact(&mut methods).await?;

                        let expected = if self.auth_type == AuthType::Password {
                            AUTH_PASSWORD
                        } else {
                            AUTH_NO_AUTH
                        };
                        if !methods.contains(&expected) {
                            let _ = conn.write_all(&[SOCKS5_VER, AUTH_NO_ACCEPTABLE]).await;
                            let _ = conn.flush().await;
                            return Err(V2Error::crypto("no acceptable SOCKS5 auth method"));
                        }
                        conn.write_all(&[SOCKS5_VER, expected]).await?;
                        conn.flush().await?;

                        let mut username_opt = None;
                        if expected == AUTH_PASSWORD {
                            let mut sub_head = [0u8; 2];
                            conn.read_exact(&mut sub_head).await?;
                            let ulen = sub_head[1] as usize;
                            let mut ubytes = vec![0u8; ulen];
                            conn.read_exact(&mut ubytes).await?;
                            let mut plen_b = [0u8; 1];
                            conn.read_exact(&mut plen_b).await?;
                            let mut pbytes = vec![0u8; plen_b[0] as usize];
                            conn.read_exact(&mut pbytes).await?;

                            let uname = String::from_utf8_lossy(&ubytes).into_owned();
                            let passwd = String::from_utf8_lossy(&pbytes).into_owned();
                            if !self.has_account(&uname, &passwd) {
                                let _ = conn.write_all(&[0x01, 0xFF]).await;
                                let _ = conn.flush().await;
                                return Err(V2Error::crypto("invalid SOCKS5 username or password"));
                            }
                            conn.write_all(&[0x01, 0x00]).await?;
                            conn.flush().await?;
                            username_opt = Some(uname);
                        }

                        let mut req_head = [0u8; 3];
                        conn.read_exact(&mut req_head).await?;
                        if req_head[0] != SOCKS5_VER {
                            return Err(V2Error::protocol("invalid SOCKS5 request version"));
                        }
                        let cmd = req_head[1];
                        let (addr, port) = read_socks_address_port(&mut conn, false).await?;
                        Ok::<_, V2Error>((username_opt, cmd, addr, port))
                    })
                    .await
                    .map_err(|_| V2Error::Timeout)??;

                let inb = ctx
                    .inbound
                    .get_or_insert_with(|| InboundSessionInfo::new(""));
                inb.user_level = self.user_level;
                if let Some(u) = authed_user.filter(|s| !s.is_empty()) {
                    inb.user_email = Some(Arc::from(u));
                }

                match cmd {
                    CMD_CONNECT | CMD_TOR_RESOLVE | CMD_TOR_RESOLVE_PTR => {
                        let dest = Destination::tcp(target_addr, target_port);
                        if !self.defer_last_reply {
                            write_socks5_reply(
                                &mut conn,
                                REP_SUCCESS,
                                &gateway_dest.address,
                                gateway_dest.port,
                            )
                            .await?;
                        }
                        let link = match dispatcher.dispatch(ctx.clone(), dest).await {
                            Ok(l) => {
                                if self.defer_last_reply {
                                    if let Err(e) = write_socks5_reply(
                                        &mut conn,
                                        REP_SUCCESS,
                                        &gateway_dest.address,
                                        gateway_dest.port,
                                    )
                                    .await
                                    {
                                        l.reader.interrupt();
                                        l.writer.interrupt();
                                        return Err(e);
                                    }
                                }
                                l
                            }
                            Err(e) => {
                                if self.defer_last_reply {
                                    let _ = write_socks5_reply(
                                        &mut conn,
                                        REP_CONN_REFUSED,
                                        &Address::any_v4(),
                                        0,
                                    )
                                    .await;
                                }
                                return Err(e);
                            }
                        };
                        relay_stream_and_link(&ctx, conn, link, policy, true).await
                    }
                    CMD_UDP_ASSOCIATE => {
                        if !self.udp_enabled {
                            let _ = write_socks5_reply(
                                &mut conn,
                                REP_CMD_NOT_SUPPORTED,
                                &Address::any_v4(),
                                0,
                            )
                            .await;
                            return Err(V2Error::protocol("SOCKS5 UDP ASSOCIATE is not enabled"));
                        }
                        let resp_addr = if let Some(cfg_a) = &self.configured_addr {
                            cfg_a.clone()
                        } else if let Some(ip) = client_ip.filter(|ip| ip.is_loopback()) {
                            Address::Ip(ip)
                        } else {
                            gateway_dest.address.clone()
                        };

                        // If `gateway_dest.port == 0` (e.g. standalone unit tests without an external UDP hub),
                        // spawn a dedicated ephemeral local UDP associate socket bound to `resp_addr:0`!
                        let mut ephemeral_udp_task = None;
                        let resp_port = if gateway_dest.port != 0 {
                            gateway_dest.port
                        } else {
                            let bind_ip = resp_addr
                                .as_ip()
                                .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
                            let udp_sock = Arc::new(
                                tokio::net::UdpSocket::bind(SocketAddr::new(bind_ip, 0)).await?,
                            );
                            let port = udp_sock.local_addr()?.port();
                            let encoding = self.packet_encoding;
                            let ctx_udp = ctx.clone();
                            let disp_udp = Arc::clone(&dispatcher);
                            ephemeral_udp_task = Some(tokio::spawn(async move {
                                run_ephemeral_socks5_udp_socket(
                                    ctx_udp, udp_sock, disp_udp, encoding,
                                )
                                .await;
                            }));
                            port
                        };

                        write_socks5_reply(&mut conn, REP_SUCCESS, &resp_addr, resp_port).await?;
                        // Hold control TCP connection open until client closes it (`server.go:176-180`).
                        let mut discard = [0u8; 512];
                        loop {
                            tokio::select! {
                                () = ctx.cancel.cancelled() => break,
                                res = conn.read(&mut discard) => {
                                    match res {
                                        Ok(0) | Err(_) => break,
                                        Ok(_) => {}
                                    }
                                }
                            }
                        }
                        if let Some(h) = ephemeral_udp_task {
                            h.abort();
                        }
                        Ok(())
                    }
                    CMD_BIND | _ => {
                        let _ = write_socks5_reply(
                            &mut conn,
                            REP_CMD_NOT_SUPPORTED,
                            &Address::any_v4(),
                            0,
                        )
                        .await;
                        Err(V2Error::protocol(format!(
                            "unsupported SOCKS5 command: 0x{cmd:02x}"
                        )))
                    }
                }
            }
            other => Err(V2Error::protocol(format!(
                "unknown SOCKS version: 0x{other:02x}"
            ))),
        }
    }

    async fn process_udp(
        &self,
        ctx: SessionContext,
        conn: BoxedTransportStream,
        dispatcher: Arc<dyn Dispatcher>,
    ) -> V2Result<()> {
        let policy = self.policy();
        let cancel = CancellationToken::new();
        let timer = ActivityTimer::spawn(policy.timeouts.connection_idle, cancel.clone());
        let half_closed = Arc::new(AtomicBool::new(false));
        let (mut c_read, mut c_write) = tokio::io::split(conn);

        let (relay, mut resp_rx) =
            InboundUdpRelay::new_bounded(ctx.clone(), dispatcher, self.packet_encoding);

        let t1 = timer.clone();
        let hc1 = Arc::clone(&half_closed);
        let uplink = async {
            let mut buf = vec![0u8; 65536];
            loop {
                let n = c_read.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                t1.update();
                if let Ok((dest, payload)) = decode_socks5_udp_packet(&buf[..n]) {
                    if !payload.is_empty() {
                        let _ = relay.dispatch_packet(dest, payload).await;
                    }
                }
            }
            relay.close_uplinks().await;
            hc1.store(true, Ordering::Release);
            t1.set_timeout(policy.timeouts.downlink_only);
            Ok::<(), V2Error>(())
        };

        let t2 = timer.clone();
        let hc2 = Arc::clone(&half_closed);
        let downlink = async {
            while let Some((src_dest, payload)) = resp_rx.recv().await {
                t2.update();
                if let Ok(pkt) = encode_socks5_udp_packet(&src_dest, &payload) {
                    c_write.write_all(&pkt).await?;
                    c_write.flush().await?;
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
        drop(relay);
        res
    }
}

async fn run_ephemeral_socks5_udp_socket(
    ctx: SessionContext,
    sock: Arc<tokio::net::UdpSocket>,
    dispatcher: Arc<dyn Dispatcher>,
    encoding: PacketAddrType,
) {
    let client_peer: Arc<parking_lot::RwLock<Option<SocketAddr>>> =
        Arc::new(parking_lot::RwLock::new(None));
    let peer_cb = Arc::clone(&client_peer);
    let sock_tx = Arc::clone(&sock);

    let (relay, mut resp_rx) = InboundUdpRelay::new_bounded(ctx.clone(), dispatcher, encoding);

    let downlink = async {
        while let Some((src_dest, payload)) = resp_rx.recv().await {
            let Some(peer) = *peer_cb.read() else {
                continue;
            };
            if let Ok(pkt) = encode_socks5_udp_packet(&src_dest, &payload) {
                let _ = sock_tx.send_to(&pkt, peer).await;
            }
        }
    };

    let uplink = async {
        let mut buf = vec![0u8; 65536];
        while let Ok((n, from)) = sock.recv_from(&mut buf).await {
            *client_peer.write() = Some(from);
            if let Ok((dest, payload)) = decode_socks5_udp_packet(&buf[..n]) {
                if !payload.is_empty() {
                    let _ = relay.dispatch_packet(dest, payload).await;
                }
            }
        }
        relay.close_uplinks().await;
    };

    tokio::select! {
        () = ctx.cancel.cancelled() => {}
        _ = async { tokio::join!(uplink, downlink) } => {}
    }
    drop(relay);
}

#[async_trait]
impl InboundProxy for SocksInbound {
    fn supported_networks(&self) -> &'static [Network] {
        if self.udp_enabled {
            NET_TCP_UDP
        } else {
            NET_TCP_ONLY
        }
    }

    async fn process(
        &self,
        mut ctx: SessionContext,
        network: Network,
        conn: BoxedTransportStream,
        meta: ConnectionMeta,
        dispatcher: Arc<dyn Dispatcher>,
    ) -> V2Result<()> {
        let inb = ctx
            .inbound
            .get_or_insert_with(|| InboundSessionInfo::new(""));
        if inb.source.is_none() {
            inb.source = meta
                .remote_addr
                .map(|sa| Destination::from_socket_addr(network, sa));
        }
        inb.user_level = self.user_level;

        match network {
            Network::Tcp | Network::Unix => self.process_tcp(ctx, conn, meta, dispatcher).await,
            Network::Udp => self.process_udp(ctx, conn, dispatcher).await,
        }
    }
}

// ============================================================================
// SocksOutbound
// ============================================================================

#[derive(Clone)]
struct SocksClientUser {
    level: u32,
    username: String,
    password: String,
}

struct SocksServerSpec {
    dest: Destination,
    users: Option<RoundRobinPicker<SocksClientUser>>,
}

pub struct SocksOutbound {
    servers: RoundRobinPicker<SocksServerSpec>,
    version: Version,
    delay_auth_write: bool,
    instance: InstanceHandle,
}

impl SocksOutbound {
    pub fn new(cfg: &ClientConfig, instance: InstanceHandle) -> V2Result<Self> {
        let version = Version::try_from(cfg.version).unwrap_or(Version::Socks5);
        let mut specs = Vec::with_capacity(cfg.server.len());
        for ep in &cfg.server {
            let addr = match &ep.address {
                Some(a) => Address::from_proto(a)?,
                None => return Err(V2Error::config("SOCKS ServerEndpoint missing address")),
            };
            let port = u16::try_from(ep.port)
                .map_err(|_| V2Error::config("SOCKS server port out of range"))?;
            let mut users = Vec::new();
            for u in &ep.user {
                if let Some(acc_any) = &u.account {
                    let acc: SocksProtoAccount = unpack_any(acc_any)?;
                    users.push(SocksClientUser {
                        level: u.level,
                        username: acc.username,
                        password: acc.password,
                    });
                }
            }
            let picker = if users.is_empty() {
                None
            } else {
                Some(RoundRobinPicker::new(users)?)
            };
            specs.push(SocksServerSpec {
                dest: Destination::tcp(addr, port),
                users: picker,
            });
        }
        Ok(Self {
            servers: RoundRobinPicker::new(specs)?,
            version,
            delay_auth_write: cfg.delay_auth_write,
            instance,
        })
    }

    fn policy_for(&self, level: u32) -> SessionPolicy {
        self.instance
            .get_feature::<dyn PolicyManager>()
            .map_or_else(SessionPolicy::default, |pm| pm.for_level(level))
    }
}

#[async_trait]
impl OutboundProxy for SocksOutbound {
    async fn process(
        &self,
        ctx: &mut SessionContext,
        link: Link,
        dialer: &dyn Dialer,
    ) -> V2Result<()> {
        let mut target = ctx
            .outbound
            .as_ref()
            .map(|o| o.target.clone())
            .ok_or_else(|| V2Error::protocol("SOCKS outbound target not specified"))?;

        let server = self.servers.pick();
        let user_opt = server.users.as_ref().map(|p| p.pick().clone());
        let policy = self.policy_for(user_opt.as_ref().map_or(0, |u| u.level));

        let is_pa = v2ray_common::packetaddr::is_packet_addr_destination(&target);
        let is_udp = is_pa || target.network == Network::Udp;

        let (mut conn, _meta) = dialer.dial(ctx, server.dest.clone()).await?;

        if matches!(self.version, Version::Socks4 | Version::Socks4a) {
            if is_udp {
                return Err(V2Error::protocol("UDP is not supported in SOCKS4/4a"));
            }
            if matches!(target.address, Address::Ip(IpAddr::V6(_))) {
                return Err(V2Error::protocol("IPv6 is not supported in SOCKS4/4a"));
            }
            if self.version == Version::Socks4 {
                if let Address::Domain(domain) = &target.address {
                    let dns = self
                        .instance
                        .get_feature::<dyn DnsClient>()
                        .ok_or_else(|| V2Error::MissingFeature("DnsClient".into()))?;
                    let ips = dns
                        .lookup_ip(
                            domain,
                            IpOption {
                                ipv4_enable: true,
                                ipv6_enable: false,
                                fake_enable: false,
                            },
                        )
                        .await?;
                    let ip4 = ips
                        .into_iter()
                        .find(|ip| ip.is_ipv4())
                        .ok_or_else(|| V2Error::NotFound("no IPv4 address for SOCKS4".into()))?;
                    target.address = Address::Ip(ip4);
                }
            }
            tokio::time::timeout(
                policy.timeouts.handshake,
                client_handshake_socks4(&mut conn, &target, user_opt.as_ref()),
            )
            .await
            .map_err(|_| V2Error::Timeout)??;
            return relay_stream_and_link(ctx, conn, link, policy, false).await;
        }

        // SOCKS5 Handshake
        let req_addr_for_handshake = if is_pa {
            Destination::udp(Address::any_v4(), 0)
        } else {
            target.clone()
        };
        let udp_bind_dest = tokio::time::timeout(
            policy.timeouts.handshake,
            client_handshake_socks5(
                &mut conn,
                &req_addr_for_handshake,
                is_udp,
                user_opt.as_ref(),
                self.delay_auth_write,
            ),
        )
        .await
        .map_err(|_| V2Error::Timeout)??;

        if !is_udp {
            return relay_stream_and_link(ctx, conn, link, policy, false).await;
        }

        // SOCKS5 UDP ASSOCIATE data relay (keep `conn` TCP control connection alive!)
        let mut relay_dest = udp_bind_dest.expect("UDP ASSOCIATE returns bind destination");
        if matches!(
            relay_dest.address,
            Address::Ip(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
                | Address::Ip(IpAddr::V6(Ipv6Addr::UNSPECIFIED))
        ) {
            relay_dest.address = server.dest.address.clone();
        }
        let (udp_conn, _) = dialer.dial(ctx, relay_dest).await?;

        let cancel = CancellationToken::new();
        let timer = ActivityTimer::spawn(policy.timeouts.connection_idle, cancel.clone());
        let half_closed = Arc::new(AtomicBool::new(false));
        let (mut u_read, mut u_write) = tokio::io::split(udp_conn);

        if let Some(pa) = PacketAddrLinkAdapter::try_from_link(&link, &target) {
            let pa_down = pa.clone();
            let t1 = timer.clone();
            let hc1 = Arc::clone(&half_closed);
            let uplink = async {
                while let Some((sa, payload)) = pa.recv_packet().await? {
                    t1.update();
                    let d = Destination::from_socket_addr(Network::Udp, sa);
                    let pkt = encode_socks5_udp_packet(&d, &payload)?;
                    u_write.write_all(&pkt).await?;
                    u_write.flush().await?;
                }
                hc1.store(true, Ordering::Release);
                t1.set_timeout(policy.timeouts.downlink_only);
                Ok::<(), V2Error>(())
            };
            let t2 = timer.clone();
            let hc2 = Arc::clone(&half_closed);
            let downlink = async {
                let mut buf = vec![0u8; 65536];
                loop {
                    let n = u_read.read(&mut buf).await?;
                    if n == 0 {
                        break;
                    }
                    t2.update();
                    if let Ok((src_dest, plain)) = decode_socks5_udp_packet(&buf[..n]) {
                        if let Some(sa) = src_dest.to_socket_addr() {
                            pa_down.send_packet(sa, plain).await?;
                        }
                    }
                }
                link.writer.close();
                hc2.store(true, Ordering::Release);
                t2.set_timeout(policy.timeouts.uplink_only);
                Ok::<(), V2Error>(())
            };
            let mut eof_probe = [0u8; 16];
            let outcome = tokio::select! {
                () = ctx.cancel.cancelled() => Err(V2Error::Canceled),
                () = cancel.cancelled() => {
                    if half_closed.load(Ordering::Acquire) {
                        Ok(())
                    } else {
                        Err(V2Error::Timeout)
                    }
                }
                _ = conn.read(&mut eof_probe) => Ok(()),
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

        let l_reader = link.reader.clone();
        let l_writer = link.writer.clone();
        let t1 = timer.clone();
        let hc1 = Arc::clone(&half_closed);
        let uplink = async {
            while let Some(mb) = l_reader.read_multi_buffer().await? {
                t1.update();
                for b in mb {
                    if !b.is_empty() {
                        let d = b.endpoint.as_ref().unwrap_or(&target);
                        let pkt = encode_socks5_udp_packet(d, b.as_slice())?;
                        u_write.write_all(&pkt).await?;
                        u_write.flush().await?;
                    }
                }
            }
            hc1.store(true, Ordering::Release);
            t1.set_timeout(policy.timeouts.downlink_only);
            Ok::<(), V2Error>(())
        };
        let t2 = timer.clone();
        let hc2 = Arc::clone(&half_closed);
        let downlink = async {
            let mut buf = vec![0u8; 65536];
            loop {
                let n = u_read.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                t2.update();
                if let Ok((src_dest, plain)) = decode_socks5_udp_packet(&buf[..n]) {
                    let mut ob = IoBuffer::from_slice(plain);
                    ob.endpoint = Some(src_dest);
                    let mut mb = MultiBuffer::new();
                    mb.push(ob);
                    l_writer.write_multi_buffer(mb).await?;
                }
            }
            l_writer.close();
            hc2.store(true, Ordering::Release);
            t2.set_timeout(policy.timeouts.uplink_only);
            Ok::<(), V2Error>(())
        };

        let mut eof_probe = [0u8; 16];
        let outcome = tokio::select! {
            () = ctx.cancel.cancelled() => Err(V2Error::Canceled),
            () = cancel.cancelled() => {
                if half_closed.load(Ordering::Acquire) {
                    Ok(())
                } else {
                    Err(V2Error::Timeout)
                }
            }
            _ = conn.read(&mut eof_probe) => Ok(()),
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

async fn client_handshake_socks4<S: AsyncRead + AsyncWrite + Unpin>(
    conn: &mut S,
    target: &Destination,
    user: Option<&SocksClientUser>,
) -> V2Result<()> {
    let mut b = Vec::with_capacity(64);
    b.extend_from_slice(&[SOCKS4_VER, CMD_CONNECT]);
    b.extend_from_slice(&target.port.to_be_bytes());
    match &target.address {
        Address::Ip(IpAddr::V4(v4)) => b.extend_from_slice(&v4.octets()),
        Address::Domain(_) => b.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]),
        Address::Ip(IpAddr::V6(_)) => {
            return Err(V2Error::protocol("IPv6 unsupported in SOCKS4"));
        }
    }
    if let Some(u) = user {
        b.extend_from_slice(u.username.as_bytes());
    }
    b.push(0x00);
    if let Address::Domain(d) = &target.address {
        b.extend_from_slice(d.as_bytes());
        b.push(0x00);
    }
    conn.write_all(&b).await?;
    conn.flush().await?;

    let mut resp = [0u8; 8];
    conn.read_exact(&mut resp).await?;
    if resp[0] != 0x00 || resp[1] != SOCKS4_GRANTED {
        return Err(V2Error::protocol(format!(
            "SOCKS4 server rejected request: code {}",
            resp[1]
        )));
    }
    Ok(())
}

async fn client_handshake_socks5<S: AsyncRead + AsyncWrite + Unpin>(
    conn: &mut S,
    target: &Destination,
    is_udp: bool,
    user: Option<&SocksClientUser>,
    delay_auth_write: bool,
) -> V2Result<Option<Destination>> {
    let auth_method = if user.is_some() {
        AUTH_PASSWORD
    } else {
        AUTH_NO_AUTH
    };
    let mut greet = Vec::with_capacity(64);
    greet.extend_from_slice(&[SOCKS5_VER, 0x01, auth_method]);
    if !delay_auth_write {
        if let Some(u) = user {
            append_rfc1929_auth(&mut greet, u)?;
        }
    }
    conn.write_all(&greet).await?;
    conn.flush().await?;

    let mut method_resp = [0u8; 2];
    conn.read_exact(&mut method_resp).await?;
    if method_resp[0] != SOCKS5_VER || method_resp[1] != auth_method {
        return Err(V2Error::crypto("SOCKS5 server rejected auth method"));
    }

    if let Some(u) = user {
        if delay_auth_write {
            let mut auth_buf = Vec::with_capacity(64);
            append_rfc1929_auth(&mut auth_buf, u)?;
            conn.write_all(&auth_buf).await?;
            conn.flush().await?;
        }
        let mut auth_resp = [0u8; 2];
        conn.read_exact(&mut auth_resp).await?;
        if auth_resp[1] != 0x00 {
            return Err(V2Error::crypto("SOCKS5 server rejected username/password"));
        }
    }

    let cmd = if is_udp {
        CMD_UDP_ASSOCIATE
    } else {
        CMD_CONNECT
    };
    let mut req = Vec::with_capacity(32);
    req.extend_from_slice(&[SOCKS5_VER, cmd, 0x00]);
    write_socks_address_port(&mut req, &target.address, target.port)?;
    conn.write_all(&req).await?;
    conn.flush().await?;

    let mut rep_head = [0u8; 3];
    conn.read_exact(&mut rep_head).await?;
    if rep_head[1] != REP_SUCCESS {
        return Err(V2Error::protocol(format!(
            "SOCKS5 server rejected command with reply 0x{:02x}",
            rep_head[1]
        )));
    }
    let (bind_addr, bind_port) = read_socks_address_port(conn, false).await?;
    if is_udp {
        Ok(Some(Destination::udp(bind_addr, bind_port)))
    } else {
        Ok(None)
    }
}

fn append_rfc1929_auth(buf: &mut Vec<u8>, u: &SocksClientUser) -> V2Result<()> {
    if u.username.len() > 255 || u.password.len() > 255 {
        return Err(V2Error::config("SOCKS5 username/password exceeds 255 bytes"));
    }
    buf.push(0x01);
    buf.push(u.username.len() as u8);
    buf.extend_from_slice(u.username.as_bytes());
    buf.push(u.password.len() as u8);
    buf.extend_from_slice(u.password.as_bytes());
    Ok(())
}

pub fn register(reg: &mut ComponentRegistry) {
    reg.register_inbound_proxy(
        <ServerConfig as prost::Name>::full_name(),
        |any: &Any, _env: ProxyEnv, handle: InstanceHandle| {
            let cfg: ServerConfig = unpack_any(any)?;
            Ok(Arc::new(SocksInbound::new(&cfg, handle)?))
        },
    );

    reg.register_outbound_proxy(
        <ClientConfig as prost::Name>::full_name(),
        |any: &Any, _env: ProxyEnv, handle: InstanceHandle| {
            let cfg: ClientConfig = unpack_any(any)?;
            Ok(Arc::new(SocksOutbound::new(&cfg, handle)?))
        },
    );

    reg.register_simplified_converter(
        <SimplifiedServerConfig as prost::Name>::full_name(),
        |any: &Any| {
            let sim: SimplifiedServerConfig = unpack_any(any)?;
            #[allow(deprecated)]
            let full = ServerConfig {
                auth_type: AuthType::NoAuth as i32,
                accounts: HashMap::new(),
                address: sim.address,
                udp_enabled: sim.udp_enabled,
                timeout: 0,
                user_level: 0,
                packet_encoding: sim.packet_encoding,
                defer_last_reply: sim.defer_last_reply,
            };
            Ok(pack_any(&full))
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
                    user: Vec::new(),
                }],
                version: Version::Socks5 as i32,
                delay_auth_write: false,
            }))
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use v2ray_common::{link_pair, LinkAsyncStream, OutboundSessionInfo, PipeOptions};
    use v2ray_core::Feature;
    use v2ray_proto::v2ray::core::common::net::{ip_or_domain, IpOrDomain};
    use v2ray_proto::v2ray::core::common::protocol::User as ProtoUser;

    struct SocksEchoDispatcher;
    impl Feature for SocksEchoDispatcher {
        fn name(&self) -> &'static str {
            "socks-echo"
        }
    }
    #[async_trait]
    impl Dispatcher for SocksEchoDispatcher {
        async fn dispatch(&self, _ctx: SessionContext, dest: Destination) -> V2Result<Link> {
            let (c_link, s_link) = link_pair(PipeOptions::default());
            if dest.network == Network::Udp {
                tokio::spawn(async move {
                    while let Ok(Some(mb)) = s_link.reader.read_multi_buffer().await {
                        let mut out = MultiBuffer::new();
                        for b in mb {
                            let mut echoed = b"SOCKS_UDP:".to_vec();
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

    struct MemSocksDialer {
        inbound: Arc<SocksInbound>,
    }
    #[async_trait]
    impl Dialer for MemSocksDialer {
        async fn dial(
            &self,
            _ctx: &SessionContext,
            dest: Destination,
        ) -> V2Result<(BoxedTransportStream, ConnectionMeta)> {
            if dest.network == Network::Udp {
                // Connect to the ephemeral local UDP socket bound by UDP ASSOCIATE!
                let sa = dest.to_socket_addr().unwrap();
                let u = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
                u.connect(sa).await?;
                let (c, mut s) = tokio::io::duplex(65536);
                let u = Arc::new(u);
                let u_rx = Arc::clone(&u);
                tokio::spawn(async move {
                    let (mut sr, mut sw) = tokio::io::split(&mut s);
                    let tx = async {
                        let mut b = vec![0u8; 8192];
                        while let Ok(n) = sr.read(&mut b).await {
                            if n == 0 || u.send(&b[..n]).await.is_err() {
                                break;
                            }
                        }
                    };
                    let rx = async {
                        let mut b = vec![0u8; 8192];
                        while let Ok(n) = u_rx.recv(&mut b).await {
                            if sw.write_all(&b[..n]).await.is_err() {
                                break;
                            }
                        }
                    };
                    tokio::join!(tx, rx);
                });
                return Ok((Box::new(c), ConnectionMeta::default()));
            }

            let (c, s) = tokio::io::duplex(65536);
            let inb = Arc::clone(&self.inbound);
            tokio::spawn(async move {
                let _ = inb
                    .process(
                        SessionContext::with_inbound_tag("socks-in"),
                        Network::Tcp,
                        Box::new(s),
                        ConnectionMeta::default(),
                        Arc::new(SocksEchoDispatcher),
                    )
                    .await;
            });
            Ok((Box::new(c), ConnectionMeta::default()))
        }
    }

    #[tokio::test]
    async fn socks5_auth_defer_last_reply_udp_associate_and_socks4a_roundtrip() {
        let inst = v2ray_core::Instance::new(
            v2ray_proto::v2ray::core::Config::default(),
            Arc::new(ComponentRegistry::new()),
        )
        .await
        .unwrap();
        let handle = inst.handle();

        let mut accounts = HashMap::new();
        accounts.insert("admin".into(), "s3cr3t".into());

        #[allow(deprecated)]
        let inbound = Arc::new(
            SocksInbound::new(
                &ServerConfig {
                    auth_type: AuthType::Password as i32,
                    accounts,
                    address: Some(IpOrDomain {
                        address: Some(ip_or_domain::Address::Ip(vec![127, 0, 0, 1])),
                    }),
                    udp_enabled: true,
                    timeout: 0,
                    user_level: 0,
                    packet_encoding: PacketAddrType::None as i32,
                    defer_last_reply: true,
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
                port: 1080,
                user: vec![ProtoUser {
                    level: 0,
                    email: String::new(),
                    account: Some(pack_any(&SocksProtoAccount {
                        username: "admin".into(),
                        password: "s3cr3t".into(),
                    })),
                }],
            }],
            version: Version::Socks5 as i32,
            delay_auth_write: true,
        };

        // 1. SOCKS5 Auth + DeferLastReply TCP roundtrip
        {
            let outbound = SocksOutbound::new(&client_cfg, handle.clone()).unwrap();
            let dialer = MemSocksDialer {
                inbound: Arc::clone(&inbound),
            };
            let (app_l, proxy_l) = link_pair(PipeOptions::default());
            let mut ctx = SessionContext::new();
            ctx.outbound = Some(OutboundSessionInfo::new(Destination::tcp(
                Address::parse("v2fly.org"),
                80,
            )));
            let fut = tokio::spawn(async move { outbound.process(&mut ctx, proxy_l, &dialer).await });
            let mut s = LinkAsyncStream::new(app_l);
            s.write_all(b"socks5-tcp-payload").await.unwrap();
            s.shutdown().await.unwrap();
            let mut out = Vec::new();
            s.read_to_end(&mut out).await.unwrap();
            fut.await.unwrap().unwrap();
            assert_eq!(out, b"socks5-tcp-payload");
        }

        // 2. SOCKS5 UDP ASSOCIATE roundtrip
        {
            let outbound = SocksOutbound::new(&client_cfg, handle.clone()).unwrap();
            let dialer = MemSocksDialer { inbound };
            let (app_l, proxy_l) = link_pair(PipeOptions::default());
            let mut ctx = SessionContext::new();
            ctx.outbound = Some(OutboundSessionInfo::new(Destination::udp(
                Address::parse("1.1.1.1"),
                53,
            )));
            let cancel_tok = ctx.cancel.clone();
            let fut = tokio::spawn(async move { outbound.process(&mut ctx, proxy_l, &dialer).await });
            let mut mb = MultiBuffer::new();
            mb.push(IoBuffer::from_slice(b"udp-assoc-msg"));
            app_l.writer.write_multi_buffer(mb).await.unwrap();
            let rmb = app_l.reader.read_multi_buffer().await.unwrap().unwrap();
            assert_eq!(rmb[0].as_slice(), b"SOCKS_UDP:udp-assoc-msg");
            cancel_tok.cancel();
            let _ = fut.await;
        }

        // 3. SOCKS4a roundtrip
        #[allow(deprecated)]
        let inbound4 = Arc::new(
            SocksInbound::new(
                &ServerConfig {
                    auth_type: AuthType::NoAuth as i32,
                    accounts: HashMap::new(),
                    address: None,
                    udp_enabled: false,
                    timeout: 0,
                    user_level: 0,
                    packet_encoding: PacketAddrType::None as i32,
                    defer_last_reply: false,
                },
                handle.clone(),
            )
            .unwrap(),
        );
        let outbound4a = SocksOutbound::new(
            &ClientConfig {
                server: vec![ServerEndpoint {
                    address: Some(IpOrDomain {
                        address: Some(ip_or_domain::Address::Ip(vec![127, 0, 0, 1])),
                    }),
                    port: 1080,
                    user: Vec::new(),
                }],
                version: Version::Socks4a as i32,
                delay_auth_write: false,
            },
            handle,
        )
        .unwrap();
        let dialer4 = MemSocksDialer { inbound: inbound4 };
        let (app_l, proxy_l) = link_pair(PipeOptions::default());
        let mut ctx = SessionContext::new();
        ctx.outbound = Some(OutboundSessionInfo::new(Destination::tcp(
            Address::parse("socks4a.example.com"),
            8080,
        )));
        let fut = tokio::spawn(async move { outbound4a.process(&mut ctx, proxy_l, &dialer4).await });
        let mut s = LinkAsyncStream::new(app_l);
        s.write_all(b"hello-socks4a").await.unwrap();
        s.shutdown().await.unwrap();
        let mut out = Vec::new();
        s.read_to_end(&mut out).await.unwrap();
        fut.await.unwrap().unwrap();
        assert_eq!(out, b"hello-socks4a");
    }
}
