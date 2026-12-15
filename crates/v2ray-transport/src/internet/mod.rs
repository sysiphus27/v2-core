use async_trait::async_trait;
use bytes::BytesMut;
use prost::Message;
use prost_types::Any;
use sha2::{Digest, Sha256};
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use v2ray_common::{ConnectionMeta, Destination, Network, SessionContext, V2Error, V2Result};
use v2ray_core::{
    BoxedPacketConn, BoxedTransportListener, BoxedTransportStream, ComponentRegistry,
    InstanceHandle, OnInboundConnection, OnInboundDatagram, PacketConn, TransportEnv,
};
use v2ray_proto::v2ray::core::transport::internet::{
    request::stereotype::{meek::Config as MeekConfig, mekya::Config as MekyaConfig},
    tls::{utls::Config as UtlsConfig, Config as TlsConfig},
    StreamConfig, TransportProtocol,
};
use v2ray_proto::{pack_any, strip_type_url, unpack_any};

/// Register all pure-Rust transport plugins, stereotype converters, and security engines.
pub fn register_all(reg: &mut ComponentRegistry) {
    // Core OS & proxy-chain stream/datagram transports
    reg.register_transport(
        Arc::new(crate::tcp::TcpTransport),
        &["v2ray.core.transport.internet.tcp.Config"],
    );
    reg.register_transport(
        Arc::new(crate::udp::UdpTransport),
        &["v2ray.core.transport.internet.udp.Config"],
    );
    reg.register_transport(
        Arc::new(crate::uds::DomainSocketTransport),
        &[
            "uds",
            "unix",
            "v2ray.core.transport.internet.domainsocket.Config",
        ],
    );

    // CDN-friendly HTTP/1.1 & HTTP/2 transports
    reg.register_transport(
        Arc::new(crate::ws::WsTransport),
        &[
            "websocket",
            "v2ray.core.transport.internet.websocket.Config",
        ],
    );
    reg.register_transport(
        Arc::new(crate::httpupgrade::HttpUpgradeTransport),
        &["v2ray.core.transport.internet.request.httpupgrade.Config"],
    );
    reg.register_transport(
        Arc::new(crate::grpc::GrpcTransport),
        &[
            "gun",
            "v2ray.core.transport.internet.grpc.encoding.Config",
        ],
    );
    reg.register_transport(
        Arc::new(crate::h2::H2Transport),
        &["http", "v2ray.core.transport.internet.http.Config"],
    );

    // UDP-based ARQ, QUIC, DTLS, Request/Polling, and RaptorQ FEC transports
    reg.register_transport(
        Arc::new(crate::mkcp::MkcpTransport),
        &["kcp", "v2ray.core.transport.internet.kcp.Config"],
    );
    reg.register_transport(
        Arc::new(crate::quic::QuicTransport),
        &["v2ray.core.transport.internet.quic.Config"],
    );
    reg.register_transport(
        Arc::new(crate::dtls::DtlsTransport),
        &["v2ray.core.transport.internet.dtls.Config"],
    );
    reg.register_transport(
        Arc::new(crate::request::RequestTransport),
        &[
            "meek",
            "mekya",
            "v2ray.core.transport.internet.request.assembly.Config",
            "v2ray.core.transport.internet.request.stereotype.meek.Config",
            "v2ray.core.transport.internet.request.stereotype.mekya.Config",
        ],
    );
    reg.register_transport(
        Arc::new(crate::rrpit::RrpitTransport),
        &["v2ray.core.transport.internet.rrpit.transport.Config"],
    );

    // Simplified converters for `meek` and `mekya` stereotypes
    reg.register_simplified_converter(
        <MeekConfig as prost::Name>::full_name(),
        |any| {
            let meek = unpack_any::<MeekConfig>(any)?;
            let assembly = crate::request::meek_to_assembly_config(&meek)?;
            Ok(pack_any(&assembly))
        },
    );
    reg.register_simplified_converter(
        <MekyaConfig as prost::Name>::full_name(),
        |any| {
            let mekya = unpack_any::<MekyaConfig>(any)?;
            let assembly = crate::request::mekya_to_assembly_config(&mekya)?;
            Ok(pack_any(&assembly))
        },
    );

    // Security engines (`tls`, `utls`, `tlsmirror`)
    reg.register_security(
        Arc::new(crate::tls::TlsSecurityEngine::new()),
        &["v2ray.core.transport.internet.tls.Config"],
    );
    reg.register_security(
        Arc::new(crate::utls::UtlsSecurityEngine::new()),
        &["v2ray.core.transport.internet.tls.utls.Config"],
    );
    let tlsmirror = Arc::new(crate::tlsmirror::TlsMirrorEngine);
    reg.register_security(
        Arc::clone(&tlsmirror) as _,
        &["v2ray.core.transport.internet.tlsmirror.server.Config"],
    );
    reg.register_transport(
        tlsmirror,
        &["v2ray.core.transport.internet.tlsmirror.server.Config"],
    );
}

/// Resolve transport protocol name from `StreamConfig` (defaulting to `"tcp"`).
#[allow(deprecated)]
pub fn effective_protocol_name(stream_config: Option<&StreamConfig>) -> &str {
    if let Some(sc) = stream_config {
        if !sc.protocol_name.is_empty() {
            return sc.protocol_name.as_str();
        }
        if let Some(first_tc) = sc.transport_settings.first() {
            if !first_tc.protocol_name.is_empty() {
                return first_tc.protocol_name.as_str();
            }
            if let Some(any) = &first_tc.settings {
                let bare = strip_type_url(&any.type_url);
                if !bare.is_empty() {
                    return bare;
                }
            }
        }
        match TransportProtocol::try_from(sc.protocol) {
            Ok(TransportProtocol::Tcp) => return "tcp",
            Ok(TransportProtocol::Udp) => return "udp",
            Ok(TransportProtocol::Mkcp) => return "mkcp",
            Ok(TransportProtocol::WebSocket) => return "ws",
            Ok(TransportProtocol::Http) => return "h2",
            Ok(TransportProtocol::DomainSocket) => return "domainsocket",
            Err(_) => {}
        }
    }
    "tcp"
}

fn is_builtin_security_aware_transport(proto_key: &str) -> bool {
    let bare = strip_type_url(proto_key);
    matches!(
        bare,
        "tcp"
            | "v2ray.core.transport.internet.tcp.Config"
            | "udp"
            | "v2ray.core.transport.internet.udp.Config"
            | "domainsocket"
            | "uds"
            | "unix"
            | "v2ray.core.transport.internet.domainsocket.Config"
            | "ws"
            | "websocket"
            | "v2ray.core.transport.internet.websocket.Config"
            | "httpupgrade"
            | "v2ray.core.transport.internet.request.httpupgrade.Config"
            | "grpc"
            | "gun"
            | "v2ray.core.transport.internet.grpc.encoding.Config"
            | "h2"
            | "http"
            | "v2ray.core.transport.internet.http.Config"
            | "mkcp"
            | "kcp"
            | "v2ray.core.transport.internet.kcp.Config"
            | "quic"
            | "v2ray.core.transport.internet.quic.Config"
            | "dtls"
            | "v2ray.core.transport.internet.dtls.Config"
            | "request"
            | "meek"
            | "mekya"
            | "v2ray.core.transport.internet.request.assembly.Config"
            | "v2ray.core.transport.internet.request.stereotype.meek.Config"
            | "v2ray.core.transport.internet.request.stereotype.mekya.Config"
            | "rrpit"
            | "v2ray.core.transport.internet.rrpit.transport.Config"
            | "tlsmirror"
            | "v2ray.core.transport.internet.tlsmirror.server.Config"
            | "hysteria2"
            | "hy2"
            | "v2ray.core.transport.internet.hysteria2.Config"
    )
}

/// Deterministic SHA-256 hash of a `StreamConfig` (covering protocol, transport, security, and socket
/// settings) for collision-free connection pooling keys (`REV-P1-05`).
pub fn stream_config_pool_hash(stream_config: Option<&StreamConfig>) -> [u8; 32] {
    let mut hasher = Sha256::new();
    match stream_config {
        None => hasher.update([0u8]),
        Some(sc) => {
            hasher.update([1u8]);
            let encoded = sc.encode_to_vec();
            hasher.update(&encoded);
        }
    }
    hasher.finalize().into()
}

/// Extract the typed Protobuf transport config `M` from `StreamConfig::transport_settings`.
pub fn extract_transport_settings<M: Message + prost::Name + Default>(
    stream_config: Option<&StreamConfig>,
    protocol_aliases: &[&str],
) -> V2Result<Option<M>> {
    let Some(sc) = stream_config else {
        return Ok(None);
    };
    let target_full_name = M::full_name();
    for tc in &sc.transport_settings {
        let Some(any) = &tc.settings else {
            continue;
        };
        let bare_url = strip_type_url(&any.type_url);
        let name_matches = protocol_aliases
            .iter()
            .any(|a| tc.protocol_name.eq_ignore_ascii_case(a));
        if bare_url == target_full_name || (bare_url.is_empty() && name_matches) {
            return Ok(Some(M::decode(any.value.as_slice())?));
        }
    }
    Ok(None)
}

fn inject_default_alpns_into_security_any(sec_any: &Any, default_alpns: Option<&[&str]>) -> Any {
    let Some(alpns) = default_alpns else {
        return sec_any.clone();
    };
    if alpns.is_empty() {
        return sec_any.clone();
    }
    let bare = strip_type_url(&sec_any.type_url);
    if bare == <TlsConfig as prost::Name>::full_name() || bare == "tls" {
        if let Ok(mut tls_cfg) = TlsConfig::decode(sec_any.value.as_slice()) {
            if tls_cfg.next_protocol.is_empty() {
                tls_cfg.next_protocol = alpns.iter().map(|s| (*s).to_owned()).collect();
                return pack_any(&tls_cfg);
            }
        }
    } else if bare == <UtlsConfig as prost::Name>::full_name() || bare == "utls" {
        if let Ok(mut utls_cfg) = UtlsConfig::decode(sec_any.value.as_slice()) {
            let inner = utls_cfg.tls_config.get_or_insert_with(TlsConfig::default);
            if inner.next_protocol.is_empty() {
                inner.next_protocol = alpns.iter().map(|s| (*s).to_owned()).collect();
                return pack_any(&utls_cfg);
            }
        }
    }
    sec_any.clone()
}

/// Apply configured client `SecurityEngine` (`tls`/`utls`/`tlsmirror`) onto an underlying raw stream.
pub async fn wrap_security_client(
    stream: BoxedTransportStream,
    meta: ConnectionMeta,
    stream_config: Option<&StreamConfig>,
    sni_fallback: Option<&str>,
    default_alpns: Option<&[&str]>,
    env: &TransportEnv,
    instance: &InstanceHandle,
) -> V2Result<(BoxedTransportStream, ConnectionMeta)> {
    let Some(sc) = stream_config else {
        return Ok((stream, meta));
    };
    let sec_key = if !sc.security_type.is_empty() {
        sc.security_type.as_str()
    } else if let Some(first) = sc.security_settings.first() {
        strip_type_url(&first.type_url)
    } else {
        return Ok((stream, meta));
    };

    if sec_key.is_empty() || sec_key.eq_ignore_ascii_case("none") {
        return Ok((stream, meta));
    }

    let reg = instance
        .registry()
        .ok_or_else(|| V2Error::other("instance registry unavailable"))?;
    let sec_engine = reg
        .get_security(sec_key)
        .ok_or_else(|| V2Error::NotFound(format!("security engine `{sec_key}` not registered")))?;

    let default_any = Any {
        type_url: sec_key.to_owned(),
        value: Vec::new(),
    };
    let raw_any = sc.security_settings.first().unwrap_or(&default_any);
    let effective_any = inject_default_alpns_into_security_any(raw_any, default_alpns);

    sec_engine
        .wrap_client(stream, meta, &effective_any, sni_fallback, env, instance)
        .await
}

/// Apply configured server `SecurityEngine` (`tls`/`tlsmirror`) onto an accepted raw stream.
pub async fn wrap_security_server(
    stream: BoxedTransportStream,
    meta: ConnectionMeta,
    stream_config: Option<&StreamConfig>,
    env: &TransportEnv,
    instance: &InstanceHandle,
) -> V2Result<(BoxedTransportStream, ConnectionMeta)> {
    let Some(sc) = stream_config else {
        return Ok((stream, meta));
    };
    let sec_key = if !sc.security_type.is_empty() {
        sc.security_type.as_str()
    } else if let Some(first) = sc.security_settings.first() {
        strip_type_url(&first.type_url)
    } else {
        return Ok((stream, meta));
    };

    if sec_key.is_empty() || sec_key.eq_ignore_ascii_case("none") {
        return Ok((stream, meta));
    }

    let reg = instance
        .registry()
        .ok_or_else(|| V2Error::other("instance registry unavailable"))?;
    let sec_engine = reg
        .get_security(sec_key)
        .ok_or_else(|| V2Error::NotFound(format!("security engine `{sec_key}` not registered")))?;

    let default_any = Any {
        type_url: sec_key.to_owned(),
        value: Vec::new(),
    };
    let raw_any = sc.security_settings.first().unwrap_or(&default_any);
    sec_engine
        .wrap_server(stream, meta, raw_any, env, instance)
        .await
}

/// Dial an outbound stream transport (each built-in transport applies `SecurityEngine` at its exact wire layer).
pub async fn dial_stream(
    ctx: &SessionContext,
    dest: Destination,
    stream_config: Option<&StreamConfig>,
    env: &TransportEnv,
    instance: &InstanceHandle,
) -> V2Result<(BoxedTransportStream, ConnectionMeta)> {
    let reg = instance
        .registry()
        .ok_or_else(|| V2Error::other("instance registry unavailable"))?;
    let mut proto = effective_protocol_name(stream_config);
    let is_default_tcp = matches!(
        strip_type_url(proto),
        "" | "tcp" | "v2ray.core.transport.internet.tcp.Config"
    );
    if is_default_tcp && dest.network == Network::Udp {
        proto = "udp";
    } else if is_default_tcp && dest.network == Network::Unix {
        proto = "domainsocket";
    }
    let plugin = reg
        .get_transport(proto)
        .ok_or_else(|| V2Error::NotFound(format!("transport plugin `{proto}` not registered")))?;

    let (stream, meta) = plugin
        .dial_stream(ctx, dest.clone(), stream_config, env, instance)
        .await?;

    if plugin.handles_own_security() || is_builtin_security_aware_transport(proto) {
        Ok((stream, meta))
    } else {
        wrap_security_client(
            stream,
            meta,
            stream_config,
            dest.address.as_domain(),
            None,
            env,
            instance,
        )
        .await
    }
}

/// Listen on an inbound stream transport (each built-in transport applies `SecurityEngine` at its exact wire layer).
pub async fn listen_stream(
    bind_addr: Destination,
    stream_config: Option<&StreamConfig>,
    env: &TransportEnv,
    instance: &InstanceHandle,
    on_conn: OnInboundConnection,
) -> V2Result<BoxedTransportListener> {
    let reg = instance
        .registry()
        .ok_or_else(|| V2Error::other("instance registry unavailable"))?;
    let mut proto = effective_protocol_name(stream_config);
    if bind_addr.network == Network::Unix
        && matches!(
            strip_type_url(proto),
            "" | "tcp" | "v2ray.core.transport.internet.tcp.Config"
        )
    {
        proto = "domainsocket";
    }
    let plugin = reg
        .get_transport(proto)
        .ok_or_else(|| V2Error::NotFound(format!("transport plugin `{proto}` not registered")))?;

    if plugin.handles_own_security() || is_builtin_security_aware_transport(proto) {
        plugin
            .listen_stream(bind_addr, stream_config, env, instance, on_conn)
            .await
    } else {
        let sc_cloned = stream_config.cloned();
        let env_cloned = env.clone();
        let inst_cloned = instance.clone();
        let wrapped_cb: OnInboundConnection = Arc::new(move |raw_stream, raw_meta| {
            let sc = sc_cloned.clone();
            let env_c = env_cloned.clone();
            let inst_c = inst_cloned.clone();
            let inner_cb = Arc::clone(&on_conn);
            tokio::spawn(async move {
                if let Ok((s, m)) =
                    wrap_security_server(raw_stream, raw_meta, sc.as_ref(), &env_c, &inst_c).await
                {
                    inner_cb(s, m);
                }
            });
        });
        plugin
            .listen_stream(bind_addr, stream_config, env, instance, wrapped_cb)
            .await
    }
}

pub async fn dial_datagram(
    ctx: &SessionContext,
    bind_local: Option<SocketAddr>,
    stream_config: Option<&StreamConfig>,
    env: &TransportEnv,
    instance: &InstanceHandle,
) -> V2Result<BoxedPacketConn> {
    let reg = instance
        .registry()
        .ok_or_else(|| V2Error::other("instance registry unavailable"))?;
    let plugin = reg
        .get_transport("udp")
        .ok_or_else(|| V2Error::NotFound("transport plugin `udp` not registered".into()))?;
    plugin
        .dial_datagram(ctx, bind_local, stream_config, env, instance)
        .await
}

pub async fn listen_datagram(
    bind_addr: SocketAddr,
    stream_config: Option<&StreamConfig>,
    env: &TransportEnv,
    instance: &InstanceHandle,
    on_packet: OnInboundDatagram,
) -> V2Result<(BoxedTransportListener, Arc<dyn PacketConn>)> {
    let reg = instance
        .registry()
        .ok_or_else(|| V2Error::other("instance registry unavailable"))?;
    let plugin = reg
        .get_transport("udp")
        .ok_or_else(|| V2Error::NotFound("transport plugin `udp` not registered".into()))?;
    plugin
        .listen_datagram(bind_addr, stream_config, env, instance, on_packet)
        .await
}

// ============================================================================
// Shared Stream Helpers: `PrefixedStream`, PROXY Protocol v1/v2, `DelayedDialStream`
// ============================================================================

/// Stream adapter draining pre-buffered bytes (from HTTP Upgrade / PROXY protocol / 0-RTT Early Data)
/// before delegating subsequent reads to the inner `BoxedTransportStream`.
pub struct PrefixedStream {
    prefix: BytesMut,
    inner: BoxedTransportStream,
}

impl PrefixedStream {
    pub fn new(prefix: impl Into<BytesMut>, inner: BoxedTransportStream) -> BoxedTransportStream {
        let b: BytesMut = prefix.into();
        if b.is_empty() {
            inner
        } else {
            Box::new(Self { prefix: b, inner })
        }
    }
}

impl AsyncRead for PrefixedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.prefix.is_empty() {
            let take = buf.remaining().min(self.prefix.len());
            let chunk = self.prefix.split_to(take);
            buf.put_slice(&chunk);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for PrefixedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

const PROXY_V2_SIG: [u8; 12] = [
    0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A,
];

/// Parse HAProxy PROXY protocol v1 or v2 header from an accepted stream, populating `ConnectionMeta`.
pub async fn accept_proxy_protocol(
    mut conn: BoxedTransportStream,
    mut meta: ConnectionMeta,
) -> V2Result<(BoxedTransportStream, ConnectionMeta)> {
    let mut accum = BytesMut::with_capacity(256);
    let mut scratch = [0u8; 256];

    while accum.len() < 16 {
        let n = conn.read(&mut scratch).await?;
        if n == 0 {
            return Err(V2Error::protocol("EOF before PROXY protocol header"));
        }
        accum.extend_from_slice(&scratch[..n]);
        if accum.starts_with(b"PROXY ") && accum.windows(2).any(|w| w == b"\r\n") {
            break;
        }
    }

    if accum.starts_with(&PROXY_V2_SIG) {
        while accum.len() < 16 {
            let n = conn.read(&mut scratch).await?;
            if n == 0 {
                return Err(V2Error::protocol("EOF in PROXY v2 header"));
            }
            accum.extend_from_slice(&scratch[..n]);
        }
        let ver_cmd = accum[12];
        if (ver_cmd & 0xF0) != 0x20 {
            return Err(V2Error::protocol("invalid PROXY v2 version"));
        }
        let fam_proto = accum[13];
        let payload_len = u16::from_be_bytes([accum[14], accum[15]]) as usize;
        if payload_len > 2048 {
            return Err(V2Error::protocol("PROXY v2 header too large"));
        }
        let total_len = 16 + payload_len;
        while accum.len() < total_len {
            let n = conn.read(&mut scratch).await?;
            if n == 0 {
                return Err(V2Error::protocol("EOF in PROXY v2 address block"));
            }
            accum.extend_from_slice(&scratch[..n]);
        }
        let is_proxy_cmd = (ver_cmd & 0x0F) == 0x01;
        let addr_block = &accum[16..total_len];
        if is_proxy_cmd {
            match fam_proto & 0xF0 {
                0x10 if addr_block.len() >= 12 => {
                    let src_ip =
                        Ipv4Addr::new(addr_block[0], addr_block[1], addr_block[2], addr_block[3]);
                    let dst_ip =
                        Ipv4Addr::new(addr_block[4], addr_block[5], addr_block[6], addr_block[7]);
                    let src_port = u16::from_be_bytes([addr_block[8], addr_block[9]]);
                    let dst_port = u16::from_be_bytes([addr_block[10], addr_block[11]]);
                    meta.remote_addr = Some(SocketAddr::new(IpAddr::V4(src_ip), src_port));
                    meta.local_addr = Some(SocketAddr::new(IpAddr::V4(dst_ip), dst_port));
                }
                0x20 if addr_block.len() >= 36 => {
                    let src_arr: [u8; 16] = addr_block[0..16].try_into().unwrap();
                    let dst_arr: [u8; 16] = addr_block[16..32].try_into().unwrap();
                    let src_port = u16::from_be_bytes([addr_block[32], addr_block[33]]);
                    let dst_port = u16::from_be_bytes([addr_block[34], addr_block[35]]);
                    meta.remote_addr =
                        Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(src_arr)), src_port));
                    meta.local_addr =
                        Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(dst_arr)), dst_port));
                }
                _ => {}
            }
        }
        let _ = accum.split_to(total_len);
        return Ok((PrefixedStream::new(accum, conn), meta));
    }

    if accum.starts_with(b"PROXY ") {
        let crlf_pos = loop {
            if let Some(pos) = accum.windows(2).position(|w| w == b"\r\n") {
                break pos;
            }
            if accum.len() > 108 {
                return Err(V2Error::protocol("PROXY v1 line exceeded 108 bytes"));
            }
            let n = conn.read(&mut scratch).await?;
            if n == 0 {
                return Err(V2Error::protocol("EOF in PROXY v1 line"));
            }
            accum.extend_from_slice(&scratch[..n]);
        };

        let line = std::str::from_utf8(&accum[..crlf_pos])
            .map_err(|_| V2Error::protocol("non-UTF8 PROXY v1 header"))?;
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 2 && (parts[1] == "TCP4" || parts[1] == "TCP6") {
            if parts.len() != 6 {
                return Err(V2Error::protocol("malformed PROXY v1 TCP line"));
            }
            let src_ip: IpAddr = parts[2]
                .parse()
                .map_err(|_| V2Error::protocol("invalid PROXY v1 source IP"))?;
            let dst_ip: IpAddr = parts[3]
                .parse()
                .map_err(|_| V2Error::protocol("invalid PROXY v1 destination IP"))?;
            let src_port: u16 = parts[4]
                .parse()
                .map_err(|_| V2Error::protocol("invalid PROXY v1 source port"))?;
            let dst_port: u16 = parts[5]
                .parse()
                .map_err(|_| V2Error::protocol("invalid PROXY v1 destination port"))?;
            meta.remote_addr = Some(SocketAddr::new(src_ip, src_port));
            meta.local_addr = Some(SocketAddr::new(dst_ip, dst_port));
        } else if parts.len() < 2 || parts[1] != "UNKNOWN" {
            return Err(V2Error::protocol("unknown PROXY v1 transport family"));
        }

        let _ = accum.split_to(crlf_pos + 2);
        return Ok((PrefixedStream::new(accum, conn), meta));
    }

    Err(V2Error::protocol("missing expected PROXY protocol signature"))
}

/// Extract first valid IP from an `X-Forwarded-For` header string (`parse_x_forwarded_for`).
pub fn parse_x_forwarded_for_addr(xff_value: &str) -> Option<SocketAddr> {
    let first = xff_value.split(',').next()?.trim();
    if let Ok(sa) = first.parse::<SocketAddr>() {
        return Some(sa);
    }
    let ip: IpAddr = first.parse().ok()?;
    Some(SocketAddr::new(ip, 0))
}

pub type DelayedDialFuture = Pin<Box<dyn Future<Output = V2Result<BoxedTransportStream>> + Send>>;
pub type DelayedDialFn = Box<dyn FnOnce(Vec<u8>) -> DelayedDialFuture + Send + Sync>;

enum DelayedDialState {
    Idle(Option<DelayedDialFn>),
    Connecting {
        fut: DelayedDialFuture,
        early_len: usize,
    },
    Connected(BoxedTransportStream),
    Failed(String),
    Closed,
}

struct DelayedDialInner {
    state: DelayedDialState,
    read_waker: Option<std::task::Waker>,
}

impl DelayedDialInner {
    fn wake_reader(&mut self) {
        if let Some(w) = self.read_waker.take() {
            w.wake();
        }
    }
}

/// Shared 0-RTT Early Data delayed dial wrapper used by `ws` and `httpupgrade` when `max_early_data > 0`.
/// Matches Go `delayedDialConn`: concurrent `Read` waits (`Poll::Pending`) until the first `Write`
/// captures the 0-RTT payload and completes the handshake, waking any waiting reader immediately.
pub struct DelayedDialStream {
    inner: parking_lot::Mutex<DelayedDialInner>,
}

impl DelayedDialStream {
    pub fn new(dial_fn: DelayedDialFn) -> Self {
        Self {
            inner: parking_lot::Mutex::new(DelayedDialInner {
                state: DelayedDialState::Idle(Some(dial_fn)),
                read_waker: None,
            }),
        }
    }
}

impl AsyncRead for DelayedDialStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut g = self.inner.lock();
        match &mut g.state {
            DelayedDialState::Idle(_) | DelayedDialState::Connecting { .. } => {
                g.read_waker = Some(cx.waker().clone());
                Poll::Pending
            }
            DelayedDialState::Connected(stream) => Pin::new(stream).poll_read(cx, buf),
            DelayedDialState::Failed(msg) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                msg.clone(),
            ))),
            DelayedDialState::Closed => Poll::Ready(Ok(())),
        }
    }
}

impl AsyncWrite for DelayedDialStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut g = self.inner.lock();
        loop {
            match &mut g.state {
                DelayedDialState::Idle(slot) => {
                    let Some(dial_fn) = slot.take() else {
                        g.state = DelayedDialState::Closed;
                        g.wake_reader();
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "delayed dial stream closed",
                        )));
                    };
                    let early_len = buf.len();
                    g.state = DelayedDialState::Connecting {
                        fut: dial_fn(buf.to_vec()),
                        early_len,
                    };
                }
                DelayedDialState::Connecting { fut, early_len } => {
                    let n = *early_len;
                    match fut.as_mut().poll(cx) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Ok(stream)) => {
                            g.state = DelayedDialState::Connected(stream);
                            g.wake_reader();
                            return Poll::Ready(Ok(n));
                        }
                        Poll::Ready(Err(e)) => {
                            let err_msg = e.to_string();
                            g.state = DelayedDialState::Failed(err_msg.clone());
                            g.wake_reader();
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::ConnectionRefused,
                                err_msg,
                            )));
                        }
                    }
                }
                DelayedDialState::Connected(stream) => {
                    return Pin::new(stream).poll_write(cx, buf);
                }
                DelayedDialState::Failed(msg) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::ConnectionRefused,
                        msg.clone(),
                    )));
                }
                DelayedDialState::Closed => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "delayed dial stream closed",
                    )));
                }
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut g = self.inner.lock();
        match &mut g.state {
            DelayedDialState::Connected(stream) => Pin::new(stream).poll_flush(cx),
            _ => Poll::Ready(Ok(())),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut g = self.inner.lock();
        match &mut g.state {
            DelayedDialState::Connected(stream) => Pin::new(stream).poll_shutdown(cx),
            _ => {
                g.state = DelayedDialState::Closed;
                g.wake_reader();
                Poll::Ready(Ok(()))
            }
        }
    }
}

/// Reusable cancellation-token-backed `TransportListener` handle.
pub struct SimpleCancelListener {
    pub local_addr: Option<SocketAddr>,
    pub cancel: tokio_util::sync::CancellationToken,
}

#[async_trait]
impl v2ray_core::TransportListener for SimpleCancelListener {
    fn local_addr(&self) -> Option<SocketAddr> {
        self.local_addr
    }

    async fn close(&self) -> V2Result<()> {
        self.cancel.cancel();
        Ok(())
    }
}

impl Drop for SimpleCancelListener {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use v2ray_common::Address;
    use v2ray_core::TransportPlugin;

    #[test]
    fn test_hysteria2_is_security_aware_and_self_secured_plugins_opt_in() {
        assert!(is_builtin_security_aware_transport("hysteria2"));
        assert!(is_builtin_security_aware_transport("hy2"));
        assert!(is_builtin_security_aware_transport(
            "v2ray.core.transport.internet.hysteria2.Config"
        ));
        assert!(crate::quic::QuicTransport.handles_own_security());
        assert!(crate::grpc::GrpcTransport.handles_own_security());
        assert!(crate::h2::H2Transport.handles_own_security());
        assert!(crate::ws::WsTransport.handles_own_security());
        assert!(crate::httpupgrade::HttpUpgradeTransport.handles_own_security());
        assert!(crate::request::RequestTransport.handles_own_security());
        assert!(crate::tlsmirror::TlsMirrorEngine.handles_own_security());
    }

    #[tokio::test]
    async fn test_dial_stream_routes_udp_dest_to_udp_and_unix_listen_to_domainsocket() {
        let mut reg = ComponentRegistry::new();
        crate::register(&mut reg);
        let inst = v2ray_core::Instance::new(Default::default(), Arc::new(reg))
            .await
            .unwrap();
        let env = TransportEnv::standalone();

        // 1. REV-P0-07: dial_stream with empty/"tcp" StreamConfig and Network::Udp must route to UDP!
        let udp_srv = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_addr = udp_srv.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            let mut buf = [0u8; 64];
            let (n, peer) = udp_srv.recv_from(&mut buf).await.unwrap();
            udp_srv.send_to(&buf[..n], peer).await.unwrap();
        });

        let default_tcp_sc = StreamConfig {
            protocol_name: "tcp".into(),
            ..Default::default()
        };
        let (mut client_udp, _) = dial_stream(
            &SessionContext::new(),
            Destination::from_socket_addr(Network::Udp, udp_addr),
            Some(&default_tcp_sc),
            &env,
            &inst.handle(),
        )
        .await
        .unwrap();
        client_udp.write_all(b"udp-routed").await.unwrap();
        let mut reply = [0u8; 10];
        client_udp.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"udp-routed");
        echo_task.await.unwrap();

        // 2. REV-P0-08: listen_stream with Network::Unix and empty/"tcp" StreamConfig routes to domainsocket!
        let sock_path = format!("/tmp/v2core_rev_p0_08_{}.sock", uuid::Uuid::new_v4());
        let unix_dest = Destination::new(Network::Unix, Address::Domain(Arc::from(sock_path.as_str())), 0);
        let ln = listen_stream(
            unix_dest.clone(),
            Some(&default_tcp_sc),
            &env,
            &inst.handle(),
            Arc::new(|mut s, _| {
                tokio::spawn(async move {
                    let mut b = [0u8; 4];
                    s.read_exact(&mut b).await.unwrap();
                    s.write_all(&b).await.unwrap();
                });
            }),
        )
        .await
        .unwrap();

        let (mut uds_client, _) = dial_stream(
            &SessionContext::new(),
            unix_dest,
            Some(&default_tcp_sc),
            &env,
            &inst.handle(),
        )
        .await
        .unwrap();
        uds_client.write_all(b"unix").await.unwrap();
        let mut ur = [0u8; 4];
        uds_client.read_exact(&mut ur).await.unwrap();
        assert_eq!(&ur, b"unix");
        ln.close().await.unwrap();
        let _ = std::fs::remove_file(&sock_path);
    }
}
