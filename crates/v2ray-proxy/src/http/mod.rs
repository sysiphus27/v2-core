//! HTTP/1.1 & HTTP/2 Proxy Inbound & Outbound (`proxy/http/**`).
//!
//! Features:
//! - Inbound `CONNECT` tunnel + plain HTTP proxy (injecting `:method`, `:path`, and lowercase
//!   headers into `ctx.content.attributes`, stripping hop-by-hop headers) + Basic Auth (`407`)
//! - Outbound HTTP/1.1 `CONNECT` (`h1_skip_wait_for_reply` 0-RTT mode) + multiplexed **HTTP/2 `CONNECT`**
//!   connection pool (`meta.negotiated_alpn == Some("h2")`) stored in `ScopedTransientStorage`
//! - V5 `http::simplified::{ServerConfig, ClientConfig}` converters

use crate::common::{
    relay_stream_and_link, try_read_first_payload, PeekableStream, RoundRobinPicker,
    FIRST_PAYLOAD_TIMEOUT,
};
use async_trait::async_trait;
use base64::Engine;
use bytes::Bytes;
use parking_lot::Mutex;
use prost_types::Any;
use std::any::Any as StdAny;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;
use v2ray_common::{
    multi_buffer_from_slice, ActivityTimer, Address, ConnectionMeta, Destination,
    InboundSessionInfo, Link, Network, SessionContext, V2Error, V2Result,
};
use v2ray_core::{
    BoxedTransportStream, ComponentRegistry, Dialer, Dispatcher, InboundProxy, InstanceHandle,
    OutboundProxy, PolicyManager, ProxyEnv, ScopedTransientStorage, SessionPolicy,
    TransientLifecycle,
};
use v2ray_proto::v2ray::core::common::protocol::ServerEndpoint;
use v2ray_proto::v2ray::core::proxy::http::{
    simplified::{
        ClientConfig as SimplifiedClientConfig, ServerConfig as SimplifiedServerConfig,
    },
    Account as HttpProtoAccount, ClientConfig, ServerConfig,
};
use v2ray_proto::{pack_any, unpack_any};

const SUPPORTED_NETWORKS: &[Network] = &[Network::Tcp, Network::Unix];
const MAX_HTTP_HEADER_BYTES: usize = 32 * 1024;

const HOP_BY_HOP_HEADERS: &[&str] = &[
    "connection",
    "proxy-connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
];

fn is_hop_by_hop(name: &str) -> bool {
    HOP_BY_HOP_HEADERS
        .iter()
        .any(|h| name.eq_ignore_ascii_case(h))
}

fn parse_basic_auth(header_val: &str) -> Option<(String, String)> {
    let rest = header_val
        .trim()
        .strip_prefix("Basic ")
        .or_else(|| header_val.trim().strip_prefix("basic "))?;
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(rest.trim())
        .ok()?;
    let s = String::from_utf8(decoded).ok()?;
    let (user, pass) = s.split_once(':')?;
    Some((user.to_owned(), pass.to_owned()))
}

fn parse_host_port(raw_host: &str, default_port: u16) -> V2Result<Destination> {
    let trimmed = raw_host.trim();
    if trimmed.is_empty() {
        return Err(V2Error::protocol("empty HTTP proxy Host"));
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some((ip6_str, after)) = rest.split_once(']') {
            let port = if let Some(p_str) = after.strip_prefix(':') {
                p_str
                    .parse::<u16>()
                    .map_err(|_| V2Error::protocol("invalid port in bracketed IPv6 Host"))?
            } else {
                default_port
            };
            return Ok(Destination::tcp(Address::parse(ip6_str), port));
        }
    }
    if let Some((h, p_str)) = trimmed.rsplit_once(':') {
        if !h.contains(':') {
            if let Ok(port) = p_str.parse::<u16>() {
                return Ok(Destination::tcp(Address::parse(h), port));
            }
        }
    }
    Ok(Destination::tcp(Address::parse(trimmed), default_port))
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|pos| pos + 4)
}

async fn read_http_header_block<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> V2Result<Option<(Vec<u8>, Vec<u8>)>> {
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 2048];
    loop {
        if let Some(end) = find_header_end(&buf) {
            let trailing = buf.split_off(end);
            return Ok(Some((buf, trailing)));
        }
        if buf.len() >= MAX_HTTP_HEADER_BYTES {
            return Err(V2Error::protocol("HTTP header exceeds 32 KiB"));
        }
        let n = reader.read(&mut tmp).await?;
        if n == 0 {
            if buf.is_empty() {
                return Ok(None);
            }
            return Err(V2Error::protocol("unexpected EOF inside HTTP header"));
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

// ============================================================================
// HttpInbound
// ============================================================================

pub struct HttpInbound {
    accounts: HashMap<String, String>,
    allow_transparent: bool,
    user_level: u32,
    timeout_override: Option<Duration>,
    instance: InstanceHandle,
}

impl HttpInbound {
    #[allow(deprecated)]
    pub fn new(cfg: &ServerConfig, instance: InstanceHandle) -> V2Result<Self> {
        let timeout_override = if cfg.timeout > 0 && cfg.user_level == 0 {
            Some(Duration::from_secs(u64::from(cfg.timeout)))
        } else {
            None
        };
        Ok(Self {
            accounts: cfg.accounts.clone(),
            allow_transparent: cfg.allow_transparent,
            user_level: cfg.user_level,
            timeout_override,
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
}

#[async_trait]
impl InboundProxy for HttpInbound {
    fn supported_networks(&self) -> &'static [Network] {
        SUPPORTED_NETWORKS
    }

    async fn process(
        &self,
        mut ctx: SessionContext,
        _network: Network,
        mut conn: BoxedTransportStream,
        meta: ConnectionMeta,
        dispatcher: Arc<dyn Dispatcher>,
    ) -> V2Result<()> {
        let policy = self.policy();
        let Some((hdr_bytes, trailing)) = tokio::time::timeout(
            policy.timeouts.handshake,
            read_http_header_block(&mut conn),
        )
        .await
        .map_err(|_| V2Error::Timeout)??
        else {
            return Ok(());
        };

        let mut headers_storage = [httparse::EMPTY_HEADER; 64];
        let mut parsed = httparse::Request::new(&mut headers_storage);
        match parsed.parse(&hdr_bytes) {
            Ok(httparse::Status::Complete(_)) => {}
            _ => return Err(V2Error::protocol("malformed HTTP proxy request")),
        }

        let method = parsed.method.unwrap_or("").to_owned();
        let raw_target = parsed.path.unwrap_or("").to_owned();
        let version_minor = parsed.version.unwrap_or(1);

        let mut headers: Vec<(String, String)> = Vec::with_capacity(parsed.headers.len());
        let mut host_hdr = None;
        let mut proxy_auth_hdr = None;
        for h in parsed.headers.iter() {
            let val = String::from_utf8_lossy(h.value).trim().to_owned();
            if h.name.eq_ignore_ascii_case("host") {
                host_hdr = Some(val.clone());
            } else if h.name.eq_ignore_ascii_case("proxy-authorization") {
                proxy_auth_hdr = Some(val.clone());
            }
            headers.push((h.name.to_owned(), val));
        }

        // Authenticate Basic Auth if accounts are configured.
        let mut authed_user = None;
        if !self.accounts.is_empty() {
            let valid = proxy_auth_hdr
                .as_deref()
                .and_then(parse_basic_auth)
                .filter(|(u, p)| self.accounts.get(u).is_some_and(|exp| exp == p));
            let Some((uname, _)) = valid else {
                conn.write_all(
                    b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"proxy\"\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
                )
                .await?;
                conn.flush().await?;
                return Ok(());
            };
            authed_user = Some(uname);
        }

        let inb = ctx
            .inbound
            .get_or_insert_with(|| InboundSessionInfo::new(""));
        if inb.source.is_none() {
            inb.source = meta
                .remote_addr
                .map(|sa| Destination::from_socket_addr(Network::Tcp, sa));
        }
        inb.user_level = self.user_level;
        if let Some(u) = authed_user {
            inb.user_email = Some(Arc::from(u));
        }

        // 1. HTTP `CONNECT` tunnel
        if method.eq_ignore_ascii_case("CONNECT") {
            let authority = if !raw_target.is_empty() {
                raw_target.as_str()
            } else {
                host_hdr.as_deref().unwrap_or("")
            };
            let dest = parse_host_port(authority, 443)?;
            conn.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                .await?;
            conn.flush().await?;

            let link = dispatcher.dispatch(ctx.clone(), dest).await?;
            if !trailing.is_empty() {
                link.writer
                    .write_multi_buffer(multi_buffer_from_slice(&trailing))
                    .await?;
            }
            return relay_stream_and_link(&ctx, conn, link, policy, true).await;
        }

        // 2. Plain HTTP proxy (`GET http://host/path HTTP/1.1`, etc.)
        let (url_host, origin_path, default_port) = if raw_target.starts_with("http://")
            || raw_target.starts_with("https://")
            || raw_target.starts_with("HTTP://")
            || raw_target.starts_with("HTTPS://")
        {
            let parsed_url = url::Url::parse(&raw_target)
                .map_err(|e| V2Error::protocol(format!("invalid HTTP proxy URL: {e}")))?;
            let def_port = if parsed_url.scheme().eq_ignore_ascii_case("https") {
                443
            } else {
                80
            };
            let host_str = match (parsed_url.host_str(), parsed_url.port()) {
                (Some(h), Some(p)) => format!("{h}:{p}"),
                (Some(h), None) => h.to_owned(),
                _ => String::new(),
            };
            let mut path_and_q = parsed_url.path().to_owned();
            if path_and_q.is_empty() {
                path_and_q.push('/');
            }
            if let Some(q) = parsed_url.query() {
                path_and_q.push('?');
                path_and_q.push_str(q);
            }
            (Some(host_str), path_and_q, def_port)
        } else {
            if !self.allow_transparent {
                conn.write_all(
                    b"HTTP/1.1 400 Bad Request\r\nProxy-Connection: close\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
                )
                .await?;
                conn.flush().await?;
                return Ok(());
            }
            (None, raw_target.clone(), 80u16)
        };

        let effective_host = url_host
            .as_deref()
            .filter(|s| !s.is_empty())
            .or(host_hdr.as_deref())
            .ok_or_else(|| V2Error::protocol("HTTP proxy request missing Host"))?
            .to_owned();
        let dest = parse_host_port(&effective_host, default_port)?;

        // Populate L7 routing attributes (`http/server.go:248-253`).
        ctx.content
            .attributes
            .insert(":method".into(), method.to_ascii_uppercase());
        let path_only = origin_path
            .split_once('?')
            .map_or(origin_path.as_str(), |(p, _)| p);
        ctx.content
            .attributes
            .insert(":path".into(), path_only.to_owned());
        for (k, v) in &headers {
            if !is_hop_by_hop(k) {
                ctx.content
                    .attributes
                    .insert(k.to_ascii_lowercase(), v.clone());
            }
        }

        let mut rebuilt = format!("{method} {origin_path} HTTP/1.{version_minor}\r\nHost: {effective_host}\r\n");
        for (k, v) in &headers {
            if !k.eq_ignore_ascii_case("host") && !is_hop_by_hop(k) {
                rebuilt.push_str(k);
                rebuilt.push_str(": ");
                rebuilt.push_str(v);
                rebuilt.push_str("\r\n");
            }
        }
        rebuilt.push_str("Connection: close\r\n\r\n");

        let link = dispatcher.dispatch(ctx.clone(), dest).await?;
        let mut initial_up = rebuilt.into_bytes();
        initial_up.extend_from_slice(&trailing);
        link.writer
            .write_multi_buffer(multi_buffer_from_slice(&initial_up))
            .await?;

        relay_stream_and_link(&ctx, conn, link, policy, true).await
    }
}

// ============================================================================
// HttpOutbound (HTTP/1.1 + Multiplexed HTTP/2 `CONNECT` Connection Pool)
// ============================================================================

#[derive(Clone)]
struct HttpClientUser {
    level: u32,
    basic_auth_header: String,
}

struct HttpServerSpec {
    dest: Destination,
    users: Option<RoundRobinPicker<HttpClientUser>>,
}

struct H2ConnectPool {
    conns: Mutex<HashMap<Destination, h2::client::SendRequest<Bytes>>>,
}

impl H2ConnectPool {
    fn new() -> Self {
        Self {
            conns: Mutex::new(HashMap::new()),
        }
    }
}

#[async_trait]
impl TransientLifecycle for H2ConnectPool {
    fn as_any(&self) -> &(dyn StdAny + Send + Sync) {
        self
    }

    async fn close_transient(&self) -> V2Result<()> {
        self.conns.lock().clear();
        Ok(())
    }
}

pub struct HttpOutbound {
    servers: RoundRobinPicker<HttpServerSpec>,
    h1_skip_wait_for_reply: bool,
    transient: ScopedTransientStorage,
    instance: InstanceHandle,
}

impl HttpOutbound {
    pub fn new(cfg: &ClientConfig, env: ProxyEnv, instance: InstanceHandle) -> V2Result<Self> {
        let mut specs = Vec::with_capacity(cfg.server.len());
        for ep in &cfg.server {
            let addr = match &ep.address {
                Some(a) => Address::from_proto(a)?,
                None => return Err(V2Error::config("HTTP ServerEndpoint missing address")),
            };
            let port = u16::try_from(ep.port)
                .map_err(|_| V2Error::config("HTTP server port out of range"))?;
            let mut users = Vec::new();
            for u in &ep.user {
                if let Some(acc_any) = &u.account {
                    let acc: HttpProtoAccount = unpack_any(acc_any)?;
                    let encoded = base64::engine::general_purpose::STANDARD
                        .encode(format!("{}:{}", acc.username, acc.password));
                    users.push(HttpClientUser {
                        level: u.level,
                        basic_auth_header: format!("Basic {encoded}"),
                    });
                }
            }
            let picker = if users.is_empty() {
                None
            } else {
                Some(RoundRobinPicker::new(users)?)
            };
            specs.push(HttpServerSpec {
                dest: Destination::tcp(addr, port),
                users: picker,
            });
        }
        Ok(Self {
            servers: RoundRobinPicker::new(specs)?,
            h1_skip_wait_for_reply: cfg.h1_skip_wait_for_reply,
            transient: env.transient_storage().clone(),
            instance,
        })
    }

    fn policy_for(&self, level: u32) -> SessionPolicy {
        self.instance
            .get_feature::<dyn PolicyManager>()
            .map_or_else(SessionPolicy::default, |pm| pm.for_level(level))
    }

    fn h2_pool(&self) -> Arc<H2ConnectPool> {
        self.transient
            .get_or_insert_lifecycle("http_h2_connect_pool", || Arc::new(H2ConnectPool::new()))
    }
}

#[async_trait]
impl OutboundProxy for HttpOutbound {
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
            .ok_or_else(|| V2Error::protocol("HTTP outbound target not specified"))?;

        if target.network == Network::Udp
            || v2ray_common::packetaddr::is_packet_addr_destination(&target)
        {
            return Err(V2Error::Unsupported(
                "UDP is not supported by HTTP outbound".into(),
            ));
        }

        let server = self.servers.pick();
        let user_opt = server.users.as_ref().map(|p| p.pick().clone());
        let policy = self.policy_for(user_opt.as_ref().map_or(0, |u| u.level));
        let target_authority = target.host_port_string();
        let auth_hdr = user_opt.as_ref().map(|u| u.basic_auth_header.as_str());

        let wait_first = if self.h1_skip_wait_for_reply {
            Duration::from_secs(1)
        } else {
            FIRST_PAYLOAD_TIMEOUT
        };
        let first_payload = try_read_first_payload(&link.reader, wait_first)
            .await?
            .unwrap_or_default();

        // 1. Check cached HTTP/2 multiplexed `CONNECT` connection pool first!
        let pool = self.h2_pool();
        let cached_h2 = { pool.conns.lock().get(&server.dest).cloned() };
        if let Some(send_req) = cached_h2 {
            if let Ok(ready_client) = send_req.ready().await {
                return run_h2_connect_tunnel(
                    ctx,
                    ready_client,
                    &target_authority,
                    auth_hdr,
                    &first_payload,
                    link,
                    policy,
                )
                .await;
            }
            pool.conns.lock().remove(&server.dest);
        }

        // 2. Dial new transport connection and inspect `meta.negotiated_alpn`.
        let (mut raw_conn, meta) = dialer.dial(ctx, server.dest.clone()).await?;
        match meta.negotiated_alpn.as_deref().unwrap_or("") {
            "h2" => {
                let (send_req, h2_conn) = h2::client::handshake(raw_conn)
                    .await
                    .map_err(|e| V2Error::protocol(format!("H2 client handshake failed: {e}")))?;
                let dest_key = server.dest.clone();
                let pool_weak = Arc::downgrade(&pool);
                tokio::spawn(async move {
                    if h2_conn.await.is_err() {
                        if let Some(p) = pool_weak.upgrade() {
                            p.conns.lock().remove(&dest_key);
                        }
                    }
                });
                pool.conns.lock().insert(server.dest.clone(), send_req.clone());
                let ready_client = send_req
                    .ready()
                    .await
                    .map_err(|e| V2Error::protocol(format!("H2 connection not ready: {e}")))?;
                run_h2_connect_tunnel(
                    ctx,
                    ready_client,
                    &target_authority,
                    auth_hdr,
                    &first_payload,
                    link,
                    policy,
                )
                .await
            }
            "" | "http/1.1" => {
                let mut req_str = format!(
                    "CONNECT {target_authority} HTTP/1.1\r\nHost: {target_authority}\r\nProxy-Connection: Keep-Alive\r\n"
                );
                if let Some(auth) = auth_hdr {
                    req_str.push_str("Proxy-Authorization: ");
                    req_str.push_str(auth);
                    req_str.push_str("\r\n");
                }
                req_str.push_str("\r\n");

                let mut req_bytes = req_str.into_bytes();
                if self.h1_skip_wait_for_reply && !first_payload.is_empty() {
                    req_bytes.extend_from_slice(&first_payload);
                }
                raw_conn.write_all(&req_bytes).await?;
                raw_conn.flush().await?;

                let Some((resp_hdr_bytes, resp_trailing)) = tokio::time::timeout(
                    policy.timeouts.handshake,
                    read_http_header_block(&mut raw_conn),
                )
                .await
                .map_err(|_| V2Error::Timeout)??
                else {
                    return Err(V2Error::protocol("EOF waiting for HTTP CONNECT 200 reply"));
                };

                let mut resp_headers = [httparse::EMPTY_HEADER; 64];
                let mut parsed_resp = httparse::Response::new(&mut resp_headers);
                match parsed_resp.parse(&resp_hdr_bytes) {
                    Ok(httparse::Status::Complete(_)) => {}
                    _ => return Err(V2Error::protocol("malformed HTTP CONNECT response")),
                }
                let code = parsed_resp.code.unwrap_or(0);
                if code != 200 {
                    return Err(V2Error::protocol(format!(
                        "HTTP proxy CONNECT rejected with status {code}"
                    )));
                }

                if !self.h1_skip_wait_for_reply && !first_payload.is_empty() {
                    raw_conn.write_all(&first_payload).await?;
                    raw_conn.flush().await?;
                }
                let stream = PeekableStream::new(resp_trailing, raw_conn);
                relay_stream_and_link(ctx, stream, link, policy, false).await
            }
            other => Err(V2Error::protocol(format!(
                "unsupported ALPN `{other}` negotiated on HTTP outbound"
            ))),
        }
    }
}

async fn run_h2_connect_tunnel(
    ctx: &SessionContext,
    mut client: h2::client::SendRequest<Bytes>,
    authority: &str,
    auth_hdr: Option<&str>,
    first_payload: &[u8],
    link: Link,
    policy: SessionPolicy,
) -> V2Result<()> {
    let mut builder = ::http::Request::builder()
        .method(::http::Method::CONNECT)
        .uri(authority);
    if let Some(auth) = auth_hdr {
        builder = builder.header(::http::header::PROXY_AUTHORIZATION, auth);
    }
    let req = builder
        .body(())
        .map_err(|e| V2Error::protocol(format!("invalid H2 CONNECT request: {e}")))?;

    let (resp_fut, mut send_stream) = client
        .send_request(req, false)
        .map_err(|e| V2Error::protocol(format!("H2 send_request failed: {e}")))?;

    if !first_payload.is_empty() {
        send_stream
            .send_data(Bytes::copy_from_slice(first_payload), false)
            .map_err(|e| V2Error::protocol(format!("H2 send initial payload failed: {e}")))?;
    }

    let resp = tokio::time::timeout(policy.timeouts.handshake, resp_fut)
        .await
        .map_err(|_| V2Error::Timeout)?
        .map_err(|e| V2Error::protocol(format!("H2 CONNECT response error: {e}")))?;

    if resp.status() != ::http::StatusCode::OK {
        return Err(V2Error::protocol(format!(
            "H2 CONNECT rejected with status {}",
            resp.status()
        )));
    }

    let mut recv_stream = resp.into_body();
    let cancel = CancellationToken::new();
    let timer = ActivityTimer::spawn(policy.timeouts.connection_idle, cancel.clone());
    let l_reader = link.reader.clone();
    let l_writer = link.writer.clone();

    let t1 = timer.clone();
    let uplink = async {
        while let Some(mb) = l_reader.read_multi_buffer().await? {
            t1.update();
            for chunk in mb {
                if !chunk.is_empty() {
                    send_stream
                        .send_data(Bytes::copy_from_slice(chunk.as_slice()), false)
                        .map_err(|e| V2Error::protocol(format!("H2 send_data failed: {e}")))?;
                }
            }
        }
        let _ = send_stream.send_data(Bytes::new(), true);
        t1.set_timeout(policy.timeouts.downlink_only);
        Ok::<(), V2Error>(())
    };

    let t2 = timer.clone();
    let downlink = async {
        while let Some(item) = recv_stream.data().await {
            let data = item.map_err(|e| V2Error::protocol(format!("H2 recv_data failed: {e}")))?;
            let _ = recv_stream.flow_control().release_capacity(data.len());
            if !data.is_empty() {
                t2.update();
                l_writer
                    .write_multi_buffer(multi_buffer_from_slice(&data))
                    .await?;
            }
        }
        l_writer.close();
        t2.set_timeout(policy.timeouts.uplink_only);
        Ok::<(), V2Error>(())
    };

    let outcome = tokio::select! {
        () = ctx.cancel.cancelled() => Err(V2Error::Canceled),
        () = cancel.cancelled() => Err(V2Error::Timeout),
        r = async { tokio::try_join!(uplink, downlink) } => r.map(|_| ()),
    };
    timer.cancel();
    if outcome.is_err() {
        link.reader.interrupt();
        link.writer.interrupt();
    } else {
        link.writer.close();
    }
    outcome
}

pub fn register(reg: &mut ComponentRegistry) {
    reg.register_inbound_proxy(
        <ServerConfig as prost::Name>::full_name(),
        |any: &Any, _env: ProxyEnv, handle: InstanceHandle| {
            let cfg: ServerConfig = unpack_any(any)?;
            Ok(Arc::new(HttpInbound::new(&cfg, handle)?))
        },
    );

    reg.register_outbound_proxy(
        <ClientConfig as prost::Name>::full_name(),
        |any: &Any, env: ProxyEnv, handle: InstanceHandle| {
            let cfg: ClientConfig = unpack_any(any)?;
            Ok(Arc::new(HttpOutbound::new(&cfg, env, handle)?))
        },
    );

    reg.register_simplified_converter(
        <SimplifiedServerConfig as prost::Name>::full_name(),
        |any: &Any| {
            let _sim: SimplifiedServerConfig = unpack_any(any)?;
            #[allow(deprecated)]
            let full = ServerConfig {
                timeout: 0,
                accounts: HashMap::new(),
                allow_transparent: false,
                user_level: 0,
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
                h1_skip_wait_for_reply: sim.h1_skip_wait_for_reply,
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

    struct HttpEchoDispatcher;
    impl Feature for HttpEchoDispatcher {
        fn name(&self) -> &'static str {
            "http-echo"
        }
    }
    #[async_trait]
    impl Dispatcher for HttpEchoDispatcher {
        async fn dispatch(&self, ctx: SessionContext, _dest: Destination) -> V2Result<Link> {
            let (c_link, s_link) = link_pair(PipeOptions::default());
            let method_attr = ctx.content.attributes.get(":method").cloned();
            tokio::spawn(async move {
                let mut s = LinkAsyncStream::new(s_link);
                let mut buf = vec![0u8; 4096];
                if let Some(m) = method_attr {
                    // Plain HTTP request test: verify L7 attributes were injected!
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let body = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}", m.len(), m);
                    let _ = n;
                    let _ = s.write_all(body.as_bytes()).await;
                    let _ = s.shutdown().await;
                    return;
                }
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
                let _ = s.shutdown().await;
            });
            Ok(c_link)
        }
    }

    struct MemHttp1Dialer {
        inbound: Arc<HttpInbound>,
    }
    #[async_trait]
    impl Dialer for MemHttp1Dialer {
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
                        SessionContext::with_inbound_tag("http-in"),
                        Network::Tcp,
                        Box::new(s),
                        ConnectionMeta::default(),
                        Arc::new(HttpEchoDispatcher),
                    )
                    .await;
            });
            Ok((Box::new(c), ConnectionMeta::default()))
        }
    }

    struct MemH2Dialer;
    #[async_trait]
    impl Dialer for MemH2Dialer {
        async fn dial(
            &self,
            _ctx: &SessionContext,
            _dest: Destination,
        ) -> V2Result<(BoxedTransportStream, ConnectionMeta)> {
            let (c, s) = tokio::io::duplex(65536);
            tokio::spawn(async move {
                let mut h2_srv = h2::server::handshake(s).await.unwrap();
                while let Some(Ok((req, mut respond))) = h2_srv.accept().await {
                    assert_eq!(req.method(), ::http::Method::CONNECT);
                    tokio::spawn(async move {
                        let resp = ::http::Response::builder().status(200).body(()).unwrap();
                        let mut send = respond.send_response(resp, false).unwrap();
                        let mut recv = req.into_body();
                        while let Some(Ok(chunk)) = recv.data().await {
                            let _ = recv.flow_control().release_capacity(chunk.len());
                            if !chunk.is_empty() {
                                send.send_data(chunk, false).unwrap();
                            }
                        }
                        send.send_data(Bytes::new(), true).unwrap();
                    });
                }
            });
            let mut meta = ConnectionMeta::default();
            meta.negotiated_alpn = Some("h2".into());
            Ok((Box::new(c), meta))
        }
    }

    #[tokio::test]
    async fn http1_connect_basic_auth_plain_http_and_h2_multiplexed_connect_roundtrip() {
        let inst = v2ray_core::Instance::new(
            v2ray_proto::v2ray::core::Config::default(),
            Arc::new(ComponentRegistry::new()),
        )
        .await
        .unwrap();
        let handle = inst.handle();
        let env = handle.proxy_environment("ohttp").unwrap();

        let mut accounts = HashMap::new();
        accounts.insert("proxyuser".into(), "proxypass".into());
        #[allow(deprecated)]
        let inbound = Arc::new(
            HttpInbound::new(
                &ServerConfig {
                    timeout: 0,
                    accounts,
                    allow_transparent: false,
                    user_level: 0,
                },
                handle.clone(),
            )
            .unwrap(),
        );

        let outbound = HttpOutbound::new(
            &ClientConfig {
                server: vec![ServerEndpoint {
                    address: Some(IpOrDomain {
                        address: Some(ip_or_domain::Address::Ip(vec![127, 0, 0, 1])),
                    }),
                    port: 8080,
                    user: vec![ProtoUser {
                        level: 0,
                        email: String::new(),
                        account: Some(pack_any(&HttpProtoAccount {
                            username: "proxyuser".into(),
                            password: "proxypass".into(),
                        })),
                    }],
                }],
                h1_skip_wait_for_reply: false,
            },
            env.clone(),
            handle.clone(),
        )
        .unwrap();

        // 1. HTTP/1.1 CONNECT + Basic Auth roundtrip
        {
            let dialer = MemHttp1Dialer {
                inbound: Arc::clone(&inbound),
            };
            let (app_l, proxy_l) = link_pair(PipeOptions::default());
            let mut ctx = SessionContext::new();
            ctx.outbound = Some(OutboundSessionInfo::new(Destination::tcp(
                Address::parse("example.com"),
                443,
            )));
            let fut = tokio::spawn(async move { outbound.process(&mut ctx, proxy_l, &dialer).await });
            let mut s = LinkAsyncStream::new(app_l);
            s.write_all(b"http1-connect-payload").await.unwrap();
            s.shutdown().await.unwrap();
            let mut out = Vec::new();
            s.read_to_end(&mut out).await.unwrap();
            fut.await.unwrap().unwrap();
            assert_eq!(out, b"http1-connect-payload");
        }

        // 2. Plain HTTP proxy + L7 attributes injection
        {
            let (mut c, s) = tokio::io::duplex(16384);
            let inb = Arc::clone(&inbound);
            let auth = base64::engine::general_purpose::STANDARD.encode("proxyuser:proxypass");
            let srv = tokio::spawn(async move {
                inb.process(
                    SessionContext::with_inbound_tag("http-in"),
                    Network::Tcp,
                    Box::new(s),
                    ConnectionMeta::default(),
                    Arc::new(HttpEchoDispatcher),
                )
                .await
            });
            let req = format!(
                "GET http://example.com/hello HTTP/1.1\r\nHost: example.com\r\nProxy-Authorization: Basic {auth}\r\n\r\n"
            );
            c.write_all(req.as_bytes()).await.unwrap();
            c.shutdown().await.unwrap();
            let mut resp = Vec::new();
            c.read_to_end(&mut resp).await.unwrap();
            srv.await.unwrap().unwrap();
            assert!(resp.ends_with(b"GET"));
        }

        // 3. HTTP/2 Multiplexed CONNECT pool roundtrip (two sequential tunnels reusing the same H2 client!)
        let outbound_h2 = Arc::new(
            HttpOutbound::new(
                &ClientConfig {
                    server: vec![ServerEndpoint {
                        address: Some(IpOrDomain {
                            address: Some(ip_or_domain::Address::Ip(vec![127, 0, 0, 1])),
                        }),
                        port: 8443,
                        user: Vec::new(),
                    }],
                    h1_skip_wait_for_reply: false,
                },
                env,
                handle,
            )
            .unwrap(),
        );
        for msg in [b"h2-stream-1".as_slice(), b"h2-stream-2".as_slice()] {
            let out_c = Arc::clone(&outbound_h2);
            let (app_l, proxy_l) = link_pair(PipeOptions::default());
            let mut ctx = SessionContext::new();
            ctx.outbound = Some(OutboundSessionInfo::new(Destination::tcp(
                Address::parse("h2target.org"),
                443,
            )));
            let fut =
                tokio::spawn(async move { out_c.process(&mut ctx, proxy_l, &MemH2Dialer).await });
            let mut s = LinkAsyncStream::new(app_l);
            s.write_all(msg).await.unwrap();
            s.shutdown().await.unwrap();
            let mut out = Vec::new();
            s.read_to_end(&mut out).await.unwrap();
            fut.await.unwrap().unwrap();
            assert_eq!(out, msg);
        }
    }
}
