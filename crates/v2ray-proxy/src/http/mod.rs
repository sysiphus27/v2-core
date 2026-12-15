//! HTTP/1.1 & HTTP/2 Proxy Inbound & Outbound (`proxy/http/**`).
//!
//! Features:
//! - Inbound `CONNECT` tunnel + HTTP/1.1 keep-alive plain HTTP proxy (preserving
//!   `Transfer-Encoding`, supporting >64 headers dynamically, injecting `:method`, `:path`, and
//!   lowercase headers into `ctx.content.attributes`, stripping hop-by-hop headers) + Basic Auth (`407`)
//! - Outbound HTTP/1.1 `CONNECT` (`h1_skip_wait_for_reply` 0-RTT mode) + multiplexed **HTTP/2 `CONNECT`**
//!   connection pool (`meta.negotiated_alpn == Some("h2")`) stored in `ScopedTransientStorage` with
//!   proper H2 flow-control (`reserve_capacity` + `poll_capacity`) and `Arc::ptr_eq` pool eviction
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
use std::future::poll_fn;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio_util::sync::CancellationToken;
use v2ray_common::{
    multi_buffer_from_slice, ActivityTimer, Address, ConnectionMeta, Destination,
    InboundSessionInfo, Link, LinkAsyncStream, Network, SessionContext, V2Error, V2Result,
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
const MAX_HTTP_HEADER_BYTES: usize = 64 * 1024;
const MAX_HTTP_HEADERS: usize = 512;

/// Hop-by-hop headers stripped on raw HTTP forwarding.
/// CRITICAL (`REV-P0-28`): `Transfer-Encoding` MUST NOT be stripped because the proxy forwards
/// the raw wire body without de-chunking it!
const HOP_BY_HOP_HEADERS: &[&str] = &[
    "connection",
    "proxy-connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "upgrade",
];

fn is_hop_by_hop(name: &str, extra_connection_tokens: &[String]) -> bool {
    if name.eq_ignore_ascii_case("transfer-encoding") {
        return false;
    }
    HOP_BY_HOP_HEADERS
        .iter()
        .any(|h| name.eq_ignore_ascii_case(h))
        || extra_connection_tokens
            .iter()
            .any(|t| name.eq_ignore_ascii_case(t))
}

fn collect_connection_tokens(headers: &[(String, String)]) -> Vec<String> {
    let mut tokens = Vec::new();
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("connection") || k.eq_ignore_ascii_case("proxy-connection") {
            for part in v.split(',') {
                let t = part.trim();
                if !t.is_empty() && !t.eq_ignore_ascii_case("transfer-encoding") {
                    tokens.push(t.to_ascii_lowercase());
                }
            }
        }
    }
    tokens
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

async fn read_http_header_block_buffered<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut Vec<u8>,
) -> V2Result<Option<Vec<u8>>> {
    let mut tmp = [0u8; 2048];
    loop {
        if let Some(end) = find_header_end(buf) {
            let hdr: Vec<u8> = buf.drain(..end).collect();
            return Ok(Some(hdr));
        }
        if buf.len() >= MAX_HTTP_HEADER_BYTES {
            return Err(V2Error::protocol("HTTP header exceeds 64 KiB"));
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

async fn read_http_header_block<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> V2Result<Option<(Vec<u8>, Vec<u8>)>> {
    let mut buf = Vec::with_capacity(1024);
    let Some(hdr) = read_http_header_block_buffered(reader, &mut buf).await? else {
        return Ok(None);
    };
    Ok(Some((hdr, buf)))
}

struct ParsedHttpRequest {
    method: String,
    raw_target: String,
    version_minor: u8,
    headers: Vec<(String, String)>,
}

/// Dynamically parse HTTP request headers, growing header slots past 64 up to `MAX_HTTP_HEADERS`.
fn parse_http_request_dynamic(hdr_bytes: &[u8]) -> V2Result<ParsedHttpRequest> {
    let mut cap = 64usize;
    loop {
        let mut storage = vec![httparse::EMPTY_HEADER; cap];
        let mut parsed = httparse::Request::new(&mut storage);
        match parsed.parse(hdr_bytes) {
            Ok(httparse::Status::Complete(_)) => {
                let method = parsed.method.unwrap_or("").to_owned();
                let raw_target = parsed.path.unwrap_or("").to_owned();
                let version_minor = parsed.version.unwrap_or(1);
                let headers = parsed
                    .headers
                    .iter()
                    .map(|h| {
                        (
                            h.name.to_owned(),
                            String::from_utf8_lossy(h.value).trim().to_owned(),
                        )
                    })
                    .collect();
                return Ok(ParsedHttpRequest {
                    method,
                    raw_target,
                    version_minor,
                    headers,
                });
            }
            Err(httparse::Error::TooManyHeaders) if cap < MAX_HTTP_HEADERS => {
                cap = (cap * 2).min(MAX_HTTP_HEADERS);
            }
            _ => return Err(V2Error::protocol("malformed HTTP proxy request")),
        }
    }
}

struct ParsedHttpResponse {
    version_minor: u8,
    code: u16,
    reason: String,
    headers: Vec<(String, String)>,
}

/// Dynamically parse HTTP response headers, growing header slots past 64 up to `MAX_HTTP_HEADERS`.
fn parse_http_response_dynamic(hdr_bytes: &[u8]) -> V2Result<ParsedHttpResponse> {
    let mut cap = 64usize;
    loop {
        let mut storage = vec![httparse::EMPTY_HEADER; cap];
        let mut parsed = httparse::Response::new(&mut storage);
        match parsed.parse(hdr_bytes) {
            Ok(httparse::Status::Complete(_)) => {
                let version_minor = parsed.version.unwrap_or(1);
                let code = parsed.code.unwrap_or(0);
                let reason = parsed.reason.unwrap_or("").to_owned();
                let headers = parsed
                    .headers
                    .iter()
                    .map(|h| {
                        (
                            h.name.to_owned(),
                            String::from_utf8_lossy(h.value).trim().to_owned(),
                        )
                    })
                    .collect();
                return Ok(ParsedHttpResponse {
                    version_minor,
                    code,
                    reason,
                    headers,
                });
            }
            Err(httparse::Error::TooManyHeaders) if cap < MAX_HTTP_HEADERS => {
                cap = (cap * 2).min(MAX_HTTP_HEADERS);
            }
            _ => return Err(V2Error::protocol("malformed HTTP response")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HttpBodyFraming {
    None,
    ContentLength(u64),
    Chunked,
    UntilEof,
}

fn determine_request_body_framing(headers: &[(String, String)]) -> V2Result<HttpBodyFraming> {
    let mut has_chunked = false;
    let mut content_len: Option<u64> = None;
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("transfer-encoding") {
            if v.to_ascii_lowercase().contains("chunked") {
                has_chunked = true;
            }
        } else if k.eq_ignore_ascii_case("content-length") {
            let parsed = v
                .trim()
                .parse::<u64>()
                .map_err(|_| V2Error::protocol("invalid HTTP Content-Length header"))?;
            if let Some(prev) = content_len {
                if prev != parsed {
                    return Err(V2Error::protocol("conflicting HTTP Content-Length headers"));
                }
            }
            content_len = Some(parsed);
        }
    }
    if has_chunked {
        Ok(HttpBodyFraming::Chunked)
    } else if let Some(len) = content_len {
        if len == 0 {
            Ok(HttpBodyFraming::None)
        } else {
            Ok(HttpBodyFraming::ContentLength(len))
        }
    } else {
        Ok(HttpBodyFraming::None)
    }
}

fn determine_response_body_framing(
    req_method: &str,
    status_code: u16,
    headers: &[(String, String)],
) -> HttpBodyFraming {
    if req_method.eq_ignore_ascii_case("HEAD")
        || (100..200).contains(&status_code)
        || status_code == 204
        || status_code == 304
    {
        return HttpBodyFraming::None;
    }
    let mut has_chunked = false;
    let mut content_len: Option<u64> = None;
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("transfer-encoding") {
            if v.to_ascii_lowercase().contains("chunked") {
                has_chunked = true;
            }
        } else if k.eq_ignore_ascii_case("content-length") {
            if let Ok(len) = v.trim().parse::<u64>() {
                content_len = Some(len);
            }
        }
    }
    if has_chunked {
        HttpBodyFraming::Chunked
    } else if let Some(len) = content_len {
        if len == 0 {
            HttpBodyFraming::None
        } else {
            HttpBodyFraming::ContentLength(len)
        }
    } else {
        HttpBodyFraming::UntilEof
    }
}

async fn read_crlf_line_buffered<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut Vec<u8>,
) -> V2Result<Vec<u8>> {
    let mut tmp = [0u8; 1024];
    loop {
        if let Some(pos) = buf.windows(2).position(|w| w == b"\r\n") {
            let line: Vec<u8> = buf.drain(..pos + 2).collect();
            return Ok(line);
        }
        if buf.len() >= MAX_HTTP_HEADER_BYTES {
            return Err(V2Error::protocol("HTTP chunk header line too long"));
        }
        let n = reader.read(&mut tmp).await?;
        if n == 0 {
            return Err(V2Error::protocol("unexpected EOF in HTTP chunked body"));
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

async fn forward_exact_bytes_buffered<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    writer: &mut W,
    mut remaining: u64,
    timer: &ActivityTimer,
) -> V2Result<()> {
    let mut tmp = [0u8; 8192];
    while remaining > 0 {
        if !buf.is_empty() {
            let take = (remaining as usize).min(buf.len());
            writer.write_all(&buf[..take]).await?;
            buf.drain(..take);
            remaining -= take as u64;
            timer.update();
            continue;
        }
        let want = (remaining as usize).min(tmp.len());
        let n = reader.read(&mut tmp[..want]).await?;
        if n == 0 {
            return Err(V2Error::protocol("unexpected EOF reading HTTP Content-Length body"));
        }
        writer.write_all(&tmp[..n]).await?;
        remaining -= n as u64;
        timer.update();
    }
    writer.flush().await?;
    Ok(())
}

/// Forward an HTTP/1.1 `Transfer-Encoding: chunked` body verbatim (preserving chunk framing &
/// trailers) without consuming any bytes past the terminating `0\r\n[trailers]\r\n`!
async fn forward_chunked_body_buffered<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    writer: &mut W,
    timer: &ActivityTimer,
) -> V2Result<()> {
    loop {
        let size_line = read_crlf_line_buffered(reader, buf).await?;
        writer.write_all(&size_line).await?;
        let line_str = std::str::from_utf8(&size_line[..size_line.len() - 2])
            .map_err(|_| V2Error::protocol("non-UTF8 HTTP chunk size line"))?;
        let hex_part = line_str.split(';').next().unwrap_or("").trim();
        let chunk_size = u64::from_str_radix(hex_part, 16)
            .map_err(|_| V2Error::protocol(format!("invalid HTTP chunk size `{hex_part}`")))?;
        timer.update();

        if chunk_size == 0 {
            // Forward optional trailer headers through the empty `\r\n` terminator.
            loop {
                let trailer_line = read_crlf_line_buffered(reader, buf).await?;
                writer.write_all(&trailer_line).await?;
                if trailer_line == b"\r\n" {
                    break;
                }
            }
            writer.flush().await?;
            return Ok(());
        }

        // Forward chunk payload + trailing `\r\n`.
        forward_exact_bytes_buffered(reader, buf, writer, chunk_size + 2, timer).await?;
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
        let inb = ctx
            .inbound
            .get_or_insert_with(|| InboundSessionInfo::new(""));
        if inb.source.is_none() {
            inb.source = meta
                .remote_addr
                .map(|sa| Destination::from_socket_addr(Network::Tcp, sa));
        }
        inb.user_level = self.user_level;

        let mut client_buf: Vec<u8> = Vec::with_capacity(1024);
        let mut is_first_request = true;

        loop {
            let hdr_timeout = if is_first_request {
                policy.timeouts.handshake
            } else {
                policy.timeouts.connection_idle
            };
            let hdr_bytes = match tokio::select! {
                () = ctx.cancel.cancelled() => return Err(V2Error::Canceled),
                r = tokio::time::timeout(hdr_timeout, read_http_header_block_buffered(&mut conn, &mut client_buf)) => r,
            } {
                Ok(Ok(Some(h))) => h,
                Ok(Ok(None)) => return Ok(()),
                Ok(Err(e)) => return Err(e),
                Err(_) => {
                    return if is_first_request {
                        Err(V2Error::Timeout)
                    } else {
                        Ok(())
                    };
                }
            };
            is_first_request = false;

            let req = parse_http_request_dynamic(&hdr_bytes)?;

            let mut host_hdr = None;
            let mut proxy_auth_hdr = None;
            for (k, v) in &req.headers {
                if k.eq_ignore_ascii_case("host") {
                    host_hdr = Some(v.clone());
                } else if k.eq_ignore_ascii_case("proxy-authorization") {
                    proxy_auth_hdr = Some(v.clone());
                }
            }

            // Authenticate Basic Auth if accounts are configured.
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
                if let Some(inb) = ctx.inbound.as_mut() {
                    inb.user_email = Some(Arc::from(uname));
                }
            }

            // 1. HTTP `CONNECT` tunnel (takes over the entire TCP stream, exiting the keep-alive loop)
            if req.method.eq_ignore_ascii_case("CONNECT") {
                let authority = if !req.raw_target.is_empty() {
                    req.raw_target.as_str()
                } else {
                    host_hdr.as_deref().unwrap_or("")
                };
                let dest = parse_host_port(authority, 443)?;
                conn.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                    .await?;
                conn.flush().await?;

                let link = dispatcher.dispatch(ctx.clone(), dest).await?;
                if !client_buf.is_empty() {
                    link.writer
                        .write_multi_buffer(multi_buffer_from_slice(&client_buf))
                        .await?;
                }
                return relay_stream_and_link(&ctx, conn, link, policy, true).await;
            }

            // 2. Plain HTTP proxy (`GET http://host/path HTTP/1.1`, etc.) with HTTP/1.1 keep-alive loop
            let (url_host, origin_path, default_port) = if req.raw_target.starts_with("http://")
                || req.raw_target.starts_with("https://")
                || req.raw_target.starts_with("HTTP://")
                || req.raw_target.starts_with("HTTPS://")
            {
                let parsed_url = url::Url::parse(&req.raw_target)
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
                (None, req.raw_target.clone(), 80u16)
            };

            let effective_host = url_host
                .as_deref()
                .filter(|s| !s.is_empty())
                .or(host_hdr.as_deref())
                .ok_or_else(|| V2Error::protocol("HTTP proxy request missing Host"))?
                .to_owned();
            let dest = parse_host_port(&effective_host, default_port)?;

            let conn_tokens = collect_connection_tokens(&req.headers);
            let client_wants_close = if req.version_minor == 0 {
                !conn_tokens.iter().any(|t| t == "keep-alive")
            } else {
                conn_tokens.iter().any(|t| t == "close")
            };
            let req_body_framing = determine_request_body_framing(&req.headers)?;

            // Populate fresh L7 routing attributes per request (`http/server.go:248-253`).
            let mut req_ctx = ctx.clone();
            req_ctx.content.attributes.clear();
            req_ctx
                .content
                .attributes
                .insert(":method".into(), req.method.to_ascii_uppercase());
            let path_only = origin_path
                .split_once('?')
                .map_or(origin_path.as_str(), |(p, _)| p);
            req_ctx
                .content
                .attributes
                .insert(":path".into(), path_only.to_owned());
            for (k, v) in &req.headers {
                if !is_hop_by_hop(k, &conn_tokens) {
                    req_ctx
                        .content
                        .attributes
                        .insert(k.to_ascii_lowercase(), v.clone());
                }
            }

            let mut rebuilt = format!(
                "{} {} HTTP/1.{}\r\nHost: {effective_host}\r\n",
                req.method, origin_path, req.version_minor
            );
            for (k, v) in &req.headers {
                if !k.eq_ignore_ascii_case("host") && !is_hop_by_hop(k, &conn_tokens) {
                    rebuilt.push_str(k);
                    rebuilt.push_str(": ");
                    rebuilt.push_str(v);
                    rebuilt.push_str("\r\n");
                }
            }
            rebuilt.push_str("Connection: close\r\n\r\n");

            let link = dispatcher.dispatch(req_ctx, dest).await?;
            let mut upstream = LinkAsyncStream::new(link);
            let cancel = CancellationToken::new();
            let timer = ActivityTimer::spawn(policy.timeouts.connection_idle, cancel.clone());

            let req_transfer = async {
                upstream.write_all(rebuilt.as_bytes()).await?;
                match req_body_framing {
                    HttpBodyFraming::None => {
                        upstream.flush().await?;
                    }
                    HttpBodyFraming::ContentLength(len) => {
                        forward_exact_bytes_buffered(
                            &mut conn,
                            &mut client_buf,
                            &mut upstream,
                            len,
                            &timer,
                        )
                        .await?;
                    }
                    HttpBodyFraming::Chunked => {
                        forward_chunked_body_buffered(&mut conn, &mut client_buf, &mut upstream, &timer)
                            .await?;
                    }
                    HttpBodyFraming::UntilEof => {
                        upstream.flush().await?;
                    }
                }
                let _ = upstream.shutdown().await;
                Ok::<(), V2Error>(())
            };

            let req_res = tokio::select! {
                () = ctx.cancel.cancelled() => Err(V2Error::Canceled),
                () = cancel.cancelled() => Err(V2Error::Timeout),
                r = req_transfer => r,
            };
            if let Err(e) = req_res {
                timer.cancel();
                return Err(e);
            }

            // Read upstream HTTP response headers (handling 1xx interim responses like 100 Continue)
            // and relay response body while preserving keep-alive when response length is delimited.
            let keep_alive_res = tokio::select! {
                () = ctx.cancel.cancelled() => Err(V2Error::Canceled),
                () = cancel.cancelled() => Err(V2Error::Timeout),
                r = async {
                    let mut resp_buf = Vec::with_capacity(2048);
                    let resp_parsed = loop {
                        let Some(raw_resp_hdr) =
                            read_http_header_block_buffered(&mut upstream, &mut resp_buf).await?
                        else {
                            conn.write_all(
                                b"HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nProxy-Connection: close\r\nContent-Length: 0\r\n\r\n",
                            )
                            .await?;
                            conn.flush().await?;
                            return Ok::<bool, V2Error>(false);
                        };
                        timer.update();
                        let parsed = parse_http_response_dynamic(&raw_resp_hdr)?;
                        if (100..200).contains(&parsed.code) && parsed.code != 101 {
                            conn.write_all(&raw_resp_hdr).await?;
                            conn.flush().await?;
                            continue;
                        }
                        break parsed;
                    };

                    let resp_conn_tokens = collect_connection_tokens(&resp_parsed.headers);
                    let resp_framing = determine_response_body_framing(
                        &req.method,
                        resp_parsed.code,
                        &resp_parsed.headers,
                    );
                    let can_keep_alive =
                        !client_wants_close && resp_framing != HttpBodyFraming::UntilEof;

                    let mut resp_hdr_out = format!(
                        "HTTP/1.{} {} {}\r\n",
                        resp_parsed.version_minor, resp_parsed.code, resp_parsed.reason
                    );
                    for (k, v) in &resp_parsed.headers {
                        if !is_hop_by_hop(k, &resp_conn_tokens) {
                            resp_hdr_out.push_str(k);
                            resp_hdr_out.push_str(": ");
                            resp_hdr_out.push_str(v);
                            resp_hdr_out.push_str("\r\n");
                        }
                    }
                    if can_keep_alive {
                        resp_hdr_out.push_str("Proxy-Connection: keep-alive\r\nConnection: keep-alive\r\nKeep-Alive: timeout=4\r\n\r\n");
                    } else {
                        resp_hdr_out.push_str("Proxy-Connection: close\r\nConnection: close\r\n\r\n");
                    }
                    conn.write_all(resp_hdr_out.as_bytes()).await?;

                    match resp_framing {
                        HttpBodyFraming::None => {
                            conn.flush().await?;
                        }
                        HttpBodyFraming::ContentLength(len) => {
                            forward_exact_bytes_buffered(
                                &mut upstream,
                                &mut resp_buf,
                                &mut conn,
                                len,
                                &timer,
                            )
                            .await?;
                        }
                        HttpBodyFraming::Chunked => {
                            forward_chunked_body_buffered(
                                &mut upstream,
                                &mut resp_buf,
                                &mut conn,
                                &timer,
                            )
                            .await?;
                        }
                        HttpBodyFraming::UntilEof => {
                            if !resp_buf.is_empty() {
                                conn.write_all(&resp_buf).await?;
                                resp_buf.clear();
                            }
                            let mut tmp = [0u8; 8192];
                            loop {
                                let n = upstream.read(&mut tmp).await?;
                                if n == 0 {
                                    break;
                                }
                                timer.update();
                                conn.write_all(&tmp[..n]).await?;
                            }
                            conn.flush().await?;
                        }
                    }
                    Ok::<bool, V2Error>(can_keep_alive)
                } => r,
            };
            timer.cancel();
            drop(upstream);

            if !keep_alive_res? {
                return Ok(());
            }
        }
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
    conns: Mutex<HashMap<Destination, Arc<h2::client::SendRequest<Bytes>>>>,
}

impl H2ConnectPool {
    fn new() -> Self {
        Self {
            conns: Mutex::new(HashMap::new()),
        }
    }

    fn evict_if_same(&self, key: &Destination, entry: &Arc<h2::client::SendRequest<Bytes>>) {
        let mut g = self.conns.lock();
        if g.get(key).is_some_and(|cur| Arc::ptr_eq(cur, entry)) {
            g.remove(key);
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
        if let Some(entry_arc) = cached_h2 {
            let send_req = (*entry_arc).clone();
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
            pool.evict_if_same(&server.dest, &entry_arc);
        }

        // 2. Dial new transport connection and inspect `meta.negotiated_alpn`.
        let (mut raw_conn, meta) = dialer.dial(ctx, server.dest.clone()).await?;
        match meta.negotiated_alpn.as_deref().unwrap_or("") {
            "h2" => {
                let (send_req, h2_conn) = h2::client::handshake(raw_conn)
                    .await
                    .map_err(|e| V2Error::protocol(format!("H2 client handshake failed: {e}")))?;
                let entry_arc = Arc::new(send_req.clone());
                let dest_key = server.dest.clone();
                let pool_weak = Arc::downgrade(&pool);
                let entry_for_driver = Arc::clone(&entry_arc);
                tokio::spawn(async move {
                    let _ = h2_conn.await;
                    if let Some(p) = pool_weak.upgrade() {
                        p.evict_if_same(&dest_key, &entry_for_driver);
                    }
                });
                pool.conns
                    .lock()
                    .insert(server.dest.clone(), Arc::clone(&entry_arc));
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

                let parsed_resp = parse_http_response_dynamic(&resp_hdr_bytes)?;
                if parsed_resp.code != 200 {
                    return Err(V2Error::protocol(format!(
                        "HTTP proxy CONNECT rejected with status {}",
                        parsed_resp.code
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

/// Flow-control-compliant HTTP/2 DATA writer respecting `reserve_capacity` + `poll_capacity` (`REV-P0-28`).
async fn h2_send_all(send_stream: &mut h2::SendStream<Bytes>, mut data: &[u8]) -> V2Result<()> {
    while !data.is_empty() {
        send_stream.reserve_capacity(data.len());
        let granted = match poll_fn(|cx| send_stream.poll_capacity(cx)).await {
            Some(Ok(n)) if n > 0 => n,
            Some(Ok(_)) => continue,
            Some(Err(e)) => {
                return Err(V2Error::protocol(format!("H2 poll_capacity failed: {e}")))
            }
            None => return Err(V2Error::protocol("H2 send stream closed")),
        };
        let take = granted.min(data.len());
        send_stream
            .send_data(Bytes::copy_from_slice(&data[..take]), false)
            .map_err(|e| V2Error::protocol(format!("H2 send_data failed: {e}")))?;
        data = &data[take..];
    }
    Ok(())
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
    let half_closed = Arc::new(AtomicBool::new(false));
    let l_reader = link.reader.clone();
    let l_writer = link.writer.clone();

    let t1 = timer.clone();
    let hc1 = Arc::clone(&half_closed);
    let uplink = async {
        if !first_payload.is_empty() {
            t1.update();
            h2_send_all(&mut send_stream, first_payload).await?;
        }
        while let Some(mb) = l_reader.read_multi_buffer().await? {
            t1.update();
            for chunk in mb {
                if !chunk.is_empty() {
                    h2_send_all(&mut send_stream, chunk.as_slice()).await?;
                }
            }
        }
        let _ = send_stream.send_data(Bytes::new(), true);
        hc1.store(true, Ordering::Release);
        t1.set_timeout(policy.timeouts.downlink_only);
        Ok::<(), V2Error>(())
    };

    let t2 = timer.clone();
    let hc2 = Arc::clone(&half_closed);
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
    use v2ray_common::{link_pair, OutboundSessionInfo, PipeOptions};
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
            let path_attr = ctx.content.attributes.get(":path").cloned();
            tokio::spawn(async move {
                let mut s = LinkAsyncStream::new(s_link);
                let mut buf = vec![0u8; 4096];
                if let Some(m) = method_attr {
                    let mut raw = Vec::new();
                    let _ = s.read_to_end(&mut raw).await;
                    let raw_str = String::from_utf8_lossy(&raw);
                    let has_te = raw_str.to_ascii_lowercase().contains("transfer-encoding: chunked");
                    let body_payload = format!(
                        "{}:{}:te={}",
                        m,
                        path_attr.unwrap_or_default(),
                        has_te
                    );
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
                        body_payload.len(),
                        body_payload
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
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
                                h2_send_all(&mut send, &chunk).await.unwrap();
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
    async fn http1_connect_basic_auth_plain_http_keepalive_chunked_and_h2_flow_control() {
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

        // 2. Plain HTTP proxy keep-alive loop + >64 headers + preserved `Transfer-Encoding: chunked`!
        {
            let (mut c, s) = tokio::io::duplex(65536);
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

            // Request 1 with 75 headers (tests >64 dynamic header growth!) on keep-alive connection.
            let mut req1 = format!(
                "GET http://example.com/first HTTP/1.1\r\nHost: example.com\r\nProxy-Authorization: Basic {auth}\r\n"
            );
            for i in 0..75 {
                req1.push_str(&format!("X-Extra-{i}: val{i}\r\n"));
            }
            req1.push_str("\r\n");
            c.write_all(req1.as_bytes()).await.unwrap();

            // Request 2 on the SAME keep-alive TCP connection with `Transfer-Encoding: chunked`!
            let req2 = format!(
                "POST http://example.com/chunked HTTP/1.1\r\nHost: example.com\r\nProxy-Authorization: Basic {auth}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
            );
            c.write_all(req2.as_bytes()).await.unwrap();
            c.shutdown().await.unwrap();

            let mut resp = Vec::new();
            c.read_to_end(&mut resp).await.unwrap();
            srv.await.unwrap().unwrap();
            let resp_text = String::from_utf8_lossy(&resp);
            assert!(
                resp_text.contains("GET:/first:te=false"),
                "expected first keep-alive response, got: {resp_text}"
            );
            assert!(
                resp_text.contains("POST:/chunked:te=true"),
                "expected second keep-alive chunked response with preserved Transfer-Encoding, got: {resp_text}"
            );
        }

        // 3. HTTP/2 Multiplexed CONNECT pool roundtrip with >64 KiB payload (exercises H2 flow control!)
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
        let big_payload = vec![0xABu8; 131_072]; // 128 KiB > default 65535B H2 initial stream window!
        for msg in [b"h2-stream-1".as_slice(), big_payload.as_slice()] {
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
