use crate::{internet, mkcp, sockopt, tagged, tcp};
use async_trait::async_trait;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use bytes::{Buf, BufMut, BytesMut};
use dashmap::DashMap;
use parking_lot::Mutex;
use rand::RngCore;
use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{mpsc, Notify};
use url::Url;
use v2ray_common::{ConnectionMeta, Destination, SessionContext, V2Error, V2Result};
use v2ray_core::{
    BoxedTransportListener, BoxedTransportStream, InstanceHandle, OnInboundConnection,
    TransportEnv, TransportPlugin,
};
use v2ray_proto::v2ray::core::transport::internet::{
    kcp::Config as MkcpConfig,
    request::{
        assembler::{
            packetconn::{
                ClientConfig as PacketConnClientConfig, ServerConfig as PacketConnServerConfig,
            },
            simple::{ClientConfig as SimpleClientConfig, ServerConfig as SimpleServerConfig},
        },
        assembly::Config as AssemblyConfig,
        roundtripper::httprt::{
            ClientConfig as HttpRtClientConfig, HttpConfig as HttpRtHttpConfig,
            ServerConfig as HttpRtServerConfig,
        },
        stereotype::{meek::Config as MeekConfig, mekya::Config as MekyaConfig},
    },
    StreamConfig,
};
use v2ray_proto::{pack_any, strip_type_url, unpack_any};

pub struct RequestTransport;

const MAX_HTTP_POLL_BODY: usize = 4 * 1024 * 1024;

// ============================================================================
// 1. `meek` & `mekya` Stereotype Converters -> `request::assembly::Config`
// ============================================================================

fn parse_stereotype_url_path(raw_url: &str) -> String {
    if raw_url.is_empty() {
        return "/".to_owned();
    }
    if let Ok(parsed) = Url::parse(raw_url) {
        let p = parsed.path();
        return if p.is_empty() {
            "/".to_owned()
        } else {
            p.to_owned()
        };
    }
    if raw_url.starts_with('/') {
        raw_url.to_owned()
    } else {
        format!("/{raw_url}")
    }
}

/// Expand V5 `meek::Config` stereotype into canonical `request::assembly::Config` (`simple` + `httprt`).
pub fn meek_to_assembly_config(meek: &MeekConfig) -> V2Result<AssemblyConfig> {
    let path = parse_stereotype_url_path(&meek.url);
    let simple = SimpleClientConfig {
        max_write_size: 65536,
        wait_subsequent_write_ms: 10,
        initial_polling_interval_ms: 20,
        max_polling_interval_ms: 400,
        min_polling_interval_ms: 10,
        backoff_factor: 1.5,
        failed_retry_interval_ms: 200,
    };
    let httprt = HttpRtClientConfig {
        http: Some(HttpRtHttpConfig {
            path,
            url_prefix: meek.url.clone(),
        }),
        allow_http: true,
        h2_pool_size: 0,
    };
    Ok(AssemblyConfig {
        assembler: Some(pack_any(&simple)),
        roundtripper: Some(pack_any(&httprt)),
    })
}

/// Expand V5 `mekya::Config` stereotype into canonical `request::assembly::Config` (`packetconn(mkcp)` + `httprt`).
pub fn mekya_to_assembly_config(mekya: &MekyaConfig) -> V2Result<AssemblyConfig> {
    let path = parse_stereotype_url_path(&mekya.url);
    let kcp_cfg = mekya.kcp.clone().unwrap_or_default();
    let pkt_client = PacketConnClientConfig {
        underlying_transport_setting: Some(pack_any(&kcp_cfg)),
        underlying_transport_name: "mkcp".into(),
        max_write_delay: if mekya.max_write_delay > 0 {
            mekya.max_write_delay
        } else {
            10
        },
        max_request_size: if mekya.max_request_size > 0 {
            mekya.max_request_size
        } else {
            65536
        },
        polling_interval_initial: if mekya.polling_interval_initial > 0 {
            mekya.polling_interval_initial
        } else {
            20
        },
    };
    let httprt = HttpRtClientConfig {
        http: Some(HttpRtHttpConfig {
            path,
            url_prefix: mekya.url.clone(),
        }),
        allow_http: true,
        h2_pool_size: mekya.h2_pool_size,
    };
    Ok(AssemblyConfig {
        assembler: Some(pack_any(&pkt_client)),
        roundtripper: Some(pack_any(&httprt)),
    })
}

#[derive(Clone)]
enum AssemblerKind {
    Simple {
        max_write_size: usize,
        initial_poll_ms: u64,
        max_poll_ms: u64,
        server_wait_ms: u64,
    },
    PacketConnMkcp {
        kcp_cfg: MkcpConfig,
        max_req_size: usize,
        initial_poll_ms: u64,
        server_wait_ms: u64,
    },
}

#[derive(Clone)]
struct ResolvedRequestSpec {
    path: String,
    host_override: Option<String>,
    no_decoding_session_tag: bool,
    assembler: AssemblerKind,
}

fn resolve_request_spec(stream_config: Option<&StreamConfig>) -> V2Result<ResolvedRequestSpec> {
    if let Some(meek) =
        internet::extract_transport_settings::<MeekConfig>(stream_config, &["meek"])?
    {
        let assembly = meek_to_assembly_config(&meek)?;
        return parse_assembly_spec(&assembly);
    }
    if let Some(mekya) =
        internet::extract_transport_settings::<MekyaConfig>(stream_config, &["mekya"])?
    {
        let assembly = mekya_to_assembly_config(&mekya)?;
        return parse_assembly_spec(&assembly);
    }
    if let Some(assembly) =
        internet::extract_transport_settings::<AssemblyConfig>(stream_config, &["request"])?
    {
        return parse_assembly_spec(&assembly);
    }
    parse_assembly_spec(&meek_to_assembly_config(&MeekConfig::default())?)
}

fn parse_assembly_spec(cfg: &AssemblyConfig) -> V2Result<ResolvedRequestSpec> {
    let mut path = "/".to_owned();
    let mut host_override = None;
    let mut no_decoding_session_tag = false;

    if let Some(rt_any) = &cfg.roundtripper {
        let bare = strip_type_url(&rt_any.type_url);
        if bare == <HttpRtClientConfig as prost::Name>::full_name() {
            let c = unpack_any::<HttpRtClientConfig>(rt_any)?;
            if let Some(h) = c.http {
                if !h.path.is_empty() {
                    path = parse_stereotype_url_path(&h.path);
                } else if !h.url_prefix.is_empty() {
                    path = parse_stereotype_url_path(&h.url_prefix);
                }
                if let Ok(u) = Url::parse(&h.url_prefix) {
                    if let Some(host) = u.host_str() {
                        host_override = Some(host.to_owned());
                    }
                }
            }
        } else if bare == <HttpRtServerConfig as prost::Name>::full_name() {
            let s = unpack_any::<HttpRtServerConfig>(rt_any)?;
            no_decoding_session_tag = s.no_decoding_session_tag;
            if let Some(h) = s.http {
                if !h.path.is_empty() {
                    path = parse_stereotype_url_path(&h.path);
                }
            }
        }
    }

    let mut assembler = AssemblerKind::Simple {
        max_write_size: 65536,
        initial_poll_ms: 15,
        max_poll_ms: 250,
        server_wait_ms: 60,
    };

    if let Some(asm_any) = &cfg.assembler {
        let bare = strip_type_url(&asm_any.type_url);
        if bare == <SimpleClientConfig as prost::Name>::full_name() {
            let c = unpack_any::<SimpleClientConfig>(asm_any)?;
            assembler = AssemblerKind::Simple {
                max_write_size: (c.max_write_size.max(4096)) as usize,
                initial_poll_ms: (c.initial_polling_interval_ms.clamp(5, 1000)) as u64,
                max_poll_ms: (c.max_polling_interval_ms.clamp(20, 2000)) as u64,
                server_wait_ms: 60,
            };
        } else if bare == <SimpleServerConfig as prost::Name>::full_name() {
            let s = unpack_any::<SimpleServerConfig>(asm_any)?;
            assembler = AssemblerKind::Simple {
                max_write_size: (s.max_write_size.max(4096)) as usize,
                initial_poll_ms: 15,
                max_poll_ms: 250,
                server_wait_ms: (s.polling_response_wait_ms.clamp(10, 1000)) as u64,
            };
        } else if bare == <PacketConnClientConfig as prost::Name>::full_name() {
            let c = unpack_any::<PacketConnClientConfig>(asm_any)?;
            let kcp_cfg = c
                .underlying_transport_setting
                .as_ref()
                .and_then(|a| unpack_any::<MkcpConfig>(a).ok())
                .unwrap_or_default();
            assembler = AssemblerKind::PacketConnMkcp {
                kcp_cfg,
                max_req_size: (c.max_request_size.max(8192)) as usize,
                initial_poll_ms: (c.polling_interval_initial.clamp(5, 500)) as u64,
                server_wait_ms: 60,
            };
        } else if bare == <PacketConnServerConfig as prost::Name>::full_name() {
            let s = unpack_any::<PacketConnServerConfig>(asm_any)?;
            let kcp_cfg = s
                .underlying_transport_setting
                .as_ref()
                .and_then(|a| unpack_any::<MkcpConfig>(a).ok())
                .unwrap_or_default();
            assembler = AssemblerKind::PacketConnMkcp {
                kcp_cfg,
                max_req_size: (s.max_write_size.max(8192)) as usize,
                initial_poll_ms: 15,
                server_wait_ms: (s.max_write_duration_ms.clamp(10, 1000)) as u64,
            };
        }
    }

    Ok(ResolvedRequestSpec {
        path,
        host_override,
        no_decoding_session_tag,
        assembler,
    })
}

// ============================================================================
// 2. HTTP/1.1 Keep-Alive Polling RoundTripper + Chunked / PacketConn Assemblers
// ============================================================================

fn pack_datagram_batch(packets: &[Vec<u8>]) -> Vec<u8> {
    let total: usize = packets.iter().map(|p| 2 + p.len()).sum();
    let mut out = Vec::with_capacity(total);
    for p in packets {
        if p.len() <= u16::MAX as usize {
            out.put_u16(p.len() as u16);
            out.extend_from_slice(p);
        }
    }
    out
}

fn unpack_datagram_batch(mut body: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    while body.len() >= 2 {
        let len = body.get_u16() as usize;
        if body.len() < len {
            break;
        }
        out.push(body[..len].to_vec());
        body.advance(len);
    }
    out
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| i + 4)
}

fn find_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(2).position(|w| w == b"\r\n")
}

/// Decode an HTTP/1.1 `Transfer-Encoding: chunked` body (including optional chunk extensions and
/// trailing headers) up to `MAX_HTTP_POLL_BODY` bytes.
async fn read_http_chunked_body(
    conn: &mut BoxedTransportStream,
    buf: &mut BytesMut,
) -> V2Result<Vec<u8>> {
    let mut body = Vec::new();
    let mut scratch = [0u8; 4096];

    loop {
        let line_end = loop {
            if let Some(pos) = find_crlf(buf) {
                break pos;
            }
            if buf.len() > 8192 {
                return Err(V2Error::protocol("HTTP chunk-size line exceeded 8KiB"));
            }
            let n = conn.read(&mut scratch).await?;
            if n == 0 {
                return Err(V2Error::protocol("unexpected EOF in HTTP chunk-size line"));
            }
            buf.extend_from_slice(&scratch[..n]);
        };

        let line = std::str::from_utf8(&buf[..line_end])
            .map_err(|_| V2Error::protocol("non-UTF8 HTTP chunk-size line"))?;
        let hex_size = line.split(';').next().unwrap_or("").trim();
        let chunk_size = usize::from_str_radix(hex_size, 16)
            .map_err(|_| V2Error::protocol(format!("invalid HTTP chunk size `{hex_size}`")))?;
        buf.advance(line_end + 2);

        if chunk_size == 0 {
            // Consume optional trailer headers terminated by an empty CRLF line
            loop {
                let tr_end = loop {
                    if let Some(pos) = find_crlf(buf) {
                        break pos;
                    }
                    if buf.len() > 16384 {
                        return Err(V2Error::protocol("HTTP chunked trailer exceeded 16KiB"));
                    }
                    let n = conn.read(&mut scratch).await?;
                    if n == 0 {
                        return Err(V2Error::protocol("unexpected EOF in HTTP chunked trailer"));
                    }
                    buf.extend_from_slice(&scratch[..n]);
                };
                buf.advance(tr_end + 2);
                if tr_end == 0 {
                    break;
                }
            }
            return Ok(body);
        }

        if body.len().saturating_add(chunk_size) > MAX_HTTP_POLL_BODY {
            return Err(V2Error::protocol("HTTP chunked body exceeded max limit"));
        }

        while buf.len() < chunk_size + 2 {
            let n = conn.read(&mut scratch).await?;
            if n == 0 {
                return Err(V2Error::protocol("truncated HTTP chunked payload"));
            }
            buf.extend_from_slice(&scratch[..n]);
        }

        body.extend_from_slice(&buf[..chunk_size]);
        buf.advance(chunk_size);
        if &buf[..2] != b"\r\n" {
            return Err(V2Error::protocol("missing CRLF after HTTP chunk payload"));
        }
        buf.advance(2);
    }
}

/// Encode raw session tag bytes with URL-safe unpadded Base64 (`httprt.go:66`).
pub fn encode_session_id_header(raw_tag: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(raw_tag)
}

/// Decode `X-Session-ID` header using URL-safe unpadded Base64 (matching Go `httprt.go:140`).
pub fn decode_session_id_header(header_val: &str, no_decoding: bool) -> V2Result<Vec<u8>> {
    if no_decoding {
        return Ok(header_val.as_bytes().to_vec());
    }
    URL_SAFE_NO_PAD
        .decode(header_val.trim())
        .map_err(|e| V2Error::protocol(format!("invalid base64url X-Session-ID: {e}")))
}

async fn read_http_message(
    conn: &mut BoxedTransportStream,
    buf: &mut BytesMut,
    is_request: bool,
) -> V2Result<(String, Vec<u8>, bool)> {
    let mut scratch = [0u8; 4096];
    let hdr_end = loop {
        if let Some(end) = find_header_end(buf) {
            break end;
        }
        if buf.len() > 16384 {
            return Err(V2Error::protocol("HTTP polling header exceeded 16KiB"));
        }
        let n = conn.read(&mut scratch).await?;
        if n == 0 {
            return Err(V2Error::PipeClosed);
        }
        buf.extend_from_slice(&scratch[..n]);
    };

    let mut content_len: Option<usize> = None;
    let mut is_chunked = false;
    let mut conn_close = false;
    let mut session_tag = String::new();

    if is_request {
        let mut headers = [httparse::EMPTY_HEADER; 64];
        let mut req = httparse::Request::new(&mut headers);
        match req.parse(&buf[..hdr_end]) {
            Ok(httparse::Status::Complete(_)) => {}
            _ => return Err(V2Error::protocol("malformed HTTP polling request")),
        }
        for h in req.headers.iter() {
            if h.name.eq_ignore_ascii_case("x-session-id") {
                if let Ok(s) = std::str::from_utf8(h.value) {
                    session_tag = s.trim().to_owned();
                }
            } else if h.name.eq_ignore_ascii_case("content-length") {
                if let Ok(s) = std::str::from_utf8(h.value) {
                    content_len = s.trim().parse().ok();
                }
            } else if h.name.eq_ignore_ascii_case("transfer-encoding") {
                if let Ok(s) = std::str::from_utf8(h.value) {
                    if s.to_ascii_lowercase().contains("chunked") {
                        is_chunked = true;
                    }
                }
            } else if h.name.eq_ignore_ascii_case("connection") {
                if let Ok(s) = std::str::from_utf8(h.value) {
                    if s.to_ascii_lowercase().contains("close") {
                        conn_close = true;
                    }
                }
            }
        }
        if session_tag.is_empty() {
            if let Some(p) = req.path {
                if let Some((_, qs)) = p.split_once("session=") {
                    session_tag = qs.split('&').next().unwrap_or("").to_owned();
                }
            }
        }
    } else {
        let mut headers = [httparse::EMPTY_HEADER; 64];
        let mut resp = httparse::Response::new(&mut headers);
        match resp.parse(&buf[..hdr_end]) {
            Ok(httparse::Status::Complete(_)) => {}
            _ => return Err(V2Error::protocol("malformed HTTP polling response")),
        }
        if resp.code != Some(200) {
            return Err(V2Error::protocol(format!(
                "HTTP polling unexpected status {:?}",
                resp.code
            )));
        }
        for h in resp.headers.iter() {
            if h.name.eq_ignore_ascii_case("content-length") {
                if let Ok(s) = std::str::from_utf8(h.value) {
                    content_len = s.trim().parse().ok();
                }
            } else if h.name.eq_ignore_ascii_case("transfer-encoding") {
                if let Ok(s) = std::str::from_utf8(h.value) {
                    if s.to_ascii_lowercase().contains("chunked") {
                        is_chunked = true;
                    }
                }
            } else if h.name.eq_ignore_ascii_case("connection") {
                if let Ok(s) = std::str::from_utf8(h.value) {
                    if s.to_ascii_lowercase().contains("close") {
                        conn_close = true;
                    }
                }
            }
        }
    }

    let _ = buf.split_to(hdr_end);
    let body = if is_chunked {
        read_http_chunked_body(conn, buf).await?
    } else if let Some(cl) = content_len {
        if cl > MAX_HTTP_POLL_BODY {
            return Err(V2Error::protocol("HTTP polling body too large"));
        }
        while buf.len() < cl {
            let n = conn.read(&mut scratch).await?;
            if n == 0 {
                return Err(V2Error::protocol("truncated HTTP polling body"));
            }
            buf.extend_from_slice(&scratch[..n]);
        }
        buf.split_to(cl).to_vec()
    } else if !is_request && conn_close {
        let mut out = buf.split().to_vec();
        loop {
            let n = conn.read(&mut scratch).await?;
            if n == 0 {
                break;
            }
            if out.len().saturating_add(n) > MAX_HTTP_POLL_BODY {
                return Err(V2Error::protocol("HTTP close-delimited body too large"));
            }
            out.extend_from_slice(&scratch[..n]);
        }
        out
    } else {
        Vec::new()
    };

    Ok((session_tag, body, conn_close))
}

struct SimpleChannelStream {
    tx: Option<mpsc::Sender<Vec<u8>>>,
    tx_notify: Arc<Notify>,
    rx: mpsc::Receiver<Vec<u8>>,
    rx_buf: BytesMut,
    max_chunk: usize,
    eof: bool,
}

impl Drop for SimpleChannelStream {
    fn drop(&mut self) {
        self.tx = None;
        self.tx_notify.notify_one();
    }
}

impl AsyncRead for SimpleChannelStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        loop {
            if !this.rx_buf.is_empty() {
                let take = buf.remaining().min(this.rx_buf.len());
                let chunk = this.rx_buf.split_to(take);
                buf.put_slice(&chunk);
                return Poll::Ready(Ok(()));
            }
            if this.eof {
                return Poll::Ready(Ok(()));
            }
            match this.rx.poll_recv(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    this.eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(data)) => {
                    if !data.is_empty() {
                        this.rx_buf.extend_from_slice(&data);
                    }
                }
            }
        }
    }
}

impl AsyncWrite for SimpleChannelStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let Some(tx) = &self.tx else {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "request polling stream shut down",
            )));
        };
        let take = buf.len().min(self.max_chunk);
        match tx.try_send(buf[..take].to_vec()) {
            Ok(()) => {
                self.tx_notify.notify_one();
                Poll::Ready(Ok(take))
            }
            Err(mpsc::error::TrySendError::Closed(_)) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "request polling stream closed",
            ))),
            Err(mpsc::error::TrySendError::Full(_)) => {
                let w = cx.waker().clone();
                tokio::spawn(async move {
                    tokio::task::yield_now().await;
                    w.wake();
                });
                Poll::Pending
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.tx = None;
        self.tx_notify.notify_one();
        Poll::Ready(Ok(()))
    }
}

struct ServerPollingSlot {
    inbound_tx: mpsc::Sender<Vec<u8>>,
    outbound_queue: Mutex<VecDeque<Vec<u8>>>,
    outbound_notify: Notify,
}

impl ServerPollingSlot {
    fn drain_outbound(&self, max_bytes: usize) -> Vec<u8> {
        let mut q = self.outbound_queue.lock();
        let mut out = Vec::new();
        while let Some(front) = q.front() {
            if !out.is_empty() && out.len() + front.len() > max_bytes {
                break;
            }
            out.extend_from_slice(&q.pop_front().unwrap());
        }
        out
    }

    fn drain_outbound_datagrams(&self, max_bytes: usize) -> Vec<u8> {
        let mut q = self.outbound_queue.lock();
        let mut batch = Vec::new();
        let mut bytes = 0usize;
        while let Some(front) = q.front() {
            if !batch.is_empty() && bytes + 2 + front.len() > max_bytes {
                break;
            }
            let pkt = q.pop_front().unwrap();
            bytes += 2 + pkt.len();
            batch.push(pkt);
        }
        pack_datagram_batch(&batch)
    }
}

async fn dial_request_http_conn(
    ctx: &SessionContext,
    dest: &Destination,
    host_override: Option<&str>,
    stream_config: Option<&StreamConfig>,
    env: &TransportEnv,
    instance: &InstanceHandle,
) -> V2Result<(BoxedTransportStream, ConnectionMeta)> {
    let sock_cfg = stream_config.and_then(|sc| sc.socket_settings.as_ref());
    let (raw_conn, raw_meta) =
        tagged::dial_system_stream(ctx, dest.clone(), sock_cfg, instance).await?;
    let sni_fb = host_override.or_else(|| dest.address.as_domain());
    internet::wrap_security_client(
        raw_conn,
        raw_meta,
        stream_config,
        sni_fb,
        Some(&["http/1.1"]),
        env,
        instance,
    )
    .await
}

#[async_trait]
impl TransportPlugin for RequestTransport {
    fn protocol_name(&self) -> &'static str {
        "request"
    }

    fn handles_own_security(&self) -> bool {
        true
    }

    async fn dial_stream(
        &self,
        ctx: &SessionContext,
        dest: Destination,
        stream_config: Option<&StreamConfig>,
        env: &TransportEnv,
        instance: &InstanceHandle,
    ) -> V2Result<(BoxedTransportStream, ConnectionMeta)> {
        let spec = resolve_request_spec(stream_config)?;
        let mut sid_bytes = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut sid_bytes);
        // REV-P0-33: Match Go `httprt/httprt.go:66,73` (`X-Session-ID: URL_SAFE_NO_PAD(tag)`)
        let session_id_hdr = encode_session_id_header(&sid_bytes);

        let (mut http_conn, meta) = dial_request_http_conn(
            ctx,
            &dest,
            spec.host_override.as_deref(),
            stream_config,
            env,
            instance,
        )
        .await?;

        let host_hdr = spec
            .host_override
            .clone()
            .unwrap_or_else(|| dest.host_port_string());
        let req_path = spec.path.clone();
        let host_override = spec.host_override.clone();
        let cancel = env.instance_cancel().child_token();

        match spec.assembler {
            AssemblerKind::Simple {
                max_write_size,
                initial_poll_ms,
                max_poll_ms,
                ..
            } => {
                let (up_tx, mut up_rx) = mpsc::channel::<Vec<u8>>(256);
                let up_notify = Arc::new(Notify::new());
                let loop_notify = Arc::clone(&up_notify);
                let (down_tx, down_rx) = mpsc::channel::<Vec<u8>>(256);

                let ctx_c = ctx.clone();
                let dest_c = dest.clone();
                let sc_c = stream_config.cloned();
                let env_c = env.clone();
                let inst_c = instance.clone();

                tokio::spawn(async move {
                    let mut resp_buf = BytesMut::with_capacity(8192);
                    let mut poll_ms = initial_poll_ms;
                    let mut retry_body: Option<Vec<u8>> = None;
                    let mut consecutive_failures = 0u32;

                    loop {
                        if down_tx.is_closed() && retry_body.is_none() {
                            break;
                        }

                        let body = if let Some(pending) = retry_body.take() {
                            pending
                        } else {
                            let mut b = Vec::new();
                            let mut up_closed = false;
                            loop {
                                match up_rx.try_recv() {
                                    Ok(chunk) => {
                                        b.extend_from_slice(&chunk);
                                        if b.len() >= max_write_size {
                                            break;
                                        }
                                    }
                                    Err(mpsc::error::TryRecvError::Empty) => break,
                                    Err(mpsc::error::TryRecvError::Disconnected) => {
                                        up_closed = true;
                                        break;
                                    }
                                }
                            }

                            if b.is_empty() && !up_closed {
                                tokio::select! {
                                    _ = cancel.cancelled() => break,
                                    _ = down_tx.closed() => break,
                                    _ = loop_notify.notified() => {
                                        while let Ok(chunk) = up_rx.try_recv() {
                                            b.extend_from_slice(&chunk);
                                            if b.len() >= max_write_size {
                                                break;
                                            }
                                        }
                                    }
                                    _ = tokio::time::sleep(Duration::from_millis(poll_ms)) => {}
                                }
                            } else if b.is_empty() && up_closed {
                                // Write side shut down; still allow reading remaining downlink polls
                                tokio::select! {
                                    _ = cancel.cancelled() => break,
                                    _ = down_tx.closed() => break,
                                    _ = tokio::time::sleep(Duration::from_millis(poll_ms)) => {}
                                }
                            }
                            b
                        };

                        let req_head = format!(
                            "POST {req_path} HTTP/1.1\r\nHost: {host_hdr}\r\nX-Session-ID: {session_id_hdr}\r\nConnection: keep-alive\r\nContent-Length: {}\r\n\r\n",
                            body.len()
                        );

                        let roundtrip = async {
                            http_conn.write_all(req_head.as_bytes()).await?;
                            if !body.is_empty() {
                                http_conn.write_all(&body).await?;
                            }
                            http_conn.flush().await?;
                            read_http_message(&mut http_conn, &mut resp_buf, false).await
                        }
                        .await;

                        match roundtrip {
                            Ok((_, down_bytes, conn_close)) => {
                                consecutive_failures = 0;
                                if !down_bytes.is_empty() || !body.is_empty() {
                                    poll_ms = initial_poll_ms;
                                } else {
                                    poll_ms = (poll_ms * 3 / 2).min(max_poll_ms);
                                }
                                if !down_bytes.is_empty()
                                    && down_tx.send(down_bytes).await.is_err()
                                {
                                    break;
                                }
                                if conn_close {
                                    resp_buf.clear();
                                    let Ok((new_conn, _)) = dial_request_http_conn(
                                        &ctx_c,
                                        &dest_c,
                                        host_override.as_deref(),
                                        sc_c.as_ref(),
                                        &env_c,
                                        &inst_c,
                                    )
                                    .await
                                    else {
                                        break;
                                    };
                                    http_conn = new_conn;
                                }
                            }
                            Err(_) => {
                                // REV-P0-33: Preserve in-flight `body` & pass `host_override` for TLS SNI on reconnect!
                                consecutive_failures += 1;
                                if !body.is_empty() {
                                    retry_body = Some(body);
                                }
                                if consecutive_failures > 5 {
                                    break;
                                }
                                resp_buf.clear();
                                let Ok((sc_stream, _)) = dial_request_http_conn(
                                    &ctx_c,
                                    &dest_c,
                                    host_override.as_deref(),
                                    sc_c.as_ref(),
                                    &env_c,
                                    &inst_c,
                                )
                                .await
                                else {
                                    break;
                                };
                                http_conn = sc_stream;
                            }
                        }
                    }
                });

                Ok((
                    Box::new(SimpleChannelStream {
                        tx: Some(up_tx),
                        tx_notify: up_notify,
                        rx: down_rx,
                        rx_buf: BytesMut::new(),
                        max_chunk: max_write_size,
                        eof: false,
                    }),
                    meta,
                ))
            }
            AssemblerKind::PacketConnMkcp {
                kcp_cfg,
                max_req_size,
                initial_poll_ms,
                ..
            } => {
                let codec = Arc::new(mkcp::MkcpPacketCodec::from_config(&kcp_cfg)?);
                let (pkt_out_tx, mut pkt_out_rx) = mpsc::channel::<Vec<u8>>(512);
                let out_notify = Arc::new(Notify::new());
                let cb_notify = Arc::clone(&out_notify);

                let send_cb: Arc<dyn Fn(Vec<u8>) + Send + Sync> = Arc::new(move |pkt| {
                    if pkt_out_tx.try_send(pkt).is_ok() {
                        cb_notify.notify_one();
                    }
                });

                // Use fixed conversation ID `1` inside dedicated HTTP-polled `mekya` session!
                let (mkcp_stream, seg_in_tx) = mkcp::spawn_mkcp_session(
                    1,
                    &kcp_cfg,
                    Arc::clone(&codec),
                    send_cb,
                    cancel.clone(),
                );

                let ctx_c = ctx.clone();
                let dest_c = dest.clone();
                let sc_c = stream_config.cloned();
                let env_c = env.clone();
                let inst_c = instance.clone();

                tokio::spawn(async move {
                    let mut resp_buf = BytesMut::with_capacity(8192);
                    let mut retry_body: Option<Vec<u8>> = None;
                    let mut consecutive_failures = 0u32;

                    loop {
                        if seg_in_tx.is_closed() {
                            break;
                        }
                        let body = if let Some(pending) = retry_body.take() {
                            pending
                        } else {
                            let mut batch = Vec::new();
                            let mut batch_bytes = 0usize;
                            while let Ok(pkt) = pkt_out_rx.try_recv() {
                                batch_bytes += 2 + pkt.len();
                                batch.push(pkt);
                                if batch_bytes >= max_req_size {
                                    break;
                                }
                            }
                            if batch.is_empty() {
                                tokio::select! {
                                    _ = cancel.cancelled() => break,
                                    _ = seg_in_tx.closed() => break,
                                    _ = out_notify.notified() => {
                                        while let Ok(pkt) = pkt_out_rx.try_recv() {
                                            batch_bytes += 2 + pkt.len();
                                            batch.push(pkt);
                                            if batch_bytes >= max_req_size {
                                                break;
                                            }
                                        }
                                    }
                                    _ = tokio::time::sleep(Duration::from_millis(initial_poll_ms)) => {}
                                }
                            }
                            pack_datagram_batch(&batch)
                        };

                        let req_head = format!(
                            "POST {req_path} HTTP/1.1\r\nHost: {host_hdr}\r\nX-Session-ID: {session_id_hdr}\r\nConnection: keep-alive\r\nContent-Length: {}\r\n\r\n",
                            body.len()
                        );
                        let roundtrip = async {
                            http_conn.write_all(req_head.as_bytes()).await?;
                            if !body.is_empty() {
                                http_conn.write_all(&body).await?;
                            }
                            http_conn.flush().await?;
                            read_http_message(&mut http_conn, &mut resp_buf, false).await
                        }
                        .await;

                        match roundtrip {
                            Ok((_, down_body, conn_close)) => {
                                consecutive_failures = 0;
                                for raw_pkt in unpack_datagram_batch(&down_body) {
                                    if let Ok(segs) = codec.decode_segments(&raw_pkt) {
                                        if !segs.is_empty() && seg_in_tx.send(segs).await.is_err() {
                                            return;
                                        }
                                    }
                                }
                                if conn_close {
                                    resp_buf.clear();
                                    let Ok((new_conn, _)) = dial_request_http_conn(
                                        &ctx_c,
                                        &dest_c,
                                        host_override.as_deref(),
                                        sc_c.as_ref(),
                                        &env_c,
                                        &inst_c,
                                    )
                                    .await
                                    else {
                                        break;
                                    };
                                    http_conn = new_conn;
                                }
                            }
                            Err(_) => {
                                consecutive_failures += 1;
                                if !body.is_empty() {
                                    retry_body = Some(body);
                                }
                                if consecutive_failures > 5 {
                                    break;
                                }
                                resp_buf.clear();
                                let Ok((new_conn, _)) = dial_request_http_conn(
                                    &ctx_c,
                                    &dest_c,
                                    host_override.as_deref(),
                                    sc_c.as_ref(),
                                    &env_c,
                                    &inst_c,
                                )
                                .await
                                else {
                                    break;
                                };
                                http_conn = new_conn;
                            }
                        }
                    }
                });

                Ok((Box::new(mkcp_stream), meta))
            }
        }
    }

    async fn listen_stream(
        &self,
        bind_addr: Destination,
        stream_config: Option<&StreamConfig>,
        env: &TransportEnv,
        instance: &InstanceHandle,
        on_conn: OnInboundConnection,
    ) -> V2Result<BoxedTransportListener> {
        let spec = resolve_request_spec(stream_config)?;
        let sock_cfg = stream_config.and_then(|sc| sc.socket_settings.as_ref());
        let sa = tcp::bind_destination_to_socket_addr(&bind_addr);
        let listener = sockopt::listen_tcp_with_sockopt(sa, sock_cfg)?;
        let local_addr = listener.local_addr().ok();

        let cancel = env.instance_cancel().child_token();
        let loop_cancel = cancel.clone();
        let sc_cloned = stream_config.cloned();
        let env_cloned = env.clone();
        let inst_cloned = instance.clone();
        let sessions: Arc<DashMap<String, Arc<ServerPollingSlot>>> = Arc::new(DashMap::new());

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = loop_cancel.cancelled() => break,
                    res = listener.accept() => {
                        let Ok((raw_tcp, peer_addr)) = res else { continue; };
                        let sc = sc_cloned.clone();
                        let rspec = spec.clone();
                        let env_c = env_cloned.clone();
                        let inst_c = inst_cloned.clone();
                        let cb = Arc::clone(&on_conn);
                        let sessions_map = Arc::clone(&sessions);
                        let conn_cancel = loop_cancel.clone();

                        tokio::spawn(async move {
                            let _ = raw_tcp.set_nodelay(true);
                            let meta = ConnectionMeta {
                                local_addr: raw_tcp.local_addr().ok(),
                                remote_addr: Some(peer_addr),
                                ..Default::default()
                            };
                            let raw_box: BoxedTransportStream = Box::new(raw_tcp);
                            let Ok((mut http_conn, conn_meta)) = internet::wrap_security_server(
                                raw_box,
                                meta,
                                sc.as_ref(),
                                &env_c,
                                &inst_c,
                            )
                            .await
                            else {
                                return;
                            };

                            let mut req_buf = BytesMut::with_capacity(8192);
                            while let Ok((sid, req_body, req_conn_close)) =
                                read_http_message(&mut http_conn, &mut req_buf, true).await
                            {
                                let session_key = if sid.is_empty() {
                                    peer_addr.to_string()
                                } else if rspec.no_decoding_session_tag {
                                    sid
                                } else {
                                    match decode_session_id_header(&sid, false) {
                                        Ok(decoded) => hex::encode(decoded),
                                        Err(_) => sid,
                                    }
                                };

                                let is_packet_conn =
                                    matches!(rspec.assembler, AssemblerKind::PacketConnMkcp { .. });

                                let slot = if let Some(existing) = sessions_map.get(&session_key) {
                                    Arc::clone(existing.value())
                                } else {
                                    let (in_tx, mut in_rx) = mpsc::channel::<Vec<u8>>(256);
                                    let new_slot = Arc::new(ServerPollingSlot {
                                        inbound_tx: in_tx,
                                        outbound_queue: Mutex::new(VecDeque::new()),
                                        outbound_notify: Notify::new(),
                                    });
                                    sessions_map.insert(session_key.clone(), Arc::clone(&new_slot));

                                    match &rspec.assembler {
                                        AssemblerKind::Simple { max_write_size, .. } => {
                                            let (app_tx, mut app_tx_rx) = mpsc::channel::<Vec<u8>>(256);
                                            let app_notify = Arc::new(Notify::new());
                                            let slot_out = Arc::clone(&new_slot);
                                            tokio::spawn(async move {
                                                while let Some(chunk) = app_tx_rx.recv().await {
                                                    slot_out.outbound_queue.lock().push_back(chunk);
                                                    slot_out.outbound_notify.notify_one();
                                                }
                                            });
                                            cb(
                                                Box::new(SimpleChannelStream {
                                                    tx: Some(app_tx),
                                                    tx_notify: app_notify,
                                                    rx: in_rx,
                                                    rx_buf: BytesMut::new(),
                                                    max_chunk: *max_write_size,
                                                    eof: false,
                                                }),
                                                conn_meta.clone(),
                                            );
                                        }
                                        AssemblerKind::PacketConnMkcp { kcp_cfg, .. } => {
                                            let Ok(codec) = mkcp::MkcpPacketCodec::from_config(kcp_cfg)
                                            else {
                                                break;
                                            };
                                            let codec = Arc::new(codec);
                                            let slot_out = Arc::clone(&new_slot);
                                            let send_cb: Arc<dyn Fn(Vec<u8>) + Send + Sync> =
                                                Arc::new(move |pkt| {
                                                    slot_out.outbound_queue.lock().push_back(pkt);
                                                    slot_out.outbound_notify.notify_one();
                                                });
                                            let (mkcp_stream, seg_tx) = mkcp::spawn_mkcp_session(
                                                1,
                                                kcp_cfg,
                                                Arc::clone(&codec),
                                                send_cb,
                                                conn_cancel.clone(),
                                            );
                                            tokio::spawn(async move {
                                                while let Some(body_bytes) = in_rx.recv().await {
                                                    for pkt in unpack_datagram_batch(&body_bytes) {
                                                        if let Ok(segs) = codec.decode_segments(&pkt) {
                                                            if !segs.is_empty()
                                                                && seg_tx.send(segs).await.is_err()
                                                            {
                                                                return;
                                                            }
                                                        }
                                                    }
                                                }
                                            });
                                            cb(Box::new(mkcp_stream), conn_meta.clone());
                                        }
                                    }
                                    new_slot
                                };

                                if !req_body.is_empty() {
                                    let _ = slot.inbound_tx.send(req_body).await;
                                }

                                let (max_out, wait_ms) = match &rspec.assembler {
                                    AssemblerKind::Simple {
                                        max_write_size,
                                        server_wait_ms,
                                        ..
                                    } => (*max_write_size, *server_wait_ms),
                                    AssemblerKind::PacketConnMkcp {
                                        max_req_size,
                                        server_wait_ms,
                                        ..
                                    } => (*max_req_size, *server_wait_ms),
                                };

                                let mut resp_body = if is_packet_conn {
                                    slot.drain_outbound_datagrams(max_out)
                                } else {
                                    slot.drain_outbound(max_out)
                                };

                                if resp_body.is_empty() {
                                    let _ = tokio::time::timeout(
                                        Duration::from_millis(wait_ms),
                                        slot.outbound_notify.notified(),
                                    )
                                    .await;
                                    resp_body = if is_packet_conn {
                                        slot.drain_outbound_datagrams(max_out)
                                    } else {
                                        slot.drain_outbound(max_out)
                                    };
                                }

                                let resp_hdr = format!(
                                    "HTTP/1.1 200 OK\r\nConnection: keep-alive\r\nCache-Control: no-store\r\nContent-Length: {}\r\n\r\n",
                                    resp_body.len()
                                );
                                if http_conn.write_all(resp_hdr.as_bytes()).await.is_err() {
                                    break;
                                }
                                if !resp_body.is_empty()
                                    && http_conn.write_all(&resp_body).await.is_err()
                                {
                                    break;
                                }
                                if http_conn.flush().await.is_err() {
                                    break;
                                }
                                if req_conn_close {
                                    break;
                                }
                            }
                        });
                    }
                }
            }
        });

        Ok(Box::new(internet::SimpleCancelListener {
            local_addr,
            cancel,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use v2ray_common::{Address, Network};
    use v2ray_proto::v2ray::core::transport::internet::TransportConfig;

    #[tokio::test]
    async fn test_request_meek_and_mekya_stereotypes_loopback() {
        let mut reg = v2ray_core::ComponentRegistry::new();
        crate::register(&mut reg);
        let inst = v2ray_core::Instance::new(Default::default(), Arc::new(reg))
            .await
            .unwrap();
        let env = TransportEnv::standalone();

        // 1. Test `meek` stereotype (Simple stream assembler over HTTP POST polling)
        let meek_cfg = MeekConfig {
            url: "http://example.test/meek-tunnel".into(),
        };
        let meek_sc = StreamConfig {
            protocol_name: "meek".into(),
            transport_settings: vec![TransportConfig {
                protocol_name: "meek".into(),
                settings: Some(pack_any(&meek_cfg)),
                ..Default::default()
            }],
            ..Default::default()
        };

        let meek_ln = internet::listen_stream(
            Destination::tcp(Address::localhost_v4(), 0),
            Some(&meek_sc),
            &env,
            &inst.handle(),
            Arc::new(|mut stream, _meta| {
                tokio::spawn(async move {
                    let mut buf = [0u8; 12];
                    stream.read_exact(&mut buf).await.unwrap();
                    stream.write_all(&buf).await.unwrap();
                });
            }),
        )
        .await
        .unwrap();

        let meek_addr = meek_ln.local_addr().unwrap();
        let (mut meek_client, _) = internet::dial_stream(
            &SessionContext::new(),
            Destination::from_socket_addr(Network::Tcp, meek_addr),
            Some(&meek_sc),
            &env,
            &inst.handle(),
        )
        .await
        .unwrap();

        meek_client.write_all(b"hello-meek!!").await.unwrap();
        let mut meek_reply = [0u8; 12];
        meek_client.read_exact(&mut meek_reply).await.unwrap();
        assert_eq!(&meek_reply, b"hello-meek!!");
        meek_ln.close().await.unwrap();

        // 2. Test `mekya` stereotype (mKCP ARQ over HTTP-polled virtual PacketConn!)
        let mekya_cfg = MekyaConfig {
            url: "http://example.test/mekya-kcp".into(),
            polling_interval_initial: 10,
            ..Default::default()
        };
        let mekya_sc = StreamConfig {
            protocol_name: "mekya".into(),
            transport_settings: vec![TransportConfig {
                protocol_name: "mekya".into(),
                settings: Some(pack_any(&mekya_cfg)),
                ..Default::default()
            }],
            ..Default::default()
        };

        let mekya_ln = internet::listen_stream(
            Destination::tcp(Address::localhost_v4(), 0),
            Some(&mekya_sc),
            &env,
            &inst.handle(),
            Arc::new(|mut stream, _meta| {
                tokio::spawn(async move {
                    let mut buf = [0u8; 13];
                    stream.read_exact(&mut buf).await.unwrap();
                    stream.write_all(&buf).await.unwrap();
                });
            }),
        )
        .await
        .unwrap();

        let mekya_addr = mekya_ln.local_addr().unwrap();
        let (mut mekya_client, _) = internet::dial_stream(
            &SessionContext::new(),
            Destination::from_socket_addr(Network::Tcp, mekya_addr),
            Some(&mekya_sc),
            &env,
            &inst.handle(),
        )
        .await
        .unwrap();

        mekya_client.write_all(b"hello-mekya!!").await.unwrap();
        let mut mekya_reply = [0u8; 13];
        mekya_client.read_exact(&mut mekya_reply).await.unwrap();
        assert_eq!(&mekya_reply, b"hello-mekya!!");
        mekya_ln.close().await.unwrap();
    }

    #[tokio::test]
    async fn test_request_x_session_id_url_safe_no_pad_chunked_decode_and_shutdown() {
        // 1. URL_SAFE_NO_PAD X-Session-ID roundtrip (contains `+`/`/` in std base64 -> `-`/`_` here, no `=`)
        let raw_tag = [0xfbu8, 0xff, 0xee, 0xdd, 0xcc, 0xbb, 0xaa, 0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11];
        let encoded = encode_session_id_header(&raw_tag);
        assert!(!encoded.contains('='));
        assert!(!encoded.contains('+'));
        assert!(!encoded.contains('/'));
        assert_eq!(decode_session_id_header(&encoded, false).unwrap(), raw_tag);

        // 2. HTTP/1.1 Transfer-Encoding: chunked response decoding (including chunk-ext & trailer)
        let (cli_end, mut srv_end) = tokio::io::duplex(4096);
        let chunked_resp = concat!(
            "HTTP/1.1 200 OK\r\n",
            "Transfer-Encoding: chunked\r\n",
            "Connection: keep-alive\r\n",
            "\r\n",
            "5;ext=1\r\n",
            "hello\r\n",
            "7\r\n",
            "-world!\r\n",
            "0\r\n",
            "X-Trailer: ok\r\n",
            "\r\n"
        );
        srv_end.write_all(chunked_resp.as_bytes()).await.unwrap();
        let mut boxed_cli: BoxedTransportStream = Box::new(cli_end);
        let mut buf = BytesMut::new();
        let (_, body, conn_close) = read_http_message(&mut boxed_cli, &mut buf, false)
            .await
            .unwrap();
        assert_eq!(body, b"hello-world!");
        assert!(!conn_close);

        // 3. Client sends X-Session-ID header, handles chunked server response & reconnect body retry,
        //    and `poll_shutdown` closes write side cleanly!
        let mut reg = v2ray_core::ComponentRegistry::new();
        crate::register(&mut reg);
        let inst = v2ray_core::Instance::new(Default::default(), Arc::new(reg))
            .await
            .unwrap();
        let env = TransportEnv::standalone();

        let tcp_ln = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = tcp_ln.local_addr().unwrap();

        let srv_task = tokio::spawn(async move {
            // Connection 1: drop immediately on first non-empty POST to force reconnect + retry body!
            let mut got_session_id = String::new();
            let mut dropped_once = false;
            loop {
                let (tcp, _) = tcp_ln.accept().await.unwrap();
                let mut stream: BoxedTransportStream = Box::new(tcp);
                let mut rbuf = BytesMut::new();
                while let Ok((sid, req_body, _)) = read_http_message(&mut stream, &mut rbuf, true).await {
                    assert!(!sid.is_empty());
                    assert!(decode_session_id_header(&sid, false).is_ok());
                    if got_session_id.is_empty() {
                        got_session_id = sid.clone();
                    } else {
                        assert_eq!(got_session_id, sid);
                    }
                    if !req_body.is_empty() && !dropped_once {
                        dropped_once = true;
                        // Abruptly close TCP socket to verify client preserves `req_body` across reconnect!
                        break;
                    }
                    if !req_body.is_empty() {
                        // Reply using Transfer-Encoding: chunked!
                        let hex_len = format!("{:x}", req_body.len());
                        let head = format!(
                            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n{hex_len}\r\n"
                        );
                        stream.write_all(head.as_bytes()).await.unwrap();
                        stream.write_all(&req_body).await.unwrap();
                        stream.write_all(b"\r\n0\r\n\r\n").await.unwrap();
                        stream.flush().await.unwrap();
                        return;
                    }
                    let empty = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n";
                    stream.write_all(empty.as_bytes()).await.unwrap();
                    stream.flush().await.unwrap();
                }
            }
        });

        let meek_sc = StreamConfig {
            protocol_name: "meek".into(),
            transport_settings: vec![TransportConfig {
                protocol_name: "meek".into(),
                settings: Some(pack_any(&MeekConfig {
                    url: "http://cdn.meek.test/poll".into(),
                })),
                ..Default::default()
            }],
            ..Default::default()
        };
        let (mut client, _) = internet::dial_stream(
            &SessionContext::new(),
            Destination::from_socket_addr(Network::Tcp, addr),
            Some(&meek_sc),
            &env,
            &inst.handle(),
        )
        .await
        .unwrap();

        client.write_all(b"retry-me-ok!").await.unwrap();
        let mut reply = [0u8; 12];
        tokio::time::timeout(Duration::from_secs(5), client.read_exact(&mut reply))
            .await
            .expect("client must recover body across reconnect and decode chunked reply")
            .unwrap();
        assert_eq!(&reply, b"retry-me-ok!");

        // poll_shutdown must close write half so subsequent writes fail cleanly
        client.shutdown().await.unwrap();
        assert!(client.write(b"after-shutdown").await.is_err());
        srv_task.await.unwrap();
    }
}
