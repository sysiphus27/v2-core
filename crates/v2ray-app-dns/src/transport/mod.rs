use crate::cache::DnsWireTransport;
use async_trait::async_trait;
use bytes::Bytes;
use http::{header, Method, Request, StatusCode, Uri};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::pki_types::ServerName;
use rustls::RootCertStore;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Mutex as AsyncMutex;
use url::Url;
use v2ray_common::{
    Address, Destination, InboundSessionInfo, IoBuffer, LinkAsyncStream, MultiBuffer,
    SessionContext, V2Error, V2Result,
};
use v2ray_core::{BoxedTransportStream, Dispatcher, InstanceHandle, IpOption};

pub const ATTR_MUX_PREFERRED: &str = "__v2ray.mux_preferred";
pub const ATTR_MUX_PREFERRED_PUBLIC: &str = "mux_preferred";

fn build_dns_session_ctx(
    inbound_tag: &str,
    protocol: &str,
    mux_preferred: bool,
) -> SessionContext {
    let mut ctx = SessionContext::new();
    if !inbound_tag.is_empty() {
        ctx.inbound = Some(InboundSessionInfo::new(inbound_tag));
    }
    ctx.content.protocol = Some(Arc::from(protocol));
    // CRITICAL anti-recursion guard: prevents `Router` (`IpOnDemand` / `IpIfNonMatch`)
    // and `sockopt` from calling back into `DnsClient` while routing DNS upstream connections!
    ctx.content.skip_dns_resolve = true;
    if mux_preferred {
        ctx.content
            .attributes
            .insert(ATTR_MUX_PREFERRED.to_owned(), "true".to_owned());
        ctx.content
            .attributes
            .insert(ATTR_MUX_PREFERRED_PUBLIC.to_owned(), "true".to_owned());
    }
    ctx
}

fn default_webpki_root_store() -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    roots
}

pub fn build_default_rustls_client_config(alpn: Vec<Vec<u8>>) -> Arc<rustls::ClientConfig> {
    let provider = v2ray_transport::tls::pure_rust_crypto_provider();
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("valid TLS protocol versions")
        .with_root_certificates(default_webpki_root_store())
        .with_no_client_auth();
    cfg.alpn_protocols = alpn;
    Arc::new(cfg)
}

pub fn build_default_doq_tls_config() -> Arc<rustls::ClientConfig> {
    let provider = v2ray_transport::tls::pure_rust_crypto_provider();
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3 supported")
        .with_root_certificates(default_webpki_root_store())
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"doq".to_vec()];
    Arc::new(cfg)
}

/// Resolve an upstream DNS server's own address strictly via OS `tokio::net::lookup_host`
/// (`REV-P0-16`) so local DNS transports NEVER deadlock by recursively calling `DnsClient`.
async fn resolve_os_socket_addrs(dest: &Destination) -> V2Result<Vec<SocketAddr>> {
    match &dest.address {
        Address::Ip(ip) => Ok(vec![SocketAddr::new(*ip, dest.port)]),
        Address::Domain(d) => {
            if let Ok(ip) = d.parse::<IpAddr>() {
                return Ok(vec![SocketAddr::new(ip, dest.port)]);
            }
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((d.as_ref(), dest.port))
                .await?
                .collect();
            if addrs.is_empty() {
                return Err(V2Error::NotFound(format!(
                    "OS DNS lookup returned no addresses for `{d}`"
                )));
            }
            Ok(addrs)
        }
    }
}

async fn dial_local_tcp(dest: &Destination) -> V2Result<BoxedTransportStream> {
    let addrs = resolve_os_socket_addrs(dest).await?;
    let mut last_err = None;
    for sa in addrs {
        match tokio::net::TcpStream::connect(sa).await {
            Ok(stream) => {
                let _ = stream.set_nodelay(true);
                return Ok(Box::new(stream));
            }
            Err(e) => last_err = Some(e),
        }
    }
    Err(V2Error::Io(last_err.unwrap_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::NotConnected,
            "failed to connect local TCP DNS upstream",
        )
    })))
}

async fn dial_proxied_or_local_tcp(
    dest: &Destination,
    local_mode: bool,
    inbound_tag: &str,
    protocol: &str,
    mux_preferred: bool,
    instance: Option<&InstanceHandle>,
) -> V2Result<BoxedTransportStream> {
    if !local_mode {
        if let Some(disp) = instance.and_then(|h| h.get_feature::<dyn Dispatcher>()) {
            let ctx = build_dns_session_ctx(inbound_tag, protocol, mux_preferred);
            let link = disp.dispatch(ctx, dest.clone()).await?;
            return Ok(Box::new(LinkAsyncStream::new(link)));
        }
    }
    dial_local_tcp(dest).await
}

fn normalize_socket_addr(sa: SocketAddr) -> SocketAddr {
    match sa {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(IpAddr::V4(v4), v6.port()),
            None => sa,
        },
        v4 => v4,
    }
}

#[inline]
fn udp_peer_matches(peer: SocketAddr, expected: SocketAddr) -> bool {
    normalize_socket_addr(peer) == normalize_socket_addr(expected)
}

// ============================================================================
// 1. `LocalDnsServer` (`localhost` OS resolver)
// ============================================================================

#[derive(Default)]
pub struct LocalDnsServer;

impl LocalDnsServer {
    pub async fn query_ip(domain: &str, opt: IpOption) -> V2Result<Vec<IpAddr>> {
        let norm = domain.trim().trim_end_matches('.');
        if let Ok(ip) = norm.parse::<IpAddr>() {
            if (ip.is_ipv4() && opt.ipv4_enable) || (ip.is_ipv6() && opt.ipv6_enable) {
                return Ok(vec![ip]);
            }
            return Ok(Vec::new());
        }
        let addrs = tokio::net::lookup_host((norm, 0)).await?;
        let mut out = Vec::new();
        for sa in addrs {
            let ip = sa.ip();
            if ((ip.is_ipv4() && opt.ipv4_enable) || (ip.is_ipv6() && opt.ipv6_enable))
                && !out.contains(&ip)
            {
                out.push(ip);
            }
        }
        Ok(out)
    }
}

// ============================================================================
// 2. `UdpDnsTransport` (`udp://` via Dispatcher & `udp+local://` direct OS socket)
// ============================================================================

pub struct UdpDnsTransport {
    name: String,
    dest: Destination,
    local_mode: bool,
    instance: Option<InstanceHandle>,
}

impl UdpDnsTransport {
    pub fn new(dest: Destination, local_mode: bool, instance: Option<InstanceHandle>) -> Self {
        let port = if dest.port == 0 { 53 } else { dest.port };
        let dest = Destination::udp(dest.address, port);
        let prefix = if local_mode { "udp+local" } else { "udp" };
        let name = format!("{prefix}://{}:{}", dest.address, dest.port);
        Self {
            name,
            dest,
            local_mode,
            instance,
        }
    }

    async fn exchange_direct(&self, req_wire: &[u8]) -> V2Result<Vec<u8>> {
        let remote_sa = *resolve_os_socket_addrs(&self.dest)
            .await?
            .first()
            .ok_or_else(|| {
                V2Error::NotFound(format!("cannot resolve UDP DNS host `{}`", self.dest.address))
            })?;
        let bind_sa = if remote_sa.is_ipv4() {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        } else {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
        };
        let sock = tokio::net::UdpSocket::bind(bind_sa).await?;
        sock.send_to(req_wire, remote_sa).await?;
        let mut buf = vec![0u8; 4096];
        // REV-P2-05: Validate received UDP datagram source matches the queried upstream server
        // address; loop and ignore spoofed datagrams from unexpected peers until timeout.
        loop {
            let (n, peer) = sock.recv_from(&mut buf).await?;
            if !udp_peer_matches(peer, remote_sa) {
                continue;
            }
            buf.truncate(n);
            return Ok(buf);
        }
    }
}

#[async_trait]
impl DnsWireTransport for UdpDnsTransport {
    fn transport_name(&self) -> &str {
        &self.name
    }

    async fn exchange(
        &self,
        req_wire: &[u8],
        inbound_tag: &str,
        timeout_budget: Duration,
    ) -> V2Result<Vec<u8>> {
        let fut = async {
            if !self.local_mode {
                if let Some(disp) = self
                    .instance
                    .as_ref()
                    .and_then(|h| h.get_feature::<dyn Dispatcher>())
                {
                    let ctx = build_dns_session_ctx(inbound_tag, "dns", false);
                    let link = disp.dispatch(ctx, self.dest.clone()).await?;
                    let mut b = IoBuffer::from_slice(req_wire);
                    b.endpoint = Some(self.dest.clone());
                    let mut mb = MultiBuffer::new();
                    mb.push(b);
                    link.writer.write_multi_buffer(mb).await?;

                    let resp_mb = link
                        .reader
                        .read_multi_buffer()
                        .await?
                        .ok_or(V2Error::PipeClosed)?;
                    link.writer.close();
                    link.reader.interrupt();
                    if let Some(first) = resp_mb.into_iter().find(|c| !c.is_empty()) {
                        return Ok(first.as_slice().to_vec());
                    }
                    return Err(V2Error::protocol("empty UDP DNS response"));
                }
            }
            self.exchange_direct(req_wire).await
        };

        tokio::time::timeout(timeout_budget, fut)
            .await
            .map_err(|_| V2Error::Timeout)?
    }
}

// ============================================================================
// 3. `TcpDnsTransport` (`tcp://` & `tcp+local://`, unsigned `u16` length framing)
// ============================================================================

pub struct TcpDnsTransport {
    name: String,
    dest: Destination,
    local_mode: bool,
    instance: Option<InstanceHandle>,
}

impl TcpDnsTransport {
    pub fn new(dest: Destination, local_mode: bool, instance: Option<InstanceHandle>) -> Self {
        let port = if dest.port == 0 { 53 } else { dest.port };
        let dest = Destination::tcp(dest.address, port);
        let prefix = if local_mode { "tcp+local" } else { "tcp" };
        let name = format!("{prefix}://{}:{}", dest.address, dest.port);
        Self {
            name,
            dest,
            local_mode,
            instance,
        }
    }

    /// Encode RFC 7766 `[2B unsigned u16 BE length | payload]`.
    pub fn encode_tcp_dns_frame(payload: &[u8]) -> V2Result<Vec<u8>> {
        let len = u16::try_from(payload.len())
            .map_err(|_| V2Error::protocol("TCP DNS message exceeds 65535 bytes"))?;
        let mut frame = Vec::with_capacity(2 + payload.len());
        frame.extend_from_slice(&len.to_be_bytes());
        frame.extend_from_slice(payload);
        Ok(frame)
    }

    /// Read RFC 7766 `[2B unsigned u16 BE length | payload]` — fixes Go `nameserver_tcp.go:245`
    /// signed `int16` overflow bug on DNS responses between `32,768` and `65,535` bytes!
    pub async fn read_tcp_dns_frame<R: tokio::io::AsyncRead + Unpin>(
        reader: &mut R,
    ) -> V2Result<Vec<u8>> {
        let mut len_buf = [0u8; 2];
        reader.read_exact(&mut len_buf).await?;
        let resp_len = u16::from_be_bytes(len_buf) as usize;
        if resp_len == 0 {
            return Err(V2Error::protocol("empty 0-byte TCP DNS response frame"));
        }
        let mut body = vec![0u8; resp_len];
        reader.read_exact(&mut body).await?;
        Ok(body)
    }
}

#[async_trait]
impl DnsWireTransport for TcpDnsTransport {
    fn transport_name(&self) -> &str {
        &self.name
    }

    async fn exchange(
        &self,
        req_wire: &[u8],
        inbound_tag: &str,
        timeout_budget: Duration,
    ) -> V2Result<Vec<u8>> {
        let framed = Self::encode_tcp_dns_frame(req_wire)?;
        let fut = async {
            let mut stream = dial_proxied_or_local_tcp(
                &self.dest,
                self.local_mode,
                inbound_tag,
                "dns",
                false,
                self.instance.as_ref(),
            )
            .await?;
            stream.write_all(&framed).await?;
            stream.flush().await?;
            let resp = Self::read_tcp_dns_frame(&mut stream).await?;
            let _ = stream.shutdown().await;
            Ok(resp)
        };

        tokio::time::timeout(timeout_budget, fut)
            .await
            .map_err(|_| V2Error::Timeout)?
    }
}

// ============================================================================
// 4. `DohDnsTransport` (`https://`, `https+local://`, `h2c://`, `h2c+local://`)
// ============================================================================

pub struct DohDnsTransport {
    name: String,
    dest: Destination,
    authority: String,
    path_and_query: String,
    use_tls: bool,
    local_mode: bool,
    sni_host: String,
    tls_config: Arc<rustls::ClientConfig>,
    h2_sender: AsyncMutex<Option<hyper::client::conn::http2::SendRequest<Full<Bytes>>>>,
    instance: Option<InstanceHandle>,
}

impl DohDnsTransport {
    pub fn from_url(raw_url: &str, instance: Option<InstanceHandle>) -> V2Result<Self> {
        Self::from_url_with_tls(raw_url, None, instance)
    }

    pub fn from_url_with_tls(
        raw_url: &str,
        custom_tls: Option<Arc<rustls::ClientConfig>>,
        instance: Option<InstanceHandle>,
    ) -> V2Result<Self> {
        let parsed = Url::parse(raw_url)
            .map_err(|e| V2Error::config(format!("invalid DoH server URL `{raw_url}`: {e}")))?;

        let scheme_lower = parsed.scheme().to_ascii_lowercase();
        let (use_tls, local_mode, prefix) = match scheme_lower.as_str() {
            "https" => (true, false, "DOH"),
            "https+local" => (true, true, "DOHL"),
            "h2c" => (false, false, "DOH-H2C"),
            "h2c+local" => (false, true, "DOHL-H2C"),
            other => {
                return Err(V2Error::config(format!(
                    "unsupported DoH scheme `{other}` in `{raw_url}`"
                )));
            }
        };

        let host_raw = parsed
            .host_str()
            .ok_or_else(|| V2Error::config(format!("DoH URL `{raw_url}` missing host")))?;
        let default_port = if use_tls { 443 } else { 80 };
        let port = parsed.port().unwrap_or(default_port);
        let addr = Address::parse(host_raw);
        let dest = Destination::tcp(addr, port);

        let authority = match parsed.port() {
            Some(p) => format!("{host_raw}:{p}"),
            None => host_raw.to_owned(),
        };
        let sni_host = host_raw
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(host_raw)
            .to_owned();

        let path = if parsed.path().is_empty() {
            "/dns-query"
        } else {
            parsed.path()
        };
        let path_and_query = match parsed.query() {
            Some(q) if !q.is_empty() => format!("{path}?{q}"),
            _ => path.to_owned(),
        };

        let tls_config = custom_tls
            .unwrap_or_else(|| build_default_rustls_client_config(vec![b"h2".to_vec(), b"http/1.1".to_vec()]));

        Ok(Self {
            name: format!("{prefix}//{authority}"),
            dest,
            authority,
            path_and_query,
            use_tls,
            local_mode,
            sni_host,
            tls_config,
            h2_sender: AsyncMutex::new(None),
            instance,
        })
    }

    fn build_post_request(&self, uri: Uri, req_wire: &[u8]) -> V2Result<Request<Full<Bytes>>> {
        Request::builder()
            .method(Method::POST)
            .uri(uri)
            .header(header::HOST, &self.authority)
            .header(header::CONTENT_TYPE, "application/dns-message")
            .header(header::ACCEPT, "application/dns-message")
            .body(Full::new(Bytes::copy_from_slice(req_wire)))
            .map_err(|e| V2Error::protocol(format!("failed to build DoH request: {e}")))
    }

    async fn exchange_once(&self, req_wire: &[u8], inbound_tag: &str) -> V2Result<Vec<u8>> {
        // Fast path: reuse pooled HTTP/2 connection as long as `!sender.is_closed()` (`REV-P1-09`),
        // avoiding false eviction when concurrent multiplexed requests share the same H2 connection!
        let cached_sender = {
            let mut g = self.h2_sender.lock().await;
            if let Some(sender) = g.as_ref() {
                if !sender.is_closed() {
                    Some(sender.clone())
                } else {
                    *g = None;
                    None
                }
            } else {
                None
            }
        };

        if let Some(mut sender) = cached_sender {
            let scheme = if self.use_tls { "https" } else { "http" };
            let uri: Uri = format!("{scheme}://{}{}", self.authority, self.path_and_query)
                .parse()
                .map_err(|e| V2Error::protocol(format!("invalid DoH URI: {e}")))?;
            if sender.ready().await.is_ok() {
                let req = self.build_post_request(uri, req_wire)?;
                if let Ok(resp) = sender.send_request(req).await {
                    return Self::read_doh_response(resp).await;
                }
            }
            // Only evict the cached handle if it is closed, preserving any fresh replacement.
            let mut g = self.h2_sender.lock().await;
            if g.as_ref().is_some_and(|s| s.is_closed()) {
                *g = None;
            }
        }

        // Proxied `https://` / `h2c://` sets `mux_preferred = true` per Go `nameserver_doh.go:258`!
        let mux_preferred = !self.local_mode;
        let proto = if self.use_tls { "tls" } else { "http" };
        let tcp_stream = dial_proxied_or_local_tcp(
            &self.dest,
            self.local_mode,
            inbound_tag,
            proto,
            mux_preferred,
            self.instance.as_ref(),
        )
        .await?;

        let (io_stream, negotiated_h1): (BoxedTransportStream, bool) = if self.use_tls {
            let connector = tokio_rustls::TlsConnector::from(Arc::clone(&self.tls_config));
            let sni = ServerName::try_from(self.sni_host.as_str())
                .map_err(|_| V2Error::config(format!("invalid DoH TLS SNI `{}`", self.sni_host)))?
                .to_owned();
            let tls_stream = connector.connect(sni, tcp_stream).await?;
            let alpn = tls_stream.get_ref().1.alpn_protocol();
            let is_h1 = alpn == Some(b"http/1.1".as_slice());
            (Box::new(tls_stream), is_h1)
        } else {
            (tcp_stream, false)
        };

        if negotiated_h1 {
            let (mut sender, conn) =
                hyper::client::conn::http1::handshake(TokioIo::new(io_stream))
                    .await
                    .map_err(|e| V2Error::protocol(format!("DoH HTTP/1.1 handshake error: {e}")))?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            let uri: Uri = self
                .path_and_query
                .parse()
                .map_err(|e| V2Error::protocol(format!("invalid DoH path: {e}")))?;
            let req = self.build_post_request(uri, req_wire)?;
            let resp = sender
                .send_request(req)
                .await
                .map_err(|e| V2Error::protocol(format!("DoH HTTP/1.1 request error: {e}")))?;
            return Self::read_doh_response(resp).await;
        }

        let (mut sender, conn) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(io_stream))
                .await
                .map_err(|e| V2Error::protocol(format!("DoH HTTP/2 handshake error: {e}")))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });

        *self.h2_sender.lock().await = Some(sender.clone());

        let scheme = if self.use_tls { "https" } else { "http" };
        let uri: Uri = format!("{scheme}://{}{}", self.authority, self.path_and_query)
            .parse()
            .map_err(|e| V2Error::protocol(format!("invalid DoH URI: {e}")))?;
        let req = self.build_post_request(uri, req_wire)?;
        let resp = sender
            .send_request(req)
            .await
            .map_err(|e| V2Error::protocol(format!("DoH HTTP/2 request error: {e}")))?;
        Self::read_doh_response(resp).await
    }

    async fn read_doh_response(resp: http::Response<hyper::body::Incoming>) -> V2Result<Vec<u8>> {
        if resp.status() != StatusCode::OK {
            return Err(V2Error::protocol(format!(
                "DoH server returned non-200 HTTP status: {}",
                resp.status()
            )));
        }
        let collected = resp
            .into_body()
            .collect()
            .await
            .map_err(|e| V2Error::protocol(format!("failed reading DoH response body: {e}")))?;
        Ok(collected.to_bytes().to_vec())
    }
}

#[async_trait]
impl DnsWireTransport for DohDnsTransport {
    fn transport_name(&self) -> &str {
        &self.name
    }

    fn uses_zero_req_id(&self) -> bool {
        true
    }

    async fn exchange(
        &self,
        req_wire: &[u8],
        inbound_tag: &str,
        timeout_budget: Duration,
    ) -> V2Result<Vec<u8>> {
        tokio::time::timeout(timeout_budget, self.exchange_once(req_wire, inbound_tag))
            .await
            .map_err(|_| V2Error::Timeout)?
    }
}

// ============================================================================
// 5. `DoqDnsTransport` (`quic+local://`, RFC 9250 DNS-over-QUIC, ALPN `"doq"`)
// ============================================================================

pub struct DoqDnsTransport {
    name: String,
    host: String,
    port: u16,
    client_cfg: quinn::ClientConfig,
    state: AsyncMutex<Option<(quinn::Endpoint, quinn::Connection)>>,
}

impl DoqDnsTransport {
    pub const DEFAULT_DOQ_PORT: u16 = 853;
    pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(8);

    pub fn from_url(raw_url: &str) -> V2Result<Self> {
        Self::from_url_with_tls(raw_url, None)
    }

    pub fn from_url_with_tls(
        raw_url: &str,
        custom_tls: Option<Arc<rustls::ClientConfig>>,
    ) -> V2Result<Self> {
        let parsed = Url::parse(raw_url)
            .map_err(|e| V2Error::config(format!("invalid DoQ server URL `{raw_url}`: {e}")))?;
        // REV-P0-17: Strictly permit ONLY `quic+local://` (matching Go `app/dns/nameserver.go:71`);
        // rejecting non-local `quic://` prevents silent local UDP DNS leaks.
        if !parsed.scheme().eq_ignore_ascii_case("quic+local") {
            return Err(V2Error::config(format!(
                "unsupported DoQ scheme `{}` in `{raw_url}` (only `quic+local://` is supported)",
                parsed.scheme()
            )));
        }
        let host_raw = parsed
            .host_str()
            .ok_or_else(|| V2Error::config(format!("DoQ URL `{raw_url}` missing host")))?;
        let host = host_raw
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(host_raw)
            .to_owned();
        let port = parsed.port().unwrap_or(Self::DEFAULT_DOQ_PORT);

        let tls_cfg = custom_tls.unwrap_or_else(build_default_doq_tls_config);
        let client_cfg = v2ray_transport::quic::build_pure_rust_quinn_client_config(tls_cfg)?;

        Ok(Self {
            name: raw_url.to_owned(),
            host,
            port,
            client_cfg,
            state: AsyncMutex::new(None),
        })
    }

    async fn get_or_connect(&self) -> V2Result<quinn::Connection> {
        let mut guard = self.state.lock().await;
        if let Some((_, existing)) = guard.as_ref() {
            if existing.close_reason().is_none() {
                return Ok(existing.clone());
            }
        }
        *guard = None;

        let remote_sa = if let Ok(ip) = self.host.parse::<IpAddr>() {
            SocketAddr::new(ip, self.port)
        } else {
            tokio::net::lookup_host((self.host.as_str(), self.port))
                .await?
                .next()
                .ok_or_else(|| {
                    V2Error::NotFound(format!("cannot resolve DoQ server `{}`", self.host))
                })?
        };

        let bind_sa = if remote_sa.is_ipv4() {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        } else {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
        };
        let std_sock = std::net::UdpSocket::bind(bind_sa)?;
        std_sock.set_nonblocking(true)?;

        let ep_cfg = v2ray_transport::quic::build_pure_rust_quinn_endpoint_config();
        let endpoint = quinn::Endpoint::new(
            ep_cfg,
            None,
            std_sock,
            Arc::new(quinn::TokioRuntime),
        )?;

        let connecting = endpoint
            .connect_with(self.client_cfg.clone(), remote_sa, &self.host)
            .map_err(|e| V2Error::protocol(format!("DoQ connect setup failed: {e}")))?;

        let conn = tokio::time::timeout(Self::HANDSHAKE_TIMEOUT, connecting)
            .await
            .map_err(|_| V2Error::Timeout)?
            .map_err(|e| V2Error::protocol(format!("DoQ QUIC handshake failed: {e}")))?;

        *guard = Some((endpoint, conn.clone()));
        Ok(conn)
    }

    async fn exchange_once(&self, req_wire: &[u8]) -> V2Result<Vec<u8>> {
        let framed = TcpDnsTransport::encode_tcp_dns_frame(req_wire)?;
        let conn = self.get_or_connect().await?;
        let (mut send, mut recv) = match conn.open_bi().await {
            Ok(pair) => pair,
            Err(_) => {
                // Connection dropped mid-flight -> force reconnect once.
                *self.state.lock().await = None;
                let fresh = self.get_or_connect().await?;
                fresh
                    .open_bi()
                    .await
                    .map_err(|e| V2Error::protocol(format!("DoQ open_bi failed: {e}")))?
            }
        };

        send.write_all(&framed)
            .await
            .map_err(|e| V2Error::protocol(format!("DoQ stream write failed: {e}")))?;
        send.finish()
            .map_err(|e| V2Error::protocol(format!("DoQ stream finish failed: {e}")))?;

        let mut len_buf = [0u8; 2];
        recv.read_exact(&mut len_buf)
            .await
            .map_err(|e| V2Error::protocol(format!("DoQ stream length read failed: {e}")))?;
        let resp_len = u16::from_be_bytes(len_buf) as usize;
        if resp_len == 0 {
            return Err(V2Error::protocol("empty 0-byte DoQ DNS response"));
        }
        let mut resp = vec![0u8; resp_len];
        recv.read_exact(&mut resp)
            .await
            .map_err(|e| V2Error::protocol(format!("DoQ stream body read failed: {e}")))?;
        Ok(resp)
    }
}

#[async_trait]
impl DnsWireTransport for DoqDnsTransport {
    fn transport_name(&self) -> &str {
        &self.name
    }

    fn uses_zero_req_id(&self) -> bool {
        true
    }

    async fn exchange(
        &self,
        req_wire: &[u8],
        _inbound_tag: &str,
        timeout_budget: Duration,
    ) -> V2Result<Vec<u8>> {
        tokio::time::timeout(timeout_budget, self.exchange_once(req_wire))
            .await
            .map_err(|_| V2Error::Timeout)?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cache::{decode_dns_response, encode_dns_query};
    use hickory_proto::op::{Header, Message, ResponseCode};
    use hickory_proto::rr::rdata::A;
    use hickory_proto::rr::{RData, Record, RecordType};
    use hickory_proto::serialize::binary::BinDecodable;
    use hyper::service::service_fn;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[tokio::test]
    async fn tcp_dns_framing_handles_unsigned_u16_gt_32767_bytes() {
        // Payloads of 40,000 bytes (> i16::MAX = 32,767) overflowed signed `int16`
        // in Go `app/dns/nameserver_tcp.go:245`!
        let large_payload = vec![0x42u8; 40_000];
        let framed = TcpDnsTransport::encode_tcp_dns_frame(&large_payload).unwrap();
        assert_eq!(framed.len(), 40_002);

        let (mut client, mut server) = tokio::io::duplex(65_536);
        tokio::spawn(async move {
            server.write_all(&framed).await.unwrap();
        });
        let decoded = TcpDnsTransport::read_tcp_dns_frame(&mut client)
            .await
            .unwrap();
        assert_eq!(decoded.len(), 40_000);
        assert_eq!(decoded[0], 0x42);
    }

    fn build_mock_dns_answer(req_wire: &[u8], ip: Ipv4Addr) -> Vec<u8> {
        let req = Message::from_bytes(req_wire).unwrap();
        let mut resp = Message::new();
        let mut hdr = Header::response_from_request(req.header());
        hdr.set_response_code(ResponseCode::NoError);
        resp.set_header(hdr);
        for q in req.queries() {
            resp.add_query(q.clone());
            resp.add_answer(Record::from_rdata(
                q.name().clone(),
                120,
                RData::A(A(ip)),
            ));
        }
        resp.to_vec().unwrap()
    }

    #[tokio::test]
    async fn doh_h2c_transport_end_to_end_http2_post_and_concurrent_reuse() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let acc_c = Arc::clone(&accepted);

        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                acc_c.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let svc = service_fn(|req: Request<hyper::body::Incoming>| async move {
                        assert_eq!(req.method(), Method::POST);
                        assert_eq!(req.uri().path(), "/dns-query");
                        assert_eq!(
                            req.headers()
                                .get(header::CONTENT_TYPE)
                                .and_then(|v| v.to_str().ok()),
                            Some("application/dns-message")
                        );
                        let req_bytes = req.into_body().collect().await.unwrap().to_bytes();
                        tokio::time::sleep(Duration::from_millis(10)).await;
                        let ans = build_mock_dns_answer(&req_bytes, Ipv4Addr::new(8, 8, 4, 4));
                        Ok::<_, std::convert::Infallible>(
                            http::Response::builder()
                                .status(StatusCode::OK)
                                .header(header::CONTENT_TYPE, "application/dns-message")
                                .body(Full::new(Bytes::from(ans)))
                                .unwrap(),
                        )
                    });
                    let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(tcp), svc)
                        .await;
                });
            }
        });

        let doh = Arc::new(
            DohDnsTransport::from_url(&format!("h2c+local://localhost:{}/dns-query", addr.port()), None)
                .unwrap(),
        );
        // Prime pooled H2 connection
        let q0 = encode_dns_query("doh0.v2ray.test", RecordType::A, 0, None).unwrap();
        let r0 = doh.exchange(&q0, "dns-in", Duration::from_secs(4)).await.unwrap();
        assert_eq!(
            decode_dns_response(&r0, RecordType::A).unwrap().ips,
            vec![IpAddr::V4(Ipv4Addr::new(8, 8, 4, 4))]
        );

        // Fire 6 concurrent queries -> MUST multiplex over the SAME single H2 connection (`!is_closed()`)!
        let mut futs = Vec::new();
        for i in 0..6 {
            let d = Arc::clone(&doh);
            futs.push(tokio::spawn(async move {
                let q = encode_dns_query(&format!("doh{i}.v2ray.test"), RecordType::A, 0, None)
                    .unwrap();
                let resp = d.exchange(&q, "dns-in", Duration::from_secs(4)).await.unwrap();
                decode_dns_response(&resp, RecordType::A).unwrap().ips
            }));
        }
        for f in futs {
            assert_eq!(f.await.unwrap(), vec![IpAddr::V4(Ipv4Addr::new(8, 8, 4, 4))]);
        }
        assert_eq!(
            accepted.load(Ordering::SeqCst),
            1,
            "REV-P1-09: concurrent DoH requests must multiplex on 1 H2 connection without eviction"
        );
    }

    #[test]
    fn dns_session_ctx_populates_protocol_and_skip_dns_resolve() {
        let ctx_dns = build_dns_session_ctx("dns-tag", "dns", false);
        assert_eq!(ctx_dns.content.protocol.as_deref(), Some("dns"));
        assert!(ctx_dns.content.skip_dns_resolve);
        assert_eq!(ctx_dns.inbound_tag(), Some("dns-tag"));

        let ctx_doh = build_dns_session_ctx("doh-tag", "tls", true);
        assert_eq!(ctx_doh.content.protocol.as_deref(), Some("tls"));
        assert!(ctx_doh.content.skip_dns_resolve);
        assert_eq!(
            ctx_doh
                .content
                .attributes
                .get(ATTR_MUX_PREFERRED)
                .map(String::as_str),
            Some("true")
        );
    }

    #[test]
    fn doq_rejects_non_local_quic_scheme() {
        assert!(
            DoqDnsTransport::from_url("quic://dns.adguard.com:853").is_err(),
            "REV-P0-17: non-local quic:// must be strictly rejected"
        );
        assert!(DoqDnsTransport::from_url("quic+local://127.0.0.1:853").is_ok());
    }

    #[tokio::test]
    async fn udp_dns_ignores_spoofed_source_addr_and_returns_genuine_upstream_reply() {
        let genuine_srv = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let genuine_addr = genuine_srv.local_addr().unwrap();
        let spoof_srv = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();

        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            if let Ok((n, client_peer)) = genuine_srv.recv_from(&mut buf).await {
                // Spoofed attacker sends a poisoned reply FIRST from a different source port!
                let poisoned = build_mock_dns_answer(&buf[..n], Ipv4Addr::new(6, 6, 6, 6));
                let _ = spoof_srv.send_to(&poisoned, client_peer).await;
                tokio::time::sleep(Duration::from_millis(15)).await;
                // Real upstream replies slightly later with the authentic IP!
                let genuine = build_mock_dns_answer(&buf[..n], Ipv4Addr::new(1, 1, 1, 1));
                let _ = genuine_srv.send_to(&genuine, client_peer).await;
            }
        });

        let udp = UdpDnsTransport::new(
            Destination::udp(Address::Ip(genuine_addr.ip()), genuine_addr.port()),
            true,
            None,
        );
        let q = encode_dns_query("spoof-check.test", RecordType::A, 0x4242, None).unwrap();
        let resp = udp
            .exchange(&q, "dns-in", Duration::from_secs(2))
            .await
            .unwrap();
        let parsed = decode_dns_response(&resp, RecordType::A).unwrap();
        assert_eq!(
            parsed.ips,
            vec![IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))],
            "REV-P2-05: spoofed UDP packet from non-upstream peer must be ignored"
        );
    }

    #[derive(Debug)]
    struct NoVerifyCert;

    impl rustls::client::danger::ServerCertVerifier for NoVerifyCert {
        fn verify_server_cert(
            &self,
            _end_entity: &rustls::pki_types::CertificateDer<'_>,
            _intermediates: &[rustls::pki_types::CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp_response: &[u8],
            _now: rustls::pki_types::UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &rustls::pki_types::CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }

        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            _cert: &rustls::pki_types::CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }

        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            vec![
                rustls::SignatureScheme::ED25519,
                rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
                rustls::SignatureScheme::RSA_PSS_SHA256,
            ]
        }
    }

    // Minimal pre-generated Ed25519 self-signed X.509 v3 DER certificate & PKCS#8 v1 DER private key
    // for `localhost` so we can run a 100% live Pure-Rust QUIC (`quinn` + `v2ray_transport::quic`) DoQ test!
    fn generate_ed25519_test_cert_and_key() -> (
        rustls::pki_types::CertificateDer<'static>,
        rustls::pki_types::PrivateKeyDer<'static>,
    ) {
        let seed: [u8; 32] = [
            0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec,
            0x2c, 0xc4, 0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03,
            0x1c, 0xae, 0x7f, 0x60,
        ];
        let pubkey: [u8; 32] = [
            0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64,
            0x07, 0x3a, 0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68,
            0xf7, 0x07, 0x51, 0x1a,
        ];

        let mut pkcs8 = vec![
            0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
            0x04, 0x20,
        ];
        pkcs8.extend_from_slice(&seed);
        let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(pkcs8.into());

        let mut spki_bytes = vec![
            0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
        ];
        spki_bytes.extend_from_slice(&pubkey);

        let provider = v2ray_transport::tls::pure_rust_crypto_provider();
        let signing_key = provider
            .key_provider
            .load_private_key(key_der.clone_key())
            .expect("Ed25519 PKCS#8 key loads in pure_rust_crypto_provider");

        fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
            let mut out = vec![tag];
            if body.len() < 128 {
                out.push(body.len() as u8);
            } else {
                out.push(0x82);
                out.extend_from_slice(&(body.len() as u16).to_be_bytes());
            }
            out.extend_from_slice(body);
            out
        }

        let cn_atv = [
            0x30, 0x10, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x09, b'l', b'o', b'c', b'a', b'l',
            b'h', b'o', b's', b't',
        ];
        let rdn_set = der_tlv(0x31, &cn_atv);
        let name_seq = der_tlv(0x30, &rdn_set);
        let ed25519_alg = [0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70];
        let validity = [
            0x30, 0x1e, 0x17, 0x0d, b'2', b'4', b'0', b'1', b'0', b'1', b'0', b'0', b'0', b'0',
            b'0', b'0', b'Z', 0x17, 0x0d, b'3', b'5', b'0', b'1', b'0', b'1', b'0', b'0', b'0',
            b'0', b'0', b'0', b'Z',
        ];

        let mut tbs_inner = Vec::new();
        tbs_inner.extend_from_slice(&[0xa0, 0x03, 0x02, 0x01, 0x02]);
        tbs_inner.extend_from_slice(&[0x02, 0x01, 0x01]);
        tbs_inner.extend_from_slice(&ed25519_alg);
        tbs_inner.extend_from_slice(&name_seq);
        tbs_inner.extend_from_slice(&validity);
        tbs_inner.extend_from_slice(&name_seq);
        tbs_inner.extend_from_slice(&spki_bytes);

        let tbs_der = der_tlv(0x30, &tbs_inner);
        let signer = signing_key
            .choose_scheme(&[rustls::SignatureScheme::ED25519])
            .unwrap();
        let sig = signer.sign(&tbs_der).unwrap();

        let mut bit_string_body = Vec::with_capacity(1 + sig.len());
        bit_string_body.push(0x00);
        bit_string_body.extend_from_slice(&sig);
        let sig_bit_str = der_tlv(0x03, &bit_string_body);

        let mut cert_inner = Vec::new();
        cert_inner.extend_from_slice(&tbs_der);
        cert_inner.extend_from_slice(&ed25519_alg);
        cert_inner.extend_from_slice(&sig_bit_str);
        let cert_der = der_tlv(0x30, &cert_inner);

        (cert_der.into(), key_der)
    }

    #[tokio::test]
    async fn doq_pure_rust_quinn_end_to_end_rfc9250_roundtrip() {
        let (cert_der, key_der) = generate_ed25519_test_cert_and_key();
        let provider = v2ray_transport::tls::pure_rust_crypto_provider();

        let mut srv_tls = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap();
        srv_tls.alpn_protocols = vec![b"doq".to_vec()];

        let quinn_srv_cfg =
            v2ray_transport::quic::build_pure_rust_quinn_server_config(Arc::new(srv_tls)).unwrap();

        let std_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        std_sock.set_nonblocking(true).unwrap();
        let srv_addr = std_sock.local_addr().unwrap();

        let ep_cfg = v2ray_transport::quic::build_pure_rust_quinn_endpoint_config();
        let srv_endpoint = quinn::Endpoint::new(
            ep_cfg,
            Some(quinn_srv_cfg),
            std_sock,
            Arc::new(quinn::TokioRuntime),
        )
        .unwrap();

        tokio::spawn(async move {
            if let Some(incoming) = srv_endpoint.accept().await {
                if let Ok(conn) = incoming.await {
                    while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                        let mut lbuf = [0u8; 2];
                        if recv.read_exact(&mut lbuf).await.is_err() {
                            break;
                        }
                        let qlen = u16::from_be_bytes(lbuf) as usize;
                        let mut qwire = vec![0u8; qlen];
                        recv.read_exact(&mut qwire).await.unwrap();
                        let ans = build_mock_dns_answer(&qwire, Ipv4Addr::new(1, 0, 0, 1));
                        let framed = TcpDnsTransport::encode_tcp_dns_frame(&ans).unwrap();
                        send.write_all(&framed).await.unwrap();
                        send.finish().unwrap();
                    }
                }
            }
        });

        let mut cli_tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerifyCert))
            .with_no_client_auth();
        cli_tls.alpn_protocols = vec![b"doq".to_vec()];

        let doq = DoqDnsTransport::from_url_with_tls(
            &format!("quic+local://127.0.0.1:{}", srv_addr.port()),
            Some(Arc::new(cli_tls)),
        )
        .unwrap();

        // Execute 2 consecutive queries to verify both handshake AND persistent QUIC stream reuse!
        for _ in 0..2 {
            let q = encode_dns_query("doq.v2ray.test", RecordType::A, 0, None).unwrap();
            let resp_wire = doq
                .exchange(&q, "dns-in", Duration::from_secs(4))
                .await
                .unwrap();
            let parsed = decode_dns_response(&resp_wire, RecordType::A).unwrap();
            assert_eq!(parsed.ips, vec![IpAddr::V4(Ipv4Addr::new(1, 0, 0, 1))]);
        }
    }
}
