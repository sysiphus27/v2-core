use crate::{internet, sockopt, tagged, tcp};
use async_trait::async_trait;
use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine as _;
use bytes::BytesMut;
use futures::{Sink, Stream};
use parking_lot::Mutex;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio_tungstenite::tungstenite::{
    client::IntoClientRequest,
    handshake::server::{ErrorResponse, Request as WsServerReq, Response as WsServerResp},
    http::{HeaderName, HeaderValue, StatusCode},
    protocol::Message,
};
use tokio_tungstenite::WebSocketStream;
use v2ray_common::{ConnectionMeta, Destination, SessionContext, V2Error, V2Result};
use v2ray_core::features::BrowserForwarder;
use v2ray_core::{
    BoxedTransportListener, BoxedTransportStream, InstanceHandle, OnInboundConnection,
    TransportEnv, TransportPlugin,
};
use v2ray_proto::v2ray::core::transport::internet::{
    websocket::Config as WsConfig, StreamConfig,
};

pub struct WsTransport;

/// Encode WebSocket 0-RTT Early Data using **unpadded** URL-safe Base64 (`base64.RawURLEncoding`),
/// matching Go `websocket/dialer.go:131`.
#[inline]
pub fn encode_ws_early_data(data: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

/// Decode WebSocket 0-RTT Early Data (unpadded `URL_SAFE_NO_PAD`, also tolerating padded `URL_SAFE`).
pub fn decode_ws_early_data(encoded: &str) -> V2Result<Vec<u8>> {
    let trimmed = encoded.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    URL_SAFE_NO_PAD
        .decode(trimmed)
        .or_else(|_| URL_SAFE.decode(trimmed))
        .map_err(|e| V2Error::protocol(format!("invalid WebSocket base64 early data: {e}")))
}

fn normalize_ws_path(path: &str) -> String {
    if path.is_empty() {
        "/".to_owned()
    } else if path.starts_with('/') {
        path.to_owned()
    } else {
        format!("/{path}")
    }
}

fn extract_ws_config(stream_config: Option<&StreamConfig>) -> V2Result<WsConfig> {
    Ok(
        internet::extract_transport_settings::<WsConfig>(stream_config, &["ws", "websocket"])?
            .unwrap_or_default(),
    )
}

/// Byte-stream adapter over `tokio_tungstenite::WebSocketStream<BoxedTransportStream>`.
pub struct TungsteniteByteStream {
    ws: WebSocketStream<BoxedTransportStream>,
    read_buf: BytesMut,
    pending_send: bool,
    eof: bool,
}

impl TungsteniteByteStream {
    pub fn new(ws: WebSocketStream<BoxedTransportStream>) -> Self {
        Self {
            ws,
            read_buf: BytesMut::new(),
            pending_send: false,
            eof: false,
        }
    }
}

impl AsyncRead for TungsteniteByteStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if !self.read_buf.is_empty() {
                let take = buf.remaining().min(self.read_buf.len());
                let chunk = self.read_buf.split_to(take);
                buf.put_slice(&chunk);
                return Poll::Ready(Ok(()));
            }
            if self.eof {
                return Poll::Ready(Ok(()));
            }

            match Pin::new(&mut self.ws).poll_next(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    self.eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        e.to_string(),
                    )));
                }
                Poll::Ready(Some(Ok(msg))) => match msg {
                    Message::Binary(b) => {
                        if !b.is_empty() {
                            self.read_buf.extend_from_slice(&b);
                        }
                    }
                    Message::Text(t) => {
                        if !t.is_empty() {
                            self.read_buf.extend_from_slice(t.as_bytes());
                        }
                    }
                    Message::Close(_) => {
                        self.eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    Message::Ping(_) | Message::Pong(_) | Message::Frame(_) => continue,
                },
            }
        }
    }
}

impl AsyncWrite for TungsteniteByteStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        match Pin::new(&mut self.ws).poll_ready(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    e.to_string(),
                )));
            }
            Poll::Ready(Ok(())) => {}
        }

        Pin::new(&mut self.ws)
            .start_send(Message::Binary(buf.to_vec()))
            .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e.to_string()))?;
        self.pending_send = true;

        // Opportunistically flush so single writes go out immediately without buffering delay.
        match Pin::new(&mut self.ws).poll_flush(cx) {
            Poll::Ready(Err(e)) => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    e.to_string(),
                )));
            }
            Poll::Ready(Ok(())) => {
                self.pending_send = false;
            }
            Poll::Pending => {}
        }

        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let res = Pin::new(&mut self.ws)
            .poll_flush(cx)
            .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e.to_string()));
        if matches!(res, Poll::Ready(Ok(()))) {
            self.pending_send = false;
        }
        res
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.ws)
            .poll_close(cx)
            .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e.to_string()))
    }
}

fn has_security_configured(sc: Option<&StreamConfig>) -> bool {
    let Some(sc) = sc else { return false };
    if !sc.security_type.is_empty() && !sc.security_type.eq_ignore_ascii_case("none") {
        return true;
    }
    !sc.security_settings.is_empty()
}

fn build_ws_base_uri(dest: &Destination, is_wss: bool, normalized_path: &str) -> String {
    let scheme = if is_wss { "wss" } else { "ws" };
    let host_part = if (!is_wss && dest.port == 80) || (is_wss && dest.port == 443) {
        dest.address.to_string()
    } else {
        dest.host_port_string()
    };
    format!("{scheme}://{host_part}{normalized_path}")
}

async fn dial_ws_once(
    ctx: SessionContext,
    dest: Destination,
    ws_cfg: WsConfig,
    stream_config: Option<StreamConfig>,
    env: TransportEnv,
    instance: InstanceHandle,
    early_data: Option<Vec<u8>>,
) -> V2Result<(BoxedTransportStream, ConnectionMeta)> {
    let is_wss = has_security_configured(stream_config.as_ref());
    let norm_path = normalize_ws_path(&ws_cfg.path);
    let base_uri = build_ws_base_uri(&dest, is_wss, &norm_path);

    let max_ed = ws_cfg.max_early_data.max(0) as usize;
    let (ed_prefix, ed_remainder): (&[u8], &[u8]) = match early_data.as_deref() {
        Some(ed) if !ed.is_empty() && max_ed > 0 => {
            let take = ed.len().min(max_ed);
            (&ed[..take], &ed[take..])
        }
        Some(ed) => (&[], ed),
        None => (&[], &[]),
    };

    if ws_cfg.use_browser_forwarding {
        let forwarder = instance
            .get_feature::<dyn BrowserForwarder>()
            .ok_or_else(|| V2Error::MissingFeature("BrowserForwarder".into()))?;
        let target_uri = if !ed_prefix.is_empty() && ws_cfg.early_data_header_name.is_empty() {
            format!("{base_uri}{}", encode_ws_early_data(ed_prefix))
        } else {
            base_uri
        };
        let header_ed = if !ed_prefix.is_empty() && !ws_cfg.early_data_header_name.is_empty() {
            Some(ed_prefix)
        } else {
            None
        };
        let mut relayed = forwarder.dial_websocket(&target_uri, header_ed).await?;
        if !ed_remainder.is_empty() {
            relayed.write_all(ed_remainder).await?;
        }
        return Ok((relayed, ConnectionMeta::default()));
    }

    let request_uri = if !ed_prefix.is_empty() && ws_cfg.early_data_header_name.is_empty() {
        format!("{base_uri}{}", encode_ws_early_data(ed_prefix))
    } else {
        base_uri
    };

    let mut req = request_uri
        .into_client_request()
        .map_err(|e| V2Error::config(format!("invalid WebSocket URI: {e}")))?;

    for hdr in &ws_cfg.header {
        if let (Ok(name), Ok(val)) = (
            HeaderName::from_bytes(hdr.key.as_bytes()),
            HeaderValue::from_str(&hdr.value),
        ) {
            req.headers_mut().insert(name, val);
        }
    }

    if !ed_prefix.is_empty() && !ws_cfg.early_data_header_name.is_empty() {
        let encoded = encode_ws_early_data(ed_prefix);
        let name = HeaderName::from_bytes(ws_cfg.early_data_header_name.as_bytes())
            .map_err(|e| V2Error::config(format!("invalid early_data_header_name: {e}")))?;
        let val = HeaderValue::from_str(&encoded)
            .map_err(|e| V2Error::config(format!("invalid encoded early data header: {e}")))?;
        req.headers_mut().insert(name, val);
    }

    let sock_cfg = stream_config
        .as_ref()
        .and_then(|sc| sc.socket_settings.as_ref());
    let (raw_conn, raw_meta) =
        tagged::dial_system_stream(&ctx, dest.clone(), sock_cfg, &instance).await?;

    let (sec_conn, meta) = internet::wrap_security_client(
        raw_conn,
        raw_meta,
        stream_config.as_ref(),
        dest.address.as_domain(),
        Some(&["http/1.1"]),
        &env,
        &instance,
    )
    .await?;

    let (ws_stream, _resp) = tokio_tungstenite::client_async(req, sec_conn)
        .await
        .map_err(|e| V2Error::protocol(format!("WebSocket client handshake failed: {e}")))?;

    let mut byte_stream: BoxedTransportStream = Box::new(TungsteniteByteStream::new(ws_stream));
    if !ed_remainder.is_empty() {
        byte_stream.write_all(ed_remainder).await?;
    }
    Ok((byte_stream, meta))
}

#[async_trait]
impl TransportPlugin for WsTransport {
    fn protocol_name(&self) -> &'static str {
        "ws"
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
        let ws_cfg = extract_ws_config(stream_config)?;
        if ws_cfg.max_early_data > 0 {
            let ctx_c = ctx.clone();
            let dest_c = dest.clone();
            let sc_c = stream_config.cloned();
            let env_c = env.clone();
            let inst_c = instance.clone();

            let delayed = internet::DelayedDialStream::new(Box::new(move |early_bytes| {
                Box::pin(async move {
                    let (stream, _meta) = dial_ws_once(
                        ctx_c,
                        dest_c,
                        ws_cfg,
                        sc_c,
                        env_c,
                        inst_c,
                        Some(early_bytes),
                    )
                    .await?;
                    Ok(stream)
                })
            }));
            return Ok((Box::new(delayed), ConnectionMeta::default()));
        }

        dial_ws_once(
            ctx.clone(),
            dest,
            ws_cfg,
            stream_config.cloned(),
            env.clone(),
            instance.clone(),
            None,
        )
        .await
    }

    async fn listen_stream(
        &self,
        bind_addr: Destination,
        stream_config: Option<&StreamConfig>,
        env: &TransportEnv,
        instance: &InstanceHandle,
        on_conn: OnInboundConnection,
    ) -> V2Result<BoxedTransportListener> {
        let ws_cfg = extract_ws_config(stream_config)?;
        let sock_cfg = stream_config.and_then(|sc| sc.socket_settings.as_ref());
        let accept_pp =
            ws_cfg.accept_proxy_protocol || sock_cfg.is_some_and(|s| s.accept_proxy_protocol);

        let sa = tcp::bind_destination_to_socket_addr(&bind_addr);
        let listener = sockopt::listen_tcp_with_sockopt(sa, sock_cfg)?;
        let local_addr = listener.local_addr().ok();

        let cancel = env.instance_cancel().child_token();
        let loop_cancel = cancel.clone();
        let sc_cloned = stream_config.cloned();
        let env_cloned = env.clone();
        let inst_cloned = instance.clone();
        let norm_path = normalize_ws_path(&ws_cfg.path);

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = loop_cancel.cancelled() => break,
                    res = listener.accept() => {
                        let Ok((raw_tcp, peer_addr)) = res else { continue; };
                        let sc = sc_cloned.clone();
                        let wcfg = ws_cfg.clone();
                        let expected_path = norm_path.clone();
                        let env_c = env_cloned.clone();
                        let inst_c = inst_cloned.clone();
                        let cb = Arc::clone(&on_conn);

                        tokio::spawn(async move {
                            let _ = raw_tcp.set_nodelay(true);
                            let mut meta = ConnectionMeta {
                                local_addr: raw_tcp.local_addr().ok(),
                                remote_addr: Some(peer_addr),
                                ..Default::default()
                            };
                            let mut conn: BoxedTransportStream = Box::new(raw_tcp);

                            if accept_pp {
                                match internet::accept_proxy_protocol(conn, meta).await {
                                    Ok((c, m)) => {
                                        conn = c;
                                        meta = m;
                                    }
                                    Err(_) => return,
                                }
                            }

                            let (conn, mut meta) = match internet::wrap_security_server(
                                conn,
                                meta,
                                sc.as_ref(),
                                &env_c,
                                &inst_c,
                            )
                            .await
                            {
                                Ok(pair) => pair,
                                Err(_) => return,
                            };

                            let captured_early: Arc<Mutex<Option<Vec<u8>>>> = Arc::new(Mutex::new(None));
                            let captured_xff: Arc<Mutex<Option<SocketAddr>>> = Arc::new(Mutex::new(None));
                            let early_slot = Arc::clone(&captured_early);
                            let xff_slot = Arc::clone(&captured_xff);

                            let make_404 = || -> ErrorResponse {
                                let mut r = ErrorResponse::new(None);
                                *r.status_mut() = StatusCode::NOT_FOUND;
                                r
                            };

                            let ws_res = tokio_tungstenite::accept_hdr_async(
                                conn,
                                move |req: &WsServerReq, mut resp: WsServerResp| {
                                    if wcfg.parse_x_forwarded_for {
                                        if let Some(xff) = req.headers().get("x-forwarded-for") {
                                            if let Ok(s) = xff.to_str() {
                                                if let Some(addr) = internet::parse_x_forwarded_for_addr(s) {
                                                    *xff_slot.lock() = Some(addr);
                                                }
                                            }
                                        }
                                    }

                                    let early_enabled = wcfg.max_early_data != 0;
                                    let req_path = req.uri().path();
                                    if !early_enabled {
                                        if req_path != expected_path {
                                            return Err(make_404());
                                        }
                                    } else if !wcfg.early_data_header_name.is_empty() {
                                        if req_path != expected_path {
                                            return Err(make_404());
                                        }
                                        if let Some(hv) = req.headers().get(wcfg.early_data_header_name.as_str()) {
                                            let raw_str = hv.to_str().map_err(|_| make_404())?;
                                            let decoded = decode_ws_early_data(raw_str).map_err(|_| make_404())?;
                                            if !decoded.is_empty() {
                                                *early_slot.lock() = Some(decoded);
                                            }
                                            if wcfg
                                                .early_data_header_name
                                                .eq_ignore_ascii_case("Sec-WebSocket-Protocol")
                                                && !raw_str.is_empty()
                                            {
                                                if let Ok(hname) = HeaderName::from_bytes(
                                                    wcfg.early_data_header_name.as_bytes(),
                                                ) {
                                                    resp.headers_mut().insert(hname, hv.clone());
                                                }
                                            }
                                        }
                                    } else {
                                        let full_uri = req
                                            .uri()
                                            .path_and_query()
                                            .map(|pq| pq.as_str())
                                            .unwrap_or(req_path);
                                        if let Some(suffix) = full_uri.strip_prefix(&expected_path) {
                                            if !suffix.is_empty() {
                                                let decoded = decode_ws_early_data(suffix).map_err(|_| make_404())?;
                                                if !decoded.is_empty() {
                                                    *early_slot.lock() = Some(decoded);
                                                }
                                            }
                                        } else {
                                            return Err(make_404());
                                        }
                                    }

                                    Ok(resp)
                                },
                            )
                            .await;

                            let Ok(ws_stream) = ws_res else { return; };
                            if let Some(xff_addr) = captured_xff.lock().take() {
                                meta.remote_addr = Some(xff_addr);
                            }

                            let base_stream: BoxedTransportStream =
                                Box::new(TungsteniteByteStream::new(ws_stream));
                            let final_stream = if let Some(ed) = captured_early.lock().take() {
                                internet::PrefixedStream::new(BytesMut::from(ed.as_slice()), base_stream)
                            } else {
                                base_stream
                            };
                            cb(final_stream, meta);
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
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use v2ray_common::{Address, Network};
    use v2ray_proto::pack_any;
    use v2ray_proto::v2ray::core::transport::internet::TransportConfig;

    #[test]
    fn test_ws_0rtt_uses_unpadded_url_safe_base64() {
        // 4 bytes ("test") in standard/padded base64 has "==", whereas WS RawURLEncoding MUST NOT have '='!
        let encoded = encode_ws_early_data(b"test");
        assert_eq!(encoded, "dGVzdA");
        assert!(!encoded.contains('='));
        assert_eq!(decode_ws_early_data(&encoded).unwrap(), b"test");
    }

    #[tokio::test]
    async fn test_ws_loopback_with_0rtt_early_data_sec_websocket_protocol() {
        let mut reg = v2ray_core::ComponentRegistry::new();
        crate::register(&mut reg);
        let inst = v2ray_core::Instance::new(Default::default(), Arc::new(reg))
            .await
            .unwrap();
        let env = TransportEnv::standalone();

        let ws_cfg = WsConfig {
            path: "/ray-ws".into(),
            max_early_data: 2048,
            early_data_header_name: "Sec-WebSocket-Protocol".into(),
            ..Default::default()
        };
        let sc = StreamConfig {
            protocol_name: "ws".into(),
            transport_settings: vec![TransportConfig {
                protocol_name: "ws".into(),
                settings: Some(pack_any(&ws_cfg)),
                ..Default::default()
            }],
            ..Default::default()
        };

        let listener = internet::listen_stream(
            Destination::tcp(Address::localhost_v4(), 0),
            Some(&sc),
            &env,
            &inst.handle(),
            Arc::new(|mut stream, _meta| {
                tokio::spawn(async move {
                    let mut buf = [0u8; 16];
                    stream.read_exact(&mut buf).await.unwrap();
                    stream.write_all(&buf).await.unwrap();
                });
            }),
        )
        .await
        .unwrap();

        let listen_addr = listener.local_addr().unwrap();
        let (client, _) = internet::dial_stream(
            &SessionContext::new(),
            Destination::from_socket_addr(Network::Tcp, listen_addr),
            Some(&sc),
            &env,
            &inst.handle(),
        )
        .await
        .unwrap();

        // Test concurrent ReadHalf + WriteHalf to ensure DelayedDialStream waits for first write!
        let (mut rhalf, mut whalf) = tokio::io::split(client);
        let read_fut = tokio::spawn(async move {
            let mut reply = [0u8; 16];
            rhalf.read_exact(&mut reply).await.unwrap();
            reply
        });
        tokio::task::yield_now().await;
        whalf.write_all(b"0rtt-ws-payload!").await.unwrap();

        let echoed = read_fut.await.unwrap();
        assert_eq!(&echoed, b"0rtt-ws-payload!");
        listener.close().await.unwrap();
    }

    #[tokio::test]
    async fn test_wss_over_tls_and_utls_loopback() {
        use v2ray_proto::v2ray::core::transport::internet::tls::{
            certificate::Usage as CertUsage, utls::Config as UtlsConfig,
            Certificate as ProtoCertificate, Config as TlsConfig,
        };

        let mut reg = v2ray_core::ComponentRegistry::new();
        crate::register(&mut reg);
        let inst = v2ray_core::Instance::new(Default::default(), Arc::new(reg))
            .await
            .unwrap();
        let env = TransportEnv::standalone();

        let (cert_der, key_der) =
            crate::tls::generate_self_signed_p256_cert(&["wss.example.test".into()], false)
                .unwrap();

        let ws_cfg = WsConfig {
            path: "/secure-ws".into(),
            max_early_data: 1024,
            ..Default::default()
        };
        let srv_sc = StreamConfig {
            protocol_name: "ws".into(),
            transport_settings: vec![TransportConfig {
                protocol_name: "ws".into(),
                settings: Some(pack_any(&ws_cfg)),
                ..Default::default()
            }],
            security_type: "tls".into(),
            security_settings: vec![pack_any(&TlsConfig {
                certificate: vec![ProtoCertificate {
                    certificate: cert_der.clone(),
                    key: key_der,
                    usage: CertUsage::Encipherment as i32,
                    ..Default::default()
                }],
                ..Default::default()
            })],
            ..Default::default()
        };

        let listener = internet::listen_stream(
            Destination::tcp(Address::localhost_v4(), 0),
            Some(&srv_sc),
            &env,
            &inst.handle(),
            Arc::new(|mut stream, meta| {
                assert_eq!(meta.sni.as_deref(), Some("wss.example.test"));
                assert_eq!(meta.negotiated_alpn.as_deref(), Some("http/1.1"));
                tokio::spawn(async move {
                    let mut buf = [0u8; 12];
                    stream.read_exact(&mut buf).await.unwrap();
                    stream.write_all(&buf).await.unwrap();
                });
            }),
        )
        .await
        .unwrap();

        let addr = listener.local_addr().unwrap();
        let client_sc = StreamConfig {
            protocol_name: "ws".into(),
            transport_settings: vec![TransportConfig {
                protocol_name: "ws".into(),
                settings: Some(pack_any(&ws_cfg)),
                ..Default::default()
            }],
            security_type: "utls".into(),
            security_settings: vec![pack_any(&UtlsConfig {
                imitate: "chrome_auto".into(),
                tls_config: Some(TlsConfig {
                    server_name: "wss.example.test".into(),
                    disable_system_root: true,
                    certificate: vec![ProtoCertificate {
                        certificate: cert_der,
                        usage: CertUsage::AuthorityVerify as i32,
                        ..Default::default()
                    }],
                    ..Default::default()
                }),
                ..Default::default()
            })],
            ..Default::default()
        };

        let (mut client, _) = internet::dial_stream(
            &SessionContext::new(),
            Destination::from_socket_addr(Network::Tcp, addr),
            Some(&client_sc),
            &env,
            &inst.handle(),
        )
        .await
        .unwrap();

        client.write_all(b"wss-utls-0rt").await.unwrap();
        let mut reply = [0u8; 12];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"wss-utls-0rt");
        listener.close().await.unwrap();
    }
}
