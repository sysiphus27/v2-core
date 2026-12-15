use crate::{internet, sockopt, tagged, tcp};
use async_trait::async_trait;
use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine as _;
use bytes::BytesMut;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use v2ray_common::{ConnectionMeta, Destination, SessionContext, V2Error, V2Result};
use v2ray_core::{
    BoxedTransportListener, BoxedTransportStream, InstanceHandle, OnInboundConnection,
    TransportEnv, TransportPlugin,
};
use v2ray_proto::v2ray::core::transport::internet::{
    request::httpupgrade::Config as HttpUpgradeConfig, StreamConfig,
};

pub struct HttpUpgradeTransport;

const MAX_UPGRADE_HEADER_BYTES: usize = 16384;

/// Encode HTTPUpgrade 0-RTT Early Data using **`=`-padded** URL-safe Base64 (`base64.URLEncoding`),
/// strictly matching Go `httpupgrade/dialer.go:50`!
#[inline]
pub fn encode_httpupgrade_early_data(data: &[u8]) -> String {
    URL_SAFE.encode(data)
}

/// Decode HTTPUpgrade 0-RTT Early Data, accepting BOTH `=`-padded (`URL_SAFE`) and unpadded (`URL_SAFE_NO_PAD`).
pub fn decode_httpupgrade_early_data(encoded: &str) -> V2Result<Vec<u8>> {
    let trimmed = encoded.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    URL_SAFE
        .decode(trimmed)
        .or_else(|_| URL_SAFE_NO_PAD.decode(trimmed))
        .map_err(|e| V2Error::protocol(format!("invalid HTTPUpgrade base64 early data: {e}")))
}

fn normalize_path(path: &str) -> String {
    if path.is_empty() {
        "/".to_owned()
    } else if path.starts_with('/') {
        path.to_owned()
    } else {
        format!("/{path}")
    }
}

fn extract_httpupgrade_config(
    stream_config: Option<&StreamConfig>,
) -> V2Result<HttpUpgradeConfig> {
    Ok(
        internet::extract_transport_settings::<HttpUpgradeConfig>(
            stream_config,
            &["httpupgrade"],
        )?
        .unwrap_or_default(),
    )
}

fn find_crlf_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|idx| idx + 4)
}

async fn dial_httpupgrade_once(
    ctx: SessionContext,
    dest: Destination,
    cfg: HttpUpgradeConfig,
    stream_config: Option<StreamConfig>,
    env: TransportEnv,
    instance: InstanceHandle,
    early_data: Option<Vec<u8>>,
) -> V2Result<(BoxedTransportStream, ConnectionMeta)> {
    let sock_cfg = stream_config
        .as_ref()
        .and_then(|sc| sc.socket_settings.as_ref());
    let (raw_conn, raw_meta) =
        tagged::dial_system_stream(&ctx, dest.clone(), sock_cfg, &instance).await?;

    let (mut conn, meta) = internet::wrap_security_client(
        raw_conn,
        raw_meta,
        stream_config.as_ref(),
        dest.address.as_domain(),
        Some(&["http/1.1"]),
        &env,
        &instance,
    )
    .await?;

    let path = normalize_path(&cfg.path);
    let host = if !cfg.host.is_empty() {
        cfg.host.clone()
    } else {
        dest.host_port_string()
    };

    let max_ed = cfg.max_early_data.max(0) as usize;
    let (ed_header_slice, ed_remainder): (&[u8], &[u8]) = match early_data.as_deref() {
        Some(ed) if !ed.is_empty() && max_ed > 0 => {
            if cfg.early_data_header_name.is_empty() {
                return Err(V2Error::config(
                    "HTTPUpgrade EarlyDataHeaderName is not set while max_early_data > 0",
                ));
            }
            let take = ed.len().min(max_ed);
            (&ed[..take], &ed[take..])
        }
        Some(ed) => (&[], ed),
        None => (&[], &[]),
    };

    let mut req_buf = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: upgrade\r\nUpgrade: websocket\r\n"
    );
    for h in &cfg.header {
        if !h.key.eq_ignore_ascii_case("host")
            && !h.key.eq_ignore_ascii_case("connection")
            && !h.key.eq_ignore_ascii_case("upgrade")
        {
            req_buf.push_str(&h.key);
            req_buf.push_str(": ");
            req_buf.push_str(&h.value);
            req_buf.push_str("\r\n");
        }
    }
    if !ed_header_slice.is_empty() {
        let encoded = encode_httpupgrade_early_data(ed_header_slice);
        req_buf.push_str(&cfg.early_data_header_name);
        req_buf.push_str(": ");
        req_buf.push_str(&encoded);
        req_buf.push_str("\r\n");
    }
    req_buf.push_str("\r\n");

    conn.write_all(req_buf.as_bytes()).await?;
    if !ed_remainder.is_empty() {
        conn.write_all(ed_remainder).await?;
    }
    conn.flush().await?;

    // Read `101 Switching Protocols` via `httparse`, preserving any pipelined server bytes after `\r\n\r\n`.
    let mut accum = BytesMut::with_capacity(512);
    let mut tmp = [0u8; 1024];
    let hdr_end = loop {
        if accum.len() > MAX_UPGRADE_HEADER_BYTES {
            return Err(V2Error::protocol("HTTPUpgrade response header too large"));
        }
        let n = conn.read(&mut tmp).await?;
        if n == 0 {
            return Err(V2Error::protocol(
                "unexpected EOF waiting for HTTPUpgrade 101 response",
            ));
        }
        accum.extend_from_slice(&tmp[..n]);
        if let Some(end) = find_crlf_crlf(&accum) {
            break end;
        }
    };

    {
        let mut headers = [httparse::EMPTY_HEADER; 64];
        let mut resp = httparse::Response::new(&mut headers);
        match resp.parse(&accum[..hdr_end]) {
            Ok(httparse::Status::Complete(_)) => {}
            _ => {
                return Err(V2Error::protocol(
                    "malformed HTTP/1.1 response in HTTPUpgrade",
                ))
            }
        }
        if resp.code != Some(101) {
            return Err(V2Error::protocol(format!(
                "HTTPUpgrade expected status 101, got {:?}",
                resp.code
            )));
        }
        let mut has_conn_upgrade = false;
        let mut has_ws_upgrade = false;
        for h in resp.headers.iter() {
            if h.name.eq_ignore_ascii_case("connection") {
                if let Ok(v) = std::str::from_utf8(h.value) {
                    if v.to_ascii_lowercase().contains("upgrade") {
                        has_conn_upgrade = true;
                    }
                }
            } else if h.name.eq_ignore_ascii_case("upgrade") {
                if let Ok(v) = std::str::from_utf8(h.value) {
                    if v.trim().eq_ignore_ascii_case("websocket") {
                        has_ws_upgrade = true;
                    }
                }
            }
        }
        if !has_conn_upgrade || !has_ws_upgrade {
            return Err(V2Error::protocol(
                "HTTPUpgrade 101 response missing Connection/Upgrade websocket headers",
            ));
        }
    }

    let _ = accum.split_to(hdr_end);
    let stream = internet::PrefixedStream::new(accum, conn);
    Ok((stream, meta))
}

async fn accept_httpupgrade_server(
    mut conn: BoxedTransportStream,
    mut meta: ConnectionMeta,
    cfg: &HttpUpgradeConfig,
) -> V2Result<(BoxedTransportStream, ConnectionMeta)> {
    let mut accum = BytesMut::with_capacity(1024);
    let mut tmp = [0u8; 1024];
    let hdr_end = loop {
        if accum.len() > MAX_UPGRADE_HEADER_BYTES {
            return Err(V2Error::protocol("HTTPUpgrade request header too large"));
        }
        let n = conn.read(&mut tmp).await?;
        if n == 0 {
            return Err(V2Error::protocol(
                "EOF before HTTPUpgrade request completed",
            ));
        }
        accum.extend_from_slice(&tmp[..n]);
        if let Some(end) = find_crlf_crlf(&accum) {
            break end;
        }
    };

    let expected_path = normalize_path(&cfg.path);
    let mut early_bytes = Vec::new();
    {
        let mut headers = [httparse::EMPTY_HEADER; 64];
        let mut req = httparse::Request::new(&mut headers);
        match req.parse(&accum[..hdr_end]) {
            Ok(httparse::Status::Complete(_)) => {}
            _ => return Err(V2Error::protocol("malformed HTTPUpgrade request")),
        }

        let raw_uri = req.path.unwrap_or("/");
        let path_only = raw_uri.split('?').next().unwrap_or(raw_uri);
        if !cfg.path.is_empty() && path_only != expected_path {
            let _ = conn
                .write_all(b"HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n")
                .await;
            return Err(V2Error::protocol("HTTPUpgrade request path mismatch"));
        }

        let mut has_conn_upgrade = false;
        let mut has_ws_upgrade = false;
        for h in req.headers.iter() {
            if h.name.eq_ignore_ascii_case("connection") {
                if let Ok(v) = std::str::from_utf8(h.value) {
                    if v.to_ascii_lowercase().contains("upgrade") {
                        has_conn_upgrade = true;
                    }
                }
            } else if h.name.eq_ignore_ascii_case("upgrade") {
                if let Ok(v) = std::str::from_utf8(h.value) {
                    if v.trim().eq_ignore_ascii_case("websocket") {
                        has_ws_upgrade = true;
                    }
                }
            } else if cfg.parse_x_forwarded_for && h.name.eq_ignore_ascii_case("x-forwarded-for") {
                if let Ok(v) = std::str::from_utf8(h.value) {
                    if let Some(xff_addr) = internet::parse_x_forwarded_for_addr(v) {
                        meta.remote_addr = Some(xff_addr);
                    }
                }
            }
            if cfg.max_early_data != 0
                && !cfg.early_data_header_name.is_empty()
                && h.name.eq_ignore_ascii_case(&cfg.early_data_header_name)
            {
                let v = std::str::from_utf8(h.value)
                    .map_err(|_| V2Error::protocol("non-UTF8 early data header"))?;
                early_bytes = decode_httpupgrade_early_data(v)?;
            }
        }

        if cfg.max_early_data != 0 && cfg.early_data_header_name.is_empty() {
            return Err(V2Error::config("HTTPUpgrade EarlyDataHeaderName is not set"));
        }

        if !has_conn_upgrade || !has_ws_upgrade {
            return Err(V2Error::protocol(
                "HTTPUpgrade request missing Connection: upgrade / Upgrade: websocket",
            ));
        }
    }

    conn.write_all(
        b"HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\n",
    )
    .await?;
    conn.flush().await?;

    let _ = accum.split_to(hdr_end);
    let mut prefix = BytesMut::with_capacity(early_bytes.len() + accum.len());
    if !early_bytes.is_empty() {
        prefix.extend_from_slice(&early_bytes);
    }
    if !accum.is_empty() {
        prefix.extend_from_slice(&accum);
    }

    Ok((internet::PrefixedStream::new(prefix, conn), meta))
}

#[async_trait]
impl TransportPlugin for HttpUpgradeTransport {
    fn protocol_name(&self) -> &'static str {
        "httpupgrade"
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
        let cfg = extract_httpupgrade_config(stream_config)?;
        if cfg.max_early_data > 0 {
            let ctx_c = ctx.clone();
            let dest_c = dest.clone();
            let sc_c = stream_config.cloned();
            let env_c = env.clone();
            let inst_c = instance.clone();

            let delayed = internet::DelayedDialStream::new(Box::new(move |early_bytes| {
                Box::pin(async move {
                    let (stream, _meta) = dial_httpupgrade_once(
                        ctx_c,
                        dest_c,
                        cfg,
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

        dial_httpupgrade_once(
            ctx.clone(),
            dest,
            cfg,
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
        let cfg = extract_httpupgrade_config(stream_config)?;
        let sock_cfg = stream_config.and_then(|sc| sc.socket_settings.as_ref());
        let accept_pp = sock_cfg.is_some_and(|s| s.accept_proxy_protocol);

        let sa = tcp::bind_destination_to_socket_addr(&bind_addr);
        let listener = sockopt::listen_tcp_with_sockopt(sa, sock_cfg)?;
        let local_addr = listener.local_addr().ok();

        let cancel = env.instance_cancel().child_token();
        let loop_cancel = cancel.clone();
        let sc_cloned = stream_config.cloned();
        let env_cloned = env.clone();
        let inst_cloned = instance.clone();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = loop_cancel.cancelled() => break,
                    res = listener.accept() => {
                        let Ok((raw_tcp, peer_addr)) = res else { continue; };
                        let sc = sc_cloned.clone();
                        let hcfg = cfg.clone();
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

                            let (conn, meta) = match internet::wrap_security_server(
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

                            if let Ok((upgraded, final_meta)) =
                                accept_httpupgrade_server(conn, meta, &hcfg).await
                            {
                                cb(upgraded, final_meta);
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
    use v2ray_proto::pack_any;
    use v2ray_proto::v2ray::core::transport::internet::TransportConfig;

    #[test]
    fn test_ws_vs_httpupgrade_0rtt_base64_padding_difference() {
        // "test" (4 bytes -> 4 % 3 == 1 -> 2 '=' padding chars in padded base64)
        let ws_b64 = crate::ws::encode_ws_early_data(b"test");
        let hu_b64 = encode_httpupgrade_early_data(b"test");

        assert_eq!(ws_b64, "dGVzdA"); // Unpadded URL_SAFE_NO_PAD!
        assert_eq!(hu_b64, "dGVzdA=="); // '='-padded URL_SAFE!

        // Inbound HTTPUpgrade accepts BOTH padded and unpadded:
        assert_eq!(decode_httpupgrade_early_data(&hu_b64).unwrap(), b"test");
        assert_eq!(decode_httpupgrade_early_data(&ws_b64).unwrap(), b"test");
    }

    #[tokio::test]
    async fn test_httpupgrade_loopback_0rtt_and_raw_stream_transfer() {
        let mut reg = v2ray_core::ComponentRegistry::new();
        crate::register(&mut reg);
        let inst = v2ray_core::Instance::new(Default::default(), Arc::new(reg))
            .await
            .unwrap();
        let env = TransportEnv::standalone();

        let hu_cfg = HttpUpgradeConfig {
            path: "/upgrade".into(),
            host: "cdn.example.org".into(),
            max_early_data: 1024,
            early_data_header_name: "Sec-WebSocket-Protocol".into(),
            ..Default::default()
        };
        let sc = StreamConfig {
            protocol_name: "httpupgrade".into(),
            transport_settings: vec![TransportConfig {
                protocol_name: "httpupgrade".into(),
                settings: Some(pack_any(&hu_cfg)),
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
                    let mut buf = [0u8; 20];
                    stream.read_exact(&mut buf).await.unwrap();
                    stream.write_all(&buf).await.unwrap();
                });
            }),
        )
        .await
        .unwrap();

        let listen_addr = listener.local_addr().unwrap();
        let (mut client, _) = internet::dial_stream(
            &SessionContext::new(),
            Destination::from_socket_addr(Network::Tcp, listen_addr),
            Some(&sc),
            &env,
            &inst.handle(),
        )
        .await
        .unwrap();

        // First write (10B) goes in 0-RTT header; second write (10B) goes directly over raw unframed TCP!
        client.write_all(b"0123456789").await.unwrap();
        client.write_all(b"abcdefghij").await.unwrap();

        let mut echoed = [0u8; 20];
        client.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"0123456789abcdefghij");
        listener.close().await.unwrap();
    }
}
