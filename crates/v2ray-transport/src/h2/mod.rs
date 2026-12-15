use crate::{internet, sockopt, tagged, tcp};
use async_trait::async_trait;
use bytes::{Bytes, BytesMut};
use dashmap::DashMap;
use h2::{client, server, RecvStream, SendStream};
use http::{HeaderName, HeaderValue, Method, Request, Response, StatusCode};
use rand::Rng;
use std::any::Any;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Weak};
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_util::sync::CancellationToken;
use v2ray_common::{ConnectionMeta, Destination, SessionContext, V2Error, V2Result};
use v2ray_core::{
    BoxedTransportListener, BoxedTransportStream, InstanceHandle, OnInboundConnection,
    TransientLifecycle, TransportEnv, TransportPlugin,
};
use v2ray_proto::v2ray::core::transport::internet::{http::Config as H2Config, StreamConfig};

pub struct H2Transport;

const MAX_H2_WRITE_CHUNK: usize = 32 * 1024;

fn extract_h2_config(stream_config: Option<&StreamConfig>) -> V2Result<H2Config> {
    Ok(
        internet::extract_transport_settings::<H2Config>(stream_config, &["h2", "http"])?
            .unwrap_or_default(),
    )
}

fn normalize_h2_path(path: &str) -> String {
    if path.is_empty() {
        "/".to_owned()
    } else if path.starts_with('/') {
        path.to_owned()
    } else {
        format!("/{path}")
    }
}

fn pick_random_host<'a>(hosts: &'a [String], fallback: &'a str) -> &'a str {
    match hosts.len() {
        0 => fallback,
        1 => hosts[0].as_str(),
        n => hosts[rand::thread_rng().gen_range(0..n)].as_str(),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct H2PoolKey {
    dest: Destination,
    config_hash: [u8; 32],
    sock_mark: u32,
    proxy_tag: Option<String>,
}

struct PooledH2Conn {
    sender: client::SendRequest<Bytes>,
    meta: ConnectionMeta,
    cancel: CancellationToken,
}

struct H2ConnectionPool {
    conns: DashMap<H2PoolKey, Arc<PooledH2Conn>>,
    dial_lock: tokio::sync::Mutex<()>,
}

impl H2ConnectionPool {
    fn new() -> Self {
        Self {
            conns: DashMap::new(),
            dial_lock: tokio::sync::Mutex::new(()),
        }
    }
}

#[async_trait]
impl TransientLifecycle for H2ConnectionPool {
    fn as_any(&self) -> &(dyn Any + Send + Sync) {
        self
    }

    async fn close_transient(&self) -> V2Result<()> {
        for entry in self.conns.iter() {
            entry.value().cancel.cancel();
        }
        self.conns.clear();
        Ok(())
    }
}

fn has_security(sc: Option<&StreamConfig>) -> bool {
    sc.is_some_and(|s| {
        (!s.security_type.is_empty() && !s.security_type.eq_ignore_ascii_case("none"))
            || !s.security_settings.is_empty()
    })
}

async fn get_or_dial_h2_sender(
    ctx: &SessionContext,
    dest: &Destination,
    pool_key: &H2PoolKey,
    h2_cfg: &H2Config,
    stream_config: Option<&StreamConfig>,
    env: &TransportEnv,
    instance: &InstanceHandle,
    allow_pool_reuse: bool,
) -> V2Result<(
    Arc<H2ConnectionPool>,
    client::SendRequest<Bytes>,
    Arc<PooledH2Conn>,
    ConnectionMeta,
    bool,
)> {
    let pool = env
        .transient_storage()
        .get_or_insert_lifecycle("h2-transport-connection-pool", || {
            Arc::new(H2ConnectionPool::new())
        });

    if allow_pool_reuse {
        if let Some(existing) = pool.conns.get(pool_key) {
            let entry = Arc::clone(existing.value());
            drop(existing);
            if let Ok(ready) = entry.sender.clone().ready().await {
                let meta = entry.meta.clone();
                return Ok((Arc::clone(&pool), ready, entry, meta, true));
            }
            pool.conns
                .remove_if(pool_key, |_, cur| Arc::ptr_eq(cur, &entry));
        }
    }

    let _guard = pool.dial_lock.lock().await;
    if allow_pool_reuse {
        if let Some(existing) = pool.conns.get(pool_key) {
            let entry = Arc::clone(existing.value());
            drop(existing);
            if let Ok(ready) = entry.sender.clone().ready().await {
                let meta = entry.meta.clone();
                return Ok((Arc::clone(&pool), ready, entry, meta, true));
            }
            pool.conns
                .remove_if(pool_key, |_, cur| Arc::ptr_eq(cur, &entry));
        }
    }

    let sock_cfg = stream_config.and_then(|sc| sc.socket_settings.as_ref());
    let (raw_conn, raw_meta) =
        tagged::dial_system_stream(ctx, dest.clone(), sock_cfg, instance).await?;

    let sni_fallback = h2_cfg
        .host
        .first()
        .map(String::as_str)
        .or_else(|| dest.address.as_domain());

    let use_tls = has_security(stream_config);
    let (conn, meta) = internet::wrap_security_client(
        raw_conn,
        raw_meta,
        stream_config,
        sni_fallback,
        Some(&["h2"]),
        env,
        instance,
    )
    .await?;

    if use_tls {
        if let Some(alpn) = meta.negotiated_alpn.as_deref() {
            if !alpn.is_empty() && alpn != "h2" {
                return Err(V2Error::protocol(format!(
                    "http2: unexpected ALPN protocol `{alpn}`; want `h2`"
                )));
            }
        }
    }

    let (sender, h2_conn) = client::handshake(conn)
        .await
        .map_err(|e| V2Error::protocol(format!("HTTP/2 client handshake failed: {e}")))?;

    let conn_cancel = env.instance_cancel().child_token();
    let entry = Arc::new(PooledH2Conn {
        sender: sender.clone(),
        meta: meta.clone(),
        cancel: conn_cancel.clone(),
    });

    let driver_cancel = conn_cancel;
    let pool_weak = Arc::downgrade(&pool);
    let entry_weak = Arc::downgrade(&entry);
    let key_clone = pool_key.clone();
    tokio::spawn(async move {
        tokio::select! {
            _ = driver_cancel.cancelled() => {}
            _ = h2_conn => {}
        }
        if let Some(p) = pool_weak.upgrade() {
            p.conns
                .remove_if(&key_clone, |_, cur| Weak::ptr_eq(&Arc::downgrade(cur), &entry_weak));
        }
    });

    let ready = sender
        .ready()
        .await
        .map_err(|e| V2Error::protocol(format!("HTTP/2 sender not ready: {e}")))?;

    pool.conns.insert(pool_key.clone(), Arc::clone(&entry));

    Ok((Arc::clone(&pool), ready, entry, meta, false))
}

/// Full-duplex raw byte stream over an HTTP/2 `SendStream` + `RecvStream` body.
pub struct H2BodyStream {
    send: SendStream<Bytes>,
    recv: RecvStream,
    rx_buf: BytesMut,
    eof: bool,
    sent_eos: bool,
}

impl H2BodyStream {
    pub fn new(send: SendStream<Bytes>, recv: RecvStream) -> Self {
        Self {
            send,
            recv,
            rx_buf: BytesMut::new(),
            eof: false,
            sent_eos: false,
        }
    }
}

impl AsyncRead for H2BodyStream {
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
            match this.recv.poll_data(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    this.eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        format!("HTTP/2 recv error: {e}"),
                    )));
                }
                Poll::Ready(Some(Ok(chunk))) => {
                    let len = chunk.len();
                    if len > 0 {
                        let _ = this.recv.flow_control().release_capacity(len);
                        this.rx_buf.extend_from_slice(&chunk);
                    }
                }
            }
        }
    }
}

impl AsyncWrite for H2BodyStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.sent_eos {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "HTTP/2 stream already shut down",
            )));
        }
        let take = buf.len().min(MAX_H2_WRITE_CHUNK);
        self.send.reserve_capacity(take);
        match self.send.poll_capacity(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "HTTP/2 send stream closed",
            ))),
            Poll::Ready(Some(Err(e))) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                format!("HTTP/2 poll_capacity error: {e}"),
            ))),
            Poll::Ready(Some(Ok(cap))) => {
                let n = take.min(cap.max(1));
                let data = Bytes::copy_from_slice(&buf[..n]);
                self.send
                    .send_data(data, false)
                    .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e.to_string()))?;
                Poll::Ready(Ok(n))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.sent_eos {
            self.sent_eos = true;
            let _ = self.send.send_data(Bytes::new(), true);
        }
        Poll::Ready(Ok(()))
    }
}

#[async_trait]
impl TransportPlugin for H2Transport {
    fn protocol_name(&self) -> &'static str {
        "h2"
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
        let h2_cfg = extract_h2_config(stream_config)?;
        let pool_key = H2PoolKey {
            dest: dest.clone(),
            config_hash: internet::stream_config_pool_hash(stream_config),
            sock_mark: ctx.sockopt.mark,
            proxy_tag: tagged::get_transport_layer_proxy_tag(ctx).map(ToOwned::to_owned),
        };

        let method_str = if h2_cfg.method.is_empty() {
            "PUT"
        } else {
            h2_cfg.method.as_str()
        };
        let method = Method::from_bytes(method_str.as_bytes())
            .map_err(|e| V2Error::config(format!("invalid HTTP/2 method `{method_str}`: {e}")))?;
        let path = normalize_h2_path(&h2_cfg.path);
        // Match Go `http/config.go:13`: default host is `"www.example.com"` when `host` is empty!
        let chosen_host = pick_random_host(&h2_cfg.host, "www.example.com");
        let scheme = if has_security(stream_config) {
            "https"
        } else {
            "http"
        };
        let uri = format!("{scheme}://{chosen_host}{path}");

        for attempt in 0..2 {
            let allow_pool_reuse = attempt == 0;
            let (pool, mut sender, entry, meta, from_pool) = get_or_dial_h2_sender(
                ctx,
                &dest,
                &pool_key,
                &h2_cfg,
                stream_config,
                env,
                instance,
                allow_pool_reuse,
            )
            .await?;

            let mut req_builder = Request::builder()
                .method(method.clone())
                .uri(&uri)
                .header("accept-encoding", "identity");

            for hdr in &h2_cfg.header {
                if let Ok(name) = HeaderName::from_bytes(hdr.name.as_bytes()) {
                    for v in &hdr.value {
                        if let Ok(hv) = HeaderValue::from_str(v) {
                            req_builder = req_builder.header(name.clone(), hv);
                        }
                    }
                }
            }

            let req = req_builder
                .body(())
                .map_err(|e| V2Error::config(format!("invalid HTTP/2 request: {e}")))?;

            let (resp_fut, send_stream) = match sender.send_request(req, false) {
                Ok(pair) => pair,
                Err(e) => {
                    pool.conns
                        .remove_if(&pool_key, |_, cur| Arc::ptr_eq(cur, &entry));
                    if from_pool && attempt == 0 {
                        continue;
                    }
                    return Err(V2Error::protocol(format!(
                        "HTTP/2 send_request failed: {e}"
                    )));
                }
            };

            let resp = match resp_fut.await {
                Ok(r) => r,
                Err(e) => {
                    pool.conns
                        .remove_if(&pool_key, |_, cur| Arc::ptr_eq(cur, &entry));
                    if from_pool && attempt == 0 {
                        continue;
                    }
                    return Err(V2Error::protocol(format!("HTTP/2 response failed: {e}")));
                }
            };
            if resp.status() != StatusCode::OK {
                return Err(V2Error::protocol(format!(
                    "HTTP/2 unexpected response status {}",
                    resp.status()
                )));
            }

            let recv_stream = resp.into_body();
            return Ok((Box::new(H2BodyStream::new(send_stream, recv_stream)), meta));
        }

        Err(V2Error::protocol("HTTP/2 dial failed after retry"))
    }

    async fn listen_stream(
        &self,
        bind_addr: Destination,
        stream_config: Option<&StreamConfig>,
        env: &TransportEnv,
        instance: &InstanceHandle,
        on_conn: OnInboundConnection,
    ) -> V2Result<BoxedTransportListener> {
        let h2_cfg = extract_h2_config(stream_config)?;
        let expected_path = normalize_h2_path(&h2_cfg.path);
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
                        let cfg = h2_cfg.clone();
                        let exp_path = expected_path.clone();
                        let env_c = env_cloned.clone();
                        let inst_c = inst_cloned.clone();
                        let cb = Arc::clone(&on_conn);
                        let conn_cancel = loop_cancel.clone();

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

                            let (conn, base_meta) = match internet::wrap_security_server(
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

                            let Ok(mut h2_srv) = server::handshake(conn).await else {
                                return;
                            };

                            loop {
                                tokio::select! {
                                    _ = conn_cancel.cancelled() => break,
                                    next = h2_srv.accept() => {
                                        let Some(Ok((req, mut respond))) = next else { break; };
                                        if !cfg.path.is_empty() && !req.uri().path().starts_with(&exp_path) {
                                            let resp = Response::builder()
                                                .status(StatusCode::NOT_FOUND)
                                                .body(())
                                                .unwrap();
                                            let _ = respond.send_response(resp, true);
                                            continue;
                                        }

                                        if !cfg.host.is_empty() {
                                            if let Some(authority) = req.uri().authority().map(|a| a.host()) {
                                                if !cfg.host.iter().any(|h| h.eq_ignore_ascii_case(authority)) {
                                                    let resp = Response::builder()
                                                        .status(StatusCode::BAD_REQUEST)
                                                        .body(())
                                                        .unwrap();
                                                    let _ = respond.send_response(resp, true);
                                                    continue;
                                                }
                                            }
                                        }

                                        let mut stream_meta = base_meta.clone();
                                        if cfg.parse_x_forwarded_for {
                                            if let Some(xff) = req.headers().get("x-forwarded-for") {
                                                if let Ok(s) = xff.to_str() {
                                                    if let Some(addr) = internet::parse_x_forwarded_for_addr(s) {
                                                        stream_meta.remote_addr = Some(addr);
                                                    }
                                                }
                                            }
                                        }

                                        let resp = Response::builder()
                                            .status(StatusCode::OK)
                                            .header("cache-control", "no-store")
                                            .body(())
                                            .unwrap();
                                        let Ok(send_stream) = respond.send_response(resp, false) else {
                                            continue;
                                        };
                                        let recv_stream = req.into_body();
                                        cb(Box::new(H2BodyStream::new(send_stream, recv_stream)), stream_meta);
                                    }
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
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use v2ray_common::{Address, Network};
    use v2ray_proto::pack_any;
    use v2ray_proto::v2ray::core::transport::internet::TransportConfig;

    #[tokio::test]
    async fn test_h2c_full_duplex_pooled_loopback() {
        let mut reg = v2ray_core::ComponentRegistry::new();
        crate::register(&mut reg);
        let inst = v2ray_core::Instance::new(Default::default(), Arc::new(reg))
            .await
            .unwrap();
        let env = TransportEnv::standalone();

        let h2_cfg = H2Config {
            host: vec!["h2.example.test".into()],
            path: "/api/v2/stream".into(),
            method: "PUT".into(),
            ..Default::default()
        };
        let sc = StreamConfig {
            protocol_name: "h2".into(),
            transport_settings: vec![TransportConfig {
                protocol_name: "h2".into(),
                settings: Some(pack_any(&h2_cfg)),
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
                    let mut buf = vec![0u8; 90_000]; // > 65,535 H2 default window to test flow-control release!
                    stream.read_exact(&mut buf).await.unwrap();
                    stream.write_all(&buf).await.unwrap();
                    stream.shutdown().await.unwrap();
                });
            }),
        )
        .await
        .unwrap();

        let addr = listener.local_addr().unwrap();
        let (mut client, _) = internet::dial_stream(
            &SessionContext::new(),
            Destination::from_socket_addr(Network::Tcp, addr),
            Some(&sc),
            &env,
            &inst.handle(),
        )
        .await
        .unwrap();

        let big_payload: Vec<u8> = (0..90_000).map(|i| (i % 251) as u8).collect();
        client.write_all(&big_payload).await.unwrap();
        let mut echoed = vec![0u8; 90_000];
        client.read_exact(&mut echoed).await.unwrap();
        assert_eq!(echoed, big_payload);
        listener.close().await.unwrap();
    }

    #[test]
    fn test_h2_default_host_is_www_example_com() {
        assert_eq!(pick_random_host(&[], "www.example.com"), "www.example.com");
    }
}
