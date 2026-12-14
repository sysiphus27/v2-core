use crate::{internet, sockopt, tagged, tcp};
use async_trait::async_trait;
use bytes::{Buf, BufMut, Bytes, BytesMut};
use dashmap::DashMap;
use h2::{client, server, RecvStream, SendStream};
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode};
use prost::Message as _;
use std::any::Any;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_util::sync::CancellationToken;
use v2ray_common::{ConnectionMeta, Destination, SessionContext, V2Error, V2Result};
use v2ray_core::{
    BoxedTransportListener, BoxedTransportStream, InstanceHandle, OnInboundConnection,
    TransientLifecycle, TransportEnv, TransportPlugin,
};
use v2ray_proto::v2ray::core::transport::internet::{
    grpc::encoding::{Config as GrpcConfig, Hunk},
    StreamConfig,
};

pub struct GrpcTransport;

const MAX_GRPC_FRAME_LEN: usize = 16 * 1024 * 1024;
const MAX_CHUNK_PAYLOAD: usize = 32 * 1024;

/// Format dynamic Gun gRPC URI path `/{service_name}/Tun` (defaulting `service_name` to `"GunService"`).
pub fn build_gun_tun_path(service_name: &str) -> String {
    let trimmed = service_name.trim_start_matches('/');
    if trimmed.is_empty() {
        "/GunService/Tun".to_owned()
    } else {
        format!("/{trimmed}/Tun")
    }
}

/// Encode raw payload bytes into a 5-byte gRPC frame carrying `Hunk { bytes data = 1; }`
/// (`[0x00, msg_len_u32_be(4B), 0x0a, protobuf_varint(payload.len()), payload...]`).
pub fn encode_gun_hunk_frame(payload: &[u8]) -> Bytes {
    if payload.is_empty() {
        return Bytes::from_static(&[0x00, 0x00, 0x00, 0x00, 0x00]);
    }
    let varint_len = prost::length_delimiter_len(payload.len());
    let msg_len = 1 + varint_len + payload.len();
    let mut out = BytesMut::with_capacity(5 + msg_len);
    out.put_u8(0x00); // uncompressed gRPC message flag
    out.put_u32(msg_len as u32);
    out.put_u8(0x0a); // field 1 (`bytes data = 1`), wire type 2 (LEN)
    prost::encode_length_delimiter(payload.len(), &mut out)
        .expect("BytesMut has exact capacity for varint");
    out.extend_from_slice(payload);
    out.freeze()
}

/// Try to decode the next complete 5-byte gRPC `Hunk` frame from `src`, appending `Hunk.data` into `dst`.
/// Returns `Ok(true)` if a frame was consumed, `Ok(false)` if more bytes are needed.
pub fn try_decode_gun_hunk_frame(src: &mut BytesMut, dst: &mut BytesMut) -> io::Result<bool> {
    if src.len() < 5 {
        return Ok(false);
    }
    let compressed = src[0];
    if compressed != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("compressed gRPC Gun frame not supported (flag={compressed})"),
        ));
    }
    let msg_len = u32::from_be_bytes([src[1], src[2], src[3], src[4]]) as usize;
    if msg_len > MAX_GRPC_FRAME_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("gRPC Gun frame size {msg_len} exceeds 16MiB limit"),
        ));
    }
    if src.len() < 5 + msg_len {
        return Ok(false);
    }

    src.advance(5);
    let msg_bytes = src.split_to(msg_len);
    if msg_bytes.is_empty() {
        return Ok(true);
    }

    // Fast path: single field `0x0a + varint + data`
    if msg_bytes[0] == 0x0a {
        let mut slice = &msg_bytes[1..];
        if let Ok(data_len) = prost::decode_length_delimiter(&mut slice) {
            if slice.len() == data_len {
                dst.extend_from_slice(slice);
                return Ok(true);
            }
        }
    }

    // Canonical fallback via generated `Hunk` message
    let hunk = Hunk::decode(msg_bytes.freeze())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    if !hunk.data.is_empty() {
        dst.extend_from_slice(&hunk.data);
    }
    Ok(true)
}

fn extract_grpc_config(stream_config: Option<&StreamConfig>) -> V2Result<GrpcConfig> {
    Ok(
        internet::extract_transport_settings::<GrpcConfig>(stream_config, &["grpc", "gun"])?
            .unwrap_or_default(),
    )
}

/// Pooled HTTP/2 client connection entry in `ScopedTransientStorage`.
struct PooledGrpcConn {
    sender: client::SendRequest<Bytes>,
    meta: ConnectionMeta,
    cancel: CancellationToken,
}

struct GrpcConnectionPool {
    conns: DashMap<Destination, Arc<PooledGrpcConn>>,
     dial_lock: tokio::sync::Mutex<()>,
}

impl GrpcConnectionPool {
    fn new() -> Self {
        Self {
            conns: DashMap::new(),
            dial_lock: tokio::sync::Mutex::new(()),
        }
    }
}

#[async_trait]
impl TransientLifecycle for GrpcConnectionPool {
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

async fn get_or_dial_grpc_h2_sender(
    ctx: &SessionContext,
    dest: &Destination,
    grpc_cfg: &GrpcConfig,
    stream_config: Option<&StreamConfig>,
    env: &TransportEnv,
    instance: &InstanceHandle,
) -> V2Result<(client::SendRequest<Bytes>, ConnectionMeta)> {
    let pool = env
        .transient_storage()
        .get_or_insert_lifecycle("grpc-transport-connection-pool", || {
            Arc::new(GrpcConnectionPool::new())
        });

    if let Some(existing) = pool.conns.get(dest) {
        let entry = Arc::clone(existing.value());
        drop(existing);
        if let Ok(ready_sender) = entry.sender.clone().ready().await {
            return Ok((ready_sender, entry.meta.clone()));
        }
        pool.conns.remove(dest);
    }

    let _guard = pool.dial_lock.lock().await;
    if let Some(existing) = pool.conns.get(dest) {
        let entry = Arc::clone(existing.value());
        drop(existing);
        if let Ok(ready_sender) = entry.sender.clone().ready().await {
            return Ok((ready_sender, entry.meta.clone()));
        }
        pool.conns.remove(dest);
    }

    let sock_cfg = stream_config.and_then(|sc| sc.socket_settings.as_ref());
    let (raw_conn, raw_meta) =
        tagged::dial_system_stream(ctx, dest.clone(), sock_cfg, instance).await?;

    let sni_fallback = if !grpc_cfg.host.is_empty() {
        Some(grpc_cfg.host.as_str())
    } else {
        dest.address.as_domain()
    };
    let (sec_conn, meta) = internet::wrap_security_client(
        raw_conn,
        raw_meta,
        stream_config,
        sni_fallback,
        Some(&["h2"]),
        env,
        instance,
    )
    .await?;

    let mut builder = client::Builder::new();
    if grpc_cfg.initial_windows_size > 0 {
        builder.initial_window_size(grpc_cfg.initial_windows_size as u32);
    }
    let (sender, h2_conn) = builder
        .handshake::<_, Bytes>(sec_conn)
        .await
        .map_err(|e| V2Error::protocol(format!("gRPC H2 client handshake failed: {e}")))?;

    let conn_cancel = env.instance_cancel().child_token();
    let driver_cancel = conn_cancel.clone();
    let pool_weak = Arc::downgrade(&pool);
    let dest_key = dest.clone();
    tokio::spawn(async move {
        tokio::select! {
            _ = driver_cancel.cancelled() => {}
            _ = h2_conn => {}
        }
        if let Some(p) = pool_weak.upgrade() {
            p.conns.remove(&dest_key);
        }
    });

    let ready_sender = sender
        .clone()
        .ready()
        .await
        .map_err(|e| V2Error::protocol(format!("gRPC H2 sender not ready: {e}")))?;

    pool.conns.insert(
        dest.clone(),
        Arc::new(PooledGrpcConn {
            sender,
            meta: meta.clone(),
            cancel: conn_cancel,
        }),
    );

    Ok((ready_sender, meta))
}

/// Bidirectional `AsyncRead + AsyncWrite` stream over an `h2` stream framing `Hunk` messages.
pub struct GunH2Stream {
    send: SendStream<Bytes>,
    recv: RecvStream,
    raw_wire_rx: BytesMut,
    decoded_rx: BytesMut,
    is_server: bool,
    eof: bool,
    sent_eos: bool,
}

impl GunH2Stream {
    pub fn new(send: SendStream<Bytes>, recv: RecvStream, is_server: bool) -> Self {
        Self {
            send,
            recv,
            raw_wire_rx: BytesMut::with_capacity(8192),
            decoded_rx: BytesMut::with_capacity(8192),
            is_server,
            eof: false,
            sent_eos: false,
        }
    }
}

impl AsyncRead for GunH2Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        loop {
            while try_decode_gun_hunk_frame(&mut this.raw_wire_rx, &mut this.decoded_rx)? {}

            if !this.decoded_rx.is_empty() {
                let take = buf.remaining().min(this.decoded_rx.len());
                let chunk = this.decoded_rx.split_to(take);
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
                    // Drain any trailing buffered frames; if partial bytes remain, fail cleanly.
                    if !this.raw_wire_rx.is_empty()
                        && !try_decode_gun_hunk_frame(&mut this.raw_wire_rx, &mut this.decoded_rx)?
                        && !this.raw_wire_rx.is_empty()
                    {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "truncated gRPC Gun frame at stream EOF",
                        )));
                    }
                    if this.decoded_rx.is_empty() {
                        return Poll::Ready(Ok(()));
                    }
                }
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        format!("gRPC H2 recv error: {e}"),
                    )));
                }
                Poll::Ready(Some(Ok(chunk))) => {
                    let len = chunk.len();
                    if len > 0 {
                        let _ = this.recv.flow_control().release_capacity(len);
                        this.raw_wire_rx.extend_from_slice(&chunk);
                    }
                }
            }
        }
    }
}

impl AsyncWrite for GunH2Stream {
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
                "gRPC Gun stream already shut down",
            )));
        }

        let slice = &buf[..buf.len().min(MAX_CHUNK_PAYLOAD)];
        let frame = encode_gun_hunk_frame(slice);
        self.send.reserve_capacity(frame.len());

        match self.send.poll_capacity(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(None) => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "gRPC H2 send stream closed",
                )));
            }
            Poll::Ready(Some(Err(e))) => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    format!("gRPC H2 poll_capacity error: {e}"),
                )));
            }
            Poll::Ready(Some(Ok(_cap))) => {
                // `SendStream::send_data` queues `frame` onto the H2 connection state machine
                // even if current window < frame.len(), transmitting automatically as WINDOW_UPDATE arrives.
                self.send
                    .send_data(frame, false)
                    .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e.to_string()))?;
                Poll::Ready(Ok(slice.len()))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.sent_eos {
            self.sent_eos = true;
            if self.is_server {
                let mut trailers = HeaderMap::new();
                trailers.insert("grpc-status", HeaderValue::from_static("0"));
                let _ = self.send.send_trailers(trailers);
            } else {
                let _ = self.send.send_data(Bytes::new(), true);
            }
        }
        Poll::Ready(Ok(()))
    }
}

#[async_trait]
impl TransportPlugin for GrpcTransport {
    fn protocol_name(&self) -> &'static str {
        "grpc"
    }

    async fn dial_stream(
        &self,
        ctx: &SessionContext,
        dest: Destination,
        stream_config: Option<&StreamConfig>,
        env: &TransportEnv,
        instance: &InstanceHandle,
    ) -> V2Result<(BoxedTransportStream, ConnectionMeta)> {
        let grpc_cfg = extract_grpc_config(stream_config)?;
        let (mut sender, meta) =
            get_or_dial_grpc_h2_sender(ctx, &dest, &grpc_cfg, stream_config, env, instance).await?;

        let tun_path = build_gun_tun_path(&grpc_cfg.service_name);
        let authority = if !grpc_cfg.host.is_empty() {
            grpc_cfg.host.clone()
        } else {
            dest.host_port_string()
        };
        let scheme = if stream_config.is_some_and(|sc| {
            (!sc.security_type.is_empty() && !sc.security_type.eq_ignore_ascii_case("none"))
                || !sc.security_settings.is_empty()
        }) {
            "https"
        } else {
            "http"
        };
        let uri = format!("{scheme}://{authority}{tun_path}");

        let req = Request::builder()
            .method(Method::POST)
            .uri(uri)
            .header("content-type", "application/grpc")
            .header("te", "trailers")
            .header("user-agent", "grpc-go/1.64.0")
            .body(())
            .map_err(|e| V2Error::config(format!("invalid gRPC Gun request: {e}")))?;

        let (resp_fut, send_stream) = sender
            .send_request(req, false)
            .map_err(|e| V2Error::protocol(format!("gRPC send_request failed: {e}")))?;

        let resp = resp_fut
            .await
            .map_err(|e| V2Error::protocol(format!("gRPC response header error: {e}")))?;
        if resp.status() != StatusCode::OK {
            return Err(V2Error::protocol(format!(
                "gRPC Gun unexpected HTTP status {}",
                resp.status()
            )));
        }

        let recv_stream = resp.into_body();
        Ok((
            Box::new(GunH2Stream::new(send_stream, recv_stream, false)),
            meta,
        ))
    }

    async fn listen_stream(
        &self,
        bind_addr: Destination,
        stream_config: Option<&StreamConfig>,
        env: &TransportEnv,
        instance: &InstanceHandle,
        on_conn: OnInboundConnection,
    ) -> V2Result<BoxedTransportListener> {
        let grpc_cfg = extract_grpc_config(stream_config)?;
        let expected_path = build_gun_tun_path(&grpc_cfg.service_name);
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
                        let gcfg = grpc_cfg.clone();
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

                            let mut builder = server::Builder::new();
                            if gcfg.initial_windows_size > 0 {
                                builder.initial_window_size(gcfg.initial_windows_size as u32);
                            }
                            let Ok(mut h2_srv) = builder.handshake::<_, Bytes>(conn).await else {
                                return;
                            };

                            loop {
                                tokio::select! {
                                    _ = conn_cancel.cancelled() => break,
                                    next = h2_srv.accept() => {
                                        let Some(Ok((req, mut respond))) = next else { break; };
                                        if req.uri().path() != exp_path {
                                            let resp = Response::builder()
                                                .status(StatusCode::OK)
                                                .header("content-type", "application/grpc")
                                                .header("grpc-status", "12") // UNIMPLEMENTED
                                                .body(())
                                                .unwrap();
                                            let _ = respond.send_response(resp, true);
                                            continue;
                                        }

                                        let mut stream_meta = base_meta.clone();
                                        if gcfg.parse_x_forwarded_for {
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
                                            .header("content-type", "application/grpc")
                                            .body(())
                                            .unwrap();
                                        let Ok(send_stream) = respond.send_response(resp, false) else {
                                            continue;
                                        };
                                        let recv_stream = req.into_body();
                                        let gun_stream: BoxedTransportStream =
                                            Box::new(GunH2Stream::new(send_stream, recv_stream, true));
                                        cb(gun_stream, stream_meta);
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

    #[test]
    fn test_gun_hunk_wire_framing_exact_bytes() {
        let payload = b"hello-gun";
        let frame = encode_gun_hunk_frame(payload);
        // 5B gRPC header: [0x00, 0x00, 0x00, 0x00, 11] + 0x0a + 0x09 + "hello-gun"
        assert_eq!(&frame[0..5], &[0x00, 0x00, 0x00, 0x00, 11]);
        assert_eq!(frame[5], 0x0a);
        assert_eq!(frame[6], 9);
        assert_eq!(&frame[7..], payload);

        let mut wire = BytesMut::from(&frame[..]);
        let mut out = BytesMut::new();
        assert!(try_decode_gun_hunk_frame(&mut wire, &mut out).unwrap());
        assert_eq!(&out[..], payload);
        assert!(wire.is_empty());
    }

    #[tokio::test]
    async fn test_grpc_gun_pooled_multiplexing_loopback() {
        let mut reg = v2ray_core::ComponentRegistry::new();
        crate::register(&mut reg);
        let inst = v2ray_core::Instance::new(Default::default(), Arc::new(reg))
            .await
            .unwrap();
        let env = TransportEnv::standalone();

        let grpc_cfg = GrpcConfig {
            service_name: "CustomTunSvc".into(),
            ..Default::default()
        };
        let sc = StreamConfig {
            protocol_name: "grpc".into(),
            transport_settings: vec![TransportConfig {
                protocol_name: "grpc".into(),
                settings: Some(pack_any(&grpc_cfg)),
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
                    let mut buf = [0u8; 12];
                    stream.read_exact(&mut buf).await.unwrap();
                    stream.write_all(&buf).await.unwrap();
                    stream.shutdown().await.unwrap();
                });
            }),
        )
        .await
        .unwrap();

        let addr = listener.local_addr().unwrap();
        let dest = Destination::from_socket_addr(Network::Tcp, addr);

        // Open 2 streams sequentially/concurrently over the SAME pooled H2 connection!
        for msg in [b"stream-one!!", b"stream-two!!"] {
            let (mut client, _) = internet::dial_stream(
                &SessionContext::new(),
                dest.clone(),
                Some(&sc),
                &env,
                &inst.handle(),
            )
            .await
            .unwrap();
            client.write_all(msg).await.unwrap();
            let mut reply = [0u8; 12];
            client.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, msg);
        }

        listener.close().await.unwrap();
    }
}
