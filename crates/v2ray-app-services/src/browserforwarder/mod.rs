use async_trait::async_trait;
use axum::{
    body::Body,
    extract::{Query, State},
    http::{header, HeaderValue, Request, Response, StatusCode},
    response::IntoResponse,
    routing::get,
    Router as AxumRouter,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use dashmap::DashMap;
use futures::{SinkExt, StreamExt};
use hyper_util::rt::TokioIo;
use parking_lot::Mutex;
use prost_types::Any;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};
use tokio_tungstenite::{
    tungstenite::{
        handshake::derive_accept_key,
        protocol::{Message as WsMessage, Role},
    },
    WebSocketStream,
};
use v2ray_common::{Address, V2Error, V2Result};
use v2ray_core::{
    AppEnv, BoxedTransportStream, BrowserForwarder, ComponentRegistry, Feature, InstanceHandle,
};
use v2ray_proto::unpack_any;
use v2ray_proto::v2ray::core::app::browserforwarder::Config as BrowserForwarderProtoConfig;

const BRIDGE_HTML: &str = r#"<!doctype html>
<html>
<head><meta charset="utf-8"><title>V2Ray BrowserForwarder</title></head>
<body>
<h3>V2Ray Pure-Rust BrowserForwarder Active</h3>
<script src="/index.js"></script>
</body>
</html>
"#;

const BRIDGE_JS: &str = r#"(() => {
  const proto = location.protocol === "https:" ? "wss://" : "ws://";
  const ctrl = new WebSocket(proto + location.host + "/link");
  ctrl.onmessage = (ev) => {
    const cmd = JSON.parse(ev.data);
    const remote = cmd.protocol ? new WebSocket(cmd.url, cmd.protocol) : new WebSocket(cmd.url);
    remote.binaryType = "arraybuffer";
    let back = null;
    const pendingToBack = [];
    const pendingToRemote = [];
    const closeBoth = () => {
      try { if (back && back.readyState < WebSocket.CLOSING) back.close(); } catch (_) {}
      try { if (remote.readyState < WebSocket.CLOSING) remote.close(); } catch (_) {}
    };
    remote.onmessage = (m) => {
      if (back && back.readyState === WebSocket.OPEN) {
        back.send(m.data);
      } else {
        pendingToBack.push(m.data);
      }
    };
    remote.onopen = () => {
      back = new WebSocket(proto + location.host + "/link?task=" + encodeURIComponent(cmd.task_id));
      back.binaryType = "arraybuffer";
      back.onopen = () => {
        while (pendingToBack.length > 0 && back.readyState === WebSocket.OPEN) {
          back.send(pendingToBack.shift());
        }
        while (pendingToRemote.length > 0 && remote.readyState === WebSocket.OPEN) {
          remote.send(pendingToRemote.shift());
        }
      };
      back.onmessage = (m) => {
        if (remote.readyState === WebSocket.OPEN) {
          remote.send(m.data);
        } else {
          pendingToRemote.push(m.data);
        }
      };
      back.onclose = closeBoth;
      back.onerror = closeBoth;
    };
    remote.onclose = closeBoth;
    remote.onerror = closeBoth;
  };
})();
"#;

#[derive(Serialize, Deserialize)]
struct BridgeDialCommand {
    task_id: String,
    url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    protocol: Option<String>,
}

#[derive(Deserialize, Default)]
struct LinkQuery {
    task: Option<String>,
}

#[derive(Default)]
pub(crate) struct BridgeHub {
    controllers: Mutex<Vec<mpsc::UnboundedSender<String>>>,
    pending_tasks: DashMap<String, oneshot::Sender<DuplexStream>>,
}

/// Browser WebSocket forwarder (`v2ray.core.app.browserforwarder.Config`).
pub struct BrowserForwarderService {
    cfg: BrowserForwarderProtoConfig,
    hub: Arc<BridgeHub>,
    bound_addr: Mutex<Option<SocketAddr>>,
    shutdown_tx: Mutex<Option<oneshot::Sender<()>>>,
}

impl BrowserForwarderService {
    pub fn new(cfg: BrowserForwarderProtoConfig) -> Self {
        Self {
            cfg,
            hub: Arc::new(BridgeHub::default()),
            bound_addr: Mutex::new(None),
            shutdown_tx: Mutex::new(None),
        }
    }

    pub fn bound_addr(&self) -> Option<SocketAddr> {
        *self.bound_addr.lock()
    }

    fn resolve_bind_addr(&self) -> V2Result<Option<SocketAddr>> {
        let trimmed = self.cfg.listen_addr.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }
        let port_raw = if self.cfg.listen_port == 0 {
            54321
        } else {
            self.cfg.listen_port
        };
        let port = u16::try_from(port_raw)
            .map_err(|_| V2Error::config(format!("invalid browserForwarder port `{port_raw}`")))?;
        let ip = match Address::parse(trimmed) {
            Address::Ip(ip) => ip,
            Address::Domain(d) if d.eq_ignore_ascii_case("localhost") => {
                IpAddr::V4(Ipv4Addr::LOCALHOST)
            }
            other => {
                return Err(V2Error::config(format!(
                    "browserForwarder cannot listen on domain `{other}`"
                )))
            }
        };
        Ok(Some(SocketAddr::new(ip, port)))
    }

    pub(crate) fn build_router(hub: Arc<BridgeHub>) -> AxumRouter {
        AxumRouter::new()
            .route(
                "/",
                get(|| async {
                    (
                        StatusCode::OK,
                        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
                        BRIDGE_HTML,
                    )
                }),
            )
            .route(
                "/index.js",
                get(|| async {
                    (
                        StatusCode::OK,
                        [(header::CONTENT_TYPE, "application/javascript; charset=utf-8")],
                        BRIDGE_JS,
                    )
                }),
            )
            .route("/link", get(handle_ws_link))
            .with_state(hub)
    }
}

async fn handle_ws_link(
    State(hub): State<Arc<BridgeHub>>,
    Query(query): Query<LinkQuery>,
    mut req: Request<Body>,
) -> Response<Body> {
    let Some(sec_key) = req
        .headers()
        .get(header::SEC_WEBSOCKET_KEY)
        .and_then(|v| v.to_str().ok())
    else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let accept_key = derive_accept_key(sec_key.as_bytes());
    let on_upgrade = hyper::upgrade::on(&mut req);

    tokio::spawn(async move {
        let Ok(upgraded) = on_upgrade.await else {
            return;
        };
        let socket =
            WebSocketStream::from_raw_socket(TokioIo::new(upgraded), Role::Server, None).await;
        if let Some(task_id) = query.task {
            if let Some((_, waiter)) = hub.pending_tasks.remove(&task_id) {
                let (app_side, bridge_side) = tokio::io::duplex(64 * 1024);
                if waiter.send(app_side).is_ok() {
                    pump_ws_duplex(socket, bridge_side).await;
                }
            }
        } else {
            let (tx, mut rx) = mpsc::unbounded_channel::<String>();
            hub.controllers.lock().push(tx);
            let (mut ws_tx, mut ws_rx) = socket.split();
            loop {
                tokio::select! {
                    Some(cmd_json) = rx.recv() => {
                        if ws_tx.send(WsMessage::Text(cmd_json)).await.is_err() {
                            break;
                        }
                    }
                    incoming = ws_rx.next() => {
                        match incoming {
                            Some(Ok(WsMessage::Close(_))) | None | Some(Err(_)) => break,
                            _ => {}
                        }
                    }
                }
            }
        }
    });

    Response::builder()
        .status(StatusCode::SWITCHING_PROTOCOLS)
        .header(header::CONNECTION, HeaderValue::from_static("Upgrade"))
        .header(header::UPGRADE, HeaderValue::from_static("websocket"))
        .header(header::SEC_WEBSOCKET_ACCEPT, accept_key)
        .body(Body::empty())
        .unwrap()
}

async fn pump_ws_duplex(
    socket: WebSocketStream<TokioIo<hyper::upgrade::Upgraded>>,
    stream: DuplexStream,
) {
    let (mut ws_tx, mut ws_rx) = socket.split();
    let (mut rd, mut wr) = tokio::io::split(stream);

    let to_ws = async move {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            match rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if ws_tx.send(WsMessage::Binary(buf[..n].to_vec())).await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = ws_tx.close().await;
    };

    let from_ws = async move {
        while let Some(Ok(msg)) = ws_rx.next().await {
            match msg {
                WsMessage::Binary(b) => {
                    if wr.write_all(&b).await.is_err() {
                        break;
                    }
                }
                WsMessage::Text(t) => {
                    if wr.write_all(t.as_bytes()).await.is_err() {
                        break;
                    }
                }
                WsMessage::Close(_) => break,
                _ => {}
            }
        }
        let _ = wr.shutdown().await;
    };

    tokio::join!(to_ws, from_ws);
}

#[async_trait]
impl Feature for BrowserForwarderService {
    fn name(&self) -> &'static str {
        "app-browserforwarder"
    }

    async fn start(&self) -> V2Result<()> {
        let Some(addr) = self.resolve_bind_addr()? else {
            return Ok(());
        };
        let listener = TcpListener::bind(addr).await?;
        *self.bound_addr.lock() = Some(listener.local_addr()?);

        let app = Self::build_router(Arc::clone(&self.hub));
        let (tx, rx) = oneshot::channel::<()>();
        *self.shutdown_tx.lock() = Some(tx);

        tokio::spawn(async move {
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    let _ = rx.await;
                })
                .await;
        });
        Ok(())
    }

    async fn close(&self) -> V2Result<()> {
        if let Some(tx) = self.shutdown_tx.lock().take() {
            let _ = tx.send(());
        }
        *self.bound_addr.lock() = None;
        self.hub.pending_tasks.clear();
        self.hub.controllers.lock().clear();
        Ok(())
    }
}

#[async_trait]
impl BrowserForwarder for BrowserForwarderService {
    async fn dial_websocket(
        &self,
        url: &str,
        early_data: Option<&[u8]>,
    ) -> V2Result<BoxedTransportStream> {
        let task_id = uuid::Uuid::new_v4().to_string();
        let protocol = early_data
            .filter(|b| !b.is_empty())
            .map(|b| URL_SAFE_NO_PAD.encode(b));
        let cmd_json = serde_json::to_string(&BridgeDialCommand {
            task_id: task_id.clone(),
            url: url.to_owned(),
            protocol,
        })
        .map_err(|e| V2Error::protocol(e.to_string()))?;

        let (wait_tx, wait_rx) = oneshot::channel::<DuplexStream>();
        self.hub.pending_tasks.insert(task_id.clone(), wait_tx);

        let sent = {
            let mut ctrls = self.hub.controllers.lock();
            let mut ok = false;
            ctrls.retain(|tx| {
                if !ok && tx.send(cmd_json.clone()).is_ok() {
                    ok = true;
                }
                !tx.is_closed()
            });
            ok
        };

        if !sent {
            self.hub.pending_tasks.remove(&task_id);
            return Err(V2Error::NotFound(
                "no active browser tab connected to BrowserForwarder `/link`".into(),
            ));
        }

        match tokio::time::timeout(Duration::from_secs(10), wait_rx).await {
            Ok(Ok(stream)) => Ok(Box::new(stream)),
            _ => {
                self.hub.pending_tasks.remove(&task_id);
                Err(V2Error::Timeout)
            }
        }
    }
}

pub fn register(reg: &mut ComponentRegistry) {
    reg.register_app(
        "v2ray.core.app.browserforwarder.Config",
        |any: &Any, _env: AppEnv, handle: InstanceHandle| -> V2Result<()> {
            let cfg: BrowserForwarderProtoConfig = unpack_any(any)?;
            let svc = Arc::new(BrowserForwarderService::new(cfg));
            handle.add_feature::<dyn BrowserForwarder>(Arc::clone(&svc) as _, svc)
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio_tungstenite::connect_async;

    #[tokio::test]
    async fn test_browser_forwarder_end_to_end_websocket_bridge() {
        let svc = BrowserForwarderService::new(BrowserForwarderProtoConfig {
            listen_addr: "127.0.0.1".into(),
            listen_port: 0, // Wait: 0 in config defaults to 54321 in V4, let's pick ephemeral via router or check!
        });
        // Bind ephemeral port directly on router to avoid fixed-port collisions in CI:
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = BrowserForwarderService::build_router(Arc::clone(&svc.hub));
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        // Simulate browser tab connecting to `/link` control WebSocket:
        let ctrl_url = format!("ws://{addr}/link");
        let (mut ctrl_ws, _) = connect_async(&ctrl_url).await.unwrap();

        let browser_sim = tokio::spawn(async move {
            if let Some(Ok(tokio_tungstenite::tungstenite::Message::Text(txt))) =
                ctrl_ws.next().await
            {
                let cmd: BridgeDialCommand = serde_json::from_str(&txt).unwrap();
                assert_eq!(cmd.url, "wss://target.example/ws");
                let relay_url = format!("ws://{addr}/link?task={}", cmd.task_id);
                let (mut relay_ws, _) = connect_async(&relay_url).await.unwrap();
                if let Some(Ok(tokio_tungstenite::tungstenite::Message::Binary(ping))) =
                    relay_ws.next().await
                {
                    assert_eq!(ping, b"hello-via-browser");
                    relay_ws
                        .send(tokio_tungstenite::tungstenite::Message::Binary(
                            b"pong-from-browser".to_vec(),
                        ))
                        .await
                        .unwrap();
                }
            }
        });

        let mut stream = svc
            .dial_websocket("wss://target.example/ws", Some(b"early"))
            .await
            .unwrap();
        stream.write_all(b"hello-via-browser").await.unwrap();
        let mut reply = [0u8; 17];
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"pong-from-browser");
        browser_sim.await.unwrap();
    }

    #[test]
    fn test_rev_p0_36_bridge_js_waits_for_remote_onopen_and_queues_early_messages() {
        let onopen_pos = BRIDGE_JS
            .find("remote.onopen")
            .expect("BRIDGE_JS must define remote.onopen");
        let back_ws_pos = BRIDGE_JS
            .find("new WebSocket(proto + location.host + \"/link?task=\"")
            .expect("BRIDGE_JS must open back WebSocket");
        assert!(
            back_ws_pos > onopen_pos,
            "back WebSocket must only open inside remote.onopen"
        );
        assert!(BRIDGE_JS.contains("pendingToBack"));
        assert!(BRIDGE_JS.contains("pendingToRemote"));
        assert!(BRIDGE_JS.contains("WebSocket.OPEN"));
    }
}
