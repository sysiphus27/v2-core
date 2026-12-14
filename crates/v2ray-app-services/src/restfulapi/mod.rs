use async_trait::async_trait;
use axum::{
    body::Body,
    extract::{Path, State},
    http::{header, Request, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::get,
    Json, Router as AxumRouter,
};
use parking_lot::Mutex;
use prost_types::Any;
use serde::Serialize;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use subtle::ConstantTimeEq;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use v2ray_common::{Address, V2Error, V2Result};
use v2ray_core::{
    AppEnv, ComponentRegistry, Feature, FeatureSlotTag, InstanceHandle, Observatory, StatsManager,
};
use v2ray_proto::unpack_any;
use v2ray_proto::v2ray::app::restfulapi::Config as RestfulApiProtoConfig;

pub trait RestfulApiSlot: Feature {
    fn bound_addr(&self) -> Option<SocketAddr>;
}

impl FeatureSlotTag for dyn RestfulApiSlot {
    const SLOT_NAME: &'static str = "v2ray.app.restfulapi.Service";
}

#[derive(Clone)]
struct ApiState {
    handle: InstanceHandle,
    auth_token: Arc<str>,
}

#[derive(Serialize)]
struct VersionResponse {
    version: &'static str,
}

#[derive(Serialize)]
struct StatsBoundResponse {
    uplink: i64,
    downlink: i64,
}

#[derive(Serialize)]
struct BurstPingJson {
    all_count: u32,
    fail_count: u32,
    deviation_ns: u64,
    average_ns: u64,
    max_ns: u64,
    min_ns: u64,
}

#[derive(Serialize)]
struct OutboundHealthJson {
    outbound_tag: String,
    alive: bool,
    delay: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_error_reason: Option<String>,
    last_try_time: i64,
    last_seen_time: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    health_ping: Option<BurstPingJson>,
}

#[derive(Serialize)]
struct ObservatoryStatusResponse {
    status: Vec<OutboundHealthJson>,
}

/// RESTful HTTP control-plane & observatory/stats endpoint service (`v2ray.app.restfulapi.Config`).
///
/// Security fix over Go `app/restfulapi/restful_api.go:54-80`:
/// Go defines `TokenAuthMiddleware` checking `Authorization: Bearer <auth_token>` on lines 54-69,
/// but never attaches it to `chi.NewRouter()` in `start()`. Here, whenever `config.auth_token`
/// is non-empty, constant-time Bearer token validation is enforced on all API routes (while
/// leaving `/ping` unauthenticated for container liveness probes, matching `chi/middleware.Heartbeat`).
pub struct RestfulApiService {
    cfg: RestfulApiProtoConfig,
    handle: InstanceHandle,
    bound_addr: Mutex<Option<SocketAddr>>,
    shutdown_tx: Mutex<Option<oneshot::Sender<()>>>,
}

impl RestfulApiService {
    pub fn new(cfg: RestfulApiProtoConfig, handle: InstanceHandle) -> Self {
        Self {
            cfg,
            handle,
            bound_addr: Mutex::new(None),
            shutdown_tx: Mutex::new(None),
        }
    }

    fn resolve_bind_addr(&self) -> V2Result<SocketAddr> {
        let port = u16::try_from(self.cfg.listen_port).map_err(|_| {
            V2Error::config(format!("invalid restfulapi port `{}`", self.cfg.listen_port))
        })?;
        let ip = if self.cfg.listen_addr.trim().is_empty() {
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        } else {
            match Address::parse(&self.cfg.listen_addr) {
                Address::Ip(ip) => ip,
                Address::Domain(d) if d.eq_ignore_ascii_case("localhost") => {
                    IpAddr::V4(Ipv4Addr::LOCALHOST)
                }
                other => {
                    return Err(V2Error::config(format!(
                        "restfulapi cannot listen on domain address `{other}`"
                    )))
                }
            }
        };
        Ok(SocketAddr::new(ip, port))
    }

    pub fn build_router(handle: InstanceHandle, auth_token: &str) -> AxumRouter {
        let state = ApiState {
            handle,
            auth_token: Arc::from(auth_token),
        };

        let protected = AxumRouter::new()
            .route("/version", get(handle_version))
            .route("/v1/:bound_type/:tag/stats", get(handle_tag_stats))
            .route("/v1/observatory", get(handle_observatory))
            .route("/observatory", get(handle_observatory))
            .route_layer(middleware::from_fn_with_state(
                state.clone(),
                bearer_auth_middleware,
            ));

        AxumRouter::new()
            .route("/ping", get(|| async { "." }))
            .merge(protected)
            .with_state(state)
    }
}

async fn bearer_auth_middleware(
    State(state): State<ApiState>,
    req: Request<Body>,
    next: Next,
) -> Response {
    if state.auth_token.is_empty() {
        return next.run(req).await;
    }

    let authorized = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .and_then(|s| s.split_once(' '))
        .is_some_and(|(scheme, token)| {
            scheme == "Bearer"
                && token.len() == state.auth_token.len()
                && bool::from(token.as_bytes().ct_eq(state.auth_token.as_bytes()))
        });

    if !authorized {
        return (StatusCode::UNAUTHORIZED, Json(serde_json::json!({}))).into_response();
    }
    next.run(req).await
}

async fn handle_version() -> impl IntoResponse {
    Json(VersionResponse {
        version: env!("CARGO_PKG_VERSION"),
    })
}

async fn handle_tag_stats(
    State(state): State<ApiState>,
    Path((bound_type, tag)): Path<(String, String)>,
) -> Response {
    if (bound_type != "inbounds" && bound_type != "outbounds")
        || tag.is_empty()
        || tag.len() > 255
    {
        return (StatusCode::UNPROCESSABLE_ENTITY, Json(serde_json::json!({}))).into_response();
    }

    let Some(stats) = state.handle.get_feature::<dyn StatsManager>() else {
        return (StatusCode::NOT_FOUND, Json(serde_json::json!({}))).into_response();
    };

    let singular = &bound_type[..bound_type.len() - 1];
    let up_name = format!("{singular}>>>{tag}>>>traffic>>>uplink");
    let down_name = format!("{singular}>>>{tag}>>>traffic>>>downlink");

    let (Some(up), Some(down)) = (stats.get_counter(&up_name), stats.get_counter(&down_name))
    else {
        return (StatusCode::NOT_FOUND, Json(serde_json::json!({}))).into_response();
    };

    (
        StatusCode::OK,
        Json(StatsBoundResponse {
            uplink: up.value(),
            downlink: down.value(),
        }),
    )
        .into_response()
}

async fn handle_observatory(State(state): State<ApiState>) -> Response {
    let Some(obs) = state.handle.get_feature::<dyn Observatory>() else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "observatory not configured" })),
        )
            .into_response();
    };

    match obs.get_observation().await {
        Ok(items) => {
            let status = items
                .into_iter()
                .map(|s| OutboundHealthJson {
                    outbound_tag: s.outbound_tag.to_string(),
                    alive: s.alive,
                    delay: s.delay_ms,
                    last_error_reason: s.last_error_reason,
                    last_try_time: s.last_try_time,
                    last_seen_time: s.last_seen_time,
                    health_ping: s.health_ping.map(|hp| BurstPingJson {
                        all_count: hp.all_count,
                        fail_count: hp.fail_count,
                        deviation_ns: hp.deviation_ns,
                        average_ns: hp.average_ns,
                        max_ns: hp.max_ns,
                        min_ns: hp.min_ns,
                    }),
                })
                .collect();
            (StatusCode::OK, Json(ObservatoryStatusResponse { status })).into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

impl RestfulApiSlot for RestfulApiService {
    fn bound_addr(&self) -> Option<SocketAddr> {
        *self.bound_addr.lock()
    }
}

#[async_trait]
impl Feature for RestfulApiService {
    fn name(&self) -> &'static str {
        "app-restfulapi"
    }

    async fn start(&self) -> V2Result<()> {
        let addr = self.resolve_bind_addr()?;
        let listener = TcpListener::bind(addr).await?;
        let local = listener.local_addr()?;
        *self.bound_addr.lock() = Some(local);

        let app = Self::build_router(self.handle.clone(), &self.cfg.auth_token);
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
        Ok(())
    }
}

pub fn register(reg: &mut ComponentRegistry) {
    reg.register_app(
        "v2ray.app.restfulapi.Config",
        |any: &Any, _env: AppEnv, handle: InstanceHandle| -> V2Result<()> {
            let cfg: RestfulApiProtoConfig = unpack_any(any)?;
            let svc = Arc::new(RestfulApiService::new(cfg, handle.clone()));
            handle.add_feature::<dyn RestfulApiSlot>(Arc::clone(&svc) as _, svc)
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt;
    use tower::ServiceExt;
    use v2ray_core::{Instance, OutboundHealthStatus};
    use v2ray_proto::v2ray::core::Config as MasterConfig;

    struct DummyObs;

    #[async_trait]
    impl Feature for DummyObs {
        fn name(&self) -> &'static str {
            "dummy-obs"
        }
    }

    #[async_trait]
    impl Observatory for DummyObs {
        async fn get_observation(&self) -> V2Result<Vec<OutboundHealthStatus>> {
            Ok(vec![OutboundHealthStatus {
                outbound_tag: Arc::from("proxy-a"),
                alive: true,
                delay_ms: 42,
                last_error_reason: None,
                last_try_time: 100,
                last_seen_time: 100,
                health_ping: None,
            }])
        }
    }

    #[tokio::test]
    async fn test_restfulapi_bearer_auth_stats_and_observatory_json() {
        let reg = Arc::new(ComponentRegistry::new());
        let inst = Instance::new(MasterConfig::default(), reg).await.unwrap();
        let obs = Arc::new(DummyObs);
        inst.handle()
            .add_feature::<dyn Observatory>(Arc::clone(&obs) as _, obs)
            .unwrap();
        let stats = inst.get_feature::<dyn StatsManager>().unwrap();
        stats
            .register_counter("outbound>>>proxy-a>>>traffic>>>uplink")
            .unwrap()
            .add(500);
        stats
            .register_counter("outbound>>>proxy-a>>>traffic>>>downlink")
            .unwrap()
            .add(1500);

        let router = RestfulApiService::build_router(inst.handle(), "secret-token");

        // 1. `/ping` works without auth
        let resp_ping = router
            .clone()
            .oneshot(Request::builder().uri("/ping").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp_ping.status(), StatusCode::OK);

        // 2. `/v1/observatory` without Bearer token -> 401 Unauthorized
        let resp_unauth = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/v1/observatory")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_unauth.status(), StatusCode::UNAUTHORIZED);

        // 3. `/v1/observatory` with valid Bearer token -> 200 OK JSON
        let resp_obs = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/v1/observatory")
                    .header(header::AUTHORIZATION, "Bearer secret-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_obs.status(), StatusCode::OK);
        let body_bytes = resp_obs.into_body().collect().await.unwrap().to_bytes();
        let val: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
        assert_eq!(val["status"][0]["outbound_tag"], "proxy-a");
        assert_eq!(val["status"][0]["delay"], 42);

        // 4. `/v1/outbounds/proxy-a/stats` with valid Bearer token -> traffic stats JSON
        let resp_stats = router
            .oneshot(
                Request::builder()
                    .uri("/v1/outbounds/proxy-a/stats")
                    .header(header::AUTHORIZATION, "Bearer secret-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_stats.status(), StatusCode::OK);
        let stats_bytes = resp_stats.into_body().collect().await.unwrap().to_bytes();
        let sval: serde_json::Value = serde_json::from_slice(&stats_bytes).unwrap();
        assert_eq!(sval["uplink"], 500);
        assert_eq!(sval["downlink"], 1500);
    }
}
