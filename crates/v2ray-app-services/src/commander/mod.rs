use crate::log::LogController;
use crate::observatory::{health_to_proto_status, TaggedObservatoryRegistry};
use crate::subscription::SubscriptionController;
use async_trait::async_trait;
use axum::{
    body::Body as AxumBody,
    http::{header, Request as HttpRequest, Response as HttpResponse, StatusCode},
    response::IntoResponse,
};
use base64::{engine::general_purpose::STANDARD as B64_STD, Engine};
use dashmap::DashMap;
use http_body_util::BodyExt;
use hyper_util::{
    rt::{TokioExecutor, TokioIo},
    server::conn::auto::Builder as HyperAutoBuilder,
    service::TowerToHyperService,
};
use parking_lot::Mutex;
use prost::Message;
use prost_types::Any;
use regex::Regex;
use std::collections::HashMap;
use std::io::{self, Cursor, Read};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Instant;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, oneshot};
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Response, Status};
use tower::ServiceExt;
use v2ray_common::{Link, LinkAsyncStream, Network, SessionContext, V2Error, V2Result};
use v2ray_core::{
    AppEnv, ComponentRegistry, Feature, FeatureSlotTag, InboundManager, InstanceHandle,
    InstanceManagement, Observatory, OutboundHandler, OutboundManager, Router, RoutingContext,
    StatsManager,
};
use v2ray_proto::{pack_any, strip_type_url, unpack_any};
use v2ray_proto::v2ray::core::app::{
    commander::{
        webcommander::Config as WebCommanderProtoConfig, Config as CommanderProtoConfig,
        ReflectionConfig, SimplifiedConfig as CommanderSimplifiedConfig,
    },
    instman::command::{
        instance_management_service_server::{
            InstanceManagementService, InstanceManagementServiceServer,
        },
        AddInstanceReq, AddInstanceResp, Config as InstmanSvcConfig, ListInstanceReq,
        ListInstanceResp, StartInstanceReq, StartInstanceResp,
    },
    log::command::{
        logger_service_server::{LoggerService, LoggerServiceServer},
        Config as LoggerSvcConfig, FollowLogRequest, FollowLogResponse, RestartLoggerRequest,
        RestartLoggerResponse,
    },
    observatory::{
        command::{
            observatory_service_server::{ObservatoryService, ObservatoryServiceServer},
            Config as ObservatorySvcConfig, GetOutboundStatusRequest, GetOutboundStatusResponse,
        },
        ObservationResult,
    },
    proxyman::command::{
        handler_service_server::{HandlerService, HandlerServiceServer},
        AddInboundRequest, AddInboundResponse, AddOutboundRequest, AddOutboundResponse,
        AddUserOperation, AlterInboundRequest, AlterInboundResponse, AlterOutboundRequest,
        AlterOutboundResponse, Config as ProxymanSvcConfig, RemoveInboundRequest,
        RemoveInboundResponse, RemoveOutboundRequest, RemoveOutboundResponse, RemoveUserOperation,
    },
    router::command::{
        routing_service_server::{RoutingService, RoutingServiceServer},
        BalancerMsg, Config as RouterSvcConfig, GetBalancerInfoRequest, GetBalancerInfoResponse,
        OverrideBalancerTargetRequest, OverrideBalancerTargetResponse, OverrideInfo,
        PrincipleTargetInfo, RoutingContext as ProtoRoutingContext, SubscribeRoutingStatsRequest,
        TestRouteRequest,
    },
    stats::command::{
        stats_service_server::{StatsService, StatsServiceServer},
        Config as StatsSvcConfig, GetStatsRequest, GetStatsResponse, QueryStatsRequest,
        QueryStatsResponse, Stat as ProtoStat, SysStatsRequest, SysStatsResponse,
    },
    subscription::subscriptionmanager::command::{
        subscription_manager_service_server::{
            SubscriptionManagerService, SubscriptionManagerServiceServer,
        },
        AddTrackedSubscriptionRequest, AddTrackedSubscriptionResponse,
        Config as SubscriptionSvcConfig, GetTrackedSubscriptionStatusRequest,
        GetTrackedSubscriptionStatusResponse, ListTrackedSubscriptionRequest,
        ListTrackedSubscriptionResponse, RemoveTrackedSubscriptionRequest,
        RemoveTrackedSubscriptionResponse, UpdateTrackedSubscriptionRequest,
        UpdateTrackedSubscriptionResponse,
    },
};

pub trait CommanderSlot: Feature {
    fn enabled_services(&self) -> &[Any];
}
impl FeatureSlotTag for dyn CommanderSlot {
    const SLOT_NAME: &'static str = "v2ray.core.app.commander.Service";
}

pub trait WebCommanderSlot: Feature {}
impl FeatureSlotTag for dyn WebCommanderSlot {
    const SLOT_NAME: &'static str = "v2ray.core.app.commander.WebCommander";
}

/// Adapts a V2Ray `LinkAsyncStream` into a `tonic::transport::server::Connected` stream,
/// notifying `OutboundHandler::dispatch` when the HTTP/2 connection finishes.
struct CommanderLinkStream {
    inner: LinkAsyncStream,
    _on_drop: oneshot::Sender<()>,
}

impl tonic::transport::server::Connected for CommanderLinkStream {
    type ConnectInfo = ();
    fn connect_info(&self) -> Self::ConnectInfo {}
}

impl AsyncRead for CommanderLinkStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for CommanderLinkStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

struct VirtualGrpcOutbound {
    tag: String,
    conn_tx: mpsc::Sender<io::Result<CommanderLinkStream>>,
}

#[async_trait]
impl OutboundHandler for VirtualGrpcOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    async fn start(&self) -> V2Result<()> {
        Ok(())
    }

    async fn close(&self) -> V2Result<()> {
        Ok(())
    }

    async fn dispatch(&self, _ctx: SessionContext, link: Link) -> V2Result<()> {
        let (done_tx, done_rx) = oneshot::channel::<()>();
        let stream = CommanderLinkStream {
            inner: LinkAsyncStream::new(link),
            _on_drop: done_tx,
        };
        self.conn_tx
            .send(Ok(stream))
            .await
            .map_err(|_| V2Error::PipeClosed)?;
        let _ = done_rx.await;
        Ok(())
    }
}

// ============================================================================
// 7 gRPC Service Implementations
// ============================================================================

#[derive(Clone)]
struct GrpcHandlerSvc {
    handle: InstanceHandle,
}

#[tonic::async_trait]
impl HandlerService for GrpcHandlerSvc {
    async fn add_inbound(
        &self,
        request: Request<AddInboundRequest>,
    ) -> Result<Response<AddInboundResponse>, Status> {
        let cfg = request
            .into_inner()
            .inbound
            .ok_or_else(|| Status::invalid_argument("missing inbound config"))?;
        let im = self
            .handle
            .get_feature::<dyn InboundManager>()
            .ok_or_else(|| Status::unavailable("InboundManager not available"))?;
        im.build_and_add_handler(&cfg)
            .await
            .map_err(v2err_to_status)?;
        Ok(Response::new(AddInboundResponse {}))
    }

    async fn remove_inbound(
        &self,
        request: Request<RemoveInboundRequest>,
    ) -> Result<Response<RemoveInboundResponse>, Status> {
        let tag = request.into_inner().tag;
        if tag.is_empty() {
            return Err(Status::invalid_argument("inbound tag must not be empty"));
        }
        let im = self
            .handle
            .get_feature::<dyn InboundManager>()
            .ok_or_else(|| Status::unavailable("InboundManager not available"))?;
        im.remove_handler(&tag).await.map_err(v2err_to_status)?;
        self.handle
            .drop_proxy_environment(&format!("i{tag}"))
            .await;
        Ok(Response::new(RemoveInboundResponse {}))
    }

    async fn alter_inbound(
        &self,
        request: Request<AlterInboundRequest>,
    ) -> Result<Response<AlterInboundResponse>, Status> {
        let req = request.into_inner();
        let op_any = req
            .operation
            .ok_or_else(|| Status::invalid_argument("missing alter operation"))?;
        let im = self
            .handle
            .get_feature::<dyn InboundManager>()
            .ok_or_else(|| Status::unavailable("InboundManager not available"))?;
        let handler = im
            .get_handler(&req.tag)
            .await
            .ok_or_else(|| Status::not_found(format!("inbound `{}` not found", req.tag)))?;
        let (proxy, _, _) = handler
            .get_random_inbound_proxy()
            .ok_or_else(|| Status::unimplemented("inbound handler does not expose InboundProxy"))?;
        let user_mgr = proxy
            .user_manager()
            .ok_or_else(|| Status::unimplemented("inbound proxy does not implement UserManager"))?;

        match strip_type_url(&op_any.type_url) {
            "v2ray.core.app.proxyman.command.AddUserOperation" => {
                let op: AddUserOperation =
                    unpack_any(&op_any).map_err(|e| Status::invalid_argument(e.to_string()))?;
                let user = op
                    .user
                    .ok_or_else(|| Status::invalid_argument("missing user in AddUserOperation"))?;
                user_mgr.add_user(&user).map_err(v2err_to_status)?;
            }
            "v2ray.core.app.proxyman.command.RemoveUserOperation" => {
                let op: RemoveUserOperation =
                    unpack_any(&op_any).map_err(|e| Status::invalid_argument(e.to_string()))?;
                user_mgr
                    .remove_user(&op.email)
                    .map_err(v2err_to_status)?;
            }
            other => {
                return Err(Status::unimplemented(format!(
                    "unsupported AlterInbound operation `{other}`"
                )))
            }
        }
        Ok(Response::new(AlterInboundResponse {}))
    }

    async fn add_outbound(
        &self,
        request: Request<AddOutboundRequest>,
    ) -> Result<Response<AddOutboundResponse>, Status> {
        let cfg = request
            .into_inner()
            .outbound
            .ok_or_else(|| Status::invalid_argument("missing outbound config"))?;
        let om = self
            .handle
            .get_feature::<dyn OutboundManager>()
            .ok_or_else(|| Status::unavailable("OutboundManager not available"))?;
        om.build_and_add_handler(&cfg)
            .await
            .map_err(v2err_to_status)?;
        Ok(Response::new(AddOutboundResponse {}))
    }

    async fn remove_outbound(
        &self,
        request: Request<RemoveOutboundRequest>,
    ) -> Result<Response<RemoveOutboundResponse>, Status> {
        let tag = request.into_inner().tag;
        if tag.is_empty() {
            return Err(Status::invalid_argument("outbound tag must not be empty"));
        }
        let om = self
            .handle
            .get_feature::<dyn OutboundManager>()
            .ok_or_else(|| Status::unavailable("OutboundManager not available"))?;
        om.remove_handler(&tag).await.map_err(v2err_to_status)?;
        self.handle
            .drop_proxy_environment(&format!("o{tag}"))
            .await;
        Ok(Response::new(RemoveOutboundResponse {}))
    }

    async fn alter_outbound(
        &self,
        _request: Request<AlterOutboundRequest>,
    ) -> Result<Response<AlterOutboundResponse>, Status> {
        Ok(Response::new(AlterOutboundResponse {}))
    }
}

#[derive(Clone)]
struct GrpcStatsSvc {
    handle: InstanceHandle,
    started_at: Instant,
}

#[tonic::async_trait]
impl StatsService for GrpcStatsSvc {
    async fn get_stats(
        &self,
        request: Request<GetStatsRequest>,
    ) -> Result<Response<GetStatsResponse>, Status> {
        let req = request.into_inner();
        let stats = self
            .handle
            .get_feature::<dyn StatsManager>()
            .ok_or_else(|| Status::unavailable("StatsManager not available"))?;
        let counter = stats
            .get_counter(&req.name)
            .ok_or_else(|| Status::not_found(format!("counter `{}` not found", req.name)))?;
        let value = if req.reset {
            counter.set(0)
        } else {
            counter.value()
        };
        Ok(Response::new(GetStatsResponse {
            stat: Some(ProtoStat {
                name: req.name,
                value,
            }),
        }))
    }

    async fn query_stats(
        &self,
        request: Request<QueryStatsRequest>,
    ) -> Result<Response<QueryStatsResponse>, Status> {
        let req = request.into_inner();
        let stats = self
            .handle
            .get_feature::<dyn StatsManager>()
            .ok_or_else(|| Status::unavailable("StatsManager not available"))?;

        let mut patterns = req.patterns;
        if patterns.is_empty() && !req.pattern.is_empty() {
            patterns.push(req.pattern);
        }

        let mut compiled_regexes = Vec::new();
        if req.regexp {
            for p in &patterns {
                compiled_regexes.push(
                    Regex::new(p)
                        .map_err(|e| Status::invalid_argument(format!("invalid regex `{p}`: {e}")))?,
                );
            }
        }

        let mut stat = Vec::new();
        stats.visit_counters(&mut |name, counter| {
            let matched = if patterns.is_empty() {
                true
            } else if req.regexp {
                compiled_regexes.iter().any(|re| re.is_match(name))
            } else {
                patterns.iter().any(|p| name.contains(p.as_str()))
            };
            if matched {
                let value = if req.reset {
                    counter.set(0)
                } else {
                    counter.value()
                };
                stat.push(ProtoStat {
                    name: name.to_owned(),
                    value,
                });
            }
            true
        });
        stat.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(Response::new(QueryStatsResponse { stat }))
    }

    async fn get_sys_stats(
        &self,
        _request: Request<SysStatsRequest>,
    ) -> Result<Response<SysStatsResponse>, Status> {
        let (rss_bytes, vm_bytes) = read_linux_proc_memory();
        Ok(Response::new(SysStatsResponse {
            num_goroutine: tokio::runtime::Handle::try_current()
                .map(|h| h.metrics().num_workers() as u32)
                .unwrap_or(1),
            num_gc: 0,
            alloc: rss_bytes,
            total_alloc: rss_bytes,
            sys: vm_bytes,
            mallocs: 0,
            frees: 0,
            live_objects: 0,
            pause_total_ns: 0,
            uptime: self.started_at.elapsed().as_secs() as u32,
        }))
    }
}

fn read_linux_proc_memory() -> (u64, u64) {
    // Parse `/proc/self/status` `VmRSS:` and `VmSize:` (reported in KiB regardless of kernel page size).
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        let mut rss_kib = None;
        let mut vm_kib = None;
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("VmRSS:") {
                rss_kib = rest
                    .split_whitespace()
                    .next()
                    .and_then(|s| s.parse::<u64>().ok());
            } else if let Some(rest) = line.strip_prefix("VmSize:") {
                vm_kib = rest
                    .split_whitespace()
                    .next()
                    .and_then(|s| s.parse::<u64>().ok());
            }
            if rss_kib.is_some() && vm_kib.is_some() {
                break;
            }
        }
        if rss_kib.is_some() || vm_kib.is_some() {
            return (
                rss_kib.unwrap_or(0).saturating_mul(1024),
                vm_kib.unwrap_or(0).saturating_mul(1024),
            );
        }
    }

    // Fallback: `/proc/self/statm` with kernel page size read from `/proc/self/smaps` (`KernelPageSize:`).
    if let Ok(statm) = std::fs::read_to_string("/proc/self/statm") {
        let page_size = std::fs::read_to_string("/proc/self/smaps")
            .ok()
            .and_then(|smaps| {
                smaps.lines().find_map(|line| {
                    line.strip_prefix("KernelPageSize:")
                        .and_then(|rest| rest.split_whitespace().next())
                        .and_then(|v| v.parse::<u64>().ok())
                        .map(|kib| kib.saturating_mul(1024))
                })
            })
            .filter(|&ps| ps > 0)
            .unwrap_or(4096);

        let mut parts = statm.split_whitespace();
        let vm_pages = parts
            .next()
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        let rss_pages = parts
            .next()
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        return (
            rss_pages.saturating_mul(page_size),
            vm_pages.saturating_mul(page_size),
        );
    }
    (0, 0)
}

#[derive(Clone)]
struct GrpcRoutingSvc {
    handle: InstanceHandle,
    overrides: Arc<DashMap<String, String>>,
}

#[tonic::async_trait]
impl RoutingService for GrpcRoutingSvc {
    type SubscribeRoutingStatsStream = ReceiverStream<Result<ProtoRoutingContext, Status>>;

    async fn subscribe_routing_stats(
        &self,
        _request: Request<SubscribeRoutingStatsRequest>,
    ) -> Result<Response<Self::SubscribeRoutingStatsStream>, Status> {
        let (tx, rx) = mpsc::channel(64);
        if let Some(stats) = self.handle.get_feature::<dyn StatsManager>() {
            if let Some(ch) = stats.get_channel("v2ray.core.app.router.RouteStats") {
                let mut sub = ch.subscribe();
                tokio::spawn(async move {
                    while let Ok(encoded_b64) = sub.recv().await {
                        if let Ok(bytes) = B64_STD.decode(encoded_b64.as_bytes()) {
                            if let Ok(ctx_pb) = ProtoRoutingContext::decode(bytes.as_slice()) {
                                if tx.send(Ok(ctx_pb)).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        }
        Ok(Response::new(ReceiverStream::new(rx)))
    }

    async fn test_route(
        &self,
        request: Request<TestRouteRequest>,
    ) -> Result<Response<ProtoRoutingContext>, Status> {
        let req = request.into_inner();
        let router = self
            .handle
            .get_feature::<dyn Router>()
            .ok_or_else(|| Status::unavailable("Router feature not available"))?;

        let pb_in = req.routing_context.unwrap_or_default();
        let mut rctx = RoutingContext {
            inbound_tag: (!pb_in.inbound_tag.is_empty())
                .then(|| Arc::from(pb_in.inbound_tag.as_str())),
            source_ips: parse_proto_ip_list(&pb_in.source_i_ps),
            source_port: pb_in.source_port as u16,
            target_domain: (!pb_in.target_domain.is_empty())
                .then(|| Arc::from(pb_in.target_domain.as_str())),
            target_ips: parse_proto_ip_list(&pb_in.target_i_ps),
            target_port: pb_in.target_port as u16,
            network: Network::from_proto(pb_in.network),
            protocol: (!pb_in.protocol.is_empty()).then(|| Arc::from(pb_in.protocol.as_str())),
            user: (!pb_in.user.is_empty()).then(|| Arc::from(pb_in.user.as_str())),
            attributes: pb_in.attributes.clone(),
            skip_dns_resolve: false,
        };

        let picked = router
            .pick_route(&mut rctx)
            .await
            .map_err(v2err_to_status)?;

        let final_target = picked.target_tag.to_string();
        let mut group_tags = Vec::new();
        if let Some(btag) = &picked.balancing_tag {
            group_tags.push(btag.to_string());
        }

        let mut out = pb_in;
        out.outbound_tag = final_target;
        out.outbound_group_tags = group_tags;
        for (k, v) in picked.set_attributes {
            out.attributes.insert(k, v);
        }
        Ok(Response::new(out))
    }

    async fn get_balancer_info(
        &self,
        request: Request<GetBalancerInfoRequest>,
    ) -> Result<Response<GetBalancerInfoResponse>, Status> {
        let tag = request.into_inner().tag;
        let router = self
            .handle
            .get_feature::<dyn Router>()
            .ok_or_else(|| Status::unavailable("Router feature not available"))?;
        let principle_tags = router
            .get_balancer_info(&tag)
            .await
            .map_err(v2err_to_status)?;
        let ov = self
            .overrides
            .get(&tag)
            .map(|v| OverrideInfo { target: v.clone() });

        Ok(Response::new(GetBalancerInfoResponse {
            balancer: Some(BalancerMsg {
                r#override: ov,
                principle_target: Some(PrincipleTargetInfo {
                    tag: principle_tags,
                }),
            }),
        }))
    }

    async fn override_balancer_target(
        &self,
        request: Request<OverrideBalancerTargetRequest>,
    ) -> Result<Response<OverrideBalancerTargetResponse>, Status> {
        let req = request.into_inner();
        let router = self
            .handle
            .get_feature::<dyn Router>()
            .ok_or_else(|| Status::unavailable("Router feature not available"))?;
        router
            .override_balancer_target(&req.balancer_tag, &req.target)
            .await
            .map_err(v2err_to_status)?;
        if req.target.is_empty() {
            self.overrides.remove(&req.balancer_tag);
        } else {
            self.overrides.insert(req.balancer_tag, req.target);
        }
        Ok(Response::new(OverrideBalancerTargetResponse {}))
    }
}

fn parse_proto_ip_list(raw_list: &[Vec<u8>]) -> Vec<IpAddr> {
    let mut out = Vec::with_capacity(raw_list.len());
    for b in raw_list {
        match b.len() {
            4 => {
                let arr: [u8; 4] = b.as_slice().try_into().unwrap();
                out.push(IpAddr::V4(Ipv4Addr::from(arr)));
            }
            16 => {
                let arr: [u8; 16] = b.as_slice().try_into().unwrap();
                out.push(IpAddr::V6(Ipv6Addr::from(arr)));
            }
            _ => {}
        }
    }
    out
}

#[derive(Clone)]
struct GrpcLoggerSvc {
    handle: InstanceHandle,
}

#[tonic::async_trait]
impl LoggerService for GrpcLoggerSvc {
    type FollowLogStream = ReceiverStream<Result<FollowLogResponse, Status>>;

    async fn restart_logger(
        &self,
        _request: Request<RestartLoggerRequest>,
    ) -> Result<Response<RestartLoggerResponse>, Status> {
        if let Some(ctrl) = self.handle.get_feature::<dyn LogController>() {
            ctrl.restart_logger().map_err(v2err_to_status)?;
        }
        Ok(Response::new(RestartLoggerResponse {}))
    }

    async fn follow_log(
        &self,
        _request: Request<FollowLogRequest>,
    ) -> Result<Response<Self::FollowLogStream>, Status> {
        let ctrl = self
            .handle
            .get_feature::<dyn LogController>()
            .ok_or_else(|| Status::unavailable("LogService not registered"))?;
        let mut rx_bcast = ctrl.subscribe_logs();
        let (tx, rx) = mpsc::channel(128);
        tokio::spawn(async move {
            while let Ok(message) = rx_bcast.recv().await {
                if tx.send(Ok(FollowLogResponse { message })).await.is_err() {
                    break;
                }
            }
        });
        Ok(Response::new(ReceiverStream::new(rx)))
    }
}

#[derive(Clone)]
struct GrpcObservatorySvc {
    handle: InstanceHandle,
}

#[tonic::async_trait]
impl ObservatoryService for GrpcObservatorySvc {
    async fn get_outbound_status(
        &self,
        request: Request<GetOutboundStatusRequest>,
    ) -> Result<Response<GetOutboundStatusResponse>, Status> {
        let tag = request.into_inner().tag;
        let items = if !tag.is_empty() {
            if let Some(obs) = self.handle.get_feature::<dyn Observatory>() {
                obs.get_observation_for_tag(&tag)
                    .await
                    .map_err(v2err_to_status)?
            } else if let Some(tagged) = self.handle.get_feature::<dyn TaggedObservatoryRegistry>() {
                tagged
                    .get_tagged_observation(&tag)
                    .await
                    .map_err(v2err_to_status)?
            } else {
                return Err(Status::unavailable("Observatory not registered"));
            }
        } else {
            let obs = self
                .handle
                .get_feature::<dyn Observatory>()
                .ok_or_else(|| Status::unavailable("Observatory not registered"))?;
            obs.get_observation().await.map_err(v2err_to_status)?
        };

        let status = ObservationResult {
            status: items.iter().map(health_to_proto_status).collect(),
        };
        Ok(Response::new(GetOutboundStatusResponse {
            status: Some(status),
        }))
    }
}

#[derive(Clone)]
struct GrpcInstmanSvc {
    handle: InstanceHandle,
}

#[tonic::async_trait]
impl InstanceManagementService for GrpcInstmanSvc {
    async fn list_instance(
        &self,
        _request: Request<ListInstanceReq>,
    ) -> Result<Response<ListInstanceResp>, Status> {
        let mgr = self
            .handle
            .get_feature::<dyn InstanceManagement>()
            .ok_or_else(|| Status::unavailable("InstanceManagement not registered"))?;
        let name = mgr.list_instances().await.map_err(v2err_to_status)?;
        Ok(Response::new(ListInstanceResp { name }))
    }

    async fn add_instance(
        &self,
        request: Request<AddInstanceReq>,
    ) -> Result<Response<AddInstanceResp>, Status> {
        let req = request.into_inner();
        let mgr = self
            .handle
            .get_feature::<dyn InstanceManagement>()
            .ok_or_else(|| Status::unavailable("InstanceManagement not registered"))?;
        let raw_cfg = B64_STD
            .decode(req.config_content_b64.trim())
            .map_err(|e| Status::invalid_argument(format!("invalid base64 config: {e}")))?;
        mgr.add_instance(&req.name, &req.config_type, &raw_cfg)
            .await
            .map_err(v2err_to_status)?;
        Ok(Response::new(AddInstanceResp {}))
    }

    async fn start_instance(
        &self,
        request: Request<StartInstanceReq>,
    ) -> Result<Response<StartInstanceResp>, Status> {
        let req = request.into_inner();
        let mgr = self
            .handle
            .get_feature::<dyn InstanceManagement>()
            .ok_or_else(|| Status::unavailable("InstanceManagement not registered"))?;
        mgr.start_instance(&req.name)
            .await
            .map_err(v2err_to_status)?;
        Ok(Response::new(StartInstanceResp {}))
    }
}

#[derive(Clone)]
struct GrpcSubscriptionSvc {
    handle: InstanceHandle,
}

#[tonic::async_trait]
impl SubscriptionManagerService for GrpcSubscriptionSvc {
    async fn list_tracked_subscription(
        &self,
        _request: Request<ListTrackedSubscriptionRequest>,
    ) -> Result<Response<ListTrackedSubscriptionResponse>, Status> {
        let ctrl = self
            .handle
            .get_feature::<dyn SubscriptionController>()
            .ok_or_else(|| Status::unavailable("SubscriptionManager not registered"))?;
        let names = ctrl.list_tracked().await;
        Ok(Response::new(ListTrackedSubscriptionResponse { names }))
    }

    async fn add_tracked_subscription(
        &self,
        request: Request<AddTrackedSubscriptionRequest>,
    ) -> Result<Response<AddTrackedSubscriptionResponse>, Status> {
        let src = request
            .into_inner()
            .source
            .ok_or_else(|| Status::invalid_argument("missing ImportSource"))?;
        let ctrl = self
            .handle
            .get_feature::<dyn SubscriptionController>()
            .ok_or_else(|| Status::unavailable("SubscriptionManager not registered"))?;
        ctrl.add_tracked(src, true).await.map_err(v2err_to_status)?;
        Ok(Response::new(AddTrackedSubscriptionResponse {}))
    }

    async fn remove_tracked_subscription(
        &self,
        request: Request<RemoveTrackedSubscriptionRequest>,
    ) -> Result<Response<RemoveTrackedSubscriptionResponse>, Status> {
        let name = request.into_inner().name;
        let ctrl = self
            .handle
            .get_feature::<dyn SubscriptionController>()
            .ok_or_else(|| Status::unavailable("SubscriptionManager not registered"))?;
        ctrl.remove_tracked(&name).await.map_err(v2err_to_status)?;
        Ok(Response::new(RemoveTrackedSubscriptionResponse {}))
    }

    async fn get_tracked_subscription_status(
        &self,
        request: Request<GetTrackedSubscriptionStatusRequest>,
    ) -> Result<Response<GetTrackedSubscriptionStatusResponse>, Status> {
        let name = request.into_inner().name;
        let ctrl = self
            .handle
            .get_feature::<dyn SubscriptionController>()
            .ok_or_else(|| Status::unavailable("SubscriptionManager not registered"))?;
        let status = ctrl
            .get_tracked_status(&name)
            .await
            .map_err(v2err_to_status)?;
        Ok(Response::new(GetTrackedSubscriptionStatusResponse {
            status: Some(status),
        }))
    }

    async fn update_tracked_subscription(
        &self,
        request: Request<UpdateTrackedSubscriptionRequest>,
    ) -> Result<Response<UpdateTrackedSubscriptionResponse>, Status> {
        let name = request.into_inner().name;
        let ctrl = self
            .handle
            .get_feature::<dyn SubscriptionController>()
            .ok_or_else(|| Status::unavailable("SubscriptionManager not registered"))?;
        ctrl.update_tracked(&name).await.map_err(v2err_to_status)?;
        Ok(Response::new(UpdateTrackedSubscriptionResponse {}))
    }
}

fn v2err_to_status(err: V2Error) -> Status {
    match err {
        V2Error::NotFound(m) => Status::not_found(m),
        V2Error::Config(m) => Status::invalid_argument(m),
        V2Error::MissingFeature(m) => Status::unavailable(m),
        V2Error::RestrictedMode(m) => Status::permission_denied(m),
        V2Error::Unsupported(m) => Status::unimplemented(m),
        V2Error::Timeout => Status::deadline_exceeded("operation timed out"),
        other => Status::internal(other.to_string()),
    }
}

fn build_tonic_routes(handle: &InstanceHandle, enabled_any: Option<&[Any]>) -> tonic::service::Routes {
    let enable_all = enabled_any.is_none();
    let wants = |proto_name: &str| -> bool {
        enable_all
            || enabled_any
                .unwrap_or(&[])
                .iter()
                .any(|a| strip_type_url(&a.type_url) == proto_name)
    };

    let mut builder = tonic::service::Routes::builder();
    if wants("v2ray.core.app.proxyman.command.Config") {
        builder.add_service(HandlerServiceServer::new(GrpcHandlerSvc {
            handle: handle.clone(),
        }));
    }
    if wants("v2ray.core.app.stats.command.Config") {
        builder.add_service(StatsServiceServer::new(GrpcStatsSvc {
            handle: handle.clone(),
            started_at: Instant::now(),
        }));
    }
    if wants("v2ray.core.app.router.command.Config") {
        builder.add_service(RoutingServiceServer::new(GrpcRoutingSvc {
            handle: handle.clone(),
            overrides: Arc::new(DashMap::new()),
        }));
    }
    if wants("v2ray.core.app.log.command.Config") {
        builder.add_service(LoggerServiceServer::new(GrpcLoggerSvc {
            handle: handle.clone(),
        }));
    }
    if wants("v2ray.core.app.observatory.command.Config") {
        builder.add_service(ObservatoryServiceServer::new(GrpcObservatorySvc {
            handle: handle.clone(),
        }));
    }
    if wants("v2ray.core.app.instman.command.Config") {
        builder.add_service(InstanceManagementServiceServer::new(GrpcInstmanSvc {
            handle: handle.clone(),
        }));
    }
    if wants("v2ray.core.app.subscription.subscriptionmanager.command.Config") {
        builder.add_service(SubscriptionManagerServiceServer::new(GrpcSubscriptionSvc {
            handle: handle.clone(),
        }));
    }
    builder.routes()
}

// ============================================================================
// 1. `Commander` (`v2ray.core.app.commander.Config`)
// ============================================================================

pub struct Commander {
    cfg: CommanderProtoConfig,
    handle: InstanceHandle,
    shutdown_tx: Mutex<Option<oneshot::Sender<()>>>,
}

impl Commander {
    pub fn new(cfg: CommanderProtoConfig, handle: InstanceHandle) -> V2Result<Self> {
        if cfg.tag.is_empty() {
            return Err(V2Error::config("Commander outbound `tag` cannot be empty"));
        }
        Ok(Self {
            cfg,
            handle,
            shutdown_tx: Mutex::new(None),
        })
    }
}

impl CommanderSlot for Commander {
    fn enabled_services(&self) -> &[Any] {
        &self.cfg.service
    }
}

#[async_trait]
impl Feature for Commander {
    fn name(&self) -> &'static str {
        "app-commander"
    }

    async fn start(&self) -> V2Result<()> {
        let om = self
            .handle
            .get_feature::<dyn OutboundManager>()
            .ok_or_else(|| V2Error::MissingFeature("OutboundManager".into()))?;

        let (conn_tx, conn_rx) = mpsc::channel::<io::Result<CommanderLinkStream>>(128);
        let (stop_tx, stop_rx) = oneshot::channel::<()>();
        *self.shutdown_tx.lock() = Some(stop_tx);

        let routes = build_tonic_routes(&self.handle, Some(&self.cfg.service));
        let _ = om.remove_handler(&self.cfg.tag).await;
        om.add_handler(Arc::new(VirtualGrpcOutbound {
            tag: self.cfg.tag.clone(),
            conn_tx,
        }))
        .await?;

        tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_routes(routes)
                .serve_with_incoming_shutdown(ReceiverStream::new(conn_rx), async move {
                    let _ = stop_rx.await;
                })
                .await;
        });

        Ok(())
    }

    async fn close(&self) -> V2Result<()> {
        if let Some(tx) = self.shutdown_tx.lock().take() {
            let _ = tx.send(());
        }
        if let Some(om) = self.handle.get_feature::<dyn OutboundManager>() {
            let _ = om.remove_handler(&self.cfg.tag).await;
        }
        Ok(())
    }
}

// ============================================================================
// 2. `WebCommander` (`v2ray.core.app.commander.webcommander.Config`)
// ============================================================================

pub struct WebCommander {
    tag: String,
    api_prefix: String,
    static_files: Arc<HashMap<String, ( &'static str, Vec<u8> )>>,
    handle: InstanceHandle,
    shutdown_tx: Mutex<Option<oneshot::Sender<()>>>,
}

impl WebCommander {
    pub fn new(
        cfg: WebCommanderProtoConfig,
        env: &AppEnv,
        handle: InstanceHandle,
    ) -> V2Result<Self> {
        if cfg.tag.is_empty() {
            return Err(V2Error::config("WebCommander `tag` cannot be empty"));
        }
        let zip_bytes = if !cfg.web_root.is_empty() {
            cfg.web_root
        } else if !cfg.web_root_file.is_empty() {
            env.fs().read_file(Path::new(&cfg.web_root_file))?
        } else {
            Vec::new()
        };
        let static_files = Arc::new(unpack_web_zip_assets(&zip_bytes)?);
        let mut api_prefix = if cfg.api_mountpoint.is_empty() {
            "/api/".to_owned()
        } else {
            cfg.api_mountpoint
        };
        if !api_prefix.starts_with('/') {
            api_prefix.insert(0, '/');
        }
        if !api_prefix.ends_with('/') {
            api_prefix.push('/');
        }

        Ok(Self {
            tag: cfg.tag,
            api_prefix,
            static_files,
            handle,
            shutdown_tx: Mutex::new(None),
        })
    }
}

fn unpack_web_zip_assets(
    zip_bytes: &[u8],
) -> V2Result<HashMap<String, (&'static str, Vec<u8>)>> {
    let mut map = HashMap::new();
    if zip_bytes.is_empty() {
        return Ok(map);
    }
    let mut archive = zip::ZipArchive::new(Cursor::new(zip_bytes))
        .map_err(|e| V2Error::config(format!("invalid WebCommander web_root ZIP: {e}")))?;
    for idx in 0..archive.len() {
        let mut f = archive
            .by_index(idx)
            .map_err(|e| V2Error::config(format!("corrupt WebCommander ZIP entry: {e}")))?;
        if f.is_dir() {
            continue;
        }
        let clean = format!("/{}", f.name().trim_start_matches('/'));
        let mime = guess_mime(&clean);
        let mut buf = Vec::new();
        f.read_to_end(&mut buf)?;
        map.insert(clean, (mime, buf));
    }
    Ok(map)
}

fn guess_mime(path: &str) -> &'static str {
    if path.ends_with(".html") || path.ends_with(".htm") {
        "text/html; charset=utf-8"
    } else if path.ends_with(".js") || path.ends_with(".mjs") {
        "application/javascript; charset=utf-8"
    } else if path.ends_with(".css") {
        "text/css; charset=utf-8"
    } else if path.ends_with(".json") {
        "application/json"
    } else if path.ends_with(".wasm") {
        "application/wasm"
    } else if path.ends_with(".svg") {
        "image/svg+xml"
    } else if path.ends_with(".png") {
        "image/png"
    } else if path.ends_with(".ico") {
        "image/x-icon"
    } else {
        "application/octet-stream"
    }
}

impl WebCommanderSlot for WebCommander {}

#[async_trait]
impl Feature for WebCommander {
    fn name(&self) -> &'static str {
        "app-webcommander"
    }

    async fn start(&self) -> V2Result<()> {
        let om = self
            .handle
            .get_feature::<dyn OutboundManager>()
            .ok_or_else(|| V2Error::MissingFeature("OutboundManager".into()))?;

        let (conn_tx, mut conn_rx) = mpsc::channel::<io::Result<CommanderLinkStream>>(128);
        let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
        *self.shutdown_tx.lock() = Some(stop_tx);

        let _ = om.remove_handler(&self.tag).await;
        om.add_handler(Arc::new(VirtualGrpcOutbound {
            tag: self.tag.clone(),
            conn_tx,
        }))
        .await?;

        let allowed_services: Vec<Any> = self
            .handle
            .get_feature::<dyn CommanderSlot>()
            .map(|cmd| cmd.enabled_services().to_vec())
            .unwrap_or_default();
        let grpc_web_svc = tonic_web::enable(build_tonic_routes(
            &self.handle,
            Some(allowed_services.as_slice()),
        ));
        let assets = Arc::clone(&self.static_files);
        let api_prefix = self.api_prefix.clone();

        let hybrid_app = axum::Router::new().fallback(move |mut req: HttpRequest<AxumBody>| {
            let grpc_svc = grpc_web_svc.clone();
            let assets = Arc::clone(&assets);
            let prefix = api_prefix.clone();
            async move {
                let path = req.uri().path().to_owned();
                let is_grpc_content_type = req
                    .headers()
                    .get(header::CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|ct| {
                        let lower = ct.trim().to_ascii_lowercase();
                        lower.starts_with("application/grpc")
                    });

                let stripped_api_path = if prefix == "/" {
                    Some(path.as_str())
                } else {
                    path.strip_prefix(prefix.trim_end_matches('/'))
                        .filter(|rest| rest.starts_with('/'))
                };

                if is_grpc_content_type {
                    if let Some(stripped) = stripped_api_path {
                        let new_pq = match req.uri().query() {
                            Some(q) => format!("{stripped}?{q}"),
                            None => stripped.to_owned(),
                        };
                        if let Ok(uri) = new_pq.parse() {
                            *req.uri_mut() = uri;
                            let boxed_req = req.map(|b| {
                                tonic::body::BoxBody::new(
                                    b.map_err(|e| Status::internal(e.to_string())),
                                )
                            });
                            return match grpc_svc.oneshot(boxed_req).await {
                                Ok(resp) => resp.map(AxumBody::new),
                                Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
                            };
                        }
                    }
                }

                let lookup = if path == "/" { "/index.html" } else { &path };
                if let Some((mime, bytes)) =
                    assets.get(lookup).or_else(|| assets.get("/index.html"))
                {
                    HttpResponse::builder()
                        .status(StatusCode::OK)
                        .header(header::CONTENT_TYPE, *mime)
                        .body(AxumBody::from(bytes.clone()))
                        .unwrap()
                } else {
                    StatusCode::NOT_FOUND.into_response()
                }
            }
        });

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut stop_rx => break,
                    maybe_conn = conn_rx.recv() => {
                        let Some(Ok(stream)) = maybe_conn else { break };
                        let svc = TowerToHyperService::new(hybrid_app.clone());
                        tokio::spawn(async move {
                            let _ = HyperAutoBuilder::new(TokioExecutor::new())
                                .serve_connection(TokioIo::new(stream), svc)
                                .await;
                        });
                    }
                }
            }
        });

        Ok(())
    }

    async fn close(&self) -> V2Result<()> {
        if let Some(tx) = self.shutdown_tx.lock().take() {
            let _ = tx.send(());
        }
        if let Some(om) = self.handle.get_feature::<dyn OutboundManager>() {
            let _ = om.remove_handler(&self.tag).await;
        }
        Ok(())
    }
}

fn convert_simplified_commander(any: &Any) -> V2Result<Any> {
    let simp: CommanderSimplifiedConfig = unpack_any(any)?;
    let mut service = Vec::with_capacity(simp.name.len());
    for n in simp.name {
        let cleaned = strip_type_url(n.trim().strip_prefix('#').unwrap_or(n.trim()));
        match cleaned.to_ascii_lowercase().as_str() {
            "reflection"
            | "reflectionservice"
            | "v2ray.core.app.commander.reflectionconfig" => {
                service.push(pack_any(&ReflectionConfig {}))
            }
            "proxyman"
            | "handlerservice"
            | "v2ray.core.app.proxyman.command.config" => {
                service.push(pack_any(&ProxymanSvcConfig {}))
            }
            "stats" | "statsservice" | "v2ray.core.app.stats.command.config" => {
                service.push(pack_any(&StatsSvcConfig {}))
            }
            "router" | "routingservice" | "v2ray.core.app.router.command.config" => {
                service.push(pack_any(&RouterSvcConfig {}))
            }
            "log" | "loggerservice" | "v2ray.core.app.log.command.config" => {
                service.push(pack_any(&LoggerSvcConfig {}))
            }
            "observatory"
            | "observatoryservice"
            | "v2ray.core.app.observatory.command.config" => {
                service.push(pack_any(&ObservatorySvcConfig {}))
            }
            "instman"
            | "instmanservice"
            | "instancemanagementservice"
            | "v2ray.core.app.instman.command.config" => {
                service.push(pack_any(&InstmanSvcConfig {}))
            }
            "subscription"
            | "subscriptionservice"
            | "subscriptionmanager"
            | "subscriptionmanagerservice"
            | "v2ray.core.app.subscription.subscriptionmanager.command.config" => {
                service.push(pack_any(&SubscriptionSvcConfig {}))
            }
            other => {
                return Err(V2Error::NotFound(format!(
                    "unknown Commander grpcservice short name `{other}`"
                )))
            }
        }
    }
    Ok(pack_any(&CommanderProtoConfig {
        tag: simp.tag,
        service,
    }))
}

pub fn register(reg: &mut ComponentRegistry) {
    reg.register_simplified_converter(
        "v2ray.core.app.commander.SimplifiedConfig",
        convert_simplified_commander,
    );

    reg.register_app(
        "v2ray.core.app.commander.Config",
        |any: &Any, _env: AppEnv, handle: InstanceHandle| -> V2Result<()> {
            let cfg: CommanderProtoConfig = unpack_any(any)?;
            let cmd = Arc::new(Commander::new(cfg, handle.clone())?);
            handle.add_feature::<dyn CommanderSlot>(Arc::clone(&cmd) as _, cmd)
        },
    );

    reg.register_app(
        "v2ray.core.app.commander.webcommander.Config",
        |any: &Any, env: AppEnv, handle: InstanceHandle| -> V2Result<()> {
            let cfg: WebCommanderProtoConfig = unpack_any(any)?;
            let web = Arc::new(WebCommander::new(cfg, &env, handle.clone())?);
            handle.add_feature::<dyn WebCommanderSlot>(Arc::clone(&web) as _, web)
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use tonic::transport::{Endpoint, Uri};
    use tower::service_fn;
    use v2ray_common::{link_pair, PipeOptions};
    use v2ray_core::Instance;
    use v2ray_proto::v2ray::core::{
        app::stats::command::stats_service_client::StatsServiceClient, Config as MasterConfig,
    };

    struct SimpleOutboundMgr {
        handlers: DashMap<String, Arc<dyn OutboundHandler>>,
    }

    #[async_trait]
    impl Feature for SimpleOutboundMgr {
        fn name(&self) -> &'static str {
            "simple-om"
        }
    }

    #[async_trait]
    impl OutboundManager for SimpleOutboundMgr {
        fn get_handler(&self, tag: &str) -> Option<Arc<dyn OutboundHandler>> {
            self.handlers.get(tag).map(|r| Arc::clone(r.value()))
        }
        fn get_default_handler(&self) -> Option<Arc<dyn OutboundHandler>> {
            None
        }
        async fn add_handler(&self, handler: Arc<dyn OutboundHandler>) -> V2Result<()> {
            self.handlers.insert(handler.tag().to_owned(), handler);
            Ok(())
        }
        async fn remove_handler(&self, tag: &str) -> V2Result<()> {
            self.handlers.remove(tag);
            Ok(())
        }
        fn select(&self, _selectors: &[String]) -> Vec<Arc<str>> {
            Vec::new()
        }
    }

    #[tokio::test]
    async fn test_commander_virtual_outbound_end_to_end_tonic_grpc() {
        let mut reg = ComponentRegistry::new();
        super::register(&mut reg);
        let reg = Arc::new(reg);

        let master = MasterConfig {
            app: vec![pack_any(&CommanderProtoConfig {
                tag: "api-out".into(),
                service: vec![
                    pack_any(&StatsSvcConfig {}),
                    pack_any(&ProxymanSvcConfig {}),
                ],
            })],
            ..Default::default()
        };

        let inst = Instance::new(master, reg).await.unwrap();
        let om = Arc::new(SimpleOutboundMgr {
            handlers: DashMap::new(),
        });
        inst.handle()
            .add_feature::<dyn OutboundManager>(Arc::clone(&om) as _, om)
            .unwrap();
        inst.start().await.unwrap();

        let stats = inst.get_feature::<dyn StatsManager>().unwrap();
        stats
            .register_counter("user>>>alice>>>traffic>>>uplink")
            .unwrap()
            .add(8192);

        let api_handler = inst
            .get_feature::<dyn OutboundManager>()
            .unwrap()
            .get_handler("api-out")
            .expect("Commander registered virtual outbound `api-out`");

        // Connect a real tonic `StatsServiceClient` directly over V2Ray `LinkAsyncStream`!
        let channel = Endpoint::try_from("http://[::]:50051")
            .unwrap()
            .connect_with_connector(service_fn(move |_: Uri| {
                let h = Arc::clone(&api_handler);
                async move {
                    let (client_link, server_link) = link_pair(PipeOptions::default());
                    tokio::spawn(async move {
                        let _ = h.dispatch(SessionContext::new(), server_link).await;
                    });
                    Ok::<_, io::Error>(TokioIo::new(LinkAsyncStream::new(client_link)))
                }
            }))
            .await
            .unwrap();

        let mut client = StatsServiceClient::new(channel);
        let resp = client
            .get_stats(GetStatsRequest {
                name: "user>>>alice>>>traffic>>>uplink".into(),
                reset: false,
            })
            .await
            .unwrap()
            .into_inner();
        assert_eq!(resp.stat.unwrap().value, 8192);

        let sys = client
            .get_sys_stats(SysStatsRequest {})
            .await
            .unwrap()
            .into_inner();
        assert!(sys.num_goroutine >= 1);

        inst.close().await.unwrap();
    }

    #[test]
    fn test_rev_p0_06_simplified_commander_short_names_and_full_names() {
        let simp = CommanderSimplifiedConfig {
            tag: "api".into(),
            name: vec![
                "subscriptionmanager".into(),
                "instman".into(),
                "proxyman".into(),
                "router".into(),
                "stats".into(),
                "log".into(),
                "observatory".into(),
                "reflection".into(),
                "#v2ray.core.app.stats.command.Config".into(),
            ],
        };
        let converted = convert_simplified_commander(&pack_any(&simp)).unwrap();
        let cfg: CommanderProtoConfig = unpack_any(&converted).unwrap();
        assert_eq!(cfg.tag, "api");
        assert_eq!(cfg.service.len(), 9);
        assert_eq!(
            strip_type_url(&cfg.service[0].type_url),
            "v2ray.core.app.subscription.subscriptionmanager.command.Config"
        );
        assert_eq!(
            strip_type_url(&cfg.service[1].type_url),
            "v2ray.core.app.instman.command.Config"
        );
    }

    #[tokio::test]
    async fn test_rev_p1_01_grpc_routing_mutates_live_router_and_webcommander_gates_content_type() {
        use std::io::Write as _;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use v2ray_core::PickedRoute;
        use zip::write::SimpleFileOptions;

        struct LiveMockRouter {
            override_target: Mutex<Option<String>>,
        }
        #[async_trait]
        impl Feature for LiveMockRouter {
            fn name(&self) -> &'static str {
                "live-mock-router"
            }
        }
        #[async_trait]
        impl Router for LiveMockRouter {
            async fn pick_route(&self, _ctx: &mut RoutingContext) -> V2Result<PickedRoute> {
                let tag = self
                    .override_target
                    .lock()
                    .clone()
                    .unwrap_or_else(|| "default-out".into());
                Ok(PickedRoute {
                    target_tag: Arc::from(tag.as_str()),
                    balancing_tag: Some(Arc::from("bal1")),
                    rule_tag: None,
                    set_attributes: Vec::new(),
                })
            }
            async fn get_balancer_info(&self, tag: &str) -> V2Result<Vec<String>> {
                if tag != "bal1" {
                    return Err(V2Error::NotFound(format!("balancer `{tag}` not found")));
                }
                Ok(vec![self
                    .override_target
                    .lock()
                    .clone()
                    .unwrap_or_else(|| "default-out".into())])
            }
            async fn override_balancer_target(&self, tag: &str, target: &str) -> V2Result<()> {
                if tag != "bal1" {
                    return Err(V2Error::NotFound(format!("balancer `{tag}` not found")));
                }
                *self.override_target.lock() = (!target.is_empty()).then(|| target.to_owned());
                Ok(())
            }
        }

        let reg = Arc::new(ComponentRegistry::new());
        let inst = Instance::new(MasterConfig::default(), reg).await.unwrap();
        let router = Arc::new(LiveMockRouter {
            override_target: Mutex::new(None),
        });
        inst.handle()
            .add_feature::<dyn Router>(Arc::clone(&router) as _, Arc::clone(&router) as _)
            .unwrap();

        let svc = GrpcRoutingSvc {
            handle: inst.handle(),
            overrides: Arc::new(DashMap::new()),
        };
        svc.override_balancer_target(Request::new(OverrideBalancerTargetRequest {
            balancer_tag: "bal1".into(),
            target: "proxy-jp".into(),
        }))
        .await
        .unwrap();
        // Verify the live Router itself was updated!
        assert_eq!(router.get_balancer_info("bal1").await.unwrap(), vec!["proxy-jp"]);

        let info = svc
            .get_balancer_info(Request::new(GetBalancerInfoRequest {
                tag: "bal1".into(),
            }))
            .await
            .unwrap()
            .into_inner()
            .balancer
            .unwrap();
        assert_eq!(info.r#override.unwrap().target, "proxy-jp");
        assert_eq!(info.principle_target.unwrap().tag, vec!["proxy-jp"]);

        // Test WebCommander with `api_mountpoint = "/"` serves static `index.html` on non-gRPC GET `/`
        let om = Arc::new(SimpleOutboundMgr {
            handlers: DashMap::new(),
        });
        inst.handle()
            .add_feature::<dyn OutboundManager>(Arc::clone(&om) as _, Arc::clone(&om) as _)
            .unwrap();

        let mut zip_buf = Vec::new();
        {
            let mut zw = zip::ZipWriter::new(Cursor::new(&mut zip_buf));
            zw.start_file("index.html", SimpleFileOptions::default())
                .unwrap();
            zw.write_all(b"<h1>WebCommander OK</h1>").unwrap();
            zw.finish().unwrap();
        }
        let fs: Arc<dyn v2ray_core::FileSystemCapability> =
            Arc::new(v2ray_core::SandboxedFileSystem::from_env_or_cwd());
        let (_c, persist) = v2ray_core::DeferredStorageController::new();
        let root_env = v2ray_core::RootEnv::new(
            fs,
            persist,
            tokio_util::sync::CancellationToken::new(),
        );
        let app_env = root_env.app_environment("v2ray.core.app.commander.webcommander.Config");
        let web = WebCommander::new(
            WebCommanderProtoConfig {
                tag: "web-api".into(),
                web_root: zip_buf,
                web_root_file: String::new(),
                api_mountpoint: "/".into(),
            },
            &app_env,
            inst.handle(),
        )
        .unwrap();
        web.start().await.unwrap();

        let web_handler = om.get_handler("web-api").unwrap();
        let (client_link, server_link) = link_pair(PipeOptions::default());
        tokio::spawn(async move {
            let _ = web_handler
                .dispatch(SessionContext::new(), server_link)
                .await;
        });
        let mut s = LinkAsyncStream::new(client_link);
        s.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut resp = Vec::new();
        s.read_to_end(&mut resp).await.unwrap();
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(resp_str.contains("200 OK"), "got: {resp_str}");
        assert!(resp_str.contains("<h1>WebCommander OK</h1>"), "got: {resp_str}");
        web.close().await.unwrap();
    }
}
