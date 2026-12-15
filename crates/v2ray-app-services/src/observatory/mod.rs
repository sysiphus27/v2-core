use arc_swap::ArcSwap;
use async_trait::async_trait;
use parking_lot::Mutex;
use prost::Message;
use prost_types::Any;
use rand::Rng;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio_util::sync::CancellationToken;
use url::Url;
use v2ray_common::{
    link_pair, Address, Destination, InboundSessionInfo, LinkAsyncStream, OutboundSessionInfo,
    PipeOptions, SessionContext, V2Error, V2Result,
};
use v2ray_core::{
    AppEnv, BurstPingStats, ComponentRegistry, DeferredPersistentStorage, Feature, FeatureSlotTag,
    InstanceHandle, Observatory, OutboundHealthStatus, OutboundManager,
};
use v2ray_proto::{strip_type_url, unpack_any};
use v2ray_proto::v2ray::core::app::observatory::{
    burst::Config as BurstProtoConfig, multiobservatory::Config as MultiObservatoryProtoConfig,
    Config as ObservatoryProtoConfig, ObservationResult, OutboundStatus,
};

const DEFAULT_BACKGROUND_PROBE_URL: &str = "https://api.v2fly.org/checkConnection.svgz";
const DEFAULT_BURST_PROBE_URL: &str = "https://connectivitycheck.gstatic.com/generate_204";
const PERSIST_CACHE_KEY: &[u8] = b"observation_result.pb";

/// Internal slot allowing `Commander`'s `ObservatoryService` to query a specific sub-observer tag
/// inside `MultiObservatory` (`GetOutboundStatusRequest { tag }`).
#[async_trait]
pub trait TaggedObservatoryRegistry: Feature {
    async fn get_tagged_observation(&self, tag: &str) -> V2Result<Vec<OutboundHealthStatus>>;
}

impl FeatureSlotTag for dyn TaggedObservatoryRegistry {
    const SLOT_NAME: &'static str = "v2ray.core.app.observatory.TaggedRegistry";
}

fn unix_now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn default_observatory_tls_config() -> Arc<rustls::ClientConfig> {
    static CFG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    Arc::clone(CFG.get_or_init(|| {
        let mut root_store = rustls::RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let provider = Arc::new(rustls_rustcrypto::provider());
        let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("valid default TLS versions")
            .with_root_certificates(root_store)
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        Arc::new(cfg)
    }))
}

async fn send_http_probe_and_verify<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    method: &str,
    path_and_query: &str,
    host_header: &str,
) -> Result<u16, String> {
    let req = format!(
        "{method} {path_and_query} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: v2-core/5.57.2\r\nAccept: */*\r\nConnection: close\r\n\r\n"
    );
    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|e| format!("failed to write HTTP probe request: {e}"))?;
    stream
        .flush()
        .await
        .map_err(|e| format!("failed to flush HTTP probe request: {e}"))?;

    let mut resp_buf = Vec::with_capacity(512);
    let mut tmp = [0u8; 512];
    loop {
        let n = stream
            .read(&mut tmp)
            .await
            .map_err(|e| format!("failed to read HTTP probe response: {e}"))?;
        if n == 0 {
            break;
        }
        resp_buf.extend_from_slice(&tmp[..n]);
        if resp_buf.windows(4).any(|w| w == b"\r\n\r\n") || resp_buf.len() >= 8192 {
            break;
        }
    }

    let mut headers = [httparse::EMPTY_HEADER; 32];
    let mut parsed = httparse::Response::new(&mut headers);
    match parsed.parse(&resp_buf) {
        Ok(httparse::Status::Complete(_)) | Ok(httparse::Status::Partial) => {
            if let Some(code) = parsed.code {
                if (100..=599).contains(&code) {
                    return Ok(code);
                }
                return Err(format!("invalid HTTP status code {code}"));
            }
            Err("incomplete HTTP probe response status line".to_owned())
        }
        Err(e) => Err(format!("invalid HTTP probe response: {e}")),
    }
}

/// Probe an outbound handler by performing a real pure-Rust TLS handshake (for `https://`)
/// and real HTTP/1.1 `GET`/`HEAD` request & status verification over `OutboundHandler::dispatch`.
async fn probe_outbound_rtt(
    handle: &InstanceHandle,
    outbound_tag: &str,
    probe_url: &str,
    timeout: Duration,
) -> Result<Duration, String> {
    probe_outbound_rtt_with_tls(
        handle,
        outbound_tag,
        probe_url,
        timeout,
        default_observatory_tls_config(),
    )
    .await
}

async fn probe_outbound_rtt_with_tls(
    handle: &InstanceHandle,
    outbound_tag: &str,
    probe_url: &str,
    timeout: Duration,
    tls_cfg: Arc<rustls::ClientConfig>,
) -> Result<Duration, String> {
    let om = handle
        .get_feature::<dyn OutboundManager>()
        .ok_or_else(|| "OutboundManager missing".to_owned())?;
    let handler = om
        .get_handler(outbound_tag)
        .ok_or_else(|| format!("outbound `{outbound_tag}` not found"))?;

    let parsed = Url::parse(probe_url).map_err(|e| format!("invalid probe URL: {e}"))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| "probe URL missing host".to_owned())?
        .to_owned();
    let is_https = parsed.scheme().eq_ignore_ascii_case("https");
    if !is_https && !parsed.scheme().eq_ignore_ascii_case("http") {
        return Err(format!("unsupported probe URL scheme `{}`", parsed.scheme()));
    }
    let default_port = if is_https { 443 } else { 80 };
    let port = parsed.port().unwrap_or(default_port);
    let mut path_and_query = if parsed.path().is_empty() {
        "/".to_owned()
    } else {
        parsed.path().to_owned()
    };
    if let Some(q) = parsed.query() {
        path_and_query.push('?');
        path_and_query.push_str(q);
    }
    let host_header = if port == default_port {
        host.clone()
    } else {
        format!("{host}:{port}")
    };

    let dest = Destination::tcp(Address::parse(&host), port);
    let mut ctx = SessionContext::new();
    ctx.inbound = Some(InboundSessionInfo::new("observatory"));
    ctx.outbound = Some(OutboundSessionInfo::new(dest));

    let (client_link, outbound_link) = link_pair(PipeOptions::with_size_limit(64 * 1024));
    let start = Instant::now();

    let dispatch_fut = tokio::spawn(async move { handler.dispatch(ctx, outbound_link).await });

    let probe_io = async {
        let mut stream = LinkAsyncStream::new(client_link);
        if is_https {
            let server_name = rustls_pki_types::ServerName::try_from(host.clone())
                .map_err(|e| format!("invalid TLS SNI `{host}`: {e}"))?;
            let connector = tokio_rustls::TlsConnector::from(tls_cfg);
            let mut tls_stream = connector
                .connect(server_name, stream)
                .await
                .map_err(|e| format!("TLS handshake failed: {e}"))?;
            let _status =
                send_http_probe_and_verify(&mut tls_stream, "GET", &path_and_query, &host_header)
                    .await?;
            Ok(start.elapsed())
        } else {
            let _status =
                send_http_probe_and_verify(&mut stream, "HEAD", &path_and_query, &host_header)
                    .await?;
            Ok(start.elapsed())
        }
    };

    let res = match tokio::time::timeout(timeout, probe_io).await {
        Ok(r) => r,
        Err(_) => Err("probe timed out".to_owned()),
    };
    dispatch_fut.abort();
    res
}

async fn check_direct_connectivity(connectivity_url: &str, timeout: Duration) -> bool {
    if connectivity_url.is_empty() {
        return true;
    }
    let Ok(parsed) = Url::parse(connectivity_url) else {
        return true;
    };
    let Some(host) = parsed.host_str() else {
        return true;
    };
    let is_https = parsed.scheme().eq_ignore_ascii_case("https");
    let port = parsed.port().unwrap_or(if is_https { 443 } else { 80 });
    let host_owned = host.to_owned();
    let path_and_query = match parsed.query() {
        Some(q) => format!(
            "{}?{q}",
            if parsed.path().is_empty() {
                "/"
            } else {
                parsed.path()
            }
        ),
        None => {
            if parsed.path().is_empty() {
                "/".to_owned()
            } else {
                parsed.path().to_owned()
            }
        }
    };

    let check = async move {
        let mut tcp = tokio::net::TcpStream::connect((host_owned.as_str(), port))
            .await
            .map_err(|e| e.to_string())?;
        if is_https {
            let server_name = rustls_pki_types::ServerName::try_from(host_owned.clone())
                .map_err(|e| e.to_string())?;
            let connector = tokio_rustls::TlsConnector::from(default_observatory_tls_config());
            let mut tls = connector
                .connect(server_name, tcp)
                .await
                .map_err(|e| e.to_string())?;
            send_http_probe_and_verify(&mut tls, "GET", &path_and_query, &host_owned).await?;
        } else {
            send_http_probe_and_verify(&mut tcp, "HEAD", &path_and_query, &host_owned).await?;
        }
        Ok::<(), String>(())
    };

    tokio::time::timeout(timeout, check)
        .await
        .is_ok_and(|r| r.is_ok())
}

// ============================================================================
// 1. Background Sequential `Observer` (`v2ray.core.app.observatory.Config`)
// ============================================================================

pub struct BackgroundObserver {
    cfg: ObservatoryProtoConfig,
    handle: InstanceHandle,
    persistent: Option<DeferredPersistentStorage>,
    snapshot: Arc<ArcSwap<Vec<OutboundHealthStatus>>>,
    cancel: CancellationToken,
}

impl BackgroundObserver {
    pub fn new(
        cfg: ObservatoryProtoConfig,
        env: Option<&AppEnv>,
        handle: InstanceHandle,
    ) -> Arc<Self> {
        let persistent = if cfg.persistent_probe_result {
            env.map(|e| e.persistent_storage().clone())
        } else {
            None
        };
        Arc::new(Self {
            cfg,
            handle,
            persistent,
            snapshot: Arc::new(ArcSwap::from_pointee(Vec::new())),
            cancel: CancellationToken::new(),
        })
    }

    /// Inject or update a probe status directly (also used in deterministic unit tests).
    pub fn record_probe_status(&self, status: OutboundHealthStatus) {
        let mut next: Vec<OutboundHealthStatus> = (**self.snapshot.load()).clone();
        if let Some(slot) = next
            .iter_mut()
            .find(|s| s.outbound_tag == status.outbound_tag)
        {
            *slot = status;
        } else {
            next.push(status);
        }
        self.snapshot.store(Arc::new(next));
    }

    async fn run_probe_cycle(&self) {
        let Some(om) = self.handle.get_feature::<dyn OutboundManager>() else {
            return;
        };
        let tags = om.select(&self.cfg.subject_selector);
        // Prune outbounds that were removed from OutboundManager (`REV-P1-12`).
        {
            let active_set: HashSet<&str> = tags.iter().map(|t| t.as_ref()).collect();
            let mut next: Vec<OutboundHealthStatus> = (**self.snapshot.load()).clone();
            let before = next.len();
            next.retain(|s| active_set.contains(s.outbound_tag.as_ref()));
            if next.len() != before {
                self.snapshot.store(Arc::new(next));
            }
        }
        let url = if self.cfg.probe_url.is_empty() {
            DEFAULT_BACKGROUND_PROBE_URL
        } else {
            self.cfg.probe_url.as_str()
        };

        for tag in tags {
            if self.cancel.is_cancelled() {
                return;
            }
            let now_ts = unix_now_secs();
            let prev_seen = self
                .snapshot
                .load()
                .iter()
                .find(|s| s.outbound_tag == tag)
                .map_or(0, |s| s.last_seen_time);

            let status = match probe_outbound_rtt(&self.handle, &tag, url, Duration::from_secs(5))
                .await
            {
                Ok(rtt) => OutboundHealthStatus {
                    outbound_tag: tag,
                    alive: true,
                    delay_ms: rtt.as_millis().max(1) as i64,
                    last_error_reason: None,
                    last_try_time: now_ts,
                    last_seen_time: now_ts,
                    health_ping: None,
                },
                Err(reason) => OutboundHealthStatus {
                    outbound_tag: tag,
                    alive: false,
                    delay_ms: 99_999_999,
                    last_error_reason: Some(reason),
                    last_try_time: now_ts,
                    last_seen_time: prev_seen,
                    health_ping: None,
                },
            };
            self.record_probe_status(status);
        }

        if let Some(store) = &self.persistent {
            let pb = ObservationResult {
                status: self
                    .snapshot
                    .load()
                    .iter()
                    .map(health_to_proto_status)
                    .collect(),
            };
            let _ = store.put(PERSIST_CACHE_KEY, &pb.encode_to_vec()).await;
        }
    }
}

#[async_trait]
impl Feature for BackgroundObserver {
    fn name(&self) -> &'static str {
        "app-observatory"
    }

    async fn start(&self) -> V2Result<()> {
        if let Some(store) = &self.persistent {
            if let Ok(Some(bytes)) = store.get(PERSIST_CACHE_KEY).await {
                if let Ok(pb) = ObservationResult::decode(bytes.as_slice()) {
                    let loaded: Vec<OutboundHealthStatus> =
                        pb.status.iter().map(proto_status_to_health).collect();
                    self.snapshot.store(Arc::new(loaded));
                }
            }
        }

        let interval = if self.cfg.probe_interval > 0 {
            Duration::from_nanos(self.cfg.probe_interval as u64)
        } else {
            Duration::from_secs(10)
        };

        let snapshot = Arc::clone(&self.snapshot);
        let cfg = self.cfg.clone();
        let handle = self.handle.clone();
        let persistent = self.persistent.clone();
        let cancel = self.cancel.clone();

        let runner = Arc::new(Self {
            cfg,
            handle,
            persistent,
            snapshot,
            cancel: cancel.clone(),
        });

        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval.max(Duration::from_millis(200)));
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    _ = ticker.tick() => {
                        runner.run_probe_cycle().await;
                    }
                }
            }
        });
        Ok(())
    }

    async fn close(&self) -> V2Result<()> {
        self.cancel.cancel();
        Ok(())
    }
}

#[async_trait]
impl Observatory for BackgroundObserver {
    async fn get_observation(&self) -> V2Result<Vec<OutboundHealthStatus>> {
        Ok((**self.snapshot.load()).clone())
    }
}

// ============================================================================
// 2. `BurstObserver` & Sliding-Window `HealthPingRtts` (`app/observatory/burst`)
// ============================================================================

#[derive(Clone, Copy)]
struct RttSample {
    recorded_at: Instant,
    rtt_ns: Option<u64>, // `Some(ns)` = success (`> 0`), `None` = failed sample
}

/// Sliding-window RTT statistics calculator matching Go `app/observatory/burst/healthping_result.go:81-128`.
pub struct HealthPingRtts {
    capacity: usize,
    validity: Duration,
    samples: Vec<Option<RttSample>>,
    cursor: usize,
}

impl HealthPingRtts {
    pub fn new(capacity: usize, validity: Duration) -> Self {
        let cap = capacity.max(1);
        Self {
            capacity: cap,
            validity,
            samples: vec![None; cap],
            cursor: 0,
        }
    }

    pub fn put_success(&mut self, rtt: Duration) {
        self.put_at(Instant::now(), Some(rtt.as_nanos().max(1) as u64));
    }

    pub fn put_failure(&mut self) {
        self.put_at(Instant::now(), None);
    }

    pub fn put_at(&mut self, when: Instant, rtt_ns: Option<u64>) {
        self.samples[self.cursor] = Some(RttSample {
            recorded_at: when,
            rtt_ns,
        });
        self.cursor = (self.cursor + 1) % self.capacity;
    }

    pub fn statistics_at(&self, now: Instant) -> BurstPingStats {
        let mut fail_count = 0u32;
        let mut max_ns = 0u64;
        let mut min_ns = u64::MAX;
        let mut sum_ns = 0u128;
        let mut valid_rtts = Vec::with_capacity(self.capacity);

        for slot in self.samples.iter().flatten() {
            if now.saturating_duration_since(slot.recorded_at) > self.validity {
                continue;
            }
            match slot.rtt_ns {
                None => {
                    fail_count += 1;
                }
                Some(ns) => {
                    sum_ns += u128::from(ns);
                    valid_rtts.push(ns);
                    if ns > max_ns {
                        max_ns = ns;
                    }
                    if ns < min_ns {
                        min_ns = ns;
                    }
                }
            }
        }

        let ok_cnt = valid_rtts.len() as u32;
        let all_count = ok_cnt + fail_count;
        if ok_cnt == 0 {
            return BurstPingStats {
                all_count,
                fail_count,
                deviation_ns: 0,
                average_ns: 0,
                max_ns: 0,
                min_ns: 0,
            };
        }

        let average_ns = (sum_ns / u128::from(ok_cnt)) as u64;
        // Single-sample cold-start guard (`healthping_result.go:114-119`):
        // penalize 1-sample node with `deviation = average / 2` so it doesn't unfairly outrank multi-sample nodes.
        let deviation_ns = if ok_cnt < 2 {
            average_ns / 2
        } else {
            let avg_f = average_ns as f64;
            let variance = valid_rtts
                .iter()
                .map(|&v| {
                    let diff = (v as f64) - avg_f;
                    diff * diff
                })
                .sum::<f64>()
                / f64::from(ok_cnt);
            variance.sqrt() as u64
        };

        BurstPingStats {
            all_count,
            fail_count,
            deviation_ns,
            average_ns,
            max_ns,
            min_ns,
        }
    }
}

pub struct BurstObserver {
    cfg: BurstProtoConfig,
    handle: InstanceHandle,
    results: Arc<Mutex<HashMap<Arc<str>, HealthPingRtts>>>,
    snapshot: Arc<ArcSwap<Vec<OutboundHealthStatus>>>,
    cancel: CancellationToken,
}

impl BurstObserver {
    pub fn new(cfg: BurstProtoConfig, handle: InstanceHandle) -> Arc<Self> {
        Arc::new(Self {
            cfg,
            handle,
            results: Arc::new(Mutex::new(HashMap::new())),
            snapshot: Arc::new(ArcSwap::from_pointee(Vec::new())),
            cancel: CancellationToken::new(),
        })
    }

    fn sampling_and_validity(&self) -> (usize, Duration, Duration, String, String) {
        let pc = self.cfg.ping_config.as_ref();
        let interval = pc
            .filter(|p| p.interval > 0)
            .map(|p| Duration::from_nanos(p.interval as u64))
            .unwrap_or(Duration::from_secs(60));
        let sampling = pc
            .filter(|p| p.sampling_count > 0)
            .map(|p| p.sampling_count as usize)
            .unwrap_or(10);
        let timeout = pc
            .filter(|p| p.timeout > 0)
            .map(|p| Duration::from_nanos(p.timeout as u64))
            .unwrap_or(Duration::from_secs(5));
        let dest = pc
            .filter(|p| !p.destination.is_empty())
            .map(|p| p.destination.clone())
            .unwrap_or_else(|| DEFAULT_BURST_PROBE_URL.to_owned());
        let conn = pc.map(|p| p.connectivity.clone()).unwrap_or_default();
        let validity = interval.saturating_mul((sampling as u32).saturating_mul(2).max(2));
        (sampling, validity, timeout, dest, conn)
    }

    pub fn record_sample(&self, tag: Arc<str>, rtt: Option<Duration>) {
        let (sampling, validity, _, _, _) = self.sampling_and_validity();
        let now = Instant::now();
        let now_ts = unix_now_secs();
        let mut map = self.results.lock();
        let entry = map
            .entry(tag)
            .or_insert_with(|| HealthPingRtts::new(sampling, validity));
        match rtt {
            Some(d) => entry.put_success(d),
            None => entry.put_failure(),
        }

        let mut statuses = Vec::with_capacity(map.len());
        for (k, ring) in map.iter() {
            let stats = ring.statistics_at(now);
            let alive = stats.all_count > stats.fail_count;
            let delay_ms = if alive {
                (stats.average_ns / 1_000_000).max(1) as i64
            } else {
                99_999_999
            };
            statuses.push(OutboundHealthStatus {
                outbound_tag: Arc::clone(k),
                alive,
                delay_ms,
                last_error_reason: None,
                last_try_time: now_ts,
                last_seen_time: if alive { now_ts } else { 0 },
                health_ping: Some(stats),
            });
        }
        statuses.sort_by(|a, b| a.outbound_tag.cmp(&b.outbound_tag));
        self.snapshot.store(Arc::new(statuses));
    }

    pub fn prune_removed_tags(&self, active_tags: &[Arc<str>]) {
        let active_set: HashSet<&str> = active_tags.iter().map(|t| t.as_ref()).collect();
        let now = Instant::now();
        let now_ts = unix_now_secs();
        let mut map = self.results.lock();
        let before = map.len();
        map.retain(|k, _| active_set.contains(k.as_ref()));
        if map.len() != before {
            let mut statuses = Vec::with_capacity(map.len());
            for (k, ring) in map.iter() {
                let stats = ring.statistics_at(now);
                let alive = stats.all_count > stats.fail_count;
                let delay_ms = if alive {
                    (stats.average_ns / 1_000_000).max(1) as i64
                } else {
                    99_999_999
                };
                statuses.push(OutboundHealthStatus {
                    outbound_tag: Arc::clone(k),
                    alive,
                    delay_ms,
                    last_error_reason: None,
                    last_try_time: now_ts,
                    last_seen_time: if alive { now_ts } else { 0 },
                    health_ping: Some(stats),
                });
            }
            statuses.sort_by(|a, b| a.outbound_tag.cmp(&b.outbound_tag));
            self.snapshot.store(Arc::new(statuses));
        }
    }

    async fn run_burst_round(self: &Arc<Self>) {
        let Some(om) = self.handle.get_feature::<dyn OutboundManager>() else {
            return;
        };
        let tags = om.select(&self.cfg.subject_selector);
        // Prune removed outbounds from `BurstObserver` results & snapshot (`REV-P1-12`).
        self.prune_removed_tags(&tags);
        let (_, _, timeout, dest, connectivity) = self.sampling_and_validity();

        let mut join_set = Vec::with_capacity(tags.len());
        for tag in tags {
            let obs = Arc::clone(self);
            let dest_url = dest.clone();
            let conn_url = connectivity.clone();
            let jitter_ms = rand::thread_rng().gen_range(0..50u64);
            join_set.push(tokio::spawn(async move {
                if jitter_ms > 0 {
                    tokio::time::sleep(Duration::from_millis(jitter_ms)).await;
                }
                match probe_outbound_rtt(&obs.handle, &tag, &dest_url, timeout).await {
                    Ok(rtt) => obs.record_sample(tag, Some(rtt)),
                    Err(_) => {
                        // Connectivity guard (`healthping.go:checkConnectivity`):
                        // discard failure sample if local machine itself is offline!
                        if check_direct_connectivity(&conn_url, timeout).await {
                            obs.record_sample(tag, None);
                        }
                    }
                }
            }));
        }
        for jh in join_set {
            let _ = jh.await;
        }
    }
}

#[async_trait]
impl Feature for BurstObserver {
    fn name(&self) -> &'static str {
        "app-burst-observatory"
    }

    async fn start(&self) -> V2Result<()> {
        let interval = self
            .cfg
            .ping_config
            .as_ref()
            .filter(|p| p.interval > 0)
            .map(|p| Duration::from_nanos(p.interval as u64))
            .unwrap_or(Duration::from_secs(60));

        let runner = Arc::new(Self {
            cfg: self.cfg.clone(),
            handle: self.handle.clone(),
            results: Arc::clone(&self.results),
            snapshot: Arc::clone(&self.snapshot),
            cancel: self.cancel.clone(),
        });
        let cancel = self.cancel.clone();

        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval.max(Duration::from_millis(200)));
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    _ = ticker.tick() => {
                        runner.run_burst_round().await;
                    }
                }
            }
        });
        Ok(())
    }

    async fn close(&self) -> V2Result<()> {
        self.cancel.cancel();
        Ok(())
    }
}

#[async_trait]
impl Observatory for BurstObserver {
    async fn get_observation(&self) -> V2Result<Vec<OutboundHealthStatus>> {
        Ok((**self.snapshot.load()).clone())
    }
}

// ============================================================================
// 3. `MultiObservatory` (`v2ray.core.app.observatory.multiobservatory.Config`)
// ============================================================================

pub struct MultiObservatory {
    children: HashMap<String, Arc<dyn Observatory>>,
}

impl MultiObservatory {
    pub fn from_proto(
        cfg: &MultiObservatoryProtoConfig,
        env: &AppEnv,
        handle: InstanceHandle,
    ) -> V2Result<Arc<Self>> {
        let mut children: HashMap<String, Arc<dyn Observatory>> = HashMap::new();
        if let Some(holders) = &cfg.holders {
            for (tag, child_any) in &holders.features {
                let type_name = strip_type_url(&child_any.type_url);
                let obs: Arc<dyn Observatory> = match type_name {
                    "v2ray.core.app.observatory.Config" => {
                        let sub_cfg: ObservatoryProtoConfig = unpack_any(child_any)?;
                        BackgroundObserver::new(sub_cfg, Some(env), handle.clone())
                    }
                    "v2ray.core.app.observatory.burst.Config" => {
                        let sub_cfg: BurstProtoConfig = unpack_any(child_any)?;
                        BurstObserver::new(sub_cfg, handle.clone())
                    }
                    other => {
                        return Err(V2Error::Unsupported(format!(
                            "unsupported child observatory config type `{other}`"
                        )))
                    }
                };
                children.insert(tag.clone(), obs);
            }
        }
        Ok(Arc::new(Self { children }))
    }
}

#[async_trait]
impl Feature for MultiObservatory {
    fn name(&self) -> &'static str {
        "app-multi-observatory"
    }

    async fn start(&self) -> V2Result<()> {
        for child in self.children.values() {
            child.start().await?;
        }
        Ok(())
    }

    async fn close(&self) -> V2Result<()> {
        for child in self.children.values() {
            let _ = child.close().await;
        }
        Ok(())
    }
}

#[async_trait]
impl Observatory for MultiObservatory {
    async fn get_observation(&self) -> V2Result<Vec<OutboundHealthStatus>> {
        let mut merged = Vec::new();
        let mut keys: Vec<&String> = self.children.keys().collect();
        keys.sort();
        for k in keys {
            merged.extend(self.children[k].get_observation().await?);
        }
        Ok(merged)
    }

    async fn get_observation_for_tag(&self, tag: &str) -> V2Result<Vec<OutboundHealthStatus>> {
        if tag.is_empty() {
            return self.get_observation().await;
        }
        let obs = self
            .children
            .get(tag)
            .ok_or_else(|| V2Error::NotFound(format!("observatory tag `{tag}` not found")))?;
        obs.get_observation().await
    }
}

#[async_trait]
impl TaggedObservatoryRegistry for MultiObservatory {
    async fn get_tagged_observation(&self, tag: &str) -> V2Result<Vec<OutboundHealthStatus>> {
        self.get_observation_for_tag(tag).await
    }
}

pub fn health_to_proto_status(s: &OutboundHealthStatus) -> OutboundStatus {
    OutboundStatus {
        alive: s.alive,
        delay: s.delay_ms,
        last_error_reason: s.last_error_reason.clone().unwrap_or_default(),
        outbound_tag: s.outbound_tag.to_string(),
        last_seen_time: s.last_seen_time,
        last_try_time: s.last_try_time,
        health_ping: s.health_ping.map(|hp| {
            v2ray_proto::v2ray::core::app::observatory::HealthPingMeasurementResult {
                all: i64::from(hp.all_count),
                fail: i64::from(hp.fail_count),
                deviation: hp.deviation_ns as i64,
                average: hp.average_ns as i64,
                max: hp.max_ns as i64,
                min: hp.min_ns as i64,
            }
        }),
    }
}

pub fn proto_status_to_health(pb: &OutboundStatus) -> OutboundHealthStatus {
    OutboundHealthStatus {
        outbound_tag: Arc::from(pb.outbound_tag.as_str()),
        alive: pb.alive,
        delay_ms: pb.delay,
        last_error_reason: (!pb.last_error_reason.is_empty())
            .then(|| pb.last_error_reason.clone()),
        last_try_time: pb.last_try_time,
        last_seen_time: pb.last_seen_time,
        health_ping: pb.health_ping.map(|hp| BurstPingStats {
            all_count: hp.all.max(0) as u32,
            fail_count: hp.fail.max(0) as u32,
            deviation_ns: hp.deviation.max(0) as u64,
            average_ns: hp.average.max(0) as u64,
            max_ns: hp.max.max(0) as u64,
            min_ns: hp.min.max(0) as u64,
        }),
    }
}

pub fn register(reg: &mut ComponentRegistry) {
    reg.register_app(
        "v2ray.core.app.observatory.Config",
        |any: &Any, env: AppEnv, handle: InstanceHandle| -> V2Result<()> {
            let cfg: ObservatoryProtoConfig = unpack_any(any)?;
            let obs = BackgroundObserver::new(cfg, Some(&env), handle.clone());
            handle.add_feature::<dyn Observatory>(Arc::clone(&obs) as _, obs)
        },
    );

    reg.register_app(
        "v2ray.core.app.observatory.burst.Config",
        |any: &Any, _env: AppEnv, handle: InstanceHandle| -> V2Result<()> {
            let cfg: BurstProtoConfig = unpack_any(any)?;
            let obs = BurstObserver::new(cfg, handle.clone());
            handle.add_feature::<dyn Observatory>(Arc::clone(&obs) as _, obs)
        },
    );

    reg.register_app(
        "v2ray.core.app.observatory.multiobservatory.Config",
        |any: &Any, env: AppEnv, handle: InstanceHandle| -> V2Result<()> {
            let cfg: MultiObservatoryProtoConfig = unpack_any(any)?;
            let multi = MultiObservatory::from_proto(&cfg, &env, handle.clone())?;
            handle.add_feature::<dyn Observatory>(
                Arc::clone(&multi) as _,
                Arc::clone(&multi) as _,
            )?;
            handle.add_feature::<dyn TaggedObservatoryRegistry>(Arc::clone(&multi) as _, multi)
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_burst_health_ping_rtts_single_sample_penalty_and_stddev() {
        let base = Instant::now();
        let mut ring = HealthPingRtts::new(4, Duration::from_secs(60));

        // 1. Single sample 100ms -> deviation must be `average / 2` = 50ms!
        ring.put_at(base, Some(100_000_000));
        let s1 = ring.statistics_at(base);
        assert_eq!(s1.all_count, 1);
        assert_eq!(s1.fail_count, 0);
        assert_eq!(s1.average_ns, 100_000_000);
        assert_eq!(s1.deviation_ns, 50_000_000);

        // 2. Second sample 200ms + one failure -> average = 150ms, stddev = 50ms, min = 100ms, max = 200ms
        ring.put_at(base + Duration::from_secs(1), Some(200_000_000));
        ring.put_at(base + Duration::from_secs(2), None);
        let s2 = ring.statistics_at(base + Duration::from_secs(2));
        assert_eq!(s2.all_count, 3);
        assert_eq!(s2.fail_count, 1);
        assert_eq!(s2.average_ns, 150_000_000);
        assert_eq!(s2.deviation_ns, 50_000_000);
        assert_eq!(s2.min_ns, 100_000_000);
        assert_eq!(s2.max_ns, 200_000_000);

        // 3. Past validity window -> samples expire cleanly
        let expired = ring.statistics_at(base + Duration::from_secs(120));
        assert_eq!(expired.all_count, 0);
    }

    #[tokio::test]
    async fn test_rev_p1_02_and_p1_12_tagged_observation_tls_alert_rejection_and_pruning() {
        use dashmap::DashMap;
        use v2ray_core::{Instance, OutboundHandler};
        use v2ray_proto::v2ray::core::Config as MasterConfig;

        struct MockOutboundMgr {
            handlers: DashMap<String, Arc<dyn OutboundHandler>>,
        }
        #[async_trait]
        impl Feature for MockOutboundMgr {
            fn name(&self) -> &'static str {
                "mock-om"
            }
        }
        #[async_trait]
        impl OutboundManager for MockOutboundMgr {
            fn get_handler(&self, tag: &str) -> Option<Arc<dyn OutboundHandler>> {
                self.handlers.get(tag).map(|r| Arc::clone(r.value()))
            }
            fn get_default_handler(&self) -> Option<Arc<dyn OutboundHandler>> {
                None
            }
            async fn add_handler(&self, h: Arc<dyn OutboundHandler>) -> V2Result<()> {
                self.handlers.insert(h.tag().to_owned(), h);
                Ok(())
            }
            async fn remove_handler(&self, tag: &str) -> V2Result<()> {
                self.handlers.remove(tag);
                Ok(())
            }
            fn select(&self, _selectors: &[String]) -> Vec<Arc<str>> {
                self.handlers
                    .iter()
                    .map(|e| Arc::from(e.key().as_str()))
                    .collect()
            }
        }

        // Handler that replies with a raw TLS Alert record (`0x15 0x03 0x03 ...`) — MUST fail!
        struct TlsAlertOutbound;
        #[async_trait]
        impl OutboundHandler for TlsAlertOutbound {
            fn tag(&self) -> &str {
                "alert-out"
            }
            async fn start(&self) -> V2Result<()> {
                Ok(())
            }
            async fn close(&self) -> V2Result<()> {
                Ok(())
            }
            async fn dispatch(&self, _ctx: SessionContext, link: v2ray_common::Link) -> V2Result<()> {
                let mut stream = LinkAsyncStream::new(link);
                let mut buf = [0u8; 512];
                let _ = stream.read(&mut buf).await;
                // Send TLS fatal handshake_failure Alert (0x15)
                let _ = stream.write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28]).await;
                Ok(())
            }
        }

        // Handler that replies with HTTP 204 No Content
        struct Http204Outbound;
        #[async_trait]
        impl OutboundHandler for Http204Outbound {
            fn tag(&self) -> &str {
                "ok-out"
            }
            async fn start(&self) -> V2Result<()> {
                Ok(())
            }
            async fn close(&self) -> V2Result<()> {
                Ok(())
            }
            async fn dispatch(&self, _ctx: SessionContext, link: v2ray_common::Link) -> V2Result<()> {
                let mut stream = LinkAsyncStream::new(link);
                let mut buf = [0u8; 512];
                let _ = stream.read(&mut buf).await;
                let _ = stream
                    .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                    .await;
                Ok(())
            }
        }

        let reg = Arc::new(ComponentRegistry::new());
        let inst = Instance::new(MasterConfig::default(), reg).await.unwrap();
        let om = Arc::new(MockOutboundMgr {
            handlers: DashMap::new(),
        });
        om.add_handler(Arc::new(TlsAlertOutbound)).await.unwrap();
        om.add_handler(Arc::new(Http204Outbound)).await.unwrap();
        inst.handle()
            .add_feature::<dyn OutboundManager>(Arc::clone(&om) as _, Arc::clone(&om) as _)
            .unwrap();

        // 1. HTTPS probe against a TLS Alert responder MUST return Err (NOT falsely alive!).
        let alert_res = probe_outbound_rtt(
            &inst.handle(),
            "alert-out",
            "https://example.com/generate_204",
            Duration::from_secs(2),
        )
        .await;
        assert!(alert_res.is_err(), "TLS alert must be rejected as dead");

        // 2. HTTP probe against HTTP 204 responder succeeds!
        let ok_res = probe_outbound_rtt(
            &inst.handle(),
            "ok-out",
            "http://example.com/generate_204",
            Duration::from_secs(2),
        )
        .await;
        assert!(ok_res.is_ok());

        // 3. BackgroundObserver prunes removed outbounds on probe cycle
        let bg = BackgroundObserver::new(
            ObservatoryProtoConfig {
                subject_selector: vec!["".into()],
                probe_url: "http://example.com/generate_204".into(),
                ..Default::default()
            },
            None,
            inst.handle(),
        );
        bg.record_probe_status(OutboundHealthStatus {
            outbound_tag: Arc::from("removed-node"),
            alive: true,
            delay_ms: 10,
            last_error_reason: None,
            last_try_time: 1,
            last_seen_time: 1,
            health_ping: None,
        });
        om.remove_handler("alert-out").await.unwrap();
        bg.run_probe_cycle().await;
        let obs = bg.get_observation().await.unwrap();
        assert_eq!(obs.len(), 1);
        assert_eq!(obs[0].outbound_tag.as_ref(), "ok-out");

        // 4. BurstObserver prunes removed outbounds
        let burst = BurstObserver::new(BurstProtoConfig::default(), inst.handle());
        burst.record_sample(Arc::from("keep-me"), Some(Duration::from_millis(20)));
        burst.record_sample(Arc::from("stale-me"), Some(Duration::from_millis(30)));
        burst.prune_removed_tags(&[Arc::from("keep-me")]);
        let b_obs = burst.get_observation().await.unwrap();
        assert_eq!(b_obs.len(), 1);
        assert_eq!(b_obs[0].outbound_tag.as_ref(), "keep-me");

        // 5. MultiObservatory::get_observation_for_tag routes to named child observer!
        let mut children: HashMap<String, Arc<dyn Observatory>> = HashMap::new();
        children.insert("bg".into(), bg);
        children.insert("burst".into(), burst);
        let multi: Arc<dyn Observatory> = Arc::new(MultiObservatory { children });
        let only_burst = multi.get_observation_for_tag("burst").await.unwrap();
        assert_eq!(only_burst.len(), 1);
        assert_eq!(only_burst[0].outbound_tag.as_ref(), "keep-me");
        assert!(multi.get_observation_for_tag("missing").await.is_err());
    }
}
