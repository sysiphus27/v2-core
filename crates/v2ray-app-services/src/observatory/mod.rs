use arc_swap::ArcSwap;
use async_trait::async_trait;
use parking_lot::Mutex;
use prost::Message;
use prost_types::Any;
use rand::Rng;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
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

/// Probe an outbound handler by performing an HTTP HEAD/GET over `OutboundHandler::dispatch`
/// (supports plain `http://` directly and TCP/TLS reachability fallback for `https://`).
async fn probe_outbound_rtt(
    handle: &InstanceHandle,
    outbound_tag: &str,
    probe_url: &str,
    timeout: Duration,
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
        .ok_or_else(|| "probe URL missing host".to_owned())?;
    let is_https = parsed.scheme().eq_ignore_ascii_case("https");
    let port = parsed.port().unwrap_or(if is_https { 443 } else { 80 });
    let path = if parsed.path().is_empty() {
        "/"
    } else {
        parsed.path()
    };

    let dest = Destination::tcp(Address::parse(host), port);
    let mut ctx = SessionContext::new();
    ctx.inbound = Some(InboundSessionInfo::new("observatory"));
    ctx.outbound = Some(OutboundSessionInfo::new(dest));

    let (client_link, outbound_link) = link_pair(PipeOptions::with_size_limit(64 * 1024));
    let start = Instant::now();

    let dispatch_fut = tokio::spawn(async move { handler.dispatch(ctx, outbound_link).await });

    let probe_io = async {
        let mut stream = LinkAsyncStream::new(client_link);
        if is_https {
            // Without pulling an extra HTTP client stack on top of rustls here, send a minimal
            // TLS ClientHello record header or HTTP probe? Wait: sending a minimal HTTP HEAD on
            // `http://` verifies HTTP status, while for `https://` we verify TCP/proxy tunnel
            // establishment by sending a minimal TLS 1.2 ClientHello probe and reading the
            // ServerHello record header (`0x16 0x03`)!
            let hello = build_minimal_tls_client_hello(host);
            stream
                .write_all(&hello)
                .await
                .map_err(|e| e.to_string())?;
            let mut hdr = [0u8; 2];
            stream
                .read_exact(&mut hdr)
                .await
                .map_err(|e| e.to_string())?;
            if hdr[0] != 0x16 && hdr[0] != 0x15 {
                return Err(format!("unexpected TLS record type {:#x}", hdr[0]));
            }
            Ok(start.elapsed())
        } else {
            let req = format!(
                "HEAD {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: v2-core/5.57.2\r\nConnection: close\r\n\r\n"
            );
            stream
                .write_all(req.as_bytes())
                .await
                .map_err(|e| e.to_string())?;
            let mut resp = [0u8; 64];
            let n = stream.read(&mut resp).await.map_err(|e| e.to_string())?;
            if n < 12 || !resp[..n].starts_with(b"HTTP/1.") {
                return Err("invalid HTTP probe response".to_owned());
            }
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

fn build_minimal_tls_client_hello(sni: &str) -> Vec<u8> {
    let sni_bytes = sni.as_bytes();
    let mut ext = Vec::new();
    if !sni_bytes.is_empty() && sni_bytes.len() <= 250 {
        // server_name extension (0x0000)
        let list_len = (sni_bytes.len() + 3) as u16;
        let ext_len = list_len + 2;
        ext.extend_from_slice(&0x0000u16.to_be_bytes());
        ext.extend_from_slice(&ext_len.to_be_bytes());
        ext.extend_from_slice(&list_len.to_be_bytes());
        ext.push(0x00); // host_name
        ext.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
        ext.extend_from_slice(sni_bytes);
    }

    let mut body = Vec::with_capacity(64 + ext.len());
    body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy_version
    let mut rnd = [0u8; 32];
    rand::thread_rng().fill(&mut rnd);
    body.extend_from_slice(&rnd);
    body.push(0x00); // session_id len = 0
    // Cipher suites: TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 (0xc02b), TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 (0xc02f)
    body.extend_from_slice(&[0x00, 0x04, 0xc0, 0x2b, 0xc0, 0x2f]);
    body.extend_from_slice(&[0x01, 0x00]); // compression methods: null
    body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
    body.extend_from_slice(&ext);

    let mut hs = Vec::with_capacity(4 + body.len());
    hs.push(0x01); // ClientHello
    let blen = body.len() as u32;
    hs.extend_from_slice(&[(blen >> 16) as u8, (blen >> 8) as u8, blen as u8]);
    hs.extend_from_slice(&body);

    let mut rec = Vec::with_capacity(5 + hs.len());
    rec.extend_from_slice(&[0x16, 0x03, 0x01]);
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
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
    let port = parsed
        .port()
        .unwrap_or(if parsed.scheme() == "https" { 443 } else { 80 });
    tokio::time::timeout(timeout, tokio::net::TcpStream::connect((host, port)))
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

    async fn run_burst_round(self: &Arc<Self>) {
        let Some(om) = self.handle.get_feature::<dyn OutboundManager>() else {
            return;
        };
        let tags = om.select(&self.cfg.subject_selector);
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
}

#[async_trait]
impl TaggedObservatoryRegistry for MultiObservatory {
    async fn get_tagged_observation(&self, tag: &str) -> V2Result<Vec<OutboundHealthStatus>> {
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
}
