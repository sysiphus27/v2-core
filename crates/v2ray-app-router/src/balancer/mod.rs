use arc_swap::ArcSwapOption;
use async_trait::async_trait;
use dashmap::DashMap;
use parking_lot::Mutex;
use rand::Rng;
use regex::Regex;
use std::cmp::Reverse;
use std::collections::HashMap;
use std::sync::{Arc, OnceLock};
use v2ray_common::{V2Error, V2Result};
use v2ray_core::{InstanceHandle, Observatory, OutboundHealthStatus, OutboundManager};
use v2ray_proto::unpack_any;
use v2ray_proto::v2ray::core::app::router::{
    BalancingRule, StrategyLeastLoadConfig, StrategyLeastPingConfig, StrategyRandomConfig,
    StrategyWeight,
};

#[async_trait]
pub trait BalancingStrategy: Send + Sync + 'static {
    async fn pick_outbound(&self, candidates: &[Arc<str>]) -> Option<Arc<str>>;

    async fn principle_targets(&self, candidates: &[Arc<str>]) -> Vec<Arc<str>> {
        match self.pick_outbound(candidates).await {
            Some(t) => vec![t],
            None => Vec::new(),
        }
    }
}

#[derive(Clone)]
pub enum ObservatorySource {
    Kernel(InstanceHandle),
    Direct(Option<Arc<dyn Observatory>>),
}

impl ObservatorySource {
    async fn fetch_statuses(&self, observer_tag: &str) -> Option<Vec<OutboundHealthStatus>> {
        let obs = match self {
            Self::Kernel(h) => h.get_feature::<dyn Observatory>()?,
            Self::Direct(opt) => opt.clone()?,
        };
        if observer_tag.is_empty() {
            obs.get_observation().await.ok()
        } else {
            obs.get_observation_for_tag(observer_tag).await.ok()
        }
    }
}

// ============================================================================
// 1. `RandomStrategy` (unobserved newly-added nodes default to ALIVE)
// ============================================================================

pub struct RandomStrategy {
    alive_only: bool,
    observer_tag: String,
    observatory: ObservatorySource,
}

impl RandomStrategy {
    pub fn new(cfg: Option<StrategyRandomConfig>, observatory: ObservatorySource) -> Self {
        let (alive_only, observer_tag) = match cfg {
            Some(c) => (c.alive_only, c.observer_tag),
            None => (false, String::new()),
        };
        Self {
            alive_only,
            observer_tag,
            observatory,
        }
    }
}

#[async_trait]
impl BalancingStrategy for RandomStrategy {
    async fn pick_outbound(&self, candidates: &[Arc<str>]) -> Option<Arc<str>> {
        let pool = self.principle_targets(candidates).await;
        if pool.is_empty() {
            return None;
        }
        let idx = rand::thread_rng().gen_range(0..pool.len());
        Some(Arc::clone(&pool[idx]))
    }

    async fn principle_targets(&self, candidates: &[Arc<str>]) -> Vec<Arc<str>> {
        if !self.alive_only || candidates.is_empty() {
            return candidates.to_vec();
        }
        let Some(statuses) = self.observatory.fetch_statuses(&self.observer_tag).await else {
            return candidates.to_vec();
        };
        let status_map: HashMap<&str, bool> = statuses
            .iter()
            .map(|s| (s.outbound_tag.as_ref(), s.alive))
            .collect();

        candidates
            .iter()
            .filter(|tag| {
                // Unobserved newly-added nodes are NOT in `status_map` -> default to `true` (alive)!
                status_map.get(tag.as_ref()).copied().unwrap_or(true)
            })
            .cloned()
            .collect()
    }
}

// ============================================================================
// 2. `LeastPingStrategy` (with optional `sticky_choice`)
// ============================================================================

pub struct LeastPingStrategy {
    sticky_choice: bool,
    observer_tag: String,
    observatory: ObservatorySource,
    last_choice: Mutex<Option<Arc<str>>>,
}

impl LeastPingStrategy {
    pub fn new(cfg: StrategyLeastPingConfig, observatory: ObservatorySource) -> Self {
        Self {
            sticky_choice: cfg.sticky_choice,
            observer_tag: cfg.observer_tag,
            observatory,
            last_choice: Mutex::new(None),
        }
    }
}

#[async_trait]
impl BalancingStrategy for LeastPingStrategy {
    async fn pick_outbound(&self, candidates: &[Arc<str>]) -> Option<Arc<str>> {
        if candidates.is_empty() {
            return None;
        }
        let statuses = self.observatory.fetch_statuses(&self.observer_tag).await?;
        let mut best_delay: i64 = 99_999_999;
        let mut chosen: Option<Arc<str>> = None;

        for st in &statuses {
            if st.alive
                && st.delay_ms < best_delay
                && candidates.iter().any(|c| c.as_ref() == st.outbound_tag.as_ref())
            {
                best_delay = st.delay_ms;
                chosen = Some(Arc::clone(&st.outbound_tag));
            }
        }

        let mut guard = self.last_choice.lock();
        if chosen.is_none() && self.sticky_choice {
            chosen = guard.clone();
        }
        *guard = chosen.clone();
        chosen
    }
}

// ============================================================================
// 3. `WeightManager` & `LeastLoadStrategy` (5-key deterministic tuple sort)
// ============================================================================

#[derive(Debug)]
enum CompiledWeightPattern {
    Substr(String),
    Regex(Regex),
}

#[derive(Debug)]
struct CompiledWeightRule {
    pattern: CompiledWeightPattern,
    explicit_value: f64,
}

pub struct WeightManager {
    rules: Vec<CompiledWeightRule>,
    default_weight: f64,
    cache: DashMap<Arc<str>, f64>,
}

fn float_number_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\d+(\.\d+)?").expect("valid number regex"))
}

impl WeightManager {
    pub fn new(weights: &[StrategyWeight], default_weight: f64) -> V2Result<Self> {
        let mut rules = Vec::with_capacity(weights.len());
        for w in weights {
            let pattern = if w.regexp {
                let validated = Regex::new(&w.r#match).map_err(|e| {
                    V2Error::config(format!(
                        "invalid LeastLoad weight regex `{}`: {e}",
                        w.r#match
                    ))
                })?;
                CompiledWeightPattern::Regex(validated)
            } else {
                CompiledWeightPattern::Substr(w.r#match.clone())
            };
            rules.push(CompiledWeightRule {
                pattern,
                explicit_value: f64::from(w.value),
            });
        }
        Ok(Self {
            rules,
            default_weight,
            cache: DashMap::new(),
        })
    }

    pub fn weight_for(&self, tag: &str) -> f64 {
        if let Some(cached) = self.cache.get(tag) {
            return *cached;
        }
        let computed = self.compute_weight(tag);
        self.cache.insert(Arc::from(tag), computed);
        computed
    }

    /// Apply $\text{cost} = \text{metric} \times \sqrt{\text{weight}(\text{tag})}$.
    #[inline]
    pub fn apply_sqrt_cost(&self, tag: &str, metric_ns: f64) -> i64 {
        let w = self.weight_for(tag).max(0.0);
        (metric_ns * w.sqrt()) as i64
    }

    fn compute_weight(&self, tag: &str) -> f64 {
        for rule in &self.rules {
            let matched_substr = match &rule.pattern {
                CompiledWeightPattern::Substr(find) => {
                    if !find.is_empty() && tag.contains(find.as_str()) {
                        Some(find.as_str())
                    } else if find.is_empty() {
                        Some("")
                    } else {
                        None
                    }
                }
                CompiledWeightPattern::Regex(re) => re.find(tag).map(|m| m.as_str()),
            };
            let Some(matched) = matched_substr else {
                continue;
            };
            if rule.explicit_value > 0.0 {
                return rule.explicit_value;
            }
            if let Some(num_match) = float_number_regex().find(matched) {
                if let Ok(parsed) = num_match.as_str().parse::<f64>() {
                    return parsed;
                }
            }
            return self.default_weight;
        }
        self.default_weight
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeastLoadNode {
    pub tag: Arc<str>,
    pub cost_ns: i64,
    pub avg_ns: i64,
    pub fail_count: u32,
    pub all_count: u32,
}

pub struct LeastLoadStrategy {
    baselines_ns: Vec<i64>,
    expected: i32,
    max_rtt_ns: i64,
    observer_tag: String,
    weights: WeightManager,
    observatory: ObservatorySource,
}

impl LeastLoadStrategy {
    pub fn new(cfg: StrategyLeastLoadConfig, observatory: ObservatorySource) -> V2Result<Self> {
        let weights = WeightManager::new(&cfg.costs, 1.0)?;
        Ok(Self {
            baselines_ns: cfg.baselines,
            expected: cfg.expected,
            max_rtt_ns: cfg.max_rtt,
            observer_tag: cfg.observer_tag,
            weights,
            observatory,
        })
    }

    /// Qualify, compute $\text{metric} \times \sqrt{w}$, and sort candidates by the 5-key deterministic tuple:
    /// `(cost_ns, avg_ns, fail_count, Reverse(all_count), tag)`!
    pub fn rank_qualified_nodes(
        &self,
        candidates: &[Arc<str>],
        statuses: &[OutboundHealthStatus],
    ) -> Vec<LeastLoadNode> {
        let max_rtt_ms = self.max_rtt_ns / 1_000_000;
        let mut nodes = Vec::new();

        for st in statuses {
            if !st.alive {
                continue;
            }
            if self.max_rtt_ns > 0 && st.delay_ms >= max_rtt_ms {
                continue;
            }
            if !candidates
                .iter()
                .any(|c| c.as_ref() == st.outbound_tag.as_ref())
            {
                continue;
            }

            let node = if let Some(bp) = st.health_ping {
                let avg_ns = bp.average_ns as i64;
                let cost_ns = self
                    .weights
                    .apply_sqrt_cost(&st.outbound_tag, bp.deviation_ns as f64);
                LeastLoadNode {
                    tag: Arc::clone(&st.outbound_tag),
                    cost_ns,
                    avg_ns,
                    fail_count: bp.fail_count,
                    all_count: bp.all_count,
                }
            } else {
                let delay_ns = st.delay_ms.saturating_mul(1_000_000);
                let cost_ns = self
                    .weights
                    .apply_sqrt_cost(&st.outbound_tag, delay_ns as f64);
                LeastLoadNode {
                    tag: Arc::clone(&st.outbound_tag),
                    cost_ns,
                    avg_ns: delay_ns,
                    fail_count: 1,
                    all_count: 1,
                }
            };
            nodes.push(node);
        }

        // Exact 5-key deterministic total order matching Go `leastloadSort` (`strategy_leastload.go:196-214`).
        nodes.sort_by(|a, b| {
            (
                a.cost_ns,
                a.avg_ns,
                a.fail_count,
                Reverse(a.all_count),
                a.tag.as_ref(),
            )
                .cmp(&(
                    b.cost_ns,
                    b.avg_ns,
                    b.fail_count,
                    Reverse(b.all_count),
                    b.tag.as_ref(),
                ))
        });

        self.apply_baseline_cutoff(nodes)
    }

    fn apply_baseline_cutoff(&self, mut nodes: Vec<LeastLoadNode>) -> Vec<LeastLoadNode> {
        if nodes.is_empty() {
            return nodes;
        }
        let avail = nodes.len();
        if self.expected > 0 && (self.expected as usize) > avail {
            return nodes;
        }
        let eff_expected = if self.expected <= 0 {
            1usize
        } else {
            self.expected as usize
        };
        if self.baselines_ns.is_empty() {
            nodes.truncate(eff_expected.min(avail));
            return nodes;
        }

        let mut count = 0usize;
        for &baseline in &self.baselines_ns {
            for (i, item) in nodes.iter().enumerate().skip(count) {
                if item.cost_ns >= baseline {
                    break;
                }
                count = i + 1;
            }
            if count >= eff_expected {
                break;
            }
        }

        if self.expected > 0 && count < eff_expected {
            count = eff_expected.min(avail);
        }
        nodes.truncate(count);
        nodes
    }
}

#[async_trait]
impl BalancingStrategy for LeastLoadStrategy {
    async fn pick_outbound(&self, candidates: &[Arc<str>]) -> Option<Arc<str>> {
        let selected = self.principle_targets(candidates).await;
        if selected.is_empty() {
            return None;
        }
        let idx = rand::thread_rng().gen_range(0..selected.len());
        Some(Arc::clone(&selected[idx]))
    }

    async fn principle_targets(&self, candidates: &[Arc<str>]) -> Vec<Arc<str>> {
        if candidates.is_empty() {
            return Vec::new();
        }
        let Some(statuses) = self.observatory.fetch_statuses(&self.observer_tag).await else {
            return Vec::new();
        };
        self.rank_qualified_nodes(candidates, &statuses)
            .into_iter()
            .map(|n| n.tag)
            .collect()
    }
}

// ============================================================================
// `Balancer` Container with Lock-Free `ArcSwapOption` Dynamic Override
// ============================================================================

#[derive(Clone)]
pub enum OutboundSelectorSource {
    Kernel(InstanceHandle),
    Direct(Arc<dyn OutboundManager>),
}

impl OutboundSelectorSource {
    fn select(&self, selectors: &[String]) -> V2Result<Vec<Arc<str>>> {
        let om = match self {
            Self::Kernel(h) => h
                .get_feature::<dyn OutboundManager>()
                .ok_or_else(|| V2Error::MissingFeature("OutboundManager".into()))?,
            Self::Direct(om) => Arc::clone(om),
        };
        Ok(om.select(selectors))
    }
}

pub struct Balancer {
    tag: Arc<str>,
    selectors: Vec<String>,
    fallback_tag: Option<Arc<str>>,
    strategy: Box<dyn BalancingStrategy>,
    selector_source: OutboundSelectorSource,
    override_target: ArcSwapOption<Arc<str>>,
}

impl Balancer {
    pub fn from_proto(
        rule: &BalancingRule,
        selector_source: OutboundSelectorSource,
        observatory: ObservatorySource,
    ) -> V2Result<Self> {
        if rule.tag.is_empty() {
            return Err(V2Error::config("BalancingRule.tag must not be empty"));
        }
        let strategy_name = rule.strategy.trim().to_ascii_lowercase();
        let strategy: Box<dyn BalancingStrategy> = match strategy_name.as_str() {
            "" | "random" => {
                let cfg = match &rule.strategy_settings {
                    Some(any) if !any.type_url.is_empty() || !any.value.is_empty() => {
                        Some(unpack_any::<StrategyRandomConfig>(any)?)
                    }
                    _ => None,
                };
                Box::new(RandomStrategy::new(cfg, observatory))
            }
            "leastping" => {
                let cfg = match &rule.strategy_settings {
                    Some(any) => unpack_any::<StrategyLeastPingConfig>(any)?,
                    None => StrategyLeastPingConfig::default(),
                };
                Box::new(LeastPingStrategy::new(cfg, observatory))
            }
            "leastload" => {
                let cfg = match &rule.strategy_settings {
                    Some(any) => unpack_any::<StrategyLeastLoadConfig>(any)?,
                    None => StrategyLeastLoadConfig::default(),
                };
                Box::new(LeastLoadStrategy::new(cfg, observatory)?)
            }
            other => {
                return Err(V2Error::config(format!(
                    "unrecognized balancer strategy `{other}`"
                )));
            }
        };

        let fallback_tag = if rule.fallback_tag.is_empty() {
            None
        } else {
            Some(Arc::from(rule.fallback_tag.as_str()))
        };

        Ok(Self {
            tag: Arc::from(rule.tag.as_str()),
            selectors: rule.outbound_selector.clone(),
            fallback_tag,
            strategy,
            selector_source,
            override_target: ArcSwapOption::empty(),
        })
    }

    #[inline]
    pub fn tag(&self) -> &Arc<str> {
        &self.tag
    }

    /// Lock-free hot override setter for gRPC `OverrideBalancerTarget`.
    pub fn set_override_target(&self, target: Option<&str>) {
        match target.filter(|s| !s.is_empty()) {
            Some(t) => self.override_target.store(Some(Arc::new(Arc::from(t)))),
            None => self.override_target.store(None),
        }
    }

    #[inline]
    pub fn override_target(&self) -> Option<Arc<str>> {
        self.override_target.load_full().map(|a| Arc::clone(&*a))
    }

    pub async fn principle_targets(&self) -> V2Result<Vec<Arc<str>>> {
        let candidates = self.selector_source.select(&self.selectors)?;
        Ok(self.strategy.principle_targets(&candidates).await)
    }

    pub async fn pick_outbound(&self) -> V2Result<Arc<str>> {
        let candidates = match self.selector_source.select(&self.selectors) {
            Ok(c) => c,
            Err(e) => {
                if let Some(fb) = &self.fallback_tag {
                    return Ok(Arc::clone(fb));
                }
                return Err(e);
            }
        };

        if let Some(overridden) = self.override_target.load_full() {
            return Ok(Arc::clone(&overridden));
        }

        if let Some(picked) = self.strategy.pick_outbound(&candidates).await {
            if !picked.is_empty() {
                return Ok(picked);
            }
        }

        if let Some(fb) = &self.fallback_tag {
            return Ok(Arc::clone(fb));
        }

        Err(V2Error::NoRoute)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use v2ray_core::{BurstPingStats, Feature, OutboundHandler};

    struct StaticObservatory(Vec<OutboundHealthStatus>);

    impl Feature for StaticObservatory {
        fn name(&self) -> &'static str {
            "static-observatory"
        }
    }

    #[async_trait]
    impl Observatory for StaticObservatory {
        async fn get_observation(&self) -> V2Result<Vec<OutboundHealthStatus>> {
            Ok(self.0.clone())
        }
    }

    struct TagOnlyOm(Vec<String>);

    impl Feature for TagOnlyOm {
        fn name(&self) -> &'static str {
            "tag-only-om"
        }
    }

    #[async_trait]
    impl OutboundManager for TagOnlyOm {
        fn get_handler(&self, _tag: &str) -> Option<Arc<dyn OutboundHandler>> {
            None
        }
        fn get_default_handler(&self) -> Option<Arc<dyn OutboundHandler>> {
            None
        }
        async fn add_handler(&self, _handler: Arc<dyn OutboundHandler>) -> V2Result<()> {
            Ok(())
        }
        async fn remove_handler(&self, _tag: &str) -> V2Result<()> {
            Ok(())
        }
        fn select(&self, selectors: &[String]) -> Vec<Arc<str>> {
            self.0
                .iter()
                .filter(|t| selectors.iter().any(|s| t.starts_with(s.as_str())))
                .map(|t| Arc::from(t.as_str()))
                .collect()
        }
    }

    #[tokio::test]
    async fn random_strategy_keeps_unobserved_new_nodes_and_drops_dead_nodes() {
        let obs = Arc::new(StaticObservatory(vec![
            OutboundHealthStatus {
                outbound_tag: Arc::from("hk-dead"),
                alive: false,
                delay_ms: 9999,
                last_error_reason: None,
                last_try_time: 0,
                last_seen_time: 0,
                health_ping: None,
            },
            OutboundHealthStatus {
                outbound_tag: Arc::from("hk-alive"),
                alive: true,
                delay_ms: 35,
                last_error_reason: None,
                last_try_time: 0,
                last_seen_time: 0,
                health_ping: None,
            },
        ]));

        let strat = RandomStrategy::new(
            Some(StrategyRandomConfig {
                observer_tag: String::new(),
                alive_only: true,
            }),
            ObservatorySource::Direct(Some(obs)),
        );

        let candidates = vec![
            Arc::from("hk-dead"),
            Arc::from("hk-alive"),
            Arc::from("hk-unobserved-new"),
        ];
        let targets = strat.principle_targets(&candidates).await;
        assert_eq!(
            targets,
            vec![Arc::from("hk-alive"), Arc::from("hk-unobserved-new")]
        );
    }

    #[tokio::test]
    async fn least_load_5_key_deterministic_sort_regex_weight_and_fallback_override() {
        let obs = Arc::new(StaticObservatory(vec![
            // Node A: tag "jp-b-4.0" -> regex auto-weight = 4.0, sqrt(4)=2.0 -> cost = 10ms * 2 = 20_000_000 ns
            OutboundHealthStatus {
                outbound_tag: Arc::from("jp-b-4.0"),
                alive: true,
                delay_ms: 50,
                last_error_reason: None,
                last_try_time: 0,
                last_seen_time: 0,
                health_ping: Some(BurstPingStats {
                    all_count: 10,
                    fail_count: 0,
                    deviation_ns: 10_000_000,
                    average_ns: 50_000_000,
                    max_ns: 60_000_000,
                    min_ns: 40_000_000,
                }),
            },
            // Node B: tag "jp-a-1.0" -> cost = 20_000_000 ns, same avg 50ms, same fail=0, HIGHER all_count=20 -> beats jp-b-4.0!
            OutboundHealthStatus {
                outbound_tag: Arc::from("jp-a-1.0"),
                alive: true,
                delay_ms: 50,
                last_error_reason: None,
                last_try_time: 0,
                last_seen_time: 0,
                health_ping: Some(BurstPingStats {
                    all_count: 20,
                    fail_count: 0,
                    deviation_ns: 20_000_000,
                    average_ns: 50_000_000,
                    max_ns: 70_000_000,
                    min_ns: 30_000_000,
                }),
            },
            // Node C: tag "jp-z-1.0" -> identical cost, avg, fail, AND all_count=20 as jp-a-1.0 -> tie-broken by lexicographic tag!
            OutboundHealthStatus {
                outbound_tag: Arc::from("jp-z-1.0"),
                alive: true,
                delay_ms: 50,
                last_error_reason: None,
                last_try_time: 0,
                last_seen_time: 0,
                health_ping: Some(BurstPingStats {
                    all_count: 20,
                    fail_count: 0,
                    deviation_ns: 20_000_000,
                    average_ns: 50_000_000,
                    max_ns: 70_000_000,
                    min_ns: 30_000_000,
                }),
            },
        ]));

        let cfg = StrategyLeastLoadConfig {
            costs: vec![StrategyWeight {
                regexp: true,
                r#match: r"\d+(\.\d+)?$".to_owned(),
                value: 0.0, // auto-parse float weight from regex match!
            }],
            baselines: vec![25_000_000],
            expected: 3,
            max_rtt: 0,
            tolerance: 0.0,
            observer_tag: String::new(),
        };

        let strat =
            LeastLoadStrategy::new(cfg, ObservatorySource::Direct(Some(obs.clone()))).unwrap();
        let candidates = vec![
            Arc::from("jp-b-4.0"),
            Arc::from("jp-z-1.0"),
            Arc::from("jp-a-1.0"),
        ];
        let ranked = strat.principle_targets(&candidates).await;
        assert_eq!(
            ranked,
            vec![
                Arc::from("jp-a-1.0"),
                Arc::from("jp-z-1.0"),
                Arc::from("jp-b-4.0"),
            ]
        );

        // Speed-priority escape mode (`expected == 0`, strict baseline 5ms < 20ms) -> triggers `fallback_tag`!
        let strict_cfg = StrategyLeastLoadConfig {
            costs: vec![],
            baselines: vec![5_000_000],
            expected: 0,
            max_rtt: 0,
            tolerance: 0.0,
            observer_tag: String::new(),
        };
        let rule = BalancingRule {
            tag: "bal-jp".to_owned(),
            outbound_selector: vec!["jp-".to_owned()],
            strategy: "leastload".to_owned(),
            strategy_settings: Some(v2ray_proto::pack_any(&strict_cfg)),
            fallback_tag: "fallback-direct".to_owned(),
        };
        let om: Arc<dyn OutboundManager> = Arc::new(TagOnlyOm(vec![
            "jp-a-1.0".to_owned(),
            "jp-b-4.0".to_owned(),
            "jp-z-1.0".to_owned(),
        ]));
        let balancer = Balancer::from_proto(
            &rule,
            OutboundSelectorSource::Direct(om),
            ObservatorySource::Direct(Some(obs)),
        )
        .unwrap();

        assert_eq!(
            balancer.pick_outbound().await.unwrap().as_ref(),
            "fallback-direct"
        );

        // Lock-free `ArcSwapOption` dynamic override supersedes strategy & fallback!
        balancer.set_override_target(Some("jp-b-4.0"));
        assert_eq!(balancer.pick_outbound().await.unwrap().as_ref(), "jp-b-4.0");
        balancer.set_override_target(None);
        assert_eq!(
            balancer.pick_outbound().await.unwrap().as_ref(),
            "fallback-direct"
        );
    }
}
