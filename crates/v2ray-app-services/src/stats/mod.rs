use async_trait::async_trait;
use dashmap::DashMap;
use prost_types::Any;
use regex::Regex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Instant;
use v2ray_common::{V2Error, V2Result};
use v2ray_core::{
    AppEnv, AtomicStatsCounter, ComponentRegistry, Feature, InstanceHandle, StatsBroadcastChannel,
    StatsManager,
};
use v2ray_proto::unpack_any;
use v2ray_proto::v2ray::core::app::stats::Config as StatsProtoConfig;

/// Lock-free atomic statistics manager (`v2ray.core.app.stats.Config`).
pub struct AppStatsManager {
    counters: DashMap<String, Arc<AtomicStatsCounter>>,
    channels: DashMap<String, Arc<StatsBroadcastChannel>>,
    running: AtomicBool,
    started_at: Instant,
}

impl Default for AppStatsManager {
    fn default() -> Self {
        Self::new()
    }
}

impl AppStatsManager {
    pub fn new() -> Self {
        Self {
            counters: DashMap::new(),
            channels: DashMap::new(),
            running: AtomicBool::new(false),
            started_at: Instant::now(),
        }
    }

    #[inline]
    pub fn uptime_secs(&self) -> u32 {
        self.started_at.elapsed().as_secs() as u32
    }

    #[inline]
    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::Relaxed)
    }

    /// Query counters matching `pattern` (`""` matches all; if `use_regexp` is true, compiles regex,
    /// otherwise substring match, matching Go `app/stats/command/command.go:QueryStats`).
    pub fn query_counters(
        &self,
        pattern: &str,
        reset: bool,
        use_regexp: bool,
    ) -> V2Result<Vec<(String, i64)>> {
        let compiled_re = if use_regexp && !pattern.is_empty() {
            Some(
                Regex::new(pattern)
                    .map_err(|e| V2Error::config(format!("invalid stats regex `{pattern}`: {e}")))?,
            )
        } else {
            None
        };

        let mut results = Vec::new();
        for entry in self.counters.iter() {
            let name = entry.key();
            let matched = if pattern.is_empty() {
                true
            } else if let Some(re) = &compiled_re {
                re.is_match(name)
            } else {
                name.contains(pattern)
            };
            if matched {
                let val = if reset {
                    entry.value().set(0)
                } else {
                    entry.value().value()
                };
                results.push((name.clone(), val));
            }
        }
        results.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(results)
    }
}

#[async_trait]
impl Feature for AppStatsManager {
    fn name(&self) -> &'static str {
        "app-stats"
    }

    async fn start(&self) -> V2Result<()> {
        self.running.store(true, Ordering::Release);
        Ok(())
    }

    async fn close(&self) -> V2Result<()> {
        self.running.store(false, Ordering::Release);
        Ok(())
    }
}

impl StatsManager for AppStatsManager {
    fn register_counter(&self, name: &str) -> V2Result<Arc<AtomicStatsCounter>> {
        match self.counters.entry(name.to_owned()) {
            dashmap::mapref::entry::Entry::Occupied(_) => Err(V2Error::config(format!(
                "stats counter `{name}` already registered"
            ))),
            dashmap::mapref::entry::Entry::Vacant(slot) => {
                let counter = Arc::new(AtomicStatsCounter::new(0));
                slot.insert(Arc::clone(&counter));
                Ok(counter)
            }
        }
    }

    fn unregister_counter(&self, name: &str) -> V2Result<()> {
        self.counters.remove(name);
        Ok(())
    }

    fn get_counter(&self, name: &str) -> Option<Arc<AtomicStatsCounter>> {
        self.counters.get(name).map(|r| Arc::clone(r.value()))
    }

    fn visit_counters(&self, visitor: &mut dyn FnMut(&str, &Arc<AtomicStatsCounter>) -> bool) {
        for entry in self.counters.iter() {
            if !visitor(entry.key(), entry.value()) {
                break;
            }
        }
    }

    fn register_channel(&self, name: &str) -> V2Result<Arc<StatsBroadcastChannel>> {
        match self.channels.entry(name.to_owned()) {
            dashmap::mapref::entry::Entry::Occupied(_) => Err(V2Error::config(format!(
                "stats channel `{name}` already registered"
            ))),
            dashmap::mapref::entry::Entry::Vacant(slot) => {
                let ch = Arc::new(StatsBroadcastChannel::new(64));
                slot.insert(Arc::clone(&ch));
                Ok(ch)
            }
        }
    }

    fn unregister_channel(&self, name: &str) -> V2Result<()> {
        self.channels.remove(name);
        Ok(())
    }

    fn get_channel(&self, name: &str) -> Option<Arc<StatsBroadcastChannel>> {
        self.channels.get(name).map(|r| Arc::clone(r.value()))
    }
}

pub fn register(reg: &mut ComponentRegistry) {
    reg.register_app(
        "v2ray.core.app.stats.Config",
        |any: &Any, _env: AppEnv, handle: InstanceHandle| -> V2Result<()> {
            let _cfg: StatsProtoConfig = unpack_any(any)?;
            let mgr = Arc::new(AppStatsManager::new());
            handle.add_feature::<dyn StatsManager>(Arc::clone(&mgr) as _, mgr)
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_stats_manager_counters_regex_query_reset_and_channels() {
        let mgr = AppStatsManager::new();
        mgr.start().await.unwrap();
        assert!(mgr.is_running());

        let up = mgr
            .register_counter("inbound>>>socks-in>>>traffic>>>uplink")
            .unwrap();
        let down = mgr
            .register_counter("inbound>>>socks-in>>>traffic>>>downlink")
            .unwrap();
        assert!(mgr
            .register_counter("inbound>>>socks-in>>>traffic>>>uplink")
            .is_err());

        up.add(1024);
        down.add(4096);

        let hits = mgr.query_counters("^inbound>>>.*>>>uplink$", true, true).unwrap();
        assert_eq!(
            hits,
            vec![("inbound>>>socks-in>>>traffic>>>uplink".to_owned(), 1024)]
        );
        // Reset set uplink back to 0 while leaving downlink untouched:
        assert_eq!(up.value(), 0);
        assert_eq!(down.value(), 4096);

        let ch = mgr.register_channel("events").unwrap();
        let mut rx = ch.subscribe();
        ch.publish("connected");
        assert_eq!(rx.recv().await.unwrap().as_ref(), "connected");

        mgr.unregister_counter("inbound>>>socks-in>>>traffic>>>uplink")
            .unwrap();
        assert!(mgr
            .get_counter("inbound>>>socks-in>>>traffic>>>uplink")
            .is_none());
        mgr.close().await.unwrap();
    }
}
