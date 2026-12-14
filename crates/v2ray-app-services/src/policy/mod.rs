use async_trait::async_trait;
use prost_types::Any;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use v2ray_common::V2Result;
use v2ray_core::{
    AppEnv, ComponentRegistry, Feature, InstanceHandle, PolicyManager, SessionPolicy,
    SessionStatsPolicy, SessionTimeouts, SystemPolicy,
};
use v2ray_proto::unpack_any;
use v2ray_proto::v2ray::core::app::policy::{
    Config as PolicyProtoConfig, Policy as ProtoLevelPolicy, SystemPolicy as ProtoSystemPolicy,
};

/// Default per-connection pipe buffer size (`512 KiB`) matching V2Ray `RAY_BUFFER_SIZE`.
pub fn default_connection_buffer_size() -> Option<usize> {
    if let Ok(raw) = std::env::var("V2RAY_RAY_BUFFER_SIZE")
        .or_else(|_| std::env::var("v2ray.ray.buffer.size"))
    {
        if let Ok(mib) = raw.trim().parse::<i64>() {
            if mib == 0 {
                return None; // 0 MiB env means unlimited in V2Ray
            } else if mib > 0 {
                return Some((mib as usize).saturating_mul(1024 * 1024));
            }
        }
    }
    Some(512 * 1024)
}

/// Level-indexed session & system policy manager (`v2ray.core.app.policy.Config`).
pub struct ConfigPolicyManager {
    levels: HashMap<u32, SessionPolicy>,
    default_session: SessionPolicy,
    system: SystemPolicy,
}

impl ConfigPolicyManager {
    pub fn from_proto(cfg: &PolicyProtoConfig) -> Self {
        let mut default_session = SessionPolicy::default();
        default_session.buffer_size = default_connection_buffer_size();

        let mut levels = HashMap::with_capacity(cfg.level.len());
        for (&lvl, pb) in &cfg.level {
            levels.insert(lvl, merge_level_policy(default_session, pb));
        }

        let system = cfg
            .system
            .as_ref()
            .map_or_else(SystemPolicy::default, convert_system_policy);

        Self {
            levels,
            default_session,
            system,
        }
    }
}

fn merge_level_policy(base: SessionPolicy, pb: &ProtoLevelPolicy) -> SessionPolicy {
    let mut timeouts = base.timeouts;
    if let Some(t) = &pb.timeout {
        if let Some(hs) = &t.handshake {
            timeouts.handshake = Duration::from_secs(u64::from(hs.value));
        }
        if let Some(idle) = &t.connection_idle {
            timeouts.connection_idle = Duration::from_secs(u64::from(idle.value));
        }
        if let Some(up) = &t.uplink_only {
            timeouts.uplink_only = Duration::from_secs(u64::from(up.value));
        }
        if let Some(down) = &t.downlink_only {
            timeouts.downlink_only = Duration::from_secs(u64::from(down.value));
        }
    }

    let stats = match &pb.stats {
        Some(s) => SessionStatsPolicy {
            user_uplink: s.user_uplink,
            user_downlink: s.user_downlink,
        },
        None => base.stats,
    };

    // In `v2ray.core.app.policy.Policy.Buffer`, `connection < 0` means unlimited (`None`),
    // `connection == 0` disables buffering (`Some(0)`), and `connection > 0` specifies exact bytes.
    let buffer_size = match &pb.buffer {
        Some(b) => {
            if b.connection < 0 {
                None
            } else {
                Some(b.connection as usize)
            }
        }
        None => base.buffer_size,
    };

    SessionPolicy {
        timeouts: SessionTimeouts {
            handshake: timeouts.handshake,
            connection_idle: timeouts.connection_idle,
            uplink_only: timeouts.uplink_only,
            downlink_only: timeouts.downlink_only,
        },
        stats,
        buffer_size,
    }
}

fn convert_system_policy(pb: &ProtoSystemPolicy) -> SystemPolicy {
    let (inbound_uplink, inbound_downlink, outbound_uplink, outbound_downlink) = match &pb.stats {
        Some(s) => (
            s.inbound_uplink,
            s.inbound_downlink,
            s.outbound_uplink,
            s.outbound_downlink,
        ),
        None => (false, false, false, false),
    };
    SystemPolicy {
        inbound_uplink,
        inbound_downlink,
        outbound_uplink,
        outbound_downlink,
        override_access_log_dest: pb.override_access_log_dest,
    }
}

#[async_trait]
impl Feature for ConfigPolicyManager {
    fn name(&self) -> &'static str {
        "app-policy"
    }
}

impl PolicyManager for ConfigPolicyManager {
    fn for_level(&self, level: u32) -> SessionPolicy {
        self.levels
            .get(&level)
            .copied()
            .unwrap_or(self.default_session)
    }

    fn for_system(&self) -> SystemPolicy {
        self.system
    }
}

pub fn register(reg: &mut ComponentRegistry) {
    reg.register_app(
        "v2ray.core.app.policy.Config",
        |any: &Any, _env: AppEnv, handle: InstanceHandle| -> V2Result<()> {
            let cfg: PolicyProtoConfig = unpack_any(any)?;
            let mgr = Arc::new(ConfigPolicyManager::from_proto(&cfg));
            handle.add_feature::<dyn PolicyManager>(Arc::clone(&mgr) as _, mgr)
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use v2ray_proto::v2ray::core::app::policy::{
        policy::{Buffer, Stats, Timeout},
        system_policy::Stats as SysStats,
        Second,
    };

    #[test]
    fn test_policy_manager_level_overrides_and_fallbacks() {
        let mut level_map = HashMap::new();
        level_map.insert(
            0,
            ProtoLevelPolicy {
                timeout: Some(Timeout {
                    handshake: Some(Second { value: 8 }),
                    connection_idle: None, // must inherit 300s default!
                    uplink_only: Some(Second { value: 2 }),
                    downlink_only: Some(Second { value: 5 }),
                }),
                stats: Some(Stats {
                    user_uplink: true,
                    user_downlink: false,
                }),
                buffer: Some(Buffer { connection: -1 }), // unlimited
            },
        );

        let cfg = PolicyProtoConfig {
            level: level_map,
            system: Some(ProtoSystemPolicy {
                stats: Some(SysStats {
                    inbound_uplink: true,
                    inbound_downlink: true,
                    outbound_uplink: false,
                    outbound_downlink: true,
                }),
                override_access_log_dest: true,
            }),
        };

        let mgr = ConfigPolicyManager::from_proto(&cfg);
        let p0 = mgr.for_level(0);
        assert_eq!(p0.timeouts.handshake, Duration::from_secs(8));
        assert_eq!(p0.timeouts.connection_idle, Duration::from_secs(300));
        assert_eq!(p0.timeouts.uplink_only, Duration::from_secs(2));
        assert_eq!(p0.timeouts.downlink_only, Duration::from_secs(5));
        assert!(p0.stats.user_uplink);
        assert!(!p0.stats.user_downlink);
        assert_eq!(p0.buffer_size, None);

        // Unconfigured level 7 falls back to default session policy
        let p7 = mgr.for_level(7);
        assert_eq!(p7.timeouts.handshake, Duration::from_secs(4));
        assert_eq!(p7.buffer_size, Some(512 * 1024));

        let sys = mgr.for_system();
        assert!(sys.inbound_uplink);
        assert!(sys.override_access_log_dest);
    }
}
