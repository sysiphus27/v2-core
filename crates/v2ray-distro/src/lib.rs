#![forbid(unsafe_code)]

use std::sync::Arc;
use v2ray_common::V2Result;
use v2ray_core::ComponentRegistry;

/// Construct a dead-strip-proof standard V2Ray component registry driven by Cargo features.
pub fn build_standard_distro() -> V2Result<Arc<ComponentRegistry>> {
    let mut reg = ComponentRegistry::new();

    // Mandatory core data-plane apps
    v2ray_app_dispatcher::register(&mut reg);
    v2ray_app_proxyman::register(&mut reg);

    // Optional apps, proxies, transports, and config compilers
    #[cfg(feature = "app-router")]
    v2ray_app_router::register(&mut reg);
    #[cfg(feature = "app-dns")]
    v2ray_app_dns::register(&mut reg);
    #[cfg(feature = "app-services")]
    v2ray_app_services::register(&mut reg);
    #[cfg(feature = "proxy-all")]
    v2ray_proxy::register(&mut reg);
    #[cfg(feature = "transport-all")]
    v2ray_transport::register(&mut reg);
    #[cfg(feature = "conf-all")]
    v2ray_conf::register(&mut reg);

    Ok(Arc::new(reg))
}

#[cfg(test)]
mod tests {
    use super::*;
    use v2ray_core::{Dispatcher, DnsClient, InboundManager, Instance, OutboundManager, Router};

    #[tokio::test]
    async fn test_standard_distro_registers_all_subsystems_and_boots_v4_config() {
        let reg = build_standard_distro().unwrap();

        // Core transports & security engines present
        for t in [
            "tcp",
            "udp",
            "ws",
            "httpupgrade",
            "grpc",
            "h2",
            "mkcp",
            "quic",
            "dtls",
            "domainsocket",
            "request",
            "rrpit",
            "hysteria2",
        ] {
            assert!(reg.get_transport(t).is_some(), "missing transport `{t}`");
        }
        for s in ["tls", "utls", "tlsmirror"] {
            assert!(reg.get_security(s).is_some(), "missing security `{s}`");
        }

        // End-to-end V4 JSON compilation -> Instance 7-phase boot -> clean shutdown
        let cfg = reg
            .load_config(
                "json",
                br#"{
                    "routing": {
                        "domainStrategy": "AsIs",
                        "rules": [
                            {"type": "field", "domain": ["full:blocked.example"], "outboundTag": "block"}
                        ]
                    },
                    "inbounds": [
                        {"tag": "socks-in", "listen": "127.0.0.1", "port": 0, "protocol": "socks"}
                    ],
                    "outbounds": [
                        {"tag": "direct", "protocol": "freedom"},
                        {"tag": "block", "protocol": "blackhole"}
                    ]
                }"#,
                None,
                false,
            )
            .unwrap();

        let inst = Instance::new(cfg, reg).await.unwrap();
        assert!(inst.get_feature::<dyn Dispatcher>().is_some());
        assert!(inst.get_feature::<dyn InboundManager>().is_some());
        assert!(inst.get_feature::<dyn OutboundManager>().is_some());
        assert!(inst.get_feature::<dyn Router>().is_some());
        assert!(inst.get_feature::<dyn DnsClient>().is_some());

        inst.start().await.unwrap();
        inst.close().await.unwrap();
    }
}
