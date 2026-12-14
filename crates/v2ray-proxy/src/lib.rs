pub mod blackhole;
pub mod common;
pub mod dns;
pub mod dokodemo;
pub mod drainer;
pub mod fallback;
pub mod freedom;
pub mod http;
pub mod hysteria2;
pub mod loopback;
pub mod shadowsocks;
pub mod shadowsocks2022;
pub mod socks;
pub mod trojan;
pub mod vless;
#[cfg(feature = "protocol-vlite")]
pub mod vlite;
pub mod vmess;
pub mod wireguard;

use v2ray_core::ComponentRegistry;

/// Register all 15 enabled inbound/outbound proxy protocols, Hysteria2 QUIC transport,
/// and all V5 simplified config converters into `ComponentRegistry`.
pub fn register(reg: &mut ComponentRegistry) {
    blackhole::register(reg);
    dns::register(reg);
    dokodemo::register(reg);
    freedom::register(reg);
    http::register(reg);
    hysteria2::register(reg);
    loopback::register(reg);
    shadowsocks::register(reg);
    shadowsocks2022::register(reg);
    socks::register(reg);
    trojan::register(reg);
    vless::register(reg);
    #[cfg(feature = "protocol-vlite")]
    vlite::register(reg);
    vmess::register(reg);
    wireguard::register(reg);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use tokio_util::sync::CancellationToken;
    use v2ray_core::{DeferredStorageController, RootEnv, SandboxedFileSystem};
    use v2ray_proto::pack_any;
    use v2ray_proto::v2ray::core::common::net::{ip_or_domain, IpOrDomain};
    use v2ray_proto::v2ray::core::common::protocol::ServerEndpoint;

    #[tokio::test]
    async fn registry_wires_all_15_protocols_and_all_v5_simplified_converters() {
        let mut reg = ComponentRegistry::new();
        register(&mut reg);

        // Hysteria2 transport plugin registered under both `"hysteria2"` and `"hy2"`
        assert!(reg.get_transport("hysteria2").is_some());
        assert!(reg.get_transport("hy2").is_some());
        assert!(reg
            .get_transport("v2ray.core.transport.internet.hysteria2.Config")
            .is_some());

        // Verify all 12 V5 simplified converters normalize into their canonical Protobuf configs!
        let localhost = Some(IpOrDomain {
            address: Some(ip_or_domain::Address::Ip(vec![127, 0, 0, 1])),
        });

        let simplified_cases = vec![
            (
                pack_any(&v2ray_proto::v2ray::core::proxy::socks::simplified::ServerConfig {
                    address: localhost.clone(),
                    udp_enabled: true,
                    packet_encoding: 0,
                    defer_last_reply: false,
                }),
                "types.v2fly.org/v2ray.core.proxy.socks.ServerConfig",
            ),
            (
                pack_any(&v2ray_proto::v2ray::core::proxy::socks::simplified::ClientConfig {
                    address: localhost.clone(),
                    port: 1080,
                }),
                "types.v2fly.org/v2ray.core.proxy.socks.ClientConfig",
            ),
            (
                pack_any(&v2ray_proto::v2ray::core::proxy::http::simplified::ServerConfig::default()),
                "types.v2fly.org/v2ray.core.proxy.http.ServerConfig",
            ),
            (
                pack_any(&v2ray_proto::v2ray::core::proxy::http::simplified::ClientConfig {
                    address: localhost.clone(),
                    port: 8080,
                    h1_skip_wait_for_reply: false,
                }),
                "types.v2fly.org/v2ray.core.proxy.http.ClientConfig",
            ),
            (
                pack_any(&v2ray_proto::v2ray::core::proxy::shadowsocks::simplified::ServerConfig {
                    method: None,
                    password: "pw".into(),
                    networks: None,
                    packet_encoding: 0,
                }),
                "types.v2fly.org/v2ray.core.proxy.shadowsocks.ServerConfig",
            ),
            (
                pack_any(&v2ray_proto::v2ray::core::proxy::shadowsocks::simplified::ClientConfig {
                    address: localhost.clone(),
                    port: 8388,
                    method: None,
                    password: "pw".into(),
                    experiment_reduced_iv_head_entropy: false,
                }),
                "types.v2fly.org/v2ray.core.proxy.shadowsocks.ClientConfig",
            ),
            (
                pack_any(&v2ray_proto::v2ray::core::proxy::trojan::simplified::ServerConfig {
                    users: vec!["pw".into()],
                    packet_encoding: 0,
                }),
                "types.v2fly.org/v2ray.core.proxy.trojan.ServerConfig",
            ),
            (
                pack_any(&v2ray_proto::v2ray::core::proxy::trojan::simplified::ClientConfig {
                    address: localhost.clone(),
                    port: 443,
                    password: "pw".into(),
                }),
                "types.v2fly.org/v2ray.core.proxy.trojan.ClientConfig",
            ),
            (
                pack_any(&v2ray_proto::v2ray::core::proxy::vless::inbound::SimplifiedConfig {
                    users: vec!["b831381d-6324-4d53-ad4f-8cda48b30811".into()],
                }),
                "types.v2fly.org/v2ray.core.proxy.vless.inbound.Config",
            ),
            (
                pack_any(&v2ray_proto::v2ray::core::proxy::vless::outbound::SimplifiedConfig {
                    address: localhost.clone(),
                    port: 443,
                    uuid: "b831381d-6324-4d53-ad4f-8cda48b30811".into(),
                }),
                "types.v2fly.org/v2ray.core.proxy.vless.outbound.Config",
            ),
            (
                pack_any(&v2ray_proto::v2ray::core::proxy::vmess::inbound::SimplifiedConfig {
                    users: vec!["b831381d-6324-4d53-ad4f-8cda48b30811".into()],
                }),
                "types.v2fly.org/v2ray.core.proxy.vmess.inbound.Config",
            ),
            (
                pack_any(&v2ray_proto::v2ray::core::proxy::vmess::outbound::SimplifiedConfig {
                    address: localhost.clone(),
                    port: 443,
                    uuid: "b831381d-6324-4d53-ad4f-8cda48b30811".into(),
                }),
                "types.v2fly.org/v2ray.core.proxy.vmess.outbound.Config",
            ),
            (
                pack_any(&v2ray_proto::v2ray::core::proxy::dokodemo::SimplifiedConfig {
                    address: localhost.clone(),
                    port: 80,
                    networks: None,
                    follow_redirect: false,
                }),
                "types.v2fly.org/v2ray.core.proxy.dokodemo.Config",
            ),
            (
                pack_any(&v2ray_proto::v2ray::core::proxy::freedom::SimplifiedConfig::default()),
                "types.v2fly.org/v2ray.core.proxy.freedom.Config",
            ),
            (
                pack_any(&v2ray_proto::v2ray::core::proxy::blackhole::SimplifiedConfig::default()),
                "types.v2fly.org/v2ray.core.proxy.blackhole.Config",
            ),
            (
                pack_any(&v2ray_proto::v2ray::core::proxy::dns::SimplifiedConfig::default()),
                "types.v2fly.org/v2ray.core.proxy.dns.Config",
            ),
        ];

        for (sim_any, expected_type_url) in &simplified_cases {
            let norm = reg.normalize_any(sim_any).unwrap();
            assert_eq!(&norm.type_url, expected_type_url);
        }

        // Verify building newly added Hysteria2, WireGuard, and VLite proxies via ComponentRegistry!
        let reg_arc = Arc::new(reg);
        let inst = v2ray_core::Instance::new(
            v2ray_proto::v2ray::core::Config::default(),
            Arc::clone(&reg_arc),
        )
        .await
        .unwrap();
        let handle = inst.handle();
        let (_ctrl, persist) = DeferredStorageController::new();
        let root_env = RootEnv::new(
            Arc::new(SandboxedFileSystem::from_env_or_cwd()),
            persist,
            CancellationToken::new(),
        );

        let _hy2_in = reg_arc
            .build_inbound_proxy(
                &pack_any(&v2ray_proto::v2ray::core::proxy::hysteria2::ServerConfig::default()),
                root_env.proxy_environment("ihy2"),
                handle.clone(),
            )
            .unwrap();
        let _hy2_out = reg_arc
            .build_outbound_proxy(
                &pack_any(&v2ray_proto::v2ray::core::proxy::hysteria2::ClientConfig {
                    server: vec![ServerEndpoint {
                        address: localhost.clone(),
                        port: 443,
                        user: Vec::new(),
                    }],
                }),
                root_env.proxy_environment("ohy2"),
                handle.clone(),
            )
            .unwrap();
        let _wg_out = reg_arc
            .build_outbound_proxy(
                &pack_any(&v2ray_proto::v2ray::core::proxy::wireguard::outbound::Config {
                    wg_device: Some(
                        v2ray_proto::v2ray::core::proxy::wireguard::wgcommon::DeviceConfig {
                            private_key: vec![0x11; 32],
                            listen_port: 0,
                            peers: vec![
                                v2ray_proto::v2ray::core::proxy::wireguard::wgcommon::PeerConfig {
                                    public_key: vec![0x22; 32],
                                    preshared_key: Vec::new(),
                                    allowed_ips: vec!["0.0.0.0/0".into()],
                                    endpoint: "127.0.0.1:51820".into(),
                                    persistent_keepalive_interval: 0,
                                },
                            ],
                            mtu: 1420,
                        },
                    ),
                    ..Default::default()
                }),
                root_env.proxy_environment("owg"),
                handle.clone(),
            )
            .unwrap();

        #[cfg(feature = "protocol-vlite")]
        {
            let _vlite_in = reg_arc
                .build_inbound_proxy(
                    &pack_any(
                        &v2ray_proto::v2ray::core::proxy::vlite::inbound::UdpProtocolConfig {
                            password: "pw".into(),
                            ..Default::default()
                        },
                    ),
                    root_env.proxy_environment("ivlite"),
                    handle.clone(),
                )
                .unwrap();
            let _vlite_out = reg_arc
                .build_outbound_proxy(
                    &pack_any(
                        &v2ray_proto::v2ray::core::proxy::vlite::outbound::UdpProtocolConfig {
                            address: localhost,
                            port: 19000,
                            password: "pw".into(),
                            ..Default::default()
                        },
                    ),
                    root_env.proxy_environment("ovlite"),
                    handle,
                )
                .unwrap();
        }
    }
}
