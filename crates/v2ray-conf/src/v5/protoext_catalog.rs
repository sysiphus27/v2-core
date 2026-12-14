use v2ray_proto::v2ray::core::common::protoext::{FieldOpt, MessageOpt};

fn mopt(
    types: &[&str],
    shorts: &[&str],
    orig: &str,
    allow: bool,
    allow_if_set: &str,
) -> MessageOpt {
    MessageOpt {
        r#type: types.iter().map(|&s| s.to_owned()).collect(),
        short_name: shorts.iter().map(|&s| s.to_owned()).collect(),
        transport_original_name: orig.to_owned(),
        allow_restricted_mode_load: allow,
        allow_restricted_mode_load_if_set: allow_if_set.to_owned(),
    }
}

/// Complete compile-time `50000` `MessageOpt` catalog extracted from all `.proto` files in
/// `v2fly/v2ray-core` v5.57.2. Used as an automatic fallback when a `FileDescriptorSet` was
/// serialized via `prost_types::FileDescriptorSet` (which strips unknown custom option `50000`).
pub fn lookup_builtin_message_opt(full_name: &str) -> Option<MessageOpt> {
    match full_name {
        "v2ray.app.restfulapi.Config" => Some(mopt(&["service"], &["restfulapi"], "", false, "")),
        "v2ray.core.app.browserforwarder.Config" => {
            Some(mopt(&["service"], &["browser"], "", false, ""))
        }
        "v2ray.core.app.commander.ReflectionConfig" => {
            Some(mopt(&["grpcservice"], &["reflection"], "", false, ""))
        }
        "v2ray.core.app.commander.SimplifiedConfig" => {
            Some(mopt(&["service"], &["commander"], "", false, ""))
        }
        "v2ray.core.app.commander.webcommander.Config" => {
            Some(mopt(&["service"], &["webcommander"], "", false, ""))
        }
        "v2ray.core.app.dns.SimplifiedConfig" => Some(mopt(&["service"], &["dns"], "", false, "")),
        "v2ray.core.app.dns.fakedns.FakeDnsPool" => {
            Some(mopt(&["service"], &["fakeDns"], "", false, ""))
        }
        "v2ray.core.app.dns.fakedns.FakeDnsPoolMulti" => {
            Some(mopt(&["service"], &["fakeDnsMulti"], "", false, ""))
        }
        "v2ray.core.app.instman.Config" => Some(mopt(&["service"], &["instman"], "", false, "")),
        "v2ray.core.app.instman.command.Config" => {
            Some(mopt(&["grpcservice"], &["instman"], "", false, ""))
        }
        "v2ray.core.app.log.Config" => Some(mopt(&["service"], &["log"], "", false, "")),
        "v2ray.core.app.log.command.Config" => {
            Some(mopt(&["grpcservice"], &["log"], "", false, ""))
        }
        "v2ray.core.app.observatory.Config" => {
            Some(mopt(&["service"], &["backgroundObservatory"], "", false, ""))
        }
        "v2ray.core.app.observatory.burst.Config" => {
            Some(mopt(&["service"], &["burstObservatory"], "", false, ""))
        }
        "v2ray.core.app.observatory.command.Config" => {
            Some(mopt(&["grpcservice"], &["observatory"], "", false, ""))
        }
        "v2ray.core.app.observatory.multiobservatory.Config" => {
            Some(mopt(&["service"], &["multiobservatory"], "", false, ""))
        }
        "v2ray.core.app.persistentstorage.filesystemstorage.Config" => {
            Some(mopt(&["service"], &["filesystemstorage"], "", false, ""))
        }
        "v2ray.core.app.policy.Config" => Some(mopt(&["service"], &["policy"], "", false, "")),
        "v2ray.core.app.proxyman.command.Config" => {
            Some(mopt(&["grpcservice"], &["proxyman"], "", false, ""))
        }
        "v2ray.core.app.reverse.Config" => Some(mopt(&["service"], &["reverse"], "", false, "")),
        "v2ray.core.app.router.SimplifiedConfig" => {
            Some(mopt(&["service"], &["router"], "", false, ""))
        }
        "v2ray.core.app.router.StrategyLeastLoadConfig" => {
            Some(mopt(&["balancer"], &["leastload"], "", false, ""))
        }
        "v2ray.core.app.router.StrategyLeastPingConfig" => {
            Some(mopt(&["balancer"], &["leastping"], "", false, ""))
        }
        "v2ray.core.app.router.StrategyRandomConfig" => {
            Some(mopt(&["balancer"], &["random"], "", false, ""))
        }
        "v2ray.core.app.router.command.Config" => {
            Some(mopt(&["grpcservice"], &["router"], "", false, ""))
        }
        "v2ray.core.app.stats.Config" => Some(mopt(&["service"], &["stats"], "", false, "")),
        "v2ray.core.app.stats.command.Config" => {
            Some(mopt(&["grpcservice"], &["stats"], "", false, ""))
        }
        "v2ray.core.app.subscription.Config" => {
            Some(mopt(&["service"], &["subscription"], "", false, ""))
        }
        "v2ray.core.app.subscription.subscriptionmanager.command.Config" => {
            Some(mopt(&["grpcservice"], &["subscriptionmanager"], "", false, ""))
        }
        "v2ray.core.app.tun.Config" => Some(mopt(&["service"], &["tun"], "", false, "")),
        "v2ray.core.app.webrtc.Config" => Some(mopt(&["service"], &["webrtc"], "", false, "")),
        "v2ray.core.common.protoext.testing.TestingMessage" => {
            Some(mopt(&["demo", "demo2"], &[], "", false, ""))
        }
        "v2ray.core.proxy.blackhole.SimplifiedConfig" => {
            Some(mopt(&["outbound"], &["blackhole"], "", false, ""))
        }
        "v2ray.core.proxy.dns.SimplifiedConfig" => {
            Some(mopt(&["outbound"], &["dns"], "", false, ""))
        }
        "v2ray.core.proxy.dokodemo.SimplifiedConfig" => {
            Some(mopt(&["inbound"], &["dokodemo-door"], "", false, ""))
        }
        "v2ray.core.proxy.freedom.SimplifiedConfig" => {
            Some(mopt(&["outbound"], &["freedom"], "", false, ""))
        }
        "v2ray.core.proxy.http.simplified.ClientConfig" => {
            Some(mopt(&["outbound"], &["http"], "", true, ""))
        }
        "v2ray.core.proxy.http.simplified.ServerConfig" => {
            Some(mopt(&["inbound"], &["http"], "", false, ""))
        }
        "v2ray.core.proxy.hysteria2.ClientConfig" => {
            Some(mopt(&["outbound"], &["hysteria2"], "", false, ""))
        }
        "v2ray.core.proxy.hysteria2.ServerConfig" => {
            Some(mopt(&["inbound"], &["hysteria2"], "", false, ""))
        }
        "v2ray.core.proxy.loopback.Config" => {
            Some(mopt(&["outbound"], &["loopback"], "", false, ""))
        }
        "v2ray.core.proxy.shadowsocks.simplified.ClientConfig" => {
            Some(mopt(&["outbound"], &["shadowsocks"], "", true, ""))
        }
        "v2ray.core.proxy.shadowsocks.simplified.ServerConfig" => {
            Some(mopt(&["inbound"], &["shadowsocks"], "", false, ""))
        }
        "v2ray.core.proxy.shadowsocks2022.ClientConfig" => {
            Some(mopt(&["outbound"], &["shadowsocks2022"], "", true, ""))
        }
        "v2ray.core.proxy.socks.simplified.ClientConfig" => {
            Some(mopt(&["outbound"], &["socks"], "", false, ""))
        }
        "v2ray.core.proxy.socks.simplified.ServerConfig" => {
            Some(mopt(&["inbound"], &["socks"], "", false, ""))
        }
        "v2ray.core.proxy.trojan.simplified.ClientConfig" => {
            Some(mopt(&["outbound"], &["trojan"], "", false, ""))
        }
        "v2ray.core.proxy.trojan.simplified.ServerConfig" => {
            Some(mopt(&["inbound"], &["trojan"], "", false, ""))
        }
        "v2ray.core.proxy.vless.inbound.SimplifiedConfig" => {
            Some(mopt(&["inbound"], &["vless"], "", false, ""))
        }
        "v2ray.core.proxy.vless.outbound.SimplifiedConfig" => {
            Some(mopt(&["outbound"], &["vless"], "", false, ""))
        }
        "v2ray.core.proxy.vlite.inbound.UDPProtocolConfig" => {
            Some(mopt(&["inbound"], &["vliteu"], "", false, ""))
        }
        "v2ray.core.proxy.vlite.outbound.UDPProtocolConfig" => {
            Some(mopt(&["outbound"], &["vliteu"], "", false, ""))
        }
        "v2ray.core.proxy.vmess.inbound.SimplifiedConfig" => {
            Some(mopt(&["inbound"], &["vmess"], "", false, ""))
        }
        "v2ray.core.proxy.vmess.outbound.SimplifiedConfig" => {
            Some(mopt(&["outbound"], &["vmess"], "", true, ""))
        }
        "v2ray.core.proxy.wireguard.outbound.Config" => {
            Some(mopt(&["outbound"], &["wireguard"], "", false, "restricted"))
        }
        "v2ray.core.transport.internet.domainsocket.Config" => {
            Some(mopt(&["transport"], &["domainsocket"], "", false, ""))
        }
        "v2ray.core.transport.internet.dtls.Config" => {
            Some(mopt(&["transport"], &["dtls"], "", false, ""))
        }
        "v2ray.core.transport.internet.grpc.encoding.Config" => {
            Some(mopt(&["transport"], &["grpc"], "gun", true, ""))
        }
        "v2ray.core.transport.internet.http.Config" => {
            Some(mopt(&["transport"], &["h2"], "http", false, ""))
        }
        "v2ray.core.transport.internet.hysteria2.Config" => {
            Some(mopt(&["transport"], &["hysteria2"], "", false, ""))
        }
        "v2ray.core.transport.internet.kcp.Config" => {
            Some(mopt(&["transport"], &["kcp"], "mkcp", true, ""))
        }
        "v2ray.core.transport.internet.quic.Config" => {
            Some(mopt(&["transport"], &["quic"], "", false, ""))
        }
        "v2ray.core.transport.internet.request.assembler.packetconn.ClientConfig" => Some(mopt(
            &["transport.request.assembler.client"],
            &["packetconn"],
            "",
            false,
            "",
        )),
        "v2ray.core.transport.internet.request.assembler.packetconn.ServerConfig" => Some(mopt(
            &["transport.request.assembler.server"],
            &["packetconn"],
            "",
            false,
            "",
        )),
        "v2ray.core.transport.internet.request.assembler.simple.ClientConfig" => Some(mopt(
            &["transport.request.assembler.client"],
            &["simple"],
            "",
            false,
            "",
        )),
        "v2ray.core.transport.internet.request.assembler.simple.ServerConfig" => Some(mopt(
            &["transport.request.assembler.server"],
            &["simple"],
            "",
            false,
            "",
        )),
        "v2ray.core.transport.internet.request.assembly.Config" => {
            Some(mopt(&["transport"], &["request"], "", false, ""))
        }
        "v2ray.core.transport.internet.request.httpupgrade.Config" => {
            Some(mopt(&["transport"], &["httpupgrade"], "", true, ""))
        }
        "v2ray.core.transport.internet.request.roundtripper.gdocsviewer.ClientConfig" => {
            Some(mopt(
                &["transport.request.roundtripper.client"],
                &["gdocsviewer"],
                "",
                false,
                "",
            ))
        }
        "v2ray.core.transport.internet.request.roundtripper.gdocsviewer.ServerConfig" => {
            Some(mopt(
                &["transport.request.roundtripper.server"],
                &["gdocsviewer"],
                "",
                false,
                "",
            ))
        }
        "v2ray.core.transport.internet.request.roundtripper.httprt.ClientConfig" => Some(mopt(
            &["transport.request.roundtripper.client"],
            &["httprt"],
            "",
            false,
            "",
        )),
        "v2ray.core.transport.internet.request.roundtripper.httprt.ServerConfig" => Some(mopt(
            &["transport.request.roundtripper.server"],
            &["httprt"],
            "",
            false,
            "",
        )),
        "v2ray.core.transport.internet.request.roundtripperreverserserver.Config" => Some(mopt(
            &["transport.request.roundtripperreverserserver"],
            &[],
            "",
            false,
            "",
        )),
        "v2ray.core.transport.internet.request.stereotype.gdocsviewer.Config" => {
            Some(mopt(&["transport"], &["gdocsviewer"], "", true, ""))
        }
        "v2ray.core.transport.internet.request.stereotype.meek.Config" => {
            Some(mopt(&["transport"], &["meek"], "", true, ""))
        }
        "v2ray.core.transport.internet.request.stereotype.mekya.Config" => {
            Some(mopt(&["transport"], &["mekya"], "", true, ""))
        }
        "v2ray.core.transport.internet.rrpit.transport.Config" => {
            Some(mopt(&["transport"], &["rrpit"], "", false, ""))
        }
        "v2ray.core.transport.internet.tcp.Config" => {
            Some(mopt(&["transport"], &["tcp"], "", true, ""))
        }
        "v2ray.core.transport.internet.tls.Config" => {
            Some(mopt(&["security"], &["tls"], "", true, ""))
        }
        "v2ray.core.transport.internet.tls.utls.Config" => {
            Some(mopt(&["security"], &["utls"], "", true, ""))
        }
        "v2ray.core.transport.internet.tlsmirror.server.Config" => {
            Some(mopt(&["transport"], &["tlsmirror"], "tlsmirror", false, ""))
        }
        "v2ray.core.transport.internet.websocket.Config" => {
            Some(mopt(&["transport"], &["ws"], "websocket", true, ""))
        }
        _ => None,
    }
}

/// Complete compile-time `50000` `FieldOpt` catalog extracted from all `.proto` files in
/// `v2fly/v2ray-core` v5.57.2.
pub fn lookup_builtin_field_opt(full_field_name: &str) -> Option<FieldOpt> {
    match full_field_name {
        "v2ray.core.app.commander.webcommander.Config.web_root_file" => Some(FieldOpt {
            convert_time_read_file_into: "web_root".into(),
            ..Default::default()
        }),
        "v2ray.core.app.router.routercommon.CIDR.ip_addr" => Some(FieldOpt {
            convert_time_parse_ip: "ip".into(),
            ..Default::default()
        }),
        "v2ray.core.app.router.routercommon.GeoIP.file_path" => Some(FieldOpt {
            convert_time_resource_loading: "resource_hash".into(),
            ..Default::default()
        }),
        "v2ray.core.app.router.routercommon.GeoSite.file_path" => Some(FieldOpt {
            convert_time_resource_loading: "resource_hash".into(),
            ..Default::default()
        }),
        "v2ray.core.app.subscription.Config.nonnative_converter_overlay_file" => Some(FieldOpt {
            convert_time_read_file_into: "nonnative_converter_overlay".into(),
            ..Default::default()
        }),
        "v2ray.core.app.webrtc.LocalWebRTCSystemListener.ip_addr" => Some(FieldOpt {
            convert_time_parse_ip: "ip".into(),
            ..Default::default()
        }),
        "v2ray.core.app.webrtc.LocalWebRTCSystemListener.ipv6_addr" => Some(FieldOpt {
            convert_time_parse_ip: "ipv6".into(),
            ..Default::default()
        }),
        "v2ray.core.app.webrtc.UDPPortForwarderAcceptor.ip_addr" => Some(FieldOpt {
            convert_time_parse_ip: "ip".into(),
            ..Default::default()
        }),
        "v2ray.core.common.protoext.testing.TestingMessage.test_field" => Some(FieldOpt {
            allowed_values: vec!["test".into(), "test2".into()],
            ..Default::default()
        }),
        "v2ray.core.transport.internet.rrpit.transport.DTLSUDPChannel.ip_addr" => Some(FieldOpt {
            convert_time_parse_ip: "ip".into(),
            ..Default::default()
        }),
        "v2ray.core.transport.internet.tls.Certificate.certificate_file" => Some(FieldOpt {
            convert_time_read_file_into: "Certificate".into(),
            ..Default::default()
        }),
        "v2ray.core.transport.internet.tls.Certificate.key_file" => Some(FieldOpt {
            convert_time_read_file_into: "Key".into(),
            ..Default::default()
        }),
        "v2ray.core.transport.internet.tls.Config.allow_insecure" => Some(FieldOpt {
            forbidden: true,
            ..Default::default()
        }),
        _ => None,
    }
}
