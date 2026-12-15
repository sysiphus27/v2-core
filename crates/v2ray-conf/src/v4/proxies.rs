use crate::v4::common::{
    build_network_list, normalize_fallback_entry, parse_cidr_ip, parse_packet_encoding,
    parse_proto_network, NetworkListDto,
};
use crate::v5::{V5CompileContext, V5ImplementationRegistry};
use base64::{engine::general_purpose::STANDARD as B64_STD, Engine};
use prost::Message;
use prost_types::Any as ProtoAny;
use serde::Deserialize;
use std::collections::HashMap;
use v2ray_common::{Address, V2Error, V2Result};
use v2ray_proto::{pack_any, pack_raw_any};
use v2ray_proto::v2ray::core::{
    common::{
        net::Endpoint as ProtoEndpoint,
        packetswitch::gvisorstack::Config as GvisorStackConfig,
        protocol::{SecurityConfig, SecurityType, ServerEndpoint, User as ProtoUser},
    },
    proxy::{
        blackhole::{
            Config as BlackholeProtoConfig, HttpResponse as BlackholeHttpResponse,
            NoneResponse as BlackholeNoneResponse,
        },
        dns::Config as DnsOutboundProtoConfig,
        dokodemo::Config as DokodemoProtoConfig,
        freedom::{
            config::DomainStrategy as FreedomDomainStrategy, Config as FreedomProtoConfig,
            DestinationOverride,
        },
        http::{
            Account as HttpProtoAccount, ClientConfig as HttpClientProtoConfig,
            ServerConfig as HttpServerProtoConfig,
        },
        hysteria2::{
            Account as Hy2ProtoAccount, ClientConfig as Hy2ClientProtoConfig,
            ServerConfig as Hy2ServerProtoConfig,
        },
        loopback::Config as LoopbackProtoConfig,
        shadowsocks::{
            Account as SsProtoAccount, CipherType as SsCipherType,
            ClientConfig as SsClientProtoConfig, ServerConfig as SsServerProtoConfig,
        },
        shadowsocks2022::ClientConfig as Ss2022ProtoConfig,
        socks::{
            Account as SocksProtoAccount, AuthType as SocksAuthType,
            ClientConfig as SocksClientProtoConfig, ServerConfig as SocksServerProtoConfig,
            Version as SocksVersion,
        },
        trojan::{
            Account as TrojanProtoAccount, ClientConfig as TrojanClientProtoConfig,
            Fallback as TrojanProtoFallback, ServerConfig as TrojanServerProtoConfig,
        },
        vless::{
            inbound::{Config as VlessInboundProtoConfig, Fallback as VlessProtoFallback},
            outbound::Config as VlessOutboundProtoConfig,
            Account as VlessProtoAccount,
        },
        vlite::{
            inbound::UdpProtocolConfig as VliteInboundProtoConfig,
            outbound::UdpProtocolConfig as VliteOutboundProtoConfig,
        },
        vmess::{
            inbound::{
                Config as VmessInboundProtoConfig, DefaultConfig as VmessInboundDefault,
                DetourConfig as VmessInboundDetour,
            },
            outbound::Config as VmessOutboundProtoConfig,
            Account as VmessProtoAccount,
        },
        wireguard::{
            outbound::{
                config::DomainStrategy as WgDomainStrategy, Config as WireguardOutboundProtoConfig,
            },
            wgcommon::{DeviceConfig as WgDeviceConfig, PeerConfig as WgPeerConfig},
        },
    },
};

/// Build an inbound `proxy_settings` `Any` AND return whether `receive_original_destination`
/// (`dokodemo-door` `followRedirect`) should be enabled on `ReceiverConfig`.
pub fn build_v4_inbound_proxy(
    v5_ctx: &V5CompileContext<'_>,
    protocol: &str,
    raw_settings: &[u8],
) -> V2Result<(ProtoAny, bool)> {
    let body = if raw_settings.iter().all(u8::is_ascii_whitespace) {
        b"{}".as_slice()
    } else {
        raw_settings
    };

    match protocol.trim().to_ascii_lowercase().as_str() {
        "dokodemo-door" | "dokodemo" => {
            let dto: DokodemoDto = serde_json::from_slice(body)
                .map_err(|e| V2Error::config(format!("invalid dokodemo-door settings: {e}")))?;
            let follow_redirect = dto.follow_redirect;
            Ok((pack_any(&dto.build()), follow_redirect))
        }
        "vmess" => {
            let dto: VmessInboundDto = serde_json::from_slice(body)
                .map_err(|e| V2Error::config(format!("invalid vmess inbound settings: {e}")))?;
            Ok((pack_any(&dto.build()?), false))
        }
        "vless" => {
            let dto: VlessInboundDto = serde_json::from_slice(body)
                .map_err(|e| V2Error::config(format!("invalid vless inbound settings: {e}")))?;
            Ok((pack_any(&dto.build()?), false))
        }
        "trojan" => {
            let dto: TrojanInboundDto = serde_json::from_slice(body)
                .map_err(|e| V2Error::config(format!("invalid trojan inbound settings: {e}")))?;
            Ok((pack_any(&dto.build()?), false))
        }
        "shadowsocks" => {
            let dto: ShadowsocksInboundDto = serde_json::from_slice(body).map_err(|e| {
                V2Error::config(format!("invalid shadowsocks inbound settings: {e}"))
            })?;
            Ok((pack_any(&dto.build()?), false))
        }
        "shadowsocks2022" | "shadowsocks-2022" => {
            let dto: Shadowsocks2022Dto = serde_json::from_slice(body).map_err(|e| {
                V2Error::config(format!("invalid shadowsocks2022 inbound settings: {e}"))
            })?;
            let built = dto.build(false)?;
            Ok((
                pack_raw_any(
                    "v2ray.core.proxy.shadowsocks2022.ServerConfig",
                    built.encode_to_vec(),
                ),
                false,
            ))
        }
        "socks" => {
            let dto: SocksInboundDto = serde_json::from_slice(body)
                .map_err(|e| V2Error::config(format!("invalid socks inbound settings: {e}")))?;
            Ok((pack_any(&dto.build()), false))
        }
        "http" => {
            let dto: HttpInboundDto = serde_json::from_slice(body)
                .map_err(|e| V2Error::config(format!("invalid http inbound settings: {e}")))?;
            Ok((pack_any(&dto.build()), false))
        }
        "vlite" | "vliteu" => {
            let dto: VliteInboundDto = serde_json::from_slice(body)
                .map_err(|e| V2Error::config(format!("invalid vlite inbound settings: {e}")))?;
            Ok((pack_any(&dto.build()), false))
        }
        "hysteria2" | "hy2" => {
            let dto: Hysteria2InboundDto = serde_json::from_slice(body)
                .map_err(|e| V2Error::config(format!("invalid hysteria2 inbound settings: {e}")))?;
            Ok((pack_any(&dto.build()), false))
        }
        _ => {
            let reg = V5ImplementationRegistry::global()?;
            let any = reg.load_by_alias(v5_ctx, "inbound", protocol, body)?;
            Ok((any, false))
        }
    }
}

/// Build an outbound `proxy_settings` `Any`.
pub fn build_v4_outbound_proxy(
    v5_ctx: &V5CompileContext<'_>,
    protocol: &str,
    raw_settings: &[u8],
) -> V2Result<ProtoAny> {
    let body = if raw_settings.iter().all(u8::is_ascii_whitespace) {
        b"{}".as_slice()
    } else {
        raw_settings
    };

    match protocol.trim().to_ascii_lowercase().as_str() {
        "freedom" => {
            let dto: FreedomDto = serde_json::from_slice(body)
                .map_err(|e| V2Error::config(format!("invalid freedom settings: {e}")))?;
            Ok(pack_any(&dto.build()?))
        }
        "blackhole" => {
            let dto: BlackholeDto = serde_json::from_slice(body)
                .map_err(|e| V2Error::config(format!("invalid blackhole settings: {e}")))?;
            Ok(pack_any(&dto.build()?))
        }
        "dns" => {
            let dto: DnsOutboundDto = serde_json::from_slice(body)
                .map_err(|e| V2Error::config(format!("invalid dns outbound settings: {e}")))?;
            Ok(pack_any(&dto.build()))
        }
        "loopback" => {
            let dto: LoopbackDto = serde_json::from_slice(body)
                .map_err(|e| V2Error::config(format!("invalid loopback settings: {e}")))?;
            Ok(pack_any(&LoopbackProtoConfig {
                inbound_tag: dto.inbound_tag,
            }))
        }
        "vmess" => {
            let dto: VmessOutboundDto = serde_json::from_slice(body)
                .map_err(|e| V2Error::config(format!("invalid vmess outbound settings: {e}")))?;
            Ok(pack_any(&dto.build()?))
        }
        "vless" => {
            let dto: VlessOutboundDto = serde_json::from_slice(body)
                .map_err(|e| V2Error::config(format!("invalid vless outbound settings: {e}")))?;
            Ok(pack_any(&dto.build()?))
        }
        "trojan" => {
            let dto: TrojanOutboundDto = serde_json::from_slice(body)
                .map_err(|e| V2Error::config(format!("invalid trojan outbound settings: {e}")))?;
            Ok(pack_any(&dto.build()?))
        }
        "shadowsocks" => {
            let dto: ShadowsocksOutboundDto = serde_json::from_slice(body).map_err(|e| {
                V2Error::config(format!("invalid shadowsocks outbound settings: {e}"))
            })?;
            Ok(pack_any(&dto.build()?))
        }
        "shadowsocks2022" | "shadowsocks-2022" => {
            let dto: Shadowsocks2022Dto = serde_json::from_slice(body).map_err(|e| {
                V2Error::config(format!("invalid shadowsocks2022 outbound settings: {e}"))
            })?;
            Ok(pack_any(&dto.build(true)?))
        }
        "socks" => {
            let dto: SocksOutboundDto = serde_json::from_slice(body)
                .map_err(|e| V2Error::config(format!("invalid socks outbound settings: {e}")))?;
            Ok(pack_any(&dto.build()?))
        }
        "http" => {
            let dto: HttpOutboundDto = serde_json::from_slice(body)
                .map_err(|e| V2Error::config(format!("invalid http outbound settings: {e}")))?;
            Ok(pack_any(&dto.build()?))
        }
        "wireguard" => {
            // Accept either canonical V5 `wireguard.outbound.Config` JSON OR ergonomic V4 WireGuard JSON.
            let reg = V5ImplementationRegistry::global()?;
            match reg.load_by_alias(v5_ctx, "outbound", "wireguard", body) {
                Ok(v5_any) => return Ok(v5_any),
                Err(e @ V2Error::RestrictedMode(_)) => return Err(e),
                Err(_) => {}
            }
            if v5_ctx.restricted {
                return Err(V2Error::RestrictedMode(
                    "V4 wireguard outbound config is prohibited in restricted mode".into(),
                ));
            }
            let dto: WireguardV4Dto = serde_json::from_slice(body).map_err(|e| {
                V2Error::config(format!("invalid wireguard outbound settings: {e}"))
            })?;
            Ok(pack_any(&dto.build()?))
        }
        "hysteria2" | "hy2" => {
            let dto: Hysteria2OutboundDto = serde_json::from_slice(body).map_err(|e| {
                V2Error::config(format!("invalid hysteria2 outbound settings: {e}"))
            })?;
            Ok(pack_any(&dto.build()?))
        }
        "vlite" | "vliteu" => {
            let dto: VliteOutboundDto = serde_json::from_slice(body)
                .map_err(|e| V2Error::config(format!("invalid vlite outbound settings: {e}")))?;
            Ok(pack_any(&dto.build()?))
        }
        _ => {
            let reg = V5ImplementationRegistry::global()?;
            reg.load_by_alias(v5_ctx, "outbound", protocol, body)
        }
    }
}

// ============================================================================
// Dokodemo-door, Freedom, Blackhole, DNS, Loopback
// ============================================================================

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct DokodemoDto {
    address: Option<String>,
    #[serde(default)]
    port: u16,
    network: Option<NetworkListDto>,
    #[serde(default)]
    timeout: u32,
    #[serde(rename = "followRedirect", default)]
    follow_redirect: bool,
    #[serde(rename = "userLevel", default)]
    user_level: u32,
}

impl DokodemoDto {
    fn build(self) -> DokodemoProtoConfig {
        #[allow(deprecated)]
        DokodemoProtoConfig {
            address: self.address.map(|a| Address::parse(&a).to_proto()),
            port: u32::from(self.port),
            network_list: None,
            networks: build_network_list(self.network.as_ref()),
            timeout: self.timeout,
            follow_redirect: self.follow_redirect,
            user_level: self.user_level,
        }
    }
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct FreedomDto {
    #[serde(rename = "domainStrategy", default)]
    domain_strategy: String,
    timeout: Option<u32>,
    #[serde(default)]
    redirect: String,
    #[serde(rename = "userLevel", default)]
    user_level: u32,
}

impl FreedomDto {
    fn build(self) -> V2Result<FreedomProtoConfig> {
        let domain_strategy = match self.domain_strategy.to_ascii_lowercase().as_str() {
            "useip" | "use_ip" | "use-ip" => FreedomDomainStrategy::UseIp as i32,
            "useip4" | "useipv4" | "use_ip4" | "use_ipv4" | "use_ip_v4" | "use-ip4"
            | "use-ipv4" | "use-ip-v4" => FreedomDomainStrategy::UseIp4 as i32,
            "useip6" | "useipv6" | "use_ip6" | "use_ipv6" | "use_ip_v6" | "use-ip6"
            | "use-ipv6" | "use-ip-v6" => FreedomDomainStrategy::UseIp6 as i32,
            _ => FreedomDomainStrategy::AsIs as i32,
        };

        let destination_override = if !self.redirect.is_empty() {
            let (host, port_str) = self.redirect.rsplit_once(':').ok_or_else(|| {
                V2Error::config(format!(
                    "invalid freedom redirect `{}` (expected host:port)",
                    self.redirect
                ))
            })?;
            let port: u16 = port_str.parse().map_err(|_| {
                V2Error::config(format!(
                    "invalid freedom redirect port `{port_str}` in `{}`",
                    self.redirect
                ))
            })?;
            let address = if host.is_empty() {
                None
            } else {
                Some(Address::parse(host).to_proto())
            };
            Some(DestinationOverride {
                server: Some(ServerEndpoint {
                    address,
                    port: u32::from(port),
                    user: Vec::new(),
                }),
            })
        } else {
            None
        };

        #[allow(deprecated)]
        Ok(FreedomProtoConfig {
            domain_strategy,
            timeout: self.timeout.unwrap_or(0),
            destination_override,
            user_level: self.user_level,
            ..Default::default()
        })
    }
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct BlackholeResponseDto {
    #[serde(default)]
    r#type: String,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct BlackholeDto {
    response: Option<BlackholeResponseDto>,
}

impl BlackholeDto {
    fn build(self) -> V2Result<BlackholeProtoConfig> {
        let response = match self.response {
            None => None,
            Some(r) => match r.r#type.to_ascii_lowercase().as_str() {
                "" | "none" => Some(pack_any(&BlackholeNoneResponse {})),
                "http" => Some(pack_any(&BlackholeHttpResponse {})),
                other => {
                    return Err(V2Error::config(format!(
                        "unknown blackhole response type `{other}`"
                    )))
                }
            },
        };
        Ok(BlackholeProtoConfig { response })
    }
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct DnsOutboundDto {
    #[serde(default)]
    network: String,
    address: Option<String>,
    #[serde(default)]
    port: u16,
    #[serde(rename = "userLevel", default)]
    user_level: u32,
    #[serde(rename = "nonIPQuery", default)]
    non_ip_query: String,
}

impl DnsOutboundDto {
    fn build(self) -> DnsOutboundProtoConfig {
        DnsOutboundProtoConfig {
            server: Some(ProtoEndpoint {
                network: parse_proto_network(&self.network),
                address: self.address.map(|a| Address::parse(&a).to_proto()),
                port: u32::from(self.port),
            }),
            user_level: self.user_level,
            override_response_ttl: false,
            response_ttl: 0,
            non_ip_query: self.non_ip_query,
        }
    }
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct LoopbackDto {
    #[serde(rename = "inboundTag", default)]
    inbound_tag: String,
}

// ============================================================================
// VMess, VLESS, Trojan
// ============================================================================

#[derive(Deserialize, Default)]
struct VmessUserDto {
    #[serde(default)]
    id: String,
    #[serde(rename = "alterId", default)]
    alter_id: u16,
    #[serde(default)]
    security: String,
    #[serde(default)]
    experiments: String,
    #[serde(default)]
    level: u32,
    #[serde(default)]
    email: String,
}

impl VmessUserDto {
    fn into_proto_user(self) -> ProtoUser {
        let st = match self.security.to_ascii_lowercase().as_str() {
            "aes-128-gcm" => SecurityType::Aes128Gcm,
            "chacha20-poly1305" => SecurityType::Chacha20Poly1305,
            "none" => SecurityType::None,
            "zero" => SecurityType::Zero,
            _ => SecurityType::Auto,
        };
        let account = VmessProtoAccount {
            id: self.id,
            alter_id: u32::from(self.alter_id),
            security_settings: Some(SecurityConfig { r#type: st as i32 }),
            tests_enabled: self.experiments,
        };
        ProtoUser {
            level: self.level,
            email: self.email,
            account: Some(pack_any(&account)),
        }
    }
}

#[derive(Deserialize, Default)]
struct VmessDetourDto {
    #[serde(default)]
    to: String,
}

#[derive(Deserialize, Default)]
struct VmessFeaturesDto {
    detour: Option<VmessDetourDto>,
}

#[derive(Deserialize, Default)]
struct VmessDefaultDto {
    #[serde(rename = "alterId", default)]
    alter_id: u16,
    #[serde(default)]
    level: u8,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct VmessInboundDto {
    #[serde(default)]
    clients: Vec<VmessUserDto>,
    features: Option<VmessFeaturesDto>,
    default: Option<VmessDefaultDto>,
    detour: Option<VmessDetourDto>,
    #[serde(rename = "disableInsecureEncryption", default)]
    secure_only: bool,
}

impl VmessInboundDto {
    fn build(self) -> V2Result<VmessInboundProtoConfig> {
        let detour = self
            .detour
            .or_else(|| self.features.and_then(|f| f.detour))
            .map(|d| VmessInboundDetour { to: d.to });
        let default = self.default.map(|d| VmessInboundDefault {
            alter_id: u32::from(d.alter_id),
            level: u32::from(d.level),
        });
        let user = self
            .clients
            .into_iter()
            .map(VmessUserDto::into_proto_user)
            .collect();
        Ok(VmessInboundProtoConfig {
            user,
            default,
            detour,
            secure_encryption_only: self.secure_only,
        })
    }
}

#[derive(Deserialize)]
struct VmessVnextDto {
    address: Option<String>,
    #[serde(default)]
    port: u16,
    #[serde(default)]
    users: Vec<VmessUserDto>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct VmessOutboundDto {
    #[serde(default)]
    vnext: Vec<VmessVnextDto>,
}

impl VmessOutboundDto {
    fn build(self) -> V2Result<VmessOutboundProtoConfig> {
        if self.vnext.is_empty() {
            return Err(V2Error::config("0 VMess receiver configured in `vnext`"));
        }
        let mut receiver = Vec::with_capacity(self.vnext.len());
        for rec in self.vnext {
            let addr = rec
                .address
                .ok_or_else(|| V2Error::config("VMess outbound `vnext.address` is not set"))?;
            if rec.users.is_empty() {
                return Err(V2Error::config("0 user configured for VMess outbound"));
            }
            receiver.push(ServerEndpoint {
                address: Some(Address::parse(&addr).to_proto()),
                port: u32::from(rec.port),
                user: rec
                    .users
                    .into_iter()
                    .map(VmessUserDto::into_proto_user)
                    .collect(),
            });
        }
        Ok(VmessOutboundProtoConfig { receiver })
    }
}

#[derive(Deserialize, Default)]
struct VlessUserDto {
    #[serde(default)]
    id: String,
    #[serde(default)]
    flow: String,
    #[serde(default)]
    encryption: String,
    #[serde(default)]
    level: u32,
    #[serde(default)]
    email: String,
}

#[derive(Deserialize, Default)]
struct FallbackDto {
    #[serde(default)]
    alpn: String,
    #[serde(default)]
    path: String,
    #[serde(default)]
    r#type: String,
    #[serde(default)]
    dest: serde_json::Value,
    #[serde(default)]
    xver: u64,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct VlessInboundDto {
    #[serde(default)]
    clients: Vec<VlessUserDto>,
    #[serde(default)]
    decryption: String,
    fallback: Option<serde_json::Value>,
    #[serde(default)]
    fallbacks: Vec<FallbackDto>,
}

impl VlessInboundDto {
    fn build(self) -> V2Result<VlessInboundProtoConfig> {
        if self.decryption != "none" {
            return Err(V2Error::config(
                r#"VLESS inbound settings require `"decryption": "none"`"#,
            ));
        }
        if self.fallback.is_some() {
            return Err(V2Error::config(
                r#"VLESS settings: use `"fallbacks": [...]` instead of `"fallback": {...}`"#,
            ));
        }
        let mut clients = Vec::with_capacity(self.clients.len());
        for c in self.clients {
            if !c.encryption.is_empty() {
                return Err(V2Error::config(
                    r#"VLESS inbound clients must not specify `"encryption"`"#,
                ));
            }
            let account = VlessProtoAccount {
                id: c.id,
                flow: c.flow,
                encryption: String::new(),
            };
            clients.push(ProtoUser {
                level: c.level,
                email: c.email,
                account: Some(pack_any(&account)),
            });
        }

        let mut fallbacks = Vec::with_capacity(self.fallbacks.len());
        for fb in self.fallbacks {
            let (fb_type, dest) =
                normalize_fallback_entry(&fb.path, fb.r#type, &fb.dest, fb.xver)?;
            fallbacks.push(VlessProtoFallback {
                alpn: fb.alpn,
                path: fb.path,
                r#type: fb_type,
                dest,
                xver: fb.xver,
            });
        }

        Ok(VlessInboundProtoConfig {
            clients,
            decryption: self.decryption,
            fallbacks,
        })
    }
}

#[derive(Deserialize)]
struct VlessVnextDto {
    address: Option<String>,
    #[serde(default)]
    port: u16,
    #[serde(default)]
    users: Vec<VlessUserDto>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct VlessOutboundDto {
    #[serde(default)]
    vnext: Vec<VlessVnextDto>,
}

impl VlessOutboundDto {
    fn build(self) -> V2Result<VlessOutboundProtoConfig> {
        if self.vnext.is_empty() {
            return Err(V2Error::config(r#"VLESS outbound `"vnext"` is empty"#));
        }
        let mut vnext = Vec::with_capacity(self.vnext.len());
        for rec in self.vnext {
            let addr = rec
                .address
                .ok_or_else(|| V2Error::config(r#"VLESS vnext `"address"` is not set"#))?;
            if rec.users.is_empty() {
                return Err(V2Error::config(r#"VLESS vnext `"users"` is empty"#));
            }
            let mut users = Vec::with_capacity(rec.users.len());
            for u in rec.users {
                if u.encryption != "none" {
                    return Err(V2Error::config(
                        r#"VLESS outbound users require `"encryption": "none"`"#,
                    ));
                }
                let account = VlessProtoAccount {
                    id: u.id,
                    flow: u.flow,
                    encryption: u.encryption,
                };
                users.push(ProtoUser {
                    level: u.level,
                    email: u.email,
                    account: Some(pack_any(&account)),
                });
            }
            vnext.push(ServerEndpoint {
                address: Some(Address::parse(&addr).to_proto()),
                port: u32::from(rec.port),
                user: users,
            });
        }
        Ok(VlessOutboundProtoConfig { vnext })
    }
}

#[derive(Deserialize, Default)]
struct TrojanUserDto {
    #[serde(default)]
    password: String,
    #[serde(default)]
    level: u8,
    #[serde(default)]
    email: String,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct TrojanInboundDto {
    #[serde(default)]
    clients: Vec<TrojanUserDto>,
    fallback: Option<serde_json::Value>,
    #[serde(default)]
    fallbacks: Vec<FallbackDto>,
    #[serde(rename = "packetEncoding", default)]
    packet_encoding: String,
}

impl TrojanInboundDto {
    fn build(self) -> V2Result<TrojanServerProtoConfig> {
        if self.fallback.is_some() {
            return Err(V2Error::config(
                r#"Trojan settings: use `"fallbacks": [...]` instead of `"fallback": {...}`"#,
            ));
        }
        let users = self
            .clients
            .into_iter()
            .map(|u| ProtoUser {
                level: u32::from(u.level),
                email: u.email,
                account: Some(pack_any(&TrojanProtoAccount {
                    password: u.password,
                })),
            })
            .collect();

        let mut fallbacks = Vec::with_capacity(self.fallbacks.len());
        for fb in self.fallbacks {
            let (fb_type, dest) =
                normalize_fallback_entry(&fb.path, fb.r#type, &fb.dest, fb.xver)?;
            fallbacks.push(TrojanProtoFallback {
                alpn: fb.alpn,
                path: fb.path,
                r#type: fb_type,
                dest,
                xver: fb.xver,
            });
        }

        Ok(TrojanServerProtoConfig {
            users,
            fallbacks,
            packet_encoding: parse_packet_encoding(&self.packet_encoding),
        })
    }
}

#[derive(Deserialize)]
struct TrojanServerTargetDto {
    address: Option<String>,
    #[serde(default)]
    port: u16,
    #[serde(default)]
    password: String,
    #[serde(default)]
    email: String,
    #[serde(default)]
    level: u8,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct TrojanOutboundDto {
    #[serde(default)]
    servers: Vec<TrojanServerTargetDto>,
}

impl TrojanOutboundDto {
    fn build(self) -> V2Result<TrojanClientProtoConfig> {
        if self.servers.is_empty() {
            return Err(V2Error::config("0 Trojan server configured"));
        }
        let mut server = Vec::with_capacity(self.servers.len());
        for rec in self.servers {
            let addr = rec
                .address
                .ok_or_else(|| V2Error::config("Trojan server address is not set"))?;
            if rec.port == 0 {
                return Err(V2Error::config("Invalid Trojan port 0"));
            }
            if rec.password.is_empty() {
                return Err(V2Error::config("Trojan password is not specified"));
            }
            server.push(ServerEndpoint {
                address: Some(Address::parse(&addr).to_proto()),
                port: u32::from(rec.port),
                user: vec![ProtoUser {
                    level: u32::from(rec.level),
                    email: rec.email,
                    account: Some(pack_any(&TrojanProtoAccount {
                        password: rec.password,
                    })),
                }],
            });
        }
        Ok(TrojanClientProtoConfig { server })
    }
}

// ============================================================================
// Shadowsocks & Shadowsocks-2022
// ============================================================================

fn parse_ss_cipher(method: &str) -> V2Result<SsCipherType> {
    match method.trim().to_ascii_lowercase().as_str() {
        "aes-128-gcm" | "aes_128_gcm" | "aead_aes_128_gcm" | "aead-aes-128-gcm" => {
            Ok(SsCipherType::Aes128Gcm)
        }
        "aes-256-gcm" | "aes_256_gcm" | "aead_aes_256_gcm" | "aead-aes-256-gcm" => {
            Ok(SsCipherType::Aes256Gcm)
        }
        "chacha20-poly1305"
        | "chacha20_poly1305"
        | "chacha20-ietf-poly1305"
        | "chacha20_ietf_poly1305"
        | "aead_chacha20_poly1305"
        | "aead-chacha20-poly1305"
        | "aead_chacha20_ietf_poly1305" => Ok(SsCipherType::Chacha20Poly1305),
        "none" | "plain" => Ok(SsCipherType::None),
        "xchacha20-poly1305"
        | "xchacha20_poly1305"
        | "xchacha20-ietf-poly1305"
        | "xchacha20_ietf_poly1305"
        | "aes-128-cfb"
        | "aes_128_cfb"
        | "aes-192-cfb"
        | "aes_192_cfb"
        | "aes-256-cfb"
        | "aes_256_cfb"
        | "aes-128-ctr"
        | "aes_128_ctr"
        | "aes-256-ctr"
        | "aes_256_ctr"
        | "rc4-md5"
        | "rc4_md5" => Err(V2Error::Unsupported(format!(
            "legacy/non-V2Ray-v5 Shadowsocks cipher `{method}` is not supported; use AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305, or Shadowsocks-2022"
        ))),
        other => Err(V2Error::config(format!(
            "unknown Shadowsocks cipher method `{other}`"
        ))),
    }
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct ShadowsocksInboundDto {
    #[serde(default)]
    method: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    udp: bool,
    #[serde(default)]
    level: u8,
    #[serde(default)]
    email: String,
    network: Option<NetworkListDto>,
    #[serde(rename = "ivCheck", default)]
    iv_check: bool,
    #[serde(rename = "packetEncoding", default)]
    packet_encoding: String,
}

impl ShadowsocksInboundDto {
    fn build(self) -> V2Result<SsServerProtoConfig> {
        if self.password.is_empty() {
            return Err(V2Error::config("Shadowsocks password is not specified"));
        }
        let cipher = parse_ss_cipher(&self.method)?;
        let account = SsProtoAccount {
            password: self.password,
            cipher_type: cipher as i32,
            iv_check: self.iv_check,
            experiment_reduced_iv_head_entropy: false,
        };
        #[allow(deprecated)]
        Ok(SsServerProtoConfig {
            udp_enabled: self.udp,
            user: Some(ProtoUser {
                level: u32::from(self.level),
                email: self.email,
                account: Some(pack_any(&account)),
            }),
            network: build_network_list(self.network.as_ref()),
            packet_encoding: parse_packet_encoding(&self.packet_encoding),
        })
    }
}

#[derive(Deserialize)]
struct ShadowsocksServerTargetDto {
    address: Option<String>,
    #[serde(default)]
    port: u16,
    #[serde(default)]
    method: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    email: String,
    #[serde(default)]
    level: u8,
    #[serde(rename = "ivCheck", default)]
    iv_check: bool,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct ShadowsocksOutboundDto {
    #[serde(default)]
    servers: Vec<ShadowsocksServerTargetDto>,
}

impl ShadowsocksOutboundDto {
    fn build(self) -> V2Result<SsClientProtoConfig> {
        if self.servers.is_empty() {
            return Err(V2Error::config("0 Shadowsocks server configured"));
        }
        let mut server = Vec::with_capacity(self.servers.len());
        for s in self.servers {
            let addr = s
                .address
                .ok_or_else(|| V2Error::config("Shadowsocks server address is not set"))?;
            if s.port == 0 {
                return Err(V2Error::config("Invalid Shadowsocks port 0"));
            }
            if s.password.is_empty() {
                return Err(V2Error::config("Shadowsocks password is not specified"));
            }
            let cipher = parse_ss_cipher(&s.method)?;
            let account = SsProtoAccount {
                password: s.password,
                cipher_type: cipher as i32,
                iv_check: s.iv_check,
                experiment_reduced_iv_head_entropy: false,
            };
            server.push(ServerEndpoint {
                address: Some(Address::parse(&addr).to_proto()),
                port: u32::from(s.port),
                user: vec![ProtoUser {
                    level: u32::from(s.level),
                    email: s.email,
                    account: Some(pack_any(&account)),
                }],
            });
        }
        Ok(SsClientProtoConfig { server })
    }
}

#[derive(Deserialize, Default)]
struct Ss2022ServerItem {
    address: Option<String>,
    #[serde(default)]
    port: u16,
    #[serde(default)]
    method: String,
    #[serde(default)]
    password: String,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct Shadowsocks2022Dto {
    #[serde(default)]
    method: String,
    /// Accepts base64 PSK or SIP022 `ipsk1:ipsk2:psk` string (`psk`, `key`, or `password` alias).
    #[serde(default, alias = "password", alias = "key")]
    psk: String,
    #[serde(default)]
    ipsk: Vec<String>,
    address: Option<String>,
    #[serde(default)]
    port: u16,
    #[serde(default)]
    servers: Vec<Ss2022ServerItem>,
}

impl Shadowsocks2022Dto {
    fn build(mut self, require_endpoint: bool) -> V2Result<Ss2022ProtoConfig> {
        if let Some(first) = self.servers.into_iter().next() {
            if self.address.is_none() {
                self.address = first.address;
            }
            if self.port == 0 {
                self.port = first.port;
            }
            if self.method.is_empty() {
                self.method = first.method;
            }
            if self.psk.is_empty() {
                self.psk = first.password;
            }
        }

        if self.method.is_empty() {
            return Err(V2Error::config("Shadowsocks-2022 `method` is required"));
        }
        if self.psk.is_empty() {
            return Err(V2Error::config(
                "Shadowsocks-2022 `psk` / `password` is required",
            ));
        }

        let mut ipsk_bytes = Vec::new();
        for k in &self.ipsk {
            ipsk_bytes.push(decode_ss2022_key(k)?);
        }

        let psk_bytes = if self.psk.contains(':') && ipsk_bytes.is_empty() {
            let parts: Vec<&str> = self.psk.split(':').collect();
            for &id_key in &parts[..parts.len() - 1] {
                ipsk_bytes.push(decode_ss2022_key(id_key)?);
            }
            decode_ss2022_key(parts[parts.len() - 1])?
        } else {
            decode_ss2022_key(&self.psk)?
        };

        let address = match self.address {
            Some(a) => Some(Address::parse(&a).to_proto()),
            None if require_endpoint => {
                return Err(V2Error::config(
                    "Shadowsocks-2022 outbound `address` is required",
                ))
            }
            None => None,
        };

        Ok(Ss2022ProtoConfig {
            method: self.method,
            psk: psk_bytes,
            ipsk: ipsk_bytes,
            address,
            port: u32::from(self.port),
        })
    }
}

fn decode_ss2022_key(s: &str) -> V2Result<Vec<u8>> {
    B64_STD
        .decode(s.trim())
        .map_err(|e| V2Error::config(format!("invalid base64 Shadowsocks-2022 key: {e}")))
}

// ============================================================================
// SOCKS, HTTP, Hysteria2, VLite, WireGuard
// ============================================================================

#[derive(Deserialize, Default)]
struct UserPassDto {
    #[serde(default)]
    user: String,
    #[serde(default)]
    pass: String,
    #[serde(default)]
    level: u32,
    #[serde(default)]
    email: String,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct SocksInboundDto {
    #[serde(default)]
    auth: String,
    #[serde(default)]
    accounts: Vec<UserPassDto>,
    #[serde(default)]
    udp: bool,
    ip: Option<String>,
    #[serde(default)]
    timeout: u32,
    #[serde(rename = "userLevel", default)]
    user_level: u32,
    #[serde(rename = "packetEncoding", default)]
    packet_encoding: String,
}

impl SocksInboundDto {
    fn build(self) -> SocksServerProtoConfig {
        let auth_type = if self.auth == "password" {
            SocksAuthType::Password as i32
        } else {
            SocksAuthType::NoAuth as i32
        };
        let mut accounts = HashMap::new();
        for acc in self.accounts {
            accounts.insert(acc.user, acc.pass);
        }
        #[allow(deprecated)]
        SocksServerProtoConfig {
            auth_type,
            accounts,
            address: self.ip.map(|a| Address::parse(&a).to_proto()),
            udp_enabled: self.udp,
            timeout: self.timeout,
            user_level: self.user_level,
            packet_encoding: parse_packet_encoding(&self.packet_encoding),
            ..Default::default()
        }
    }
}

#[derive(Deserialize)]
struct SocksRemoteDto {
    address: String,
    #[serde(default)]
    port: u16,
    #[serde(default)]
    users: Vec<UserPassDto>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct SocksOutboundDto {
    #[serde(default)]
    servers: Vec<SocksRemoteDto>,
    #[serde(default)]
    version: String,
}

impl SocksOutboundDto {
    fn build(self) -> V2Result<SocksClientProtoConfig> {
        let version = match self.version.to_ascii_lowercase().as_str() {
            "4" => SocksVersion::Socks4,
            "4a" => SocksVersion::Socks4a,
            "" | "5" => SocksVersion::Socks5,
            other => {
                return Err(V2Error::config(format!(
                    "unsupported SOCKS version `{other}`"
                )))
            }
        };
        let mut server = Vec::with_capacity(self.servers.len());
        for s in self.servers {
            let mut users = Vec::with_capacity(s.users.len());
            for u in s.users {
                if version != SocksVersion::Socks5 && !u.pass.is_empty() {
                    return Err(V2Error::config("password is only supported in socks5"));
                }
                users.push(ProtoUser {
                    level: u.level,
                    email: u.email,
                    account: Some(pack_any(&SocksProtoAccount {
                        username: u.user,
                        password: u.pass,
                    })),
                });
            }
            server.push(ServerEndpoint {
                address: Some(Address::parse(&s.address).to_proto()),
                port: u32::from(s.port),
                user: users,
            });
        }
        Ok(SocksClientProtoConfig {
            server,
            version: version as i32,
            delay_auth_write: false,
        })
    }
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct HttpInboundDto {
    #[serde(default)]
    timeout: u32,
    #[serde(default)]
    accounts: Vec<UserPassDto>,
    #[serde(rename = "allowTransparent", default)]
    allow_transparent: bool,
    #[serde(rename = "userLevel", default)]
    user_level: u32,
}

impl HttpInboundDto {
    fn build(self) -> HttpServerProtoConfig {
        let mut accounts = HashMap::new();
        for acc in self.accounts {
            accounts.insert(acc.user, acc.pass);
        }
        #[allow(deprecated)]
        HttpServerProtoConfig {
            timeout: self.timeout,
            accounts,
            allow_transparent: self.allow_transparent,
            user_level: self.user_level,
        }
    }
}

#[derive(Deserialize)]
struct HttpRemoteDto {
    address: String,
    #[serde(default)]
    port: u16,
    #[serde(default)]
    users: Vec<UserPassDto>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct HttpOutboundDto {
    #[serde(default)]
    servers: Vec<HttpRemoteDto>,
}

impl HttpOutboundDto {
    fn build(self) -> V2Result<HttpClientProtoConfig> {
        let mut server = Vec::with_capacity(self.servers.len());
        for s in self.servers {
            let users = s
                .users
                .into_iter()
                .map(|u| ProtoUser {
                    level: u.level,
                    email: u.email,
                    account: Some(pack_any(&HttpProtoAccount {
                        username: u.user,
                        password: u.pass,
                    })),
                })
                .collect();
            server.push(ServerEndpoint {
                address: Some(Address::parse(&s.address).to_proto()),
                port: u32::from(s.port),
                user: users,
            });
        }
        Ok(HttpClientProtoConfig {
            server,
            ..Default::default()
        })
    }
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct Hysteria2InboundDto {
    #[serde(rename = "packetEncoding", default)]
    packet_encoding: String,
}

impl Hysteria2InboundDto {
    fn build(self) -> Hy2ServerProtoConfig {
        Hy2ServerProtoConfig {
            packet_encoding: parse_packet_encoding(&self.packet_encoding),
        }
    }
}

#[derive(Deserialize)]
struct Hysteria2ServerTargetDto {
    address: Option<String>,
    #[serde(default)]
    port: u16,
    #[serde(default)]
    email: String,
    #[serde(default)]
    level: u8,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct Hysteria2OutboundDto {
    #[serde(default)]
    servers: Vec<Hysteria2ServerTargetDto>,
}

impl Hysteria2OutboundDto {
    fn build(self) -> V2Result<Hy2ClientProtoConfig> {
        if self.servers.is_empty() {
            return Err(V2Error::config("0 Hysteria2 server configured"));
        }
        let mut server = Vec::with_capacity(self.servers.len());
        for rec in self.servers {
            let addr = rec
                .address
                .ok_or_else(|| V2Error::config("Hysteria2 server address is not set"))?;
            if rec.port == 0 {
                return Err(V2Error::config("Invalid Hysteria2 port 0"));
            }
            server.push(ServerEndpoint {
                address: Some(Address::parse(&addr).to_proto()),
                port: u32::from(rec.port),
                user: vec![ProtoUser {
                    level: u32::from(rec.level),
                    email: rec.email,
                    account: Some(pack_any(&Hy2ProtoAccount {})),
                }],
            });
        }
        Ok(Hy2ClientProtoConfig { server })
    }
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct VliteInboundDto {
    #[serde(default)]
    password: String,
    #[serde(rename = "scramblePacket", alias = "scramble_packet", default)]
    scramble_packet: bool,
    #[serde(rename = "enableFec", alias = "enable_fec", default)]
    enable_fec: bool,
    #[serde(rename = "enableStabilization", alias = "enable_stabilization", default)]
    enable_stabilization: bool,
    #[serde(rename = "enableRenegotiation", alias = "enable_renegotiation", default)]
    enable_renegotiation: bool,
    #[serde(
        rename = "handshakeMaskingPaddingSize",
        alias = "handshake_masking_padding_size",
        default
    )]
    handshake_masking_padding_size: u32,
}

impl VliteInboundDto {
    fn build(self) -> VliteInboundProtoConfig {
        VliteInboundProtoConfig {
            password: self.password,
            scramble_packet: self.scramble_packet,
            enable_fec: self.enable_fec,
            enable_stabilization: self.enable_stabilization,
            enable_renegotiation: self.enable_renegotiation,
            handshake_masking_padding_size: self.handshake_masking_padding_size,
        }
    }
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct VliteOutboundDto {
    address: Option<String>,
    #[serde(default)]
    port: u16,
    #[serde(default)]
    password: String,
    #[serde(rename = "scramblePacket", alias = "scramble_packet", default)]
    scramble_packet: bool,
    #[serde(rename = "enableFec", alias = "enable_fec", default)]
    enable_fec: bool,
    #[serde(rename = "enableStabilization", alias = "enable_stabilization", default)]
    enable_stabilization: bool,
    #[serde(rename = "enableRenegotiation", alias = "enable_renegotiation", default)]
    enable_renegotiation: bool,
    #[serde(
        rename = "handshakeMaskingPaddingSize",
        alias = "handshake_masking_padding_size",
        default
    )]
    handshake_masking_padding_size: u32,
}

impl VliteOutboundDto {
    fn build(self) -> V2Result<VliteOutboundProtoConfig> {
        let addr = self
            .address
            .ok_or_else(|| V2Error::config("VLite outbound `address` is required"))?;
        Ok(VliteOutboundProtoConfig {
            address: Some(Address::parse(&addr).to_proto()),
            port: u32::from(self.port),
            password: self.password,
            scramble_packet: self.scramble_packet,
            enable_fec: self.enable_fec,
            enable_stabilization: self.enable_stabilization,
            enable_renegotiation: self.enable_renegotiation,
            handshake_masking_padding_size: self.handshake_masking_padding_size,
        })
    }
}

#[derive(Deserialize, Default)]
struct WireguardPeerV4Dto {
    #[serde(rename = "publicKey", alias = "public_key", default)]
    public_key: String,
    #[serde(rename = "preSharedKey", alias = "preshared_key", default)]
    preshared_key: String,
    #[serde(rename = "allowedIPs", alias = "allowed_ips", default)]
    allowed_ips: Vec<String>,
    #[serde(default)]
    endpoint: String,
    #[serde(rename = "keepAlive", alias = "persistent_keepalive_interval", default)]
    keep_alive: i64,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct WireguardV4Dto {
    #[serde(rename = "secretKey", alias = "privateKey", default)]
    secret_key: String,
    #[serde(default)]
    address: Vec<String>,
    #[serde(default)]
    peers: Vec<WireguardPeerV4Dto>,
    #[serde(default)]
    mtu: u32,
    #[serde(rename = "domainStrategy", default)]
    domain_strategy: String,
}

impl WireguardV4Dto {
    fn build(self) -> V2Result<WireguardOutboundProtoConfig> {
        let priv_key = decode_wg_key(&self.secret_key, "secretKey")?;
        let mut peers = Vec::with_capacity(self.peers.len());
        for p in self.peers {
            let pub_key = decode_wg_key(&p.public_key, "publicKey")?;
            let psk = if p.preshared_key.is_empty() {
                Vec::new()
            } else {
                decode_wg_key(&p.preshared_key, "preSharedKey")?
            };
            peers.push(WgPeerConfig {
                public_key: pub_key,
                preshared_key: psk,
                allowed_ips: if p.allowed_ips.is_empty() {
                    vec!["0.0.0.0/0".into(), "::/0".into()]
                } else {
                    p.allowed_ips
                },
                endpoint: p.endpoint,
                persistent_keepalive_interval: p.keep_alive,
            });
        }

        let mut local_ips = Vec::with_capacity(self.address.len());
        for ip_str in &self.address {
            local_ips.push(parse_cidr_ip(ip_str)?);
        }

        let mtu = if self.mtu == 0 { 1420 } else { self.mtu };
        let ds = match self.domain_strategy.to_ascii_lowercase().as_str() {
            "useip" | "use_ip" => WgDomainStrategy::UseIp as i32,
            "useip4" | "use_ip4" => WgDomainStrategy::UseIp4 as i32,
            "useip6" | "use_ip6" => WgDomainStrategy::UseIp6 as i32,
            _ => WgDomainStrategy::AsIs as i32,
        };

        Ok(WireguardOutboundProtoConfig {
            wg_device: Some(WgDeviceConfig {
                private_key: priv_key,
                listen_port: 0,
                peers,
                mtu,
            }),
            stack: Some(GvisorStackConfig {
                mtu,
                ips: local_ips,
                enable_promiscuous_mode: true,
                enable_spoofing: true,
                ..Default::default()
            }),
            outbound_packet_encoding: 0,
            listen_on_system_network: true,
            domain_strategy: ds,
            outbound_no_receive_timeout_sec: None,
            restricted: false,
        })
    }
}

fn decode_wg_key(s: &str, name: &str) -> V2Result<Vec<u8>> {
    let trimmed = s.trim();
    if let Ok(b) = B64_STD.decode(trimmed) {
        return Ok(b);
    }
    hex::decode(trimmed)
        .map_err(|_| V2Error::config(format!("invalid WireGuard `{name}` (expected base64 or hex)")))
}
