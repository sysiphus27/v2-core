use crate::v4::common::CommaStringList;
use crate::v5::{json_val_to_bytes, SocketSettingsDto};
use base64::{engine::general_purpose::STANDARD as B64_STD, Engine};
use prost_types::Any as ProtoAny;
use serde::Deserialize;
use serde_json::Value as JsonValue;
use std::collections::HashMap;
use std::path::Path;
use v2ray_common::{V2Error, V2Result};
use v2ray_core::FileSystemCapability;
use v2ray_proto::v2ray::core::{
    common::protocol::{SecurityConfig, SecurityType},
    transport::internet::{
        domainsocket::Config as DomainSocketProtoConfig,
        grpc::encoding::Config as GunProtoConfig,
        headers::{
            http::{
                Config as HttpHeaderAuthenticator, Header as HttpHeaderPair,
                Method as HttpHeaderMethod, RequestConfig as HttpHeaderRequest,
                ResponseConfig as HttpHeaderResponse, Status as HttpHeaderStatus,
                Version as HttpHeaderVersion,
            },
            noop::{Config as NoOpPacketHeader, ConnectionConfig as NoOpConnHeader},
            srtp::Config as SrtpPacketHeader,
            tls::PacketConfig as DtlsPacketHeader,
            utp::Config as UtpPacketHeader,
            wechat::VideoConfig as WechatVideoHeader,
            wireguard::WireguardConfig as WireguardPacketHeader,
        },
        http::Config as H2ProtoConfig,
        hysteria2::{Config as Hy2ProtoConfig, Congestion as Hy2ProtoCongestion},
        kcp::{
            Config as KcpProtoConfig, DownlinkCapacity, EncryptionSeed, Mtu, ReadBuffer, Tti,
            UplinkCapacity, WriteBuffer,
        },
        quic::Config as QuicProtoConfig,
        request::httpupgrade::{
            Config as HttpUpgradeProtoConfig, Header as HttpUpgradeProtoHeader,
        },
        tcp::Config as TcpProtoConfig,
        tls::{
            certificate::Usage as CertUsage,
            utls::{Config as UtlsProtoConfig, ForcedAlpn},
            Certificate as TlsProtoCert, Config as TlsProtoConfig,
        },
        websocket::{Config as WsProtoConfig, Header as WsProtoHeader},
        StreamConfig as ProtoStreamConfig, TransportConfig as ProtoTransportConfig,
    },
};
use v2ray_proto::{pack_any, strip_type_url};

/// Deprecated top-level `transport` block (`v2ray.go:354-370`).
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct V4GlobalTransportConfig {
    #[serde(rename = "tcpSettings")]
    pub tcp_config: Option<V4TcpConfig>,
    #[serde(rename = "kcpSettings")]
    pub kcp_config: Option<V4KcpConfig>,
    #[serde(rename = "wsSettings")]
    pub ws_config: Option<V4WsConfig>,
    #[serde(rename = "httpSettings")]
    pub http_config: Option<V4HttpConfig>,
    #[serde(rename = "dsSettings")]
    pub ds_config: Option<V4DomainSocketConfig>,
    #[serde(rename = "quicSettings")]
    pub quic_config: Option<V4QuicConfig>,
    #[serde(rename = "grpcSettings")]
    pub grpc_config: Option<V4GunConfig>,
    #[serde(rename = "gunSettings")]
    pub gun_config: Option<V4GunConfig>,
    #[serde(rename = "httpupgradeSettings")]
    pub httpupgrade_config: Option<V4HttpUpgradeConfig>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct V4StreamConfig {
    pub network: Option<String>,
    #[serde(default)]
    pub security: String,
    #[serde(rename = "tlsSettings")]
    pub tls_settings: Option<V4TlsConfig>,
    #[serde(rename = "utlsSettings")]
    pub utls_settings: Option<V4UtlsConfig>,
    #[serde(rename = "tcpSettings")]
    pub tcp_settings: Option<V4TcpConfig>,
    #[serde(rename = "kcpSettings")]
    pub kcp_settings: Option<V4KcpConfig>,
    #[serde(rename = "wsSettings")]
    pub ws_settings: Option<V4WsConfig>,
    #[serde(rename = "httpupgradeSettings")]
    pub httpupgrade_settings: Option<V4HttpUpgradeConfig>,
    #[serde(rename = "httpSettings")]
    pub http_settings: Option<V4HttpConfig>,
    #[serde(rename = "dsSettings")]
    pub ds_settings: Option<V4DomainSocketConfig>,
    #[serde(rename = "quicSettings")]
    pub quic_settings: Option<V4QuicConfig>,
    #[serde(rename = "gunSettings")]
    pub gun_settings: Option<V4GunConfig>,
    #[serde(rename = "grpcSettings")]
    pub grpc_settings: Option<V4GunConfig>,
    #[serde(rename = "hy2Settings")]
    pub hy2_settings: Option<V4Hy2Config>,
    pub sockopt: Option<SocketSettingsDto>,
}

impl V4StreamConfig {
    pub fn apply_global_transport(&mut self, global: &V4GlobalTransportConfig) {
        if self.tcp_settings.is_none() {
            self.tcp_settings = global.tcp_config.clone();
        }
        if self.kcp_settings.is_none() {
            self.kcp_settings = global.kcp_config.clone();
        }
        if self.ws_settings.is_none() {
            self.ws_settings = global.ws_config.clone();
        }
        if self.http_settings.is_none() {
            self.http_settings = global.http_config.clone();
        }
        if self.ds_settings.is_none() {
            self.ds_settings = global.ds_config.clone();
        }
        if self.quic_settings.is_none() {
            self.quic_settings = global.quic_config.clone();
        }
        if self.grpc_settings.is_none() && self.gun_settings.is_none() {
            self.grpc_settings = global.grpc_config.clone().or_else(|| global.gun_config.clone());
        }
        if self.httpupgrade_settings.is_none() {
            self.httpupgrade_settings = global.httpupgrade_config.clone();
        }
    }

    #[allow(deprecated)]
    pub fn build(
        &self,
        fs: Option<&dyn FileSystemCapability>,
        restricted: bool,
    ) -> V2Result<ProtoStreamConfig> {
        let protocol_name = match self.network.as_deref() {
            None | Some("tcp") | Some("TCP") => "tcp".to_owned(),
            Some(n) => normalize_v4_transport_protocol(n)?,
        };

        let mut security_settings = Vec::new();
        let mut security_type = String::new();

        if self.security.eq_ignore_ascii_case("tls") {
            let tls_dto = self.tls_settings.clone().unwrap_or_default();
            let tls_pb = tls_dto.build(fs, restricted)?;
            let any = pack_any(&tls_pb);
            security_type = strip_type_url(&any.type_url).to_owned();
            security_settings.push(any);
        } else if self.security.eq_ignore_ascii_case("utls") {
            let utls_dto = self.utls_settings.clone().unwrap_or_default();
            let utls_pb = utls_dto.build(fs, restricted, self.tls_settings.as_ref())?;
            let any = pack_any(&utls_pb);
            security_type = strip_type_url(&any.type_url).to_owned();
            security_settings.push(any);
        } else if !self.security.is_empty() && !self.security.eq_ignore_ascii_case("none") {
            return Err(V2Error::config(format!(
                "unknown V4 stream security `{}`",
                self.security
            )));
        }

        let mut transport_settings = Vec::new();

        if let Some(tcp) = &self.tcp_settings {
            transport_settings.push(ProtoTransportConfig {
                protocol: 0,
                protocol_name: "tcp".to_owned(),
                settings: Some(pack_any(&tcp.build()?)),
            });
        }
        if let Some(kcp) = &self.kcp_settings {
            transport_settings.push(ProtoTransportConfig {
                protocol: 0,
                protocol_name: "mkcp".to_owned(),
                settings: Some(pack_any(&kcp.build()?)),
            });
        }
        if let Some(ws) = &self.ws_settings {
            transport_settings.push(ProtoTransportConfig {
                protocol: 0,
                protocol_name: "websocket".to_owned(),
                settings: Some(pack_any(&ws.build())),
            });
        }
        if let Some(hu) = &self.httpupgrade_settings {
            transport_settings.push(ProtoTransportConfig {
                protocol: 0,
                protocol_name: "httpupgrade".to_owned(),
                settings: Some(pack_any(&hu.build())),
            });
        }
        if let Some(h2) = &self.http_settings {
            transport_settings.push(ProtoTransportConfig {
                protocol: 0,
                protocol_name: "http".to_owned(),
                settings: Some(pack_any(&h2.build())),
            });
        }
        if let Some(ds) = &self.ds_settings {
            if restricted {
                return Err(V2Error::RestrictedMode(
                    "domain socket transport is prohibited in restricted mode".into(),
                ));
            }
            transport_settings.push(ProtoTransportConfig {
                protocol: 0,
                protocol_name: "domainsocket".to_owned(),
                settings: Some(pack_any(&ds.build())),
            });
        }
        if let Some(quic) = &self.quic_settings {
            transport_settings.push(ProtoTransportConfig {
                protocol: 0,
                protocol_name: "quic".to_owned(),
                settings: Some(pack_any(&quic.build()?)),
            });
        }
        if let Some(gun) = self.gun_settings.as_ref().or(self.grpc_settings.as_ref()) {
            transport_settings.push(ProtoTransportConfig {
                protocol: 0,
                protocol_name: "gun".to_owned(),
                settings: Some(pack_any(&gun.build())),
            });
        }
        if let Some(hy2) = &self.hy2_settings {
            transport_settings.push(ProtoTransportConfig {
                protocol: 0,
                protocol_name: "hysteria2".to_owned(),
                settings: Some(pack_any(&hy2.build())),
            });
        }

        let socket_settings = self.sockopt.as_ref().map(SocketSettingsDto::build);

        Ok(ProtoStreamConfig {
            protocol: 0,
            protocol_name,
            transport_settings,
            security_type,
            security_settings,
            socket_settings,
        })
    }
}

pub fn normalize_v4_transport_protocol(p: &str) -> V2Result<String> {
    match p.trim().to_ascii_lowercase().as_str() {
        "tcp" => Ok("tcp".to_owned()),
        "udp" => Ok("udp".to_owned()),
        "kcp" | "mkcp" => Ok("mkcp".to_owned()),
        "ws" | "websocket" => Ok("websocket".to_owned()),
        "httpupgrade" | "http-upgrade" => Ok("httpupgrade".to_owned()),
        "h2" | "http" => Ok("http".to_owned()),
        "ds" | "domainsocket" => Ok("domainsocket".to_owned()),
        "quic" => Ok("quic".to_owned()),
        "gun" | "grpc" => Ok("gun".to_owned()),
        "hy2" | "hysteria2" => Ok("hysteria2".to_owned()),
        other => Err(V2Error::config(format!(
            "unknown transport protocol `{other}`"
        ))),
    }
}

// ============================================================================
// TLS & uTLS Configs (`tlscfg/tls.go` + `utls`)
// ============================================================================

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct V4TlsCertConfig {
    #[serde(rename = "certificateFile", default)]
    pub cert_file: String,
    #[serde(rename = "certificate", default)]
    pub cert_lines: Vec<String>,
    #[serde(rename = "keyFile", default)]
    pub key_file: String,
    #[serde(rename = "key", default)]
    pub key_lines: Vec<String>,
    #[serde(default)]
    pub usage: String,
}

impl V4TlsCertConfig {
    pub fn build(
        &self,
        fs: Option<&dyn FileSystemCapability>,
        restricted: bool,
    ) -> V2Result<TlsProtoCert> {
        let cert_bytes =
            read_file_or_lines(&self.cert_file, &self.cert_lines, fs, restricted, "certificate")?;
        let key_bytes = if !self.key_file.is_empty() || !self.key_lines.is_empty() {
            read_file_or_lines(&self.key_file, &self.key_lines, fs, restricted, "key")?
        } else {
            Vec::new()
        };

        let usage = match self.usage.to_ascii_lowercase().as_str() {
            "verify" => CertUsage::AuthorityVerify as i32,
            "verifyclient" => CertUsage::AuthorityVerifyClient as i32,
            "issue" => CertUsage::AuthorityIssue as i32,
            _ => CertUsage::Encipherment as i32,
        };

        Ok(TlsProtoCert {
            certificate: cert_bytes,
            key: key_bytes,
            usage,
            certificate_file: String::new(),
            key_file: String::new(),
        })
    }
}

fn read_file_or_lines(
    file_path: &str,
    lines: &[String],
    fs: Option<&dyn FileSystemCapability>,
    restricted: bool,
    kind: &str,
) -> V2Result<Vec<u8>> {
    if !file_path.is_empty() {
        if restricted {
            return Err(V2Error::RestrictedMode(format!(
                "reading TLS {kind} file `{file_path}` is prohibited in restricted mode"
            )));
        }
        let fs_cap = fs.ok_or_else(|| {
            V2Error::config(format!(
                "filesystem capability required to read TLS {kind} file `{file_path}`"
            ))
        })?;
        return fs_cap.read_file(Path::new(file_path));
    }
    if !lines.is_empty() {
        return Ok(lines.join("\n").into_bytes());
    }
    Err(V2Error::config(format!(
        "both `{kind}File` and inline `{kind}` lines are empty"
    )))
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct V4TlsConfig {
    #[serde(rename = "allowInsecure", default)]
    pub allow_insecure: bool,
    #[serde(rename = "certificates", default)]
    pub certificates: Vec<V4TlsCertConfig>,
    #[serde(rename = "serverName", default)]
    pub server_name: String,
    pub alpn: Option<CommaStringList>,
    #[serde(rename = "enableSessionResumption", default)]
    pub enable_session_resumption: bool,
    #[serde(rename = "disableSystemRoot", default)]
    pub disable_system_root: bool,
    #[serde(rename = "pinnedPeerCertificateChainSha256")]
    pub pinned_sha256: Option<Vec<String>>,
    #[serde(rename = "allowInsecureIfPinnedPeerCertificate", default)]
    pub allow_insecure_if_pinned_peer_certificate: bool,
    #[serde(rename = "verifyClientCertificate", default)]
    pub verify_client_certificate: bool,
    #[serde(rename = "echConfig", default)]
    pub ech_config: String,
    #[serde(rename = "echDohServer", default)]
    pub ech_doh_server: String,
}

impl V4TlsConfig {
    pub fn build(
        &self,
        fs: Option<&dyn FileSystemCapability>,
        restricted: bool,
    ) -> V2Result<TlsProtoConfig> {
        let mut certs = Vec::with_capacity(self.certificates.len());
        for c in &self.certificates {
            certs.push(c.build(fs, restricted)?);
        }

        let mut pinned = Vec::new();
        if let Some(hashes) = &self.pinned_sha256 {
            for h in hashes {
                let decoded = B64_STD.decode(h.trim()).map_err(|e| {
                    V2Error::config(format!(
                        "invalid base64 in pinnedPeerCertificateChainSha256: {e}"
                    ))
                })?;
                pinned.push(decoded);
            }
        }

        let ech_bytes = if self.ech_config.is_empty() {
            Vec::new()
        } else {
            B64_STD
                .decode(self.ech_config.trim())
                .map_err(|e| V2Error::config(format!("invalid base64 in echConfig: {e}")))?
        };

        Ok(TlsProtoConfig {
            allow_insecure: self.allow_insecure,
            certificate: certs,
            server_name: self.server_name.clone(),
            next_protocol: self.alpn.as_ref().map_or_else(Vec::new, |a| a.0.clone()),
            enable_session_resumption: self.enable_session_resumption,
            disable_system_root: self.disable_system_root,
            pinned_peer_certificate_chain_sha256: pinned,
            allow_insecure_if_pinned_peer_certificate: self
                .allow_insecure_if_pinned_peer_certificate,
            verify_client_certificate: self.verify_client_certificate,
            ech_config: ech_bytes,
            ech_do_hserver: self.ech_doh_server.clone(),
            ..Default::default()
        })
    }
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct V4UtlsConfig {
    #[serde(rename = "tlsConfig", alias = "tls_config")]
    pub tls_config: Option<V4TlsConfig>,
    #[serde(default, alias = "fingerprint")]
    pub imitate: String,
    #[serde(rename = "noSNI", alias = "no_sni", default)]
    pub no_sni: bool,
    #[serde(rename = "forceALPN", alias = "force_alpn", default)]
    pub force_alpn: String,
}

impl V4UtlsConfig {
    pub fn build(
        &self,
        fs: Option<&dyn FileSystemCapability>,
        restricted: bool,
        fallback_tls: Option<&V4TlsConfig>,
    ) -> V2Result<UtlsProtoConfig> {
        let inner_tls = match self.tls_config.as_ref().or(fallback_tls) {
            Some(t) => Some(t.build(fs, restricted)?),
            None => Some(TlsProtoConfig::default()),
        };
        let force_alpn = match self.force_alpn.to_ascii_uppercase().as_str() {
            "NO_ALPN" | "NONE" => ForcedAlpn::NoAlpn as i32,
            "UTLS_PRESET" | "PRESET" => ForcedAlpn::UtlsPreset as i32,
            _ => ForcedAlpn::TransportPreferenceTakePriority as i32,
        };
        Ok(UtlsProtoConfig {
            tls_config: inner_tls,
            imitate: if self.imitate.is_empty() {
                "chrome_auto".to_owned()
            } else {
                self.imitate.clone()
            },
            no_sni: self.no_sni,
            force_alpn,
        })
    }
}

// ============================================================================
// Stream & Datagram Transports (`transport_internet.go` + `transport_authenticators.go`)
// ============================================================================

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct V4TcpConfig {
    pub header: Option<JsonValue>,
    #[serde(rename = "acceptProxyProtocol", default)]
    pub accept_proxy_protocol: bool,
}

impl V4TcpConfig {
    pub fn build(&self) -> V2Result<TcpProtoConfig> {
        let header_settings = match &self.header {
            Some(raw) => Some(build_tcp_header_any(&json_val_to_bytes(raw)?)?),
            None => None,
        };
        Ok(TcpProtoConfig {
            header_settings,
            accept_proxy_protocol: self.accept_proxy_protocol,
        })
    }
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct V4KcpConfig {
    pub mtu: Option<u32>,
    pub tti: Option<u32>,
    #[serde(rename = "uplinkCapacity")]
    pub up_cap: Option<u32>,
    #[serde(rename = "downlinkCapacity")]
    pub down_cap: Option<u32>,
    pub congestion: Option<bool>,
    #[serde(rename = "readBufferSize")]
    pub read_buffer_size: Option<u32>,
    #[serde(rename = "writeBufferSize")]
    pub write_buffer_size: Option<u32>,
    pub header: Option<JsonValue>,
    pub seed: Option<String>,
}

impl V4KcpConfig {
    pub fn build(&self) -> V2Result<KcpProtoConfig> {
        let mtu = match self.mtu {
            Some(v) => {
                if !(576..=1460).contains(&v) {
                    return Err(V2Error::config(format!("invalid mKCP MTU size: {v}")));
                }
                Some(Mtu { value: v })
            }
            None => None,
        };
        let tti = match self.tti {
            Some(v) => {
                if !(10..=100).contains(&v) {
                    return Err(V2Error::config(format!("invalid mKCP TTI: {v}")));
                }
                Some(Tti { value: v })
            }
            None => None,
        };
        let read_buffer = match self.read_buffer_size {
            Some(sz) => {
                let bytes = if sz > 0 {
                    sz.checked_mul(1024 * 1024).ok_or_else(|| {
                        V2Error::config(format!("mKCP readBufferSize overflow: {sz} MiB"))
                    })?
                } else {
                    512 * 1024
                };
                Some(ReadBuffer { size: bytes })
            }
            None => None,
        };
        let write_buffer = match self.write_buffer_size {
            Some(sz) => {
                let bytes = if sz > 0 {
                    sz.checked_mul(1024 * 1024).ok_or_else(|| {
                        V2Error::config(format!("mKCP writeBufferSize overflow: {sz} MiB"))
                    })?
                } else {
                    512 * 1024
                };
                Some(WriteBuffer { size: bytes })
            }
            None => None,
        };
        let header_config = match &self.header {
            Some(raw) => Some(build_packet_header_any(&json_val_to_bytes(raw)?)?),
            None => None,
        };

        Ok(KcpProtoConfig {
            mtu,
            tti,
            uplink_capacity: self.up_cap.map(|value| UplinkCapacity { value }),
            downlink_capacity: self.down_cap.map(|value| DownlinkCapacity { value }),
            congestion: self.congestion.unwrap_or(false),
            read_buffer,
            write_buffer,
            header_config,
            seed: self.seed.as_ref().map(|s| EncryptionSeed {
                seed: s.clone(),
            }),
        })
    }
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct V4WsConfig {
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub headers: HashMap<String, String>,
    #[serde(rename = "acceptProxyProtocol", default)]
    pub accept_proxy_protocol: bool,
    #[serde(rename = "maxEarlyData", default)]
    pub max_early_data: i32,
    #[serde(rename = "useBrowserForwarding", default)]
    pub use_browser_forwarding: bool,
    #[serde(rename = "earlyDataHeaderName", default)]
    pub early_data_header_name: String,
    #[serde(rename = "parseXForwardedFor", default)]
    pub parse_x_forwarded_for: bool,
}

impl V4WsConfig {
    pub fn build(&self) -> WsProtoConfig {
        let mut keys: Vec<&String> = self.headers.keys().collect();
        keys.sort();
        let header = keys
            .into_iter()
            .map(|k| WsProtoHeader {
                key: k.clone(),
                value: self.headers[k].clone(),
            })
            .collect();
        WsProtoConfig {
            path: self.path.clone(),
            header,
            accept_proxy_protocol: self.accept_proxy_protocol,
            max_early_data: self.max_early_data,
            use_browser_forwarding: self.use_browser_forwarding,
            early_data_header_name: self.early_data_header_name.clone(),
            parse_x_forwarded_for: self.parse_x_forwarded_for,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct V4HttpUpgradeConfig {
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub host: String,
    #[serde(rename = "maxEarlyData", alias = "max_early_data", default)]
    pub max_early_data: i32,
    #[serde(
        rename = "earlyDataHeaderName",
        alias = "early_data_header_name",
        default
    )]
    pub early_data_header_name: String,
    #[serde(default)]
    pub headers: HashMap<String, String>,
    #[serde(
        rename = "parseXForwardedFor",
        alias = "parse_x_forwarded_for",
        default
    )]
    pub parse_x_forwarded_for: bool,
}

impl V4HttpUpgradeConfig {
    pub fn build(&self) -> HttpUpgradeProtoConfig {
        let mut keys: Vec<&String> = self.headers.keys().collect();
        keys.sort();
        let header = keys
            .into_iter()
            .map(|k| HttpUpgradeProtoHeader {
                key: k.clone(),
                value: self.headers[k].clone(),
            })
            .collect();
        HttpUpgradeProtoConfig {
            path: self.path.clone(),
            host: self.host.clone(),
            max_early_data: self.max_early_data,
            early_data_header_name: self.early_data_header_name.clone(),
            header,
            parse_x_forwarded_for: self.parse_x_forwarded_for,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct V4HttpConfig {
    pub host: Option<CommaStringList>,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub method: String,
    #[serde(default)]
    pub headers: HashMap<String, CommaStringList>,
    #[serde(rename = "parseXForwardedFor", default)]
    pub parse_x_forwarded_for: bool,
}

impl V4HttpConfig {
    pub fn build(&self) -> H2ProtoConfig {
        let mut keys: Vec<&String> = self.headers.keys().collect();
        keys.sort();
        let header = keys
            .into_iter()
            .map(|k| HttpHeaderPair {
                name: k.clone(),
                value: self.headers[k].0.clone(),
            })
            .collect();
        H2ProtoConfig {
            host: self.host.as_ref().map_or_else(Vec::new, |h| h.0.clone()),
            path: self.path.clone(),
            method: self.method.clone(),
            header,
            parse_x_forwarded_for: self.parse_x_forwarded_for,
            ..Default::default()
        }
    }
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct V4QuicConfig {
    pub header: Option<JsonValue>,
    #[serde(default)]
    pub security: String,
    #[serde(default)]
    pub key: String,
}

impl V4QuicConfig {
    pub fn build(&self) -> V2Result<QuicProtoConfig> {
        let header = match &self.header {
            Some(raw) => Some(build_packet_header_any(&json_val_to_bytes(raw)?)?),
            None => None,
        };
        let st = match self.security.to_ascii_lowercase().as_str() {
            "aes-128-gcm" => SecurityType::Aes128Gcm,
            "chacha20-poly1305" => SecurityType::Chacha20Poly1305,
            _ => SecurityType::None,
        };
        Ok(QuicProtoConfig {
            key: self.key.clone(),
            security: Some(SecurityConfig { r#type: st as i32 }),
            header,
            ..Default::default()
        })
    }
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct V4DomainSocketConfig {
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub r#abstract: bool,
    #[serde(default)]
    pub padding: bool,
}

impl V4DomainSocketConfig {
    pub fn build(&self) -> DomainSocketProtoConfig {
        DomainSocketProtoConfig {
            path: self.path.clone(),
            r#abstract: self.r#abstract,
            padding: self.padding,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct V4GunConfig {
    #[serde(default)]
    pub host: String,
    #[serde(rename = "serviceName", alias = "service_name", default)]
    pub service_name: String,
    #[serde(default)]
    pub idle_timeout: i32,
    #[serde(default)]
    pub health_check_timeout: i32,
    #[serde(default)]
    pub permit_without_stream: bool,
    #[serde(default)]
    pub initial_windows_size: i32,
    #[serde(rename = "parseXForwardedFor", alias = "parse_x_forwarded_for", default)]
    pub parse_x_forwarded_for: bool,
}

impl V4GunConfig {
    pub fn build(&self) -> GunProtoConfig {
        GunProtoConfig {
            host: self.host.clone(),
            service_name: self.service_name.clone(),
            idle_timeout: self.idle_timeout.max(0),
            health_check_timeout: self.health_check_timeout.max(0),
            permit_without_stream: self.permit_without_stream,
            initial_windows_size: self.initial_windows_size.max(0),
            parse_x_forwarded_for: self.parse_x_forwarded_for,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct V4Hy2Congestion {
    #[serde(default)]
    pub r#type: String,
    #[serde(default)]
    pub up_mbps: u64,
    #[serde(default)]
    pub down_mbps: u64,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct V4Hy2Config {
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub congestion: V4Hy2Congestion,
    #[serde(default)]
    pub use_udp_extension: bool,
    #[serde(default)]
    pub ignore_client_bandwidth: bool,
}

impl V4Hy2Config {
    pub fn build(&self) -> Hy2ProtoConfig {
        Hy2ProtoConfig {
            password: self.password.clone(),
            congestion: Some(Hy2ProtoCongestion {
                r#type: self.congestion.r#type.clone(),
                up_mbps: self.congestion.up_mbps,
                down_mbps: self.congestion.down_mbps,
            }),
            use_udp_extension: self.use_udp_extension,
            ignore_client_bandwidth: self.ignore_client_bandwidth,
        }
    }
}

// ============================================================================
// Header Authenticators (`transport_authenticators.go`)
// ============================================================================

#[derive(Deserialize)]
struct HeaderTypeProbe {
    #[serde(default)]
    r#type: String,
}

pub fn build_packet_header_any(raw: &[u8]) -> V2Result<ProtoAny> {
    let probe: HeaderTypeProbe = serde_json::from_slice(raw)
        .map_err(|e| V2Error::config(format!("invalid packet header JSON: {e}")))?;
    match probe.r#type.to_ascii_lowercase().as_str() {
        "" | "none" => Ok(pack_any(&NoOpPacketHeader {})),
        "srtp" => Ok(pack_any(&SrtpPacketHeader::default())),
        "utp" => Ok(pack_any(&UtpPacketHeader::default())),
        "wechat-video" => Ok(pack_any(&WechatVideoHeader {})),
        "dtls" => Ok(pack_any(&DtlsPacketHeader {})),
        "wireguard" => Ok(pack_any(&WireguardPacketHeader {})),
        other => Err(V2Error::config(format!(
            "unknown packet header authenticator type `{other}`"
        ))),
    }
}

#[derive(Deserialize, Default)]
struct HttpAuthenticatorRequestDto {
    #[serde(default)]
    version: String,
    #[serde(default)]
    method: String,
    #[serde(default)]
    path: CommaStringList,
    #[serde(default)]
    headers: HashMap<String, CommaStringList>,
}

#[derive(Deserialize, Default)]
struct HttpAuthenticatorResponseDto {
    #[serde(default)]
    version: String,
    #[serde(default)]
    status: String,
    #[serde(default)]
    reason: String,
    #[serde(default)]
    headers: HashMap<String, CommaStringList>,
}

#[derive(Deserialize, Default)]
struct HttpAuthenticatorDto {
    #[serde(default)]
    request: HttpAuthenticatorRequestDto,
    #[serde(default)]
    response: HttpAuthenticatorResponseDto,
}

pub fn build_tcp_header_any(raw: &[u8]) -> V2Result<ProtoAny> {
    let probe: HeaderTypeProbe = serde_json::from_slice(raw)
        .map_err(|e| V2Error::config(format!("invalid TCP header JSON: {e}")))?;
    match probe.r#type.to_ascii_lowercase().as_str() {
        "" | "none" => Ok(pack_any(&NoOpConnHeader {})),
        "http" => {
            let dto: HttpAuthenticatorDto = serde_json::from_slice(raw)
                .map_err(|e| V2Error::config(format!("invalid TCP HTTP header JSON: {e}")))?;

            let req_headers = if dto.request.headers.is_empty() {
                vec![
                    HttpHeaderPair {
                        name: "Host".into(),
                        value: vec!["www.baidu.com".into(), "www.bing.com".into()],
                    },
                    HttpHeaderPair {
                        name: "User-Agent".into(),
                        value: vec![
                            "Mozilla/5.0 (Windows NT 10.0; WOW64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/53.0.2785.143 Safari/537.36".into(),
                            "Mozilla/5.0 (iPhone; CPU iPhone OS 10_0_2 like Mac OS X) AppleWebKit/601.1 (KHTML, like Gecko) CriOS/53.0.2785.109 Mobile/14A456 Safari/601.1.46".into(),
                        ],
                    },
                    HttpHeaderPair {
                        name: "Accept-Encoding".into(),
                        value: vec!["gzip, deflate".into()],
                    },
                    HttpHeaderPair {
                        name: "Connection".into(),
                        value: vec!["keep-alive".into()],
                    },
                    HttpHeaderPair {
                        name: "Pragma".into(),
                        value: vec!["no-cache".into()],
                    },
                ]
            } else {
                sorted_http_header_pairs(&dto.request.headers)
            };

            let req = HttpHeaderRequest {
                version: (!dto.request.version.is_empty()).then(|| HttpHeaderVersion {
                    value: dto.request.version,
                }),
                method: (!dto.request.method.is_empty()).then(|| HttpHeaderMethod {
                    value: dto.request.method,
                }),
                uri: if dto.request.path.0.is_empty() {
                    vec!["/".into()]
                } else {
                    dto.request.path.0
                },
                header: req_headers,
            };

            let resp_headers = if dto.response.headers.is_empty() {
                vec![
                    HttpHeaderPair {
                        name: "Content-Type".into(),
                        value: vec!["application/octet-stream".into(), "video/mpeg".into()],
                    },
                    HttpHeaderPair {
                        name: "Transfer-Encoding".into(),
                        value: vec!["chunked".into()],
                    },
                    HttpHeaderPair {
                        name: "Connection".into(),
                        value: vec!["keep-alive".into()],
                    },
                    HttpHeaderPair {
                        name: "Pragma".into(),
                        value: vec!["no-cache".into()],
                    },
                    HttpHeaderPair {
                        name: "Cache-Control".into(),
                        value: vec!["private".into(), "no-cache".into()],
                    },
                ]
            } else {
                sorted_http_header_pairs(&dto.response.headers)
            };

            let status = if !dto.response.status.is_empty() || !dto.response.reason.is_empty() {
                Some(HttpHeaderStatus {
                    code: if dto.response.status.is_empty() {
                        "200".into()
                    } else {
                        dto.response.status
                    },
                    reason: if dto.response.reason.is_empty() {
                        "OK".into()
                    } else {
                        dto.response.reason
                    },
                })
            } else {
                None
            };

            let resp = HttpHeaderResponse {
                version: (!dto.response.version.is_empty()).then(|| HttpHeaderVersion {
                    value: dto.response.version,
                }),
                status,
                header: resp_headers,
            };

            Ok(pack_any(&HttpHeaderAuthenticator {
                request: Some(req),
                response: Some(resp),
            }))
        }
        other => Err(V2Error::config(format!(
            "unknown TCP header authenticator type `{other}`"
        ))),
    }
}

fn sorted_http_header_pairs(map: &HashMap<String, CommaStringList>) -> Vec<HttpHeaderPair> {
    let mut keys: Vec<&String> = map.keys().collect();
    keys.sort();
    keys.into_iter()
        .map(|k| HttpHeaderPair {
            name: k.clone(),
            value: map[k].0.clone(),
        })
        .collect()
}
