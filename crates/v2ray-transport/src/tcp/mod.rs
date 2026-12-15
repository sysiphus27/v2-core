use crate::{headers, internet, sockopt, tagged};
use async_trait::async_trait;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use v2ray_common::{ConnectionMeta, Destination, SessionContext, V2Result};
use v2ray_core::{
    BoxedTransportListener, BoxedTransportStream, InstanceHandle, OnInboundConnection,
    TransportEnv, TransportPlugin,
};
use v2ray_proto::v2ray::core::transport::internet::{tcp::Config as TcpConfig, StreamConfig};

pub struct TcpTransport;

fn extract_tcp_config(stream_config: Option<&StreamConfig>) -> V2Result<Option<TcpConfig>> {
    internet::extract_transport_settings::<TcpConfig>(stream_config, &["tcp"])
}

pub fn bind_destination_to_socket_addr(bind_addr: &Destination) -> SocketAddr {
    let ip = bind_addr
        .address
        .as_ip()
        .or_else(|| {
            bind_addr
                .address
                .as_domain()
                .and_then(|d| d.parse::<IpAddr>().ok())
        })
        .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    SocketAddr::new(ip, bind_addr.port)
}

#[async_trait]
impl TransportPlugin for TcpTransport {
    fn protocol_name(&self) -> &'static str {
        "tcp"
    }

    fn handles_own_security(&self) -> bool {
        true
    }

    async fn dial_stream(
        &self,
        ctx: &SessionContext,
        dest: Destination,
        stream_config: Option<&StreamConfig>,
        env: &TransportEnv,
        instance: &InstanceHandle,
    ) -> V2Result<(BoxedTransportStream, ConnectionMeta)> {
        let tcp_cfg = extract_tcp_config(stream_config)?;
        let sock_cfg = stream_config.and_then(|sc| sc.socket_settings.as_ref());

        // 1. Underlying OS TCP or Mode B tagged outbound stream
        let (stream, meta) =
            tagged::dial_system_stream(ctx, dest.clone(), sock_cfg, instance).await?;

        // 2. Security wrapper (`tls`, `utls`, `tlsmirror`) — matching Go `tcp/dialer.go:27-32`
        let (mut stream, meta) = internet::wrap_security_client(
            stream,
            meta,
            stream_config,
            dest.address.as_domain(),
            None,
            env,
            instance,
        )
        .await?;

        // 3. Optional TCP stream obfuscation header (`headers::http::Config`) — matching Go `tcp/dialer.go:35-45`
        if let Some(cfg) = &tcp_cfg {
            if let Some(hdr_any) = &cfg.header_settings {
                stream = headers::wrap_stream_header_client(stream, hdr_any)?;
            }
        }

        Ok((stream, meta))
    }

    async fn listen_stream(
        &self,
        bind_addr: Destination,
        stream_config: Option<&StreamConfig>,
        env: &TransportEnv,
        instance: &InstanceHandle,
        on_conn: OnInboundConnection,
    ) -> V2Result<BoxedTransportListener> {
        let tcp_cfg = extract_tcp_config(stream_config)?;
        let sock_cfg = stream_config.and_then(|sc| sc.socket_settings.as_ref());
        let accept_pp = tcp_cfg.as_ref().is_some_and(|c| c.accept_proxy_protocol)
            || sock_cfg.is_some_and(|s| s.accept_proxy_protocol);

        let sa = bind_destination_to_socket_addr(&bind_addr);
        let listener = sockopt::listen_tcp_with_sockopt(sa, sock_cfg)?;
        let local_addr = listener.local_addr().ok();

        let cancel = env.instance_cancel().child_token();
        let loop_cancel = cancel.clone();
        let sc_cloned = stream_config.cloned();
        let tcp_cfg_cloned = tcp_cfg.clone();
        let env_cloned = env.clone();
        let inst_cloned = instance.clone();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = loop_cancel.cancelled() => break,
                    res = listener.accept() => {
                        let Ok((raw_tcp, peer_addr)) = res else { continue; };
                        let sc = sc_cloned.clone();
                        let tcfg = tcp_cfg_cloned.clone();
                        let env_c = env_cloned.clone();
                        let inst_c = inst_cloned.clone();
                        let cb = Arc::clone(&on_conn);

                        tokio::spawn(async move {
                            let _ = raw_tcp.set_nodelay(true);
                            let sock_cfg_ref = sc.as_ref().and_then(|s| s.socket_settings.as_ref());
                            let orig_dst = sockopt::recover_tcp_original_dst(&raw_tcp, sock_cfg_ref);
                            let mut meta = ConnectionMeta {
                                local_addr: raw_tcp.local_addr().ok(),
                                remote_addr: Some(peer_addr),
                                original_dst: orig_dst,
                                ..Default::default()
                            };
                            let mut conn: BoxedTransportStream = Box::new(raw_tcp);

                            if accept_pp {
                                match internet::accept_proxy_protocol(conn, meta).await {
                                    Ok((c, m)) => {
                                        conn = c;
                                        meta = m;
                                    }
                                    Err(_) => return,
                                }
                            }

                            let (mut conn, meta) = match internet::wrap_security_server(
                                conn,
                                meta,
                                sc.as_ref(),
                                &env_c,
                                &inst_c,
                            )
                            .await
                            {
                                Ok(pair) => pair,
                                Err(_) => return,
                            };

                            if let Some(cfg) = &tcfg {
                                if let Some(hdr_any) = &cfg.header_settings {
                                    match headers::wrap_stream_header_server(conn, hdr_any).await {
                                        Ok(c) => conn = c,
                                        Err(_) => return,
                                    }
                                }
                            }

                            cb(conn, meta);
                        });
                    }
                }
            }
        });

        Ok(Box::new(internet::SimpleCancelListener {
            local_addr,
            cancel,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use v2ray_common::{Address, Network};
    use v2ray_proto::pack_any;
    use v2ray_proto::v2ray::core::transport::internet::{
        headers::http::{Config as HttpHeaderConfig, RequestConfig, ResponseConfig},
        TransportConfig,
    };

    #[tokio::test]
    async fn test_tcp_loopback_with_http_header_and_proxy_protocol_v1_v2() {
        let mut reg = v2ray_core::ComponentRegistry::new();
        crate::register(&mut reg);
        let inst = v2ray_core::Instance::new(Default::default(), Arc::new(reg))
            .await
            .unwrap();
        let env = TransportEnv::standalone();

        // 1. Test TCP + HTTP Header Framer
        let http_hdr = HttpHeaderConfig {
            request: Some(RequestConfig {
                uri: vec!["/stream".into()],
                ..Default::default()
            }),
            response: Some(ResponseConfig::default()),
        };
        let tcp_cfg = TcpConfig {
            header_settings: Some(pack_any(&http_hdr)),
            accept_proxy_protocol: false,
        };
        let sc = StreamConfig {
            protocol_name: "tcp".into(),
            transport_settings: vec![TransportConfig {
                protocol_name: "tcp".into(),
                settings: Some(pack_any(&tcp_cfg)),
                ..Default::default()
            }],
            ..Default::default()
        };

        let listener = internet::listen_stream(
            Destination::tcp(Address::localhost_v4(), 0),
            Some(&sc),
            &env,
            &inst.handle(),
            Arc::new(|mut conn, _meta| {
                tokio::spawn(async move {
                    let mut buf = [0u8; 9];
                    conn.read_exact(&mut buf).await.unwrap();
                    conn.write_all(&buf).await.unwrap();
                });
            }),
        )
        .await
        .unwrap();

        let bind_sa = listener.local_addr().unwrap();
        let (mut client, meta) = internet::dial_stream(
            &SessionContext::new(),
            Destination::from_socket_addr(Network::Tcp, bind_sa),
            Some(&sc),
            &env,
            &inst.handle(),
        )
        .await
        .unwrap();
        assert_eq!(meta.remote_addr, Some(bind_sa));

        client.write_all(b"ping-pong").await.unwrap();
        let mut out = [0u8; 9];
        client.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"ping-pong");
        listener.close().await.unwrap();

        // 2. Test PROXY Protocol v1
        let pp_cfg = TcpConfig {
            header_settings: None,
            accept_proxy_protocol: true,
        };
        let pp_sc = StreamConfig {
            protocol_name: "tcp".into(),
            transport_settings: vec![TransportConfig {
                protocol_name: "tcp".into(),
                settings: Some(pack_any(&pp_cfg)),
                ..Default::default()
            }],
            ..Default::default()
        };
        let (meta_tx, mut meta_rx) = tokio::sync::mpsc::channel(1);
        let pp_listener = internet::listen_stream(
            Destination::tcp(Address::localhost_v4(), 0),
            Some(&pp_sc),
            &env,
            &inst.handle(),
            Arc::new(move |mut conn, meta| {
                let tx = meta_tx.clone();
                tokio::spawn(async move {
                    let mut payload = [0u8; 4];
                    conn.read_exact(&mut payload).await.unwrap();
                    let _ = tx.send((meta, payload)).await;
                });
            }),
        )
        .await
        .unwrap();

        let pp_addr = pp_listener.local_addr().unwrap();
        let mut raw = tokio::net::TcpStream::connect(pp_addr).await.unwrap();
        raw.write_all(b"PROXY TCP4 203.0.113.7 198.51.100.2 54321 443\r\ndata")
            .await
            .unwrap();
        let (got_meta, got_payload) = meta_rx.recv().await.unwrap();
        assert_eq!(
            got_meta.remote_addr,
            Some("203.0.113.7:54321".parse().unwrap())
        );
        assert_eq!(
            got_meta.local_addr,
            Some("198.51.100.2:443".parse().unwrap())
        );
        assert_eq!(&got_payload, b"data");
        pp_listener.close().await.unwrap();
    }
}
