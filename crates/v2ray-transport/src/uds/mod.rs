use crate::internet;
use async_trait::async_trait;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::net::{UnixListener, UnixStream};
use tokio_util::sync::CancellationToken;
use v2ray_common::{ConnectionMeta, Destination, SessionContext, V2Error, V2Result};
use v2ray_core::{
    BoxedTransportListener, BoxedTransportStream, InstanceHandle, OnInboundConnection,
    TransportEnv, TransportListener, TransportPlugin,
};
use v2ray_proto::v2ray::core::transport::internet::{
    domainsocket::Config as DomainSocketConfig, StreamConfig,
};

/// Exact `sizeof(sockaddr_un.sun_path)` on Linux (108 bytes), matching `domainsocket/config.go:11`.
pub const SIZEOF_SUN_PATH: usize = 108;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolvedUnixAddr {
    Filesystem(PathBuf),
    /// Raw `sun_path` bytes starting with `\0` (length `2..=108`; exactly `108` when `padding == true`).
    Abstract(Vec<u8>),
}

/// Resolve `domainsocket::Config` (or fallback `Destination` domain path) into either a filesystem path
/// or a Linux abstract namespace `sun_path` byte array (including exact 108-byte `\0` padding when `abstract && padding`).
pub fn resolve_unix_addr(
    cfg: Option<&DomainSocketConfig>,
    fallback_dest: Option<&Destination>,
) -> V2Result<ResolvedUnixAddr> {
    let raw_path = cfg
        .map(|c| c.path.as_str())
        .filter(|p| !p.is_empty())
        .or_else(|| fallback_dest.and_then(|d| d.address.as_domain()))
        .unwrap_or("");

    if raw_path.is_empty() {
        return Err(V2Error::config("empty domain socket path"));
    }

    let is_abstract_cfg = cfg.is_some_and(|c| c.r#abstract);
    let is_padding = cfg.is_some_and(|c| c.padding);
    let bytes = raw_path.as_bytes();

    if is_abstract_cfg || bytes[0] == 0 || bytes[0] == b'@' {
        // Construct exact `sun_path` representation matching Go `domainsocket/config.go:19-27`.
        let name_without_prefix = if bytes[0] == 0 || bytes[0] == b'@' {
            &bytes[1..]
        } else {
            bytes
        };
        if 1 + name_without_prefix.len() > SIZEOF_SUN_PATH {
            return Err(V2Error::config(format!(
                "abstract unix domain socket path exceeds {} bytes",
                SIZEOF_SUN_PATH - 1
            )));
        }
        let mut sun_path = Vec::with_capacity(if is_padding {
            SIZEOF_SUN_PATH
        } else {
            1 + name_without_prefix.len()
        });
        sun_path.push(0u8);
        sun_path.extend_from_slice(name_without_prefix);
        if is_padding {
            sun_path.resize(SIZEOF_SUN_PATH, 0u8);
        }
        Ok(ResolvedUnixAddr::Abstract(sun_path))
    } else {
        Ok(ResolvedUnixAddr::Filesystem(PathBuf::from(raw_path)))
    }
}

fn extract_uds_config(stream_config: Option<&StreamConfig>) -> V2Result<Option<DomainSocketConfig>> {
    internet::extract_transport_settings::<DomainSocketConfig>(
        stream_config,
        &["domainsocket", "uds", "unix"],
    )
}

#[cfg(target_os = "linux")]
fn to_std_unix_sockaddr(addr: &ResolvedUnixAddr) -> V2Result<std::os::unix::net::SocketAddr> {
    use std::os::linux::net::SocketAddrExt;
    match addr {
        ResolvedUnixAddr::Filesystem(p) => std::os::unix::net::SocketAddr::from_pathname(p)
            .map_err(V2Error::Io),
        ResolvedUnixAddr::Abstract(sun_path) => {
            // `sun_path[0]` is `\0`; `SocketAddrExt::from_abstract_name` takes `&sun_path[1..]` (up to 107 bytes)
            // and writes `\0` + `name` into `sockaddr_un.sun_path`, yielding exact `sun_path.len()` (108 when padded!).
            std::os::unix::net::SocketAddr::from_abstract_name(&sun_path[1..]).map_err(V2Error::Io)
        }
    }
}

pub struct DomainSocketTransport;

struct UdsListenerHandle {
    cancel: CancellationToken,
    cleanup_path: Option<PathBuf>,
}

#[async_trait]
impl TransportListener for UdsListenerHandle {
    async fn close(&self) -> V2Result<()> {
        self.cancel.cancel();
        if let Some(p) = &self.cleanup_path {
            let _ = std::fs::remove_file(p);
        }
        Ok(())
    }
}

impl Drop for UdsListenerHandle {
    fn drop(&mut self) {
        self.cancel.cancel();
        if let Some(p) = &self.cleanup_path {
            let _ = std::fs::remove_file(p);
        }
    }
}

#[async_trait]
impl TransportPlugin for DomainSocketTransport {
    fn protocol_name(&self) -> &'static str {
        "domainsocket"
    }

    fn handles_own_security(&self) -> bool {
        true
    }

    async fn dial_stream(
        &self,
        _ctx: &SessionContext,
        dest: Destination,
        stream_config: Option<&StreamConfig>,
        env: &TransportEnv,
        instance: &InstanceHandle,
    ) -> V2Result<(BoxedTransportStream, ConnectionMeta)> {
        let cfg = extract_uds_config(stream_config)?;
        let resolved = resolve_unix_addr(cfg.as_ref(), Some(&dest))?;

        let stream = match &resolved {
            ResolvedUnixAddr::Filesystem(path) => UnixStream::connect(path).await?,
            #[cfg(target_os = "linux")]
            ResolvedUnixAddr::Abstract(_) => {
                let std_addr = to_std_unix_sockaddr(&resolved)?;
                let std_stream = std::os::unix::net::UnixStream::connect_addr(&std_addr)?;
                std_stream.set_nonblocking(true)?;
                UnixStream::from_std(std_stream)?
            }
            #[cfg(not(target_os = "linux"))]
            ResolvedUnixAddr::Abstract(_) => {
                return Err(V2Error::Unsupported(
                    "abstract Unix domain sockets are only supported on Linux".into(),
                ));
            }
        };

        let boxed: BoxedTransportStream = Box::new(stream);
        let meta = ConnectionMeta::default();
        internet::wrap_security_client(
            boxed,
            meta,
            stream_config,
            dest.address.as_domain(),
            None,
            env,
            instance,
        )
        .await
    }

    async fn listen_stream(
        &self,
        bind_addr: Destination,
        stream_config: Option<&StreamConfig>,
        env: &TransportEnv,
        instance: &InstanceHandle,
        on_conn: OnInboundConnection,
    ) -> V2Result<BoxedTransportListener> {
        let cfg = extract_uds_config(stream_config)?;
        let resolved = resolve_unix_addr(cfg.as_ref(), Some(&bind_addr))?;

        let (listener, cleanup_path) = match &resolved {
            ResolvedUnixAddr::Filesystem(path) => {
                let _ = std::fs::remove_file(path);
                if let Some(parent) = path.parent() {
                    if !parent.as_os_str().is_empty() {
                        let _ = std::fs::create_dir_all(parent);
                    }
                }
                (UnixListener::bind(path)?, Some(path.clone()))
            }
            #[cfg(target_os = "linux")]
            ResolvedUnixAddr::Abstract(_) => {
                let std_addr = to_std_unix_sockaddr(&resolved)?;
                let std_listener = std::os::unix::net::UnixListener::bind_addr(&std_addr)?;
                std_listener.set_nonblocking(true)?;
                (UnixListener::from_std(std_listener)?, None)
            }
            #[cfg(not(target_os = "linux"))]
            ResolvedUnixAddr::Abstract(_) => {
                return Err(V2Error::Unsupported(
                    "abstract Unix domain sockets are only supported on Linux".into(),
                ));
            }
        };

        let cancel = env.instance_cancel().child_token();
        let loop_cancel = cancel.clone();
        let sc_cloned = stream_config.cloned();
        let env_cloned = env.clone();
        let inst_cloned = instance.clone();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = loop_cancel.cancelled() => break,
                    res = listener.accept() => {
                        let Ok((stream, _)) = res else { continue; };
                        let sc = sc_cloned.clone();
                        let env_c = env_cloned.clone();
                        let inst_c = inst_cloned.clone();
                        let cb = Arc::clone(&on_conn);
                        tokio::spawn(async move {
                            let boxed: BoxedTransportStream = Box::new(stream);
                            let meta = ConnectionMeta::default();
                            if let Ok((s, m)) = internet::wrap_security_server(
                                boxed,
                                meta,
                                sc.as_ref(),
                                &env_c,
                                &inst_c,
                            )
                            .await
                            {
                                cb(s, m);
                            }
                        });
                    }
                }
            }
        });

        Ok(Box::new(UdsListenerHandle {
            cancel,
            cleanup_path,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use v2ray_common::{Address, Network};
    use v2ray_proto::pack_any;
    use v2ray_proto::v2ray::core::transport::internet::TransportConfig;

    #[test]
    fn test_abstract_uds_exact_108_byte_padding() {
        let cfg = DomainSocketConfig {
            path: "v2ray-test-abstract".into(),
            r#abstract: true,
            padding: true,
        };
        let resolved = resolve_unix_addr(Some(&cfg), None).unwrap();
        match &resolved {
            ResolvedUnixAddr::Abstract(sun_path) => {
                assert_eq!(sun_path.len(), SIZEOF_SUN_PATH); // Exact 108 bytes!
                assert_eq!(sun_path[0], 0u8);
                assert_eq!(&sun_path[1..20], b"v2ray-test-abstract");
                assert!(sun_path[20..].iter().all(|&b| b == 0));
            }
            _ => panic!("expected abstract UDS"),
        }

        #[cfg(target_os = "linux")]
        {
            use std::os::linux::net::SocketAddrExt;
            let std_addr = to_std_unix_sockaddr(&resolved).unwrap();
            let abstract_name = std_addr.as_abstract_name().unwrap();
            // 1 leading `\0` + 107 abstract name bytes = 108 bytes total `sun_path`!
            assert_eq!(1 + abstract_name.len(), 108);
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn test_abstract_padded_uds_loopback_transfer() {
        let unique_name = format!("v2core-uds-test-{}", uuid::Uuid::new_v4());
        let uds_cfg = DomainSocketConfig {
            path: unique_name,
            r#abstract: true,
            padding: true,
        };
        let sc = StreamConfig {
            protocol_name: "domainsocket".into(),
            transport_settings: vec![TransportConfig {
                protocol_name: "domainsocket".into(),
                settings: Some(pack_any(&uds_cfg)),
                ..Default::default()
            }],
            ..Default::default()
        };

        let mut reg = v2ray_core::ComponentRegistry::new();
        crate::register(&mut reg);
        let inst = v2ray_core::Instance::new(Default::default(), Arc::new(reg))
            .await
            .unwrap();
        let env = TransportEnv::standalone();
        let dest = Destination::new(Network::Unix, Address::localhost_v4(), 0);

        let (tx, mut rx) = tokio::sync::mpsc::channel(1);
        let transport = DomainSocketTransport;
        let listener = transport
            .listen_stream(
                dest.clone(),
                Some(&sc),
                &env,
                &inst.handle(),
                Arc::new(move |mut stream, _meta| {
                    let tx = tx.clone();
                    tokio::spawn(async move {
                        let mut buf = [0u8; 11];
                        stream.read_exact(&mut buf).await.unwrap();
                        stream.write_all(&buf).await.unwrap();
                        let _ = tx.send(buf).await;
                    });
                }),
            )
            .await
            .unwrap();

        let (mut client, _) = transport
            .dial_stream(&SessionContext::new(), dest, Some(&sc), &env, &inst.handle())
            .await
            .unwrap();
        client.write_all(b"abstract108").await.unwrap();
        let mut echoed = [0u8; 11];
        client.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"abstract108");
        assert_eq!(&rx.recv().await.unwrap(), b"abstract108");
        listener.close().await.unwrap();
    }
}
