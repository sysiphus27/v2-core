//! Blackhole blocking Outbound Proxy (`proxy/blackhole/**`).
//!
//! Supports:
//! - `NoneResponse` (silent immediate pipe interrupt)
//! - `HTTPResponse` (`HTTP/1.1 403 Forbidden` response followed by clean pipe close)
//! - V5 `blackhole::SimplifiedConfig` converter

use async_trait::async_trait;
use prost_types::Any;
use std::sync::Arc;
use v2ray_common::{multi_buffer_from_slice, Link, SessionContext, V2Error, V2Result};
use v2ray_core::{
    ComponentRegistry, Dialer, InstanceHandle, OutboundProxy, ProxyEnv,
};
use v2ray_proto::v2ray::core::proxy::blackhole::{
    Config, HttpResponse, NoneResponse, SimplifiedConfig,
};
use v2ray_proto::{pack_any, strip_type_url, unpack_any};

pub const HTTP_403_FORBIDDEN: &[u8] = b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\nCache-Control: max-age=3600, public\r\nContent-Length: 0\r\n\r\n";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlackholeResponseKind {
    None,
    Http403,
}

pub struct BlackholeOutbound {
    response: BlackholeResponseKind,
}

impl BlackholeOutbound {
    pub fn new(cfg: &Config) -> V2Result<Self> {
        let response = match &cfg.response {
            None => BlackholeResponseKind::None,
            Some(any) => {
                let bare = strip_type_url(&any.type_url);
                if bare == <NoneResponse as prost::Name>::full_name() || bare.is_empty() {
                    BlackholeResponseKind::None
                } else if bare == <HttpResponse as prost::Name>::full_name() {
                    BlackholeResponseKind::Http403
                } else {
                    return Err(V2Error::config(format!(
                        "unknown blackhole response config `{bare}`"
                    )));
                }
            }
        };
        Ok(Self { response })
    }
}

#[async_trait]
impl OutboundProxy for BlackholeOutbound {
    async fn process(
        &self,
        _ctx: &mut SessionContext,
        link: Link,
        _dialer: &dyn Dialer,
    ) -> V2Result<()> {
        match self.response {
            BlackholeResponseKind::None => {
                link.reader.interrupt();
                link.writer.interrupt();
            }
            BlackholeResponseKind::Http403 => {
                // Deliver 403 Forbidden into `link.writer` and close gracefully so buffered bytes are not wiped,
                // while immediately interrupting `link.reader` to abort further uplink writes.
                link.reader.interrupt();
                let _ = link
                    .writer
                    .write_multi_buffer(multi_buffer_from_slice(HTTP_403_FORBIDDEN))
                    .await;
                link.writer.close();
            }
        }
        Ok(())
    }
}

pub fn register(reg: &mut ComponentRegistry) {
    reg.register_outbound_proxy(
        <Config as prost::Name>::full_name(),
        |any: &Any, _env: ProxyEnv, _handle: InstanceHandle| {
            let cfg: Config = unpack_any(any)?;
            Ok(Arc::new(BlackholeOutbound::new(&cfg)?))
        },
    );

    reg.register_simplified_converter(
        <SimplifiedConfig as prost::Name>::full_name(),
        |any: &Any| {
            let _sim: SimplifiedConfig = unpack_any(any)?;
            Ok(pack_any(&Config { response: None }))
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;
    use v2ray_common::{link_pair, ConnectionMeta, Destination, LinkAsyncStream, PipeOptions};
    use v2ray_core::BoxedTransportStream;

    struct DummyDialer;
    #[async_trait]
    impl Dialer for DummyDialer {
        async fn dial(
            &self,
            _ctx: &SessionContext,
            _dest: Destination,
        ) -> V2Result<(BoxedTransportStream, ConnectionMeta)> {
            unreachable!("blackhole never dials")
        }
    }

    #[tokio::test]
    async fn blackhole_silent_drop_and_http_403_forbidden() {
        // 1. Silent drop (`NoneResponse`)
        {
            let bh = BlackholeOutbound::new(&Config { response: None }).unwrap();
            let (app_l, proxy_l) = link_pair(PipeOptions::default());
            let mut ctx = SessionContext::new();
            bh.process(&mut ctx, proxy_l, &DummyDialer).await.unwrap();
            assert!(app_l.reader.read_multi_buffer().await.is_err());
        }

        // 2. HTTP 403 Forbidden (`HttpResponse`)
        {
            let bh = BlackholeOutbound::new(&Config {
                response: Some(pack_any(&HttpResponse {})),
            })
            .unwrap();
            let (app_l, proxy_l) = link_pair(PipeOptions::default());
            let mut ctx = SessionContext::new();
            bh.process(&mut ctx, proxy_l, &DummyDialer).await.unwrap();
            let mut s = LinkAsyncStream::new(app_l);
            let mut resp = Vec::new();
            s.read_to_end(&mut resp).await.unwrap();
            assert!(resp.starts_with(b"HTTP/1.1 403 Forbidden\r\n"));
        }
    }
}
