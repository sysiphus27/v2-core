pub mod dtls;
pub mod grpc;
pub mod h2;
pub mod headers;
pub mod httpupgrade;
pub mod internet;
pub mod mkcp;
pub mod quic;
pub mod request;
pub mod rrpit;
pub mod sockopt;
pub mod tagged;
pub mod tcp;
pub mod tls;
pub mod tlsmirror;
pub mod udp;
pub mod uds;
pub mod utls;
pub mod ws;

use v2ray_core::ComponentRegistry;

/// Register all pure-Rust transport plugins and security engines into `ComponentRegistry`.
pub fn register(reg: &mut ComponentRegistry) {
    internet::register_all(reg);
}
