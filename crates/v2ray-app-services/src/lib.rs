pub mod browserforwarder;
pub mod commander;
pub mod instman;
pub mod log;
pub mod observatory;
pub mod policy;
pub mod restfulapi;
pub mod reverse;
pub mod stats;
pub mod storage;
pub mod subscription;
pub mod tun;
pub mod webrtc;

use v2ray_core::ComponentRegistry;

/// Register all 13 control-plane and extension application services into `ComponentRegistry`.
pub fn register(reg: &mut ComponentRegistry) {
    policy::register(reg);
    stats::register(reg);
    log::register(reg);
    storage::register(reg);
    reverse::register(reg);
    observatory::register(reg);
    commander::register(reg);
    restfulapi::register(reg);
    instman::register(reg);
    subscription::register(reg);
    browserforwarder::register(reg);
    tun::register(reg);
    webrtc::register(reg);
}
