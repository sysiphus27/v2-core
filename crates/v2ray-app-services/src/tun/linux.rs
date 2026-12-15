//! Linux `/dev/net/tun` creation, IP/MTU/route configuration, and teardown guard.

use crate::tun::plan::{cidr_to_v4, cidr_to_v6};
use std::ffi::CString;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::process::Command;
use v2ray_proto::v2ray::core::app::tun::Config as TunProtoConfig;

pub struct LinuxTunGuard {
    if_name: String,
    installed_v4_routes: Vec<String>,
    installed_v6_routes: Vec<String>,
}

impl LinuxTunGuard {
    pub fn teardown(&mut self) {
        for cidr in self.installed_v4_routes.drain(..) {
            let _ = Command::new("ip")
                .args(["route", "del", &cidr, "dev", &self.if_name])
                .status();
        }
        for cidr in self.installed_v6_routes.drain(..) {
            let _ = Command::new("ip")
                .args(["-6", "route", "del", &cidr, "dev", &self.if_name])
                .status();
        }
    }
}

impl Drop for LinuxTunGuard {
    fn drop(&mut self) {
        self.teardown();
    }
}

fn run_ip(args: &[&str]) -> io::Result<()> {
    let out = Command::new("ip").args(args).output()?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        if stderr.contains("File exists") {
            return Ok(());
        }
        return Err(io::Error::other(format!(
            "ip {} failed: {}",
            args.join(" "),
            stderr.trim()
        )));
    }
    Ok(())
}

#[allow(unsafe_code)]
pub fn open_and_configure_linux_tun(cfg: &TunProtoConfig) -> io::Result<(OwnedFd, LinuxTunGuard)> {
    let if_name = if cfg.name.is_empty() {
        "tun0"
    } else {
        cfg.name.as_str()
    };

    let c_path = CString::new("/dev/net/tun").unwrap();
    // SAFETY: Standard POSIX `open` on static path `/dev/net/tun` with `O_RDWR | O_NONBLOCK | O_CLOEXEC`.
    let raw_fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDWR | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if raw_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw_fd >= 0` is freshly returned by `libc::open` and owned exclusively here.
    let owned = unsafe { OwnedFd::from_raw_fd(raw_fd) };

    let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
    let name_bytes = if_name.as_bytes();
    let copy_len = name_bytes.len().min(libc::IFNAMSIZ - 1);
    for (i, &b) in name_bytes[..copy_len].iter().enumerate() {
        ifr.ifr_name[i] = b as libc::c_char;
    }
    ifr.ifr_ifru.ifru_flags = (libc::IFF_TUN | libc::IFF_NO_PI) as libc::c_short;

    // Linux `TUNSETIFF` = `_IOW('T', 202, int)` = `0x400454ca`
    const TUNSETIFF: libc::Ioctl = 0x4004_54ca as libc::Ioctl;
    // SAFETY: Valid `ifreq` struct passed to kernel TUN driver `TUNSETIFF` ioctl on `/dev/net/tun` fd.
    let rc = unsafe { libc::ioctl(owned.as_raw_fd(), TUNSETIFF, &ifr) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }

    let mut guard = LinuxTunGuard {
        if_name: if_name.to_string(),
        installed_v4_routes: Vec::new(),
        installed_v6_routes: Vec::new(),
    };

    let mtu = if cfg.mtu == 0 { 1500 } else { cfg.mtu };
    let has_addrs_or_routes = !cfg.ips.is_empty() || !cfg.routes.is_empty();
    if has_addrs_or_routes {
        let mtu_s = mtu.to_string();
        run_ip(&["link", "set", "dev", if_name, "mtu", &mtu_s, "up"])?;

        for cidr in &cfg.ips {
            if let Some((ip4, prefix)) = cidr_to_v4(cidr) {
                let s = format!("{ip4}/{prefix}");
                run_ip(&["addr", "replace", &s, "dev", if_name])?;
            } else if let Some((ip6, prefix)) = cidr_to_v6(cidr) {
                let s = format!("{ip6}/{prefix}");
                run_ip(&["-6", "addr", "replace", &s, "dev", if_name])?;
            }
        }

        for cidr in &cfg.routes {
            if let Some((ip4, prefix)) = cidr_to_v4(cidr) {
                let s = format!("{ip4}/{prefix}");
                run_ip(&["route", "replace", &s, "dev", if_name])?;
                guard.installed_v4_routes.push(s);
            } else if let Some((ip6, prefix)) = cidr_to_v6(cidr) {
                let s = format!("{ip6}/{prefix}");
                run_ip(&["-6", "route", "replace", &s, "dev", if_name])?;
                guard.installed_v6_routes.push(s);
            }
        }
    }

    Ok((owned, guard))
}
