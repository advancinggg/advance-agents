//! CONTRACT-251 / CONTRACT-253 — Pure-Rust 4-sign local relay detector (`D3`, `M20`, `Q5`).
//!
//! Detects proxies / TUN relays on the host (e.g. Clash, Surge, Sing-box in system-proxy, TUN, or
//! Fake-IP `198.18.0.0/15` mode) without spawning external subprocesses.

use std::net::{IpAddr, Ipv4Addr, ToSocketAddrs};

use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelaySign {
    /// Proxy environment variables (`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`) or system proxy.
    ProxyConfigured(String),
    /// Active `utun` / `tun` / `ppp` point-to-point tunnel interface with assigned IPv4/IPv6.
    TunnelInterface(String),
    /// DNS resolution answered inside `198.18.0.0/15` (RFC 2544 benchmark / Fake-IP range, `M20`).
    FakeIpPlaceholder(String),
    /// External hostname resolved directly to a loopback address (`127.0.0.0/8` or `::1`).
    LoopbackResolution(String),
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayReport {
    pub detected: bool,
    pub signs: Vec<RelaySign>,
}

impl RelayReport {
    pub fn none() -> Self {
        Self {
            detected: false,
            signs: Vec::new(),
        }
    }

    pub fn from_signs(signs: Vec<RelaySign>) -> Self {
        Self {
            detected: !signs.is_empty(),
            signs,
        }
    }
}

/// True if `ip` lies in `198.18.0.0/15` (`198.18.0.0` ..= `198.19.255.255`), the placeholder range
/// used by Fake-IP proxies (`Clash`, `Surge`, `Sing-box`).
pub const fn is_fake_ip_v4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    octets[0] == 198 && (octets[1] == 18 || octets[1] == 19)
}

/// Inspect the four relay signs on this host (`D3`, `M20`):
/// 1. Proxy configuration in process environment (`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`);
/// 2. Active non-system `utun`/`tun` IPv4 tunnel interface with a default/point-to-point address;
/// 3. Synthetic nonexistent `.com` name resolving into `198.18.0.0/15` (Fake-IP intercept);
/// 4. Synthetic name resolving unexpectedly to loopback.
pub fn detect_local_relay(perform_dns_probe: bool) -> RelayReport {
    let mut signs = Vec::new();

    for var in [
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
    ] {
        if let Ok(val) = std::env::var(var) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                signs.push(RelaySign::ProxyConfigured(format!("{var} set")));
                break;
            }
        }
    }

    if let Some(tun) = detect_active_ipv4_utun() {
        signs.push(RelaySign::TunnelInterface(tun));
    }

    if perform_dns_probe {
        // Under a Fake-IP DNS interceptor (e.g. Clash/Surge Fake-IP), even an unallocated random
        // `.example.com` subdomain immediately resolves to `198.18.x.y` (`M20`).
        let probe_host = "along-relay-probe-nonexistent-9f8e7d6c.example.com:443";
        if let Ok(addrs) = probe_host.to_socket_addrs() {
            for sa in addrs {
                match sa.ip() {
                    IpAddr::V4(v4) if is_fake_ip_v4(v4) => {
                        signs.push(RelaySign::FakeIpPlaceholder(v4.to_string()));
                        break;
                    }
                    ip if ip.is_loopback() => {
                        signs.push(RelaySign::LoopbackResolution(ip.to_string()));
                        break;
                    }
                    _ => {}
                }
            }
        }
    }

    RelayReport::from_signs(signs)
}

#[cfg(unix)]
fn detect_active_ipv4_utun() -> Option<String> {
    use std::ffi::CStr;
    // Note: macOS always creates IPv6 link-local (`fe80::`) `utun0..utun3` for iCloud/Back to My
    // Mac/IDS even with no VPN or proxy active. An active IPv4 TUN proxy (Clash/Surge/WireGuard)
    // assigns an `AF_INET` address (commonly `198.18.0.1`, `172.19.x.x`, `10.x.x.x`) on a `utun*`
    // or `tun*` interface with `IFF_UP | IFF_RUNNING`.
    unsafe {
        let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut ifap) != 0 || ifap.is_null() {
            return None;
        }
        let mut cur = ifap;
        let mut found = None;
        while !cur.is_null() {
            let ifa = &*cur;
            if !ifa.ifa_name.is_null() && !ifa.ifa_addr.is_null() {
                let flags = ifa.ifa_flags as libc::c_int;
                let up = (flags & libc::IFF_UP) != 0 && (flags & libc::IFF_RUNNING) != 0;
                let family = (*ifa.ifa_addr).sa_family as libc::c_int;
                if up && family == libc::AF_INET {
                    if let Ok(name) = CStr::from_ptr(ifa.ifa_name).to_str() {
                        if name.starts_with("utun")
                            || name.starts_with("tun")
                            || name.starts_with("ppp")
                        {
                            found = Some(name.to_owned());
                            break;
                        }
                    }
                }
            }
            cur = ifa.ifa_next;
        }
        libc::freeifaddrs(ifap);
        found
    }
}

#[cfg(not(unix))]
fn detect_active_ipv4_utun() -> Option<String> {
    None
}
