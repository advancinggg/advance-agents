//! CONTRACT-253 — Host-run `proxied` (SSRF-guarded) and `pinned` (hostname-allowlisted) TCP
//! forward proxy (`D7`, `Q5 choice b`).
//!
//! Sandboxed jobs under `proxied` or `pinned` have DNS disabled in Seatbelt and may only open TCP
//! connections to `127.0.0.1:<proxy_port>`. This proxy accepts HTTP `CONNECT host:port` tunnels
//! and absolute-URI HTTP requests, enforcing either the strict hostname allowlist (`pinned`) or
//! single-resolution SSRF IP validation (`proxied`).

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use cap_sandbox::is_fake_ip_v4;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

const MAX_PROXY_HEADER_BYTES: usize = 16 * 1024;
const MAX_CONCURRENT_TUNNELS: usize = 64;

#[derive(Clone, Debug)]
pub enum ProxyPolicy {
    /// Allow outbound TCP to public internet IPs only; resolves hostname once and blocks loopback,
    /// RFC1918, link-local, CGNAT, Fake-IP (`198.18.0.0/15`), multicast, metadata, IPv4-mapped
    /// IPv6, and all local host addresses (`D7`).
    Proxied { local_ips: Arc<BTreeSet<IpAddr>> },
    /// Allow outbound TCP **only** to normalized hostnames in `allowed_hosts` (`D7`, `Q5`).
    /// Safe even when a host TUN / Fake-IP relay is active because the job cannot ask for any
    /// unlisted hostname; raw IP literals are refused unless explicitly listed, and direct
    /// loopback / local-interface targets are always refused.
    Pinned {
        allowed_hosts: Arc<BTreeSet<String>>,
        local_ips: Arc<BTreeSet<IpAddr>>,
    },
}

pub struct RunningForwardProxy {
    pub port: u16,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl RunningForwardProxy {
    pub fn stop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

impl Drop for RunningForwardProxy {
    fn drop(&mut self) {
        self.stop();
    }
}

pub fn normalize_host(host: &str) -> String {
    host.trim()
        .trim_end_matches('.')
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase()
}

pub fn host_matches_allowlist(host: &str, allowed: &BTreeSet<String>) -> bool {
    let norm = normalize_host(host);
    if norm.is_empty() || norm == "localhost" || norm.ends_with(".localhost") {
        return false;
    }
    if let Ok(ip) = norm.parse::<IpAddr>() {
        if is_forbidden_local_or_special_ip(ip, &BTreeSet::new(), false) {
            return false;
        }
    }
    if allowed.contains(&norm) {
        return true;
    }
    // Support explicit `*.example.com` wildcard entries in a recipe if present.
    for pat in allowed {
        if let Some(suffix) = pat.strip_prefix("*.") {
            if norm.len() > suffix.len()
                && norm.ends_with(suffix)
                && norm.as_bytes()[norm.len() - suffix.len() - 1] == b'.'
            {
                return true;
            }
        }
    }
    false
}

/// True if `ip` must be refused by `proxied` SSRF guard (`D7`).
/// When `allow_fake_ip_placeholder` is `true` (ONLY after `Pinned` has already verified the
/// hostname against the explicit allowlist on a Fake-IP Mac!), `198.18.0.0/15` is permitted so the
/// host Fake-IP proxy can carry the allowlisted vendor host (`D7` lines 803–806); loopback and all
/// local Mac interface addresses remain unconditionally blocked.
pub fn is_forbidden_local_or_special_ip(
    ip: IpAddr,
    local_ips: &BTreeSet<IpAddr>,
    allow_fake_ip_placeholder: bool,
) -> bool {
    if local_ips.contains(&ip) {
        return true;
    }
    match ip {
        IpAddr::V4(v4) => is_forbidden_v4(v4, allow_fake_ip_placeholder),
        IpAddr::V6(v6) => is_forbidden_v6(v6, local_ips, allow_fake_ip_placeholder),
    }
}

fn is_forbidden_v4(v4: Ipv4Addr, allow_fake_ip_placeholder: bool) -> bool {
    let o = v4.octets();
    if v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_broadcast()
        || v4.is_documentation()
        || v4.is_unspecified()
        || v4.is_multicast()
    {
        return true;
    }
    // 0.0.0.0/8 ("this network")
    if o[0] == 0 {
        return true;
    }
    // 100.64.0.0/10 Carrier-Grade NAT
    if o[0] == 100 && (o[1] & 0xC0) == 64 {
        return true;
    }
    // 169.254.169.254 cloud metadata (already in link-local, explicit belt-and-suspenders)
    if o == [169, 254, 169, 254] {
        return true;
    }
    // 198.18.0.0/15 benchmark / Fake-IP placeholder range
    if !allow_fake_ip_placeholder && is_fake_ip_v4(v4) {
        return true;
    }
    // 240.0.0.0/4 reserved
    if o[0] >= 240 {
        return true;
    }
    false
}

fn is_forbidden_v6(
    v6: Ipv6Addr,
    local_ips: &BTreeSet<IpAddr>,
    allow_fake_ip_placeholder: bool,
) -> bool {
    if v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() {
        return true;
    }
    // IPv4-mapped (`::ffff:a.b.c.d`) or IPv4-compatible / NAT64 (`64:ff9b::/96`) forms (`D7`):
    if let Some(mapped) = v6.to_ipv4_mapped().or_else(|| v6.to_ipv4()) {
        return is_forbidden_local_or_special_ip(
            IpAddr::V4(mapped),
            local_ips,
            allow_fake_ip_placeholder,
        );
    }
    let seg = v6.segments();
    // NAT64 well-known prefix 64:ff9b::/96 and local-use 64:ff9b:1::/48
    if seg[0] == 0x0064 && seg[1] == 0xff9b {
        let v4 = Ipv4Addr::new(
            (seg[6] >> 8) as u8,
            (seg[6] & 0xff) as u8,
            (seg[7] >> 8) as u8,
            (seg[7] & 0xff) as u8,
        );
        return is_forbidden_local_or_special_ip(
            IpAddr::V4(v4),
            local_ips,
            allow_fake_ip_placeholder,
        );
    }
    // Unique local fc00::/7 or link-local fe80::/10 or documentation 2001:db8::/32
    if (seg[0] & 0xfe00) == 0xfc00
        || (seg[0] & 0xffc0) == 0xfe80
        || (seg[0] == 0x2001 && seg[1] == 0x0db8)
    {
        return true;
    }
    false
}

/// Enumerate every IP address currently assigned to any interface of this Mac (`D7`).
pub fn collect_local_interface_ips() -> BTreeSet<IpAddr> {
    let mut set = BTreeSet::new();
    set.insert(IpAddr::V4(Ipv4Addr::LOCALHOST));
    set.insert(IpAddr::V6(Ipv6Addr::LOCALHOST));
    #[cfg(unix)]
    unsafe {
        let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut ifap) == 0 && !ifap.is_null() {
            let mut cur = ifap;
            while !cur.is_null() {
                let addr = (*cur).ifa_addr;
                if !addr.is_null() {
                    let fam = (*addr).sa_family as libc::c_int;
                    if fam == libc::AF_INET {
                        let sin = &*(addr as *const libc::sockaddr_in);
                        let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                        set.insert(IpAddr::V4(ip));
                    } else if fam == libc::AF_INET6 {
                        let sin6 = &*(addr as *const libc::sockaddr_in6);
                        let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
                        set.insert(IpAddr::V6(ip));
                    }
                }
                cur = (*cur).ifa_next;
            }
            libc::freeifaddrs(ifap);
        }
    }
    set
}

/// Bind and start a loopback forward proxy enforcing `policy`.
pub async fn start_forward_proxy(policy: ProxyPolicy) -> std::io::Result<RunningForwardProxy> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();
    let sem = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_TUNNELS));

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => break,
                accepted = listener.accept() => {
                    let Ok((stream, _peer)) = accepted else { break };
                    let Ok(permit) = sem.clone().try_acquire_owned() else {
                        drop(stream);
                        continue;
                    };
                    let pol = policy.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        let _ = handle_client(stream, pol).await;
                    });
                }
            }
        }
    });

    Ok(RunningForwardProxy {
        port,
        shutdown_tx: Some(shutdown_tx),
    })
}

async fn handle_client(mut client: TcpStream, policy: ProxyPolicy) -> std::io::Result<()> {
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 1024];
    let header_end = loop {
        if buf.len() >= MAX_PROXY_HEADER_BYTES {
            let _ = client
                .write_all(b"HTTP/1.1 431 Request Header Fields Too Large\r\n\r\n")
                .await;
            return Ok(());
        }
        let n = client.read(&mut tmp).await?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = find_double_crlf(&buf) {
            break pos;
        }
    };

    let head_str = match std::str::from_utf8(&buf[..header_end]) {
        Ok(s) => s,
        Err(_) => {
            let _ = client.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
            return Ok(());
        }
    };
    let first_line = head_str.lines().next().unwrap_or("");
    let parts: Vec<&str> = first_line.split_whitespace().collect();
    if parts.len() < 3 {
        let _ = client.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
        return Ok(());
    }
    let method = parts[0];
    let target = parts[1];

    if method.eq_ignore_ascii_case("CONNECT") {
        let Some((host, port)) = parse_host_port(target, 443) else {
            let _ = client.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
            return Ok(());
        };
        let upstream_addr = match authorize_and_resolve(&host, port, &policy).await {
            Ok(addr) => addr,
            Err(reason) => {
                let resp = format!(
                    "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nblocked by contractor proxy: {reason}\r\n"
                );
                let _ = client.write_all(resp.as_bytes()).await;
                return Ok(());
            }
        };
        let mut upstream = match TcpStream::connect(upstream_addr).await {
            Ok(s) => s,
            Err(_) => {
                let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await;
                return Ok(());
            }
        };
        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
        if header_end + 4 < buf.len() {
            upstream.write_all(&buf[header_end + 4..]).await?;
        }
        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
    } else if let Some(rest) = target.strip_prefix("http://") {
        let (authority, path) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, "/"),
        };
        let Some((host, port)) = parse_host_port(authority, 80) else {
            let _ = client.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
            return Ok(());
        };
        let upstream_addr = match authorize_and_resolve(&host, port, &policy).await {
            Ok(addr) => addr,
            Err(reason) => {
                let resp = format!(
                    "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nblocked by contractor proxy: {reason}\r\n"
                );
                let _ = client.write_all(resp.as_bytes()).await;
                return Ok(());
            }
        };
        let mut upstream = match TcpStream::connect(upstream_addr).await {
            Ok(s) => s,
            Err(_) => {
                let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await;
                return Ok(());
            }
        };
        let mut rewritten = format!("{method} {path} {}\r\n", parts[2]);
        for line in head_str.lines().skip(1) {
            if line.to_ascii_lowercase().starts_with("proxy-") {
                continue;
            }
            rewritten.push_str(line);
            rewritten.push_str("\r\n");
        }
        rewritten.push_str("Connection: close\r\n\r\n");
        upstream.write_all(rewritten.as_bytes()).await?;
        if header_end + 4 < buf.len() {
            upstream.write_all(&buf[header_end + 4..]).await?;
        }
        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
    } else {
        let _ = client
            .write_all(b"HTTP/1.1 405 Method Not Allowed\r\n\r\n")
            .await;
    }
    Ok(())
}

async fn authorize_and_resolve(
    host: &str,
    port: u16,
    policy: &ProxyPolicy,
) -> Result<SocketAddr, &'static str> {
    if port == 0 {
        return Err("invalid_port");
    }
    let norm = normalize_host(host);
    if norm.is_empty() || norm == "localhost" || norm.ends_with(".localhost") {
        return Err("localhost_forbidden");
    }

    let (local_ips, allow_fake_ip) = match policy {
        ProxyPolicy::Pinned {
            allowed_hosts,
            local_ips,
        } => {
            if !host_matches_allowlist(&norm, allowed_hosts) {
                return Err("host_not_in_pinned_allowlist");
            }
            // Note (`D7` lines 803–806): for an allowlisted hostname under a Fake-IP relay,
            // placeholder `198.18.0.0/15` resolution is permitted unless the host was typed as a
            // raw Fake-IP literal.
            let is_ip_literal = norm.parse::<IpAddr>().is_ok();
            (local_ips.as_ref(), !is_ip_literal)
        }
        ProxyPolicy::Proxied { local_ips } => (local_ips.as_ref(), false),
    };

    // Resolve once and connect to the validated SocketAddr (`D7`: prevents DNS rebinding).
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((norm.as_str(), port))
        .await
        .map_err(|_| "dns_resolution_failed")?
        .collect();
    if addrs.is_empty() {
        return Err("dns_empty");
    }
    // Every returned address must pass the IP check so dual-stack / round-robin records cannot
    // smuggle `127.0.0.1` alongside a public IP.
    for sa in &addrs {
        if is_forbidden_local_or_special_ip(sa.ip(), local_ips, allow_fake_ip) {
            return Err("resolved_ip_forbidden");
        }
    }
    Ok(addrs[0])
}

fn find_double_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn parse_host_port(s: &str, default_port: u16) -> Option<(String, u16)> {
    let s = s.trim();
    if let Some(rest) = s.strip_prefix('[') {
        let end = rest.find(']')?;
        let host = &rest[..end];
        let after = &rest[end + 1..];
        let port = if after.is_empty() {
            default_port
        } else {
            after.strip_prefix(':')?.parse().ok()?
        };
        return Some((host.to_owned(), port));
    }
    if let Some((h, p)) = s.rsplit_once(':') {
        if !h.contains(':') {
            return Some((h.to_owned(), p.parse().ok()?));
        }
    }
    Some((s.to_owned(), default_port))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowlist_and_ssrf_checks_enforce_d7() {
        let mut allowed = BTreeSet::new();
        allowed.insert("api.anthropic.com".into());
        allowed.insert("*.openai.com".into());

        assert!(host_matches_allowlist("api.anthropic.com", &allowed));
        assert!(host_matches_allowlist("API.ANTHROPIC.COM.", &allowed));
        assert!(host_matches_allowlist("auth.openai.com", &allowed));
        assert!(!host_matches_allowlist("openai.com", &allowed));
        assert!(!host_matches_allowlist("evil.com", &allowed));
        assert!(!host_matches_allowlist("localhost", &allowed));

        let local = BTreeSet::new();
        assert!(is_forbidden_local_or_special_ip(
            "127.0.0.1".parse().unwrap(),
            &local,
            true
        ));
        assert!(is_forbidden_local_or_special_ip(
            "::ffff:127.0.0.1".parse().unwrap(),
            &local,
            true
        ));
        assert!(is_forbidden_local_or_special_ip(
            "192.168.1.10".parse().unwrap(),
            &local,
            true
        ));
        // Fake-IP blocked in `proxied`, allowed ONLY when `allow_fake_ip_placeholder` is set for
        // an allowlisted domain in `pinned`:
        assert!(is_forbidden_local_or_special_ip(
            "198.18.0.15".parse().unwrap(),
            &local,
            false
        ));
        assert!(!is_forbidden_local_or_special_ip(
            "198.18.0.15".parse().unwrap(),
            &local,
            true
        ));
    }
}
