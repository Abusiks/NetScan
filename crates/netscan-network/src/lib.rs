//! Cross-platform local interface enumeration.
use ipnet::IpNet;
use netscan_core::NetworkInterface;
use std::net::IpAddr;
use std::process::Command;
use std::time::Duration;
use tokio::time::timeout;
/// Returns assigned IPv4 and IPv6 addresses with their prefix lengths.
pub fn interfaces() -> Result<Vec<NetworkInterface>, String> {
    let mut result = Vec::new();
    for iface in if_addrs::get_if_addrs().map_err(|e| e.to_string())? {
        let is_loopback = iface.is_loopback();
        let (address, prefix_len) = match iface.addr {
            if_addrs::IfAddr::V4(v4) => (
                IpAddr::V4(v4.ip),
                v4.netmask
                    .octets()
                    .iter()
                    .map(|b| b.count_ones() as u8)
                    .sum(),
            ),
            if_addrs::IfAddr::V6(v6) => (IpAddr::V6(v6.ip), v6.prefixlen),
        };
        result.push(NetworkInterface {
            name: iface.name,
            address,
            prefix_len,
            is_loopback,
        });
    }
    result.sort_by(|a, b| {
        a.name
            .cmp(&b.name)
            .then(a.address.to_string().cmp(&b.address.to_string()))
    });
    Ok(result)
}

/// Validates a bounded local-only CIDR before network operations use it as scope.
pub fn validate_scope(cidr: &str) -> Result<IpNet, String> {
    let net: IpNet = cidr.parse().map_err(|e| format!("invalid CIDR: {e}"))?;
    let allowed = match net.addr() {
        IpAddr::V4(ip) => ip.is_private() || ip.is_loopback(),
        IpAddr::V6(ip) => ip.is_loopback() || (ip.segments()[0] & 0xfe00) == 0xfc00,
    };
    if !allowed {
        return Err("scope must be a private or loopback network".into());
    }
    let min = if net.addr().is_ipv4() { 22 } else { 118 };
    if net.prefix_len() < min {
        return Err("scope exceeds the 1024-address limit".into());
    }
    Ok(net)
}

/// Returns the default gateway from the OS route table when the platform exposes it.
pub fn default_gateway() -> Option<IpAddr> {
    #[cfg(windows)]
    let output = Command::new("route").args(["print", "-4"]).output().ok()?;
    #[cfg(target_os = "linux")]
    let output = Command::new("ip")
        .args(["-4", "route", "show", "default"])
        .output()
        .ok()?;
    #[cfg(target_os = "macos")]
    let output = Command::new("route")
        .args(["-n", "get", "default"])
        .output()
        .ok()?;
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    return None;
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    let text = String::from_utf8_lossy(&output.stdout);
    #[cfg(windows)]
    {
        for line in text.lines() {
            let t = line.split_whitespace().collect::<Vec<_>>();
            if t.len() >= 4
                && t[0] == "0.0.0.0"
                && t[1] == "0.0.0.0"
                && let Ok(ip) = t[2].parse()
            {
                return Some(ip);
            }
        }
    }
    #[cfg(target_os = "linux")]
    {
        let t = text.split_whitespace().collect::<Vec<_>>();
        if let Some(i) = t.iter().position(|v| *v == "via") {
            if let Some(ip) = t.get(i + 1).and_then(|v| v.parse().ok()) {
                return Some(ip);
            }
        }
    }
    #[cfg(target_os = "macos")]
    {
        for line in text.lines() {
            if let Some(v) = line.trim().strip_prefix("gateway:") {
                if let Ok(ip) = v.trim().parse() {
                    return Some(ip);
                }
            }
        }
    }
    None
}

/// Reads the operating system's existing neighbor cache without changing it.
/// Entries are best effort and may be absent until the OS has recently contacted a peer.
pub fn neighbors() -> Vec<(IpAddr, String)> {
    #[cfg(windows)]
    let output = Command::new("arp").arg("-a").output();
    #[cfg(target_os = "linux")]
    let output = Command::new("ip").args(["neigh", "show"]).output();
    #[cfg(target_os = "macos")]
    let output = Command::new("arp").arg("-an").output();
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    let output: std::io::Result<std::process::Output> = Err(std::io::Error::other(
        "neighbor cache unsupported on this platform",
    ));
    let Ok(output) = output else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(&output.stdout);
    let mut found = Vec::new();
    for line in text.lines() {
        let tokens: Vec<_> = line.split_whitespace().collect();
        for (index, token) in tokens.iter().enumerate() {
            let candidate = token.trim_matches(['(', ')']);
            if let Ok(ip) = candidate.parse::<IpAddr>() {
                let mac = if let Some(position) = tokens.iter().position(|t| *t == "lladdr") {
                    tokens.get(position + 1).copied()
                } else if tokens
                    .get(index + 1)
                    .is_some_and(|t| t.eq_ignore_ascii_case("at"))
                {
                    tokens.get(index + 2).copied()
                } else {
                    tokens.get(index + 1).copied()
                };
                if let Some(mac) = mac.filter(|m| m.contains(':') || m.contains('-')) {
                    found.push((ip, mac.to_string()));
                }
            }
        }
    }
    found.sort_by_key(|(ip, _)| ip.to_string());
    found.dedup_by(|a, b| a.0 == b.0);
    found
}

/// Performs one ordinary OS ICMP echo request. Unsupported or denied ping returns `None`.
pub async fn ping(ip: IpAddr, timeout_ms: u64) -> Option<f64> {
    let wait = Duration::from_millis(timeout_ms.clamp(100, 5000));
    #[cfg(windows)]
    let mut command = {
        let mut c = tokio::process::Command::new("ping");
        c.args([
            "-n",
            "1",
            "-w",
            &timeout_ms.clamp(100, 5000).to_string(),
            &ip.to_string(),
        ]);
        c
    };
    #[cfg(not(windows))]
    let mut command = {
        let mut c = tokio::process::Command::new("ping");
        c.args([
            "-c",
            "1",
            "-W",
            &timeout_ms.clamp(100, 5000).div_ceil(1000).to_string(),
            &ip.to_string(),
        ]);
        c
    };
    command.kill_on_drop(true);
    let start = tokio::time::Instant::now();
    match timeout(wait, command.output()).await {
        Ok(Ok(out)) if out.status.success() => Some(start.elapsed().as_secs_f64() * 1000.0),
        _ => None,
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn interface_query_is_well_formed() {
        for i in interfaces().expect("OS interface enumeration") {
            assert!(i.prefix_len <= if i.address.is_ipv4() { 32 } else { 128 });
        }
    }
}
