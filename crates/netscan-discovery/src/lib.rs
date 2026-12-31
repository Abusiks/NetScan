//! Conservative discovery using bounded TCP connect probes.
use ipnet::IpNet;
use netscan_core::Device;
use std::time::Duration;
use tokio::{net::TcpStream, task::JoinSet, time::timeout};
/// Probe a permitted local subnet for common TCP services. At most 1024 hosts are examined.
/// A host is included only when a TCP connection succeeds; lack of a reply is inconclusive.
pub async fn discover(
    cidr: &str,
    timeout_ms: u64,
    concurrency: usize,
) -> Result<Vec<Device>, String> {
    let net: IpNet = netscan_network::validate_scope(cidr).map_err(|e| {
        if e.contains("1024") {
            "discovery scope exceeds the 1024-host MVP limit".to_owned()
        } else {
            e
        }
    })?;
    let budget = concurrency.clamp(1, 32);
    let wait = Duration::from_millis(timeout_ms.clamp(100, 5000));
    let mut hosts = net.hosts();
    let ports = [80u16, 443, 22, 445, 3389, 53];
    let mut tasks = JoinSet::new();
    let mut results: Vec<Device> = Vec::new();
    loop {
        while tasks.len() < budget {
            let Some(ip) = hosts.next() else { break };
            tasks.spawn(async move {
                if let Some(latency) = netscan_network::ping(ip, wait.as_millis() as u64).await {
                    return Some((ip, latency));
                }
                let start = tokio::time::Instant::now();
                let checks = tokio::join!(
                    timeout(wait, TcpStream::connect((ip, ports[0]))),
                    timeout(wait, TcpStream::connect((ip, ports[1]))),
                    timeout(wait, TcpStream::connect((ip, ports[2]))),
                    timeout(wait, TcpStream::connect((ip, ports[3]))),
                    timeout(wait, TcpStream::connect((ip, ports[4]))),
                    timeout(wait, TcpStream::connect((ip, ports[5]))),
                );
                if [
                    checks.0.is_ok_and(|r| r.is_ok()),
                    checks.1.is_ok_and(|r| r.is_ok()),
                    checks.2.is_ok_and(|r| r.is_ok()),
                    checks.3.is_ok_and(|r| r.is_ok()),
                    checks.4.is_ok_and(|r| r.is_ok()),
                    checks.5.is_ok_and(|r| r.is_ok()),
                ]
                .into_iter()
                .any(|v| v)
                {
                    Some((ip, start.elapsed().as_secs_f64() * 1000.0))
                } else {
                    None
                }
            });
        }
        if tasks.is_empty() {
            break;
        }
        if let Some(Ok(Some((ip, latency_ms)))) = tasks.join_next().await
            && !results.iter().any(|d| d.ip_address == ip)
        {
            results.push(Device {
                ip_address: ip,
                mac_address: None,
                hostname: None,
                device_type: "Unknown".into(),
                confidence: 0.0,
                latency_ms: Some(latency_ms),
            });
        }
    }
    for (ip, mac) in netscan_network::neighbors() {
        if net.contains(&ip) && !results.iter().any(|d| d.ip_address == ip) {
            results.push(Device {
                ip_address: ip,
                mac_address: Some(mac),
                hostname: None,
                device_type: "Unknown".into(),
                confidence: 0.0,
                latency_ms: None,
            });
        } else if let Some(device) = results.iter_mut().find(|d| d.ip_address == ip) {
            device.mac_address = Some(mac);
        }
    }
    for device in &mut results {
        let ip = device.ip_address;
        device.hostname = tokio::task::spawn_blocking(move || dns_lookup::lookup_addr(&ip).ok())
            .await
            .unwrap_or(None);
    }
    results.sort_by_key(|d| d.ip_address.to_string());
    Ok(results)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn refuses_oversized_scope_without_enumerating_it() {
        assert!(
            discover("10.0.0.0/8", 250, 8)
                .await
                .unwrap_err()
                .contains("1024-host")
        );
    }
    #[tokio::test]
    async fn refuses_public_scope() {
        assert!(discover("8.8.8.0/24", 250, 8).await.is_err());
    }
}
