//! Bounded TCP connect scanner. It performs ordinary connects and has no stealth mode.
use std::{net::IpAddr, time::Duration};
use tokio::{net::TcpStream, task::JoinSet, time::timeout};
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct PortResult {
    pub port: u16,
    pub open: bool,
    pub latency_ms: Option<f64>,
}
/// Checks the explicitly provided ports with capped concurrency and timeout.
pub async fn scan(
    ip: IpAddr,
    ports: &[u16],
    timeout_ms: u64,
    concurrency: usize,
) -> Vec<PortResult> {
    let mut tasks = JoinSet::new();
    let limit = concurrency.clamp(1, 32);
    let wait = Duration::from_millis(timeout_ms.clamp(100, 5000));
    let mut iter = ports.iter().copied();
    let mut out = Vec::new();
    loop {
        while tasks.len() < limit {
            let Some(port) = iter.next() else { break };
            tasks.spawn(async move {
                let start = tokio::time::Instant::now();
                let open = timeout(wait, TcpStream::connect((ip, port)))
                    .await
                    .is_ok_and(|r| r.is_ok());
                PortResult {
                    port,
                    open,
                    latency_ms: open.then(|| start.elapsed().as_secs_f64() * 1000.0),
                }
            });
        }
        if tasks.is_empty() {
            break;
        }
        if let Some(Ok(r)) = tasks.join_next().await {
            out.push(r);
        }
    }
    out.sort_by_key(|r| r.port);
    out
}
pub fn parse_ports(input: &str) -> Result<Vec<u16>, String> {
    let mut ports = std::collections::BTreeSet::new();
    for part in input.split(',') {
        if let Some((a, b)) = part.trim().split_once('-') {
            let start: u16 = a.parse().map_err(|_| format!("invalid port: {a}"))?;
            let end: u16 = b.parse().map_err(|_| format!("invalid port: {b}"))?;
            if start == 0 || end < start || end - start > 4096 {
                return Err("invalid or excessively wide port range".into());
            }
            ports.extend(start..=end);
        } else {
            let p: u16 = part
                .trim()
                .parse()
                .map_err(|_| format!("invalid port: {part}"))?;
            if p == 0 {
                return Err("port 0 is not valid".into());
            }
            ports.insert(p);
        }
    }
    if ports.is_empty() {
        return Err("at least one port is required".into());
    }
    Ok(ports.into_iter().collect())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parses_lists_ranges_and_deduplicates() {
        assert_eq!(
            parse_ports("80,443,80,8000-8002").unwrap(),
            vec![80, 443, 8000, 8001, 8002]
        );
    }
    #[test]
    fn rejects_wide_range() {
        assert!(parse_ports("1-65535").is_err());
    }
}
