//! Repeated reachability checks with state smoothing: two failures confirm offline.
use std::{net::IpAddr, time::Duration};
use tokio::{net::TcpStream, time::timeout};
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Online,
    Offline,
    Unknown,
}
#[derive(Debug, Clone)]
pub struct HealthScore {
    pub score: u8,
    pub reasons: Vec<String>,
    pub recommendations: Vec<String>,
}
/// A diagnostic trend score, not a security rating.
pub fn calculate_health(
    known: usize,
    online: usize,
    average_latency_ms: Option<f64>,
    dns_errors: usize,
    http_errors: usize,
    network_changes: usize,
) -> HealthScore {
    let mut score = 100.0;
    let mut reasons = Vec::new();
    let mut recommendations = Vec::new();
    if known > 0 {
        let missing = known.saturating_sub(online);
        score -= 40.0 * missing as f64 / known as f64;
        if missing > 0 {
            reasons.push(format!(
                "{missing} of {known} monitored devices did not answer the latest sample"
            ));
            recommendations.push(
                "Check device power and local connectivity; one missed probe is inconclusive."
                    .into(),
            );
        }
    }
    if let Some(latency) = average_latency_ms {
        if latency > 200.0 {
            score -= 20.0;
            reasons.push(format!("Average latency is high ({latency:.0} ms)"));
            recommendations
                .push("Compare latency over multiple samples and inspect the local link.".into());
        } else if latency > 80.0 {
            score -= 10.0;
            reasons.push(format!("Average latency is elevated ({latency:.0} ms)"));
        }
    }
    let dns = (dns_errors.min(7) * 3) as f64;
    let http = (http_errors.min(5) * 2) as f64;
    let changes = (network_changes.min(5) * 2) as f64;
    score -= dns + http + changes;
    if dns_errors > 0 {
        reasons.push(format!("{dns_errors} DNS errors were recorded"));
        recommendations.push("Check configured DNS servers and resolver reachability.".into());
    }
    if http_errors > 0 {
        reasons.push(format!("{http_errors} HTTP check errors were recorded"));
        recommendations.push(
            "Review failing URLs and separate service errors from connectivity errors.".into(),
        );
    }
    if network_changes > 0 {
        reasons.push(format!("{network_changes} network changes were recorded"));
    }
    HealthScore {
        score: score.clamp(0.0, 100.0).round() as u8,
        reasons,
        recommendations,
    }
}
#[derive(Debug, Clone)]
pub struct MonitorState {
    pub status: Status,
    failures: u8,
}
impl Default for MonitorState {
    fn default() -> Self {
        Self {
            status: Status::Unknown,
            failures: 0,
        }
    }
}
impl MonitorState {
    /// Applies a confirmed probe result while smoothing one missed sample.
    pub fn observe(&mut self, ok: bool, latency_ms: Option<f64>) -> (Status, Option<f64>) {
        if ok {
            self.failures = 0;
            self.status = Status::Online;
            (self.status, latency_ms)
        } else {
            self.failures = self.failures.saturating_add(1);
            if self.failures >= 2 {
                self.status = Status::Offline
            }
            (self.status, None)
        }
    }
    pub async fn sample(
        &mut self,
        ip: IpAddr,
        port: u16,
        timeout_ms: u64,
    ) -> (Status, Option<f64>) {
        let start = tokio::time::Instant::now();
        let ok = timeout(
            Duration::from_millis(timeout_ms.clamp(100, 5000)),
            TcpStream::connect((ip, port)),
        )
        .await
        .is_ok_and(|r| r.is_ok());
        self.observe(ok, ok.then(|| start.elapsed().as_secs_f64() * 1000.0))
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn one_missed_probe_does_not_confirm_offline() {
        let mut s = MonitorState::default();
        assert_eq!(s.observe(false, None).0, Status::Unknown);
        assert_eq!(s.observe(false, None).0, Status::Offline);
        assert_eq!(s.observe(true, Some(3.0)), (Status::Online, Some(3.0)));
    }
    #[test]
    fn health_score_explains_diagnostic_penalties() {
        let healthy = calculate_health(4, 4, Some(20.0), 0, 0, 0);
        let degraded = calculate_health(4, 2, Some(250.0), 2, 1, 3);
        assert!(healthy.score > degraded.score);
        assert!(!degraded.reasons.is_empty());
        assert!(!degraded.recommendations.is_empty());
    }
}
