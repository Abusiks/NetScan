//! Shared event types for discovery and monitoring services.
use serde::{Deserialize, Serialize};
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Event {
    pub kind: EventKind,
    pub severity: Severity,
    pub message: String,
    pub unix_time: u64,
    pub device_ip: Option<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    DeviceDiscovered,
    DeviceLost,
    DeviceReturned,
    IpChanged,
    HostnameChanged,
    ServiceChanged,
    NetworkChanged,
    DnsError,
    HighLatency,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Warning,
    Critical,
}
