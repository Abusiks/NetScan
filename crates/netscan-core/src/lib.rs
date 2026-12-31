//! Shared NetScan domain models and error types.
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NetworkInterface {
    pub name: String,
    pub address: IpAddr,
    pub prefix_len: u8,
    pub is_loopback: bool,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Device {
    pub ip_address: IpAddr,
    pub mac_address: Option<String>,
    pub hostname: Option<String>,
    pub device_type: String,
    pub confidence: f32,
    pub latency_ms: Option<f64>,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Network {
    pub name: String,
    pub interface_name: String,
    pub cidr: String,
    pub gateway: Option<IpAddr>,
}
#[derive(Debug, thiserror::Error)]
pub enum NetScanError {
    #[error("network operation failed: {0}")]
    Network(String),
    #[error("storage operation failed: {0}")]
    Storage(String),
    #[error("invalid input: {0}")]
    InvalidInput(String),
}
