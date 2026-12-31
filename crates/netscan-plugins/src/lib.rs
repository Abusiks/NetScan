//! Stable, versioned plugin metadata and analyzer interface. Plugins are not loaded as code yet.
use serde::{Deserialize, Serialize};
pub const API_VERSION: u32 = 1;
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginManifest {
    pub name: String,
    pub version: String,
    pub api_version: u32,
    pub capabilities: Vec<String>,
}
pub trait Analyzer: Send + Sync {
    fn manifest(&self) -> &PluginManifest;
    fn analyze(&self, input: &str) -> Result<String, String>;
}
