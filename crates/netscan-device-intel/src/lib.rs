//! Offline IEEE OUI lookup and evidence-based device classification.
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fs,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};
const IEEE_OUI_URL: &str = "https://standards-oui.ieee.org/oui/oui.csv";
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateInfo {
    pub sha256: String,
    pub updated_at_utc: u64,
    pub entries: usize,
}
fn normalize_prefix(mac: &str) -> Option<String> {
    let s: String = mac
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .take(6)
        .map(|c| c.to_ascii_uppercase())
        .collect();
    (s.len() == 6).then_some(s)
}
pub fn lookup(path: impl AsRef<Path>, mac: &str) -> Result<Option<String>, String> {
    let Some(prefix) = normalize_prefix(mac) else {
        return Ok(None);
    };
    let file = match fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.to_string()),
    };
    let mut reader = csv::ReaderBuilder::new().flexible(true).from_reader(file);
    for row in reader.records() {
        let row = row.map_err(|e| e.to_string())?;
        if row.get(1).is_some_and(|v| v.eq_ignore_ascii_case(&prefix)) {
            return Ok(row.get(2).map(str::to_string));
        }
    }
    Ok(None)
}
pub async fn update(path: impl AsRef<Path>) -> Result<UpdateInfo, String> {
    let response = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        .build()
        .map_err(|e| e.to_string())?
        .get(IEEE_OUI_URL)
        .send()
        .await
        .map_err(|e| e.to_string())?
        .error_for_status()
        .map_err(|e| e.to_string())?;
    let bytes = response.bytes().await.map_err(|e| e.to_string())?;
    let mut reader = csv::ReaderBuilder::new()
        .flexible(true)
        .from_reader(bytes.as_ref());
    let mut entries = 0;
    for row in reader.records() {
        let row = row.map_err(|e| e.to_string())?;
        if row.get(1).and_then(normalize_prefix).is_some()
            && row.get(2).is_some_and(|v| !v.trim().is_empty())
        {
            entries += 1;
        }
    }
    if entries < 1000 {
        return Err(format!(
            "IEEE OUI response has too few valid records ({entries}); keeping existing database"
        ));
    }
    let checksum = format!("{:x}", Sha256::digest(&bytes));
    let path = path.as_ref();
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?
    }
    let temp = PathBuf::from(format!("{}.{}.tmp", path.display(), std::process::id()));
    fs::write(&temp, &bytes).map_err(|e| e.to_string())?;
    if path.exists() {
        fs::remove_file(path).map_err(|e| e.to_string())?
    }
    fs::rename(&temp, path).map_err(|e| e.to_string())?;
    Ok(UpdateInfo {
        sha256: checksum,
        updated_at_utc: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
        entries,
    })
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Classification {
    pub kind: String,
    pub confidence: f32,
    pub evidence: Vec<String>,
}
pub fn classify(
    hostname: Option<&str>,
    vendor: Option<&str>,
    open_ports: &[u16],
) -> Classification {
    let host = hostname.unwrap_or("").to_ascii_lowercase();
    let maker = vendor.unwrap_or("").to_ascii_lowercase();
    let has = |p| open_ports.contains(&p);
    let mut evidence = Vec::new();
    let (kind, confidence) = if has(9100) || has(631) || has(515) {
        evidence.push("printing service port".into());
        ("Printer", 0.9)
    } else if [1883, 8883, 554].iter().any(|p| has(*p)) {
        evidence.push("IoT/media service port".into());
        ("IoT / Smart Home", 0.72)
    } else if host.contains("iphone") || host.contains("android") || host.contains("ipad") {
        evidence.push("hostname suggests mobile device".into());
        ("Phone", 0.72)
    } else if host.contains("router") || host.contains("gateway") || host.contains("access-point") {
        evidence.push("hostname suggests network infrastructure".into());
        ("Router", 0.75)
    } else if has(3389) || has(445) || has(22) {
        evidence.push("remote administration service".into());
        ("Computer", 0.65)
    } else if has(80) || has(443) {
        evidence.push("web service port".into());
        ("Server", 0.55)
    } else if maker.contains("apple") || maker.contains("samsung") || maker.contains("google") {
        evidence.push("vendor commonly makes end-user devices".into());
        ("Unknown", 0.35)
    } else {
        evidence.push("insufficient identifying signals".into());
        ("Unknown", 0.0)
    };
    Classification {
        kind: kind.into(),
        confidence,
        evidence,
    }
}
#[derive(Default)]
pub struct OuiCache {
    values: HashMap<String, Option<String>>,
}
impl OuiCache {
    pub fn lookup(&mut self, path: impl AsRef<Path>, mac: &str) -> Result<Option<String>, String> {
        let Some(prefix) = normalize_prefix(mac) else {
            return Ok(None);
        };
        if let Some(v) = self.values.get(&prefix) {
            return Ok(v.clone());
        }
        let value = lookup(path, mac)?;
        self.values.insert(prefix, value.clone());
        Ok(value)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn classifies_only_supported_evidence() {
        let c = classify(None, None, &[9100]);
        assert_eq!(c.kind, "Printer");
        assert!(c.confidence > 0.8)
    }
    #[test]
    fn normalizes_mac_prefix() {
        assert_eq!(
            normalize_prefix("00:1a:2b:cc:dd:ee").as_deref(),
            Some("001A2B")
        );
    }
}
