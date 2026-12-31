//! Offline JSON, CSV, and self-contained HTML inventory reports.
use serde::Serialize;
#[derive(Debug, Clone, Serialize)]
pub struct ExportDevice {
    pub id: i64,
    pub ip: String,
    pub mac: Option<String>,
    pub name: Option<String>,
    pub vendor: Option<String>,
    pub kind: String,
    pub last_seen: i64,
}
pub fn render(format: &str, devices: &[ExportDevice]) -> Result<String, String> {
    match format {
        "json" => serde_json::to_string_pretty(devices).map_err(|e| e.to_string()),
        "csv" => {
            let mut w = csv::Writer::from_writer(vec![]);
            w.write_record(["id", "ip", "mac", "name", "vendor", "type", "last_seen"])
                .map_err(|e| e.to_string())?;
            for d in devices {
                w.serialize(d).map_err(|e| e.to_string())?
            }
            String::from_utf8(w.into_inner().map_err(|e| e.to_string())?).map_err(|e| e.to_string())
        }
        "html" => {
            let mut s = String::from(
                "<!doctype html><meta charset=\"utf-8\"><title>NetScan report</title><style>body{font:15px system-ui;background:#111827;color:#e5e7eb;margin:2rem}table{border-collapse:collapse;width:100%}td,th{padding:.55rem;border-bottom:1px solid #374151;text-align:left}</style><h1>NetScan inventory</h1><p>Generated UTC epoch: ",
            );
            s.push_str(
                &std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs()
                    .to_string(),
            );
            s.push_str("</p><table><thead><tr><th>IP</th><th>MAC</th><th>Name</th><th>Vendor</th><th>Type</th><th>Last seen</th></tr></thead><tbody>");
            for d in devices {
                s.push_str("<tr>");
                for v in [
                    &d.ip,
                    d.mac.as_deref().unwrap_or(""),
                    d.name.as_deref().unwrap_or(""),
                    d.vendor.as_deref().unwrap_or(""),
                    &d.kind,
                    &d.last_seen.to_string(),
                ] {
                    s.push_str("<td>");
                    s.push_str(&escape(v));
                    s.push_str("</td>")
                }
                s.push_str("</tr>")
            }
            s.push_str("</tbody></table>");
            Ok(s)
        }
        _ => Err("format must be json, csv, or html".into()),
    }
}
fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn html_escapes_values() {
        let d = ExportDevice {
            id: 1,
            ip: "<script>".into(),
            mac: None,
            name: None,
            vendor: None,
            kind: "Unknown".into(),
            last_seen: 0,
        };
        assert!(!render("html", &[d]).unwrap().contains("<td><script>"));
    }
}
