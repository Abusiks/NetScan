//! DNS and HTTP diagnostics with explicit errors and normal TLS verification.
use hickory_resolver::{Resolver, proto::rr::RecordType};
use serde::{Deserialize, Serialize};
use std::{
    net::IpAddr,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{process::Command, time::timeout as async_timeout};
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpResult {
    pub url: String,
    pub status: u16,
    pub elapsed_ms: f64,
    pub final_url: String,
    pub redirects: usize,
    pub tls: Option<TlsInfo>,
    pub tls_error: Option<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsInfo {
    pub subject: String,
    pub issuer: String,
    pub not_before_utc: i64,
    pub expires_at_utc: i64,
    pub expired: bool,
}
pub async fn check_http(url: &str, timeout_ms: u64) -> Result<HttpResult, String> {
    let parsed = reqwest::Url::parse(url).map_err(|e| e.to_string())?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err("only http and https URLs are supported".into());
    }
    let client = reqwest::Client::builder()
        .timeout(Duration::from_millis(timeout_ms.clamp(100, 30000)))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| e.to_string())?;
    let start = tokio::time::Instant::now();
    let mut current = parsed;
    let mut redirects = 0;
    loop {
        let response = client
            .get(current.clone())
            .send()
            .await
            .map_err(|e| e.to_string())?;
        if response.status().is_redirection()
            && redirects < 10
            && let Some(location) = response
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
        {
            current = current.join(location).map_err(|e| e.to_string())?;
            redirects += 1;
            continue;
        }
        let (tls, tls_error) = if current.scheme() == "https" {
            match tls_info(&current, timeout_ms).await {
                Ok(info) => (Some(info), None),
                Err(e) => (None, Some(e)),
            }
        } else {
            (None, None)
        };
        return Ok(HttpResult {
            url: url.into(),
            status: response.status().as_u16(),
            elapsed_ms: start.elapsed().as_secs_f64() * 1000.0,
            final_url: current.to_string(),
            redirects,
            tls,
            tls_error,
        });
    }
}

#[allow(deprecated)] // rustls' ring provider is selected deliberately to keep the crypto backend small.
async fn tls_info(url: &reqwest::Url, timeout_ms: u64) -> Result<TlsInfo, String> {
    use rustls::pki_types::ServerName;
    let host = url.host_str().ok_or("URL has no host")?;
    let port = url.port_or_known_default().ok_or("URL has no port")?;
    let roots = rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let config = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| e.to_string())?
    .with_root_certificates(roots)
    .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(config));
    let wait = Duration::from_millis(timeout_ms.clamp(100, 30000));
    let mut addresses = tokio::net::lookup_host((host, port))
        .await
        .map_err(|e| e.to_string())?;
    let address = addresses.next().ok_or("host did not resolve")?;
    let stream = tokio::time::timeout(wait, tokio::net::TcpStream::connect(address))
        .await
        .map_err(|_| "TLS TCP connection timed out")?
        .map_err(|e| e.to_string())?;
    let name = ServerName::try_from(host.to_string()).map_err(|e| e.to_string())?;
    let stream = tokio::time::timeout(wait, connector.connect(name, stream))
        .await
        .map_err(|_| "TLS handshake timed out")?
        .map_err(|e| e.to_string())?;
    let cert = stream
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|v| v.first())
        .ok_or("TLS peer sent no certificate")?;
    let (_, cert) =
        x509_parser::parse_x509_certificate(cert.as_ref()).map_err(|e| e.to_string())?;
    let expires = cert.validity().not_after.timestamp();
    Ok(TlsInfo {
        subject: cert.subject().to_string(),
        issuer: cert.issuer().to_string(),
        not_before_utc: cert.validity().not_before.timestamp(),
        expires_at_utc: expires,
        expired: expires
            < SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs() as i64,
    })
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsResult {
    pub query: String,
    pub addresses: Vec<IpAddr>,
    pub elapsed_ms: f64,
}
pub async fn resolve_host(host: &str) -> Result<DnsResult, String> {
    let start = tokio::time::Instant::now();
    let it = tokio::net::lookup_host((host, 0))
        .await
        .map_err(|e| e.to_string())?;
    let mut addresses: Vec<_> = it.map(|s| s.ip()).collect();
    addresses.sort();
    addresses.dedup();
    Ok(DnsResult {
        query: host.into(),
        addresses,
        elapsed_ms: start.elapsed().as_secs_f64() * 1000.0,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsRecordResult {
    pub query: String,
    pub record_type: String,
    pub values: Vec<String>,
    pub elapsed_ms: f64,
}
pub async fn resolve_record(host: &str, record_type: &str) -> Result<DnsRecordResult, String> {
    let kind = match record_type.to_ascii_uppercase().as_str() {
        "A" => RecordType::A,
        "AAAA" => RecordType::AAAA,
        "MX" => RecordType::MX,
        "TXT" => RecordType::TXT,
        "NS" => RecordType::NS,
        "CNAME" => RecordType::CNAME,
        "PTR" => RecordType::PTR,
        _ => return Err("record type must be A, AAAA, MX, TXT, NS, CNAME, or PTR".into()),
    };
    let resolver = Resolver::builder_tokio()
        .map_err(|e| e.to_string())?
        .build();
    let start = tokio::time::Instant::now();
    let response = resolver
        .lookup(host, kind)
        .await
        .map_err(|e| e.to_string())?;
    let values = response.iter().map(ToString::to_string).collect();
    Ok(DnsRecordResult {
        query: host.into(),
        record_type: record_type.to_ascii_uppercase(),
        values,
        elapsed_ms: start.elapsed().as_secs_f64() * 1000.0,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteHop {
    pub hop: u8,
    pub address: Option<IpAddr>,
    pub latency_ms: Option<f64>,
    pub raw: String,
}

/// Runs the platform's standard traceroute utility without a shell or probe evasion.
pub async fn trace_route(
    target: &str,
    max_hops: u8,
    timeout_ms: u64,
) -> Result<Vec<RouteHop>, String> {
    let hops = max_hops.clamp(1, 30);
    let wait = timeout_ms.clamp(100, 5000);
    #[cfg(windows)]
    let mut command = {
        let mut c = Command::new("tracert");
        c.args([
            "-d",
            "-h",
            &hops.to_string(),
            "-w",
            &wait.to_string(),
            target,
        ]);
        c
    };
    #[cfg(not(windows))]
    let mut command = {
        let mut c = Command::new("traceroute");
        c.args([
            "-n",
            "-m",
            &hops.to_string(),
            "-w",
            &wait.div_ceil(1000).to_string(),
            target,
        ]);
        c
    };
    command.kill_on_drop(true);
    let output = async_timeout(
        Duration::from_millis(wait.saturating_mul(hops as u64 + 1)),
        command.output(),
    )
    .await
    .map_err(|_| "traceroute timed out".to_string())?
    .map_err(|e| format!("could not start platform traceroute utility: {e}"))?;
    let text = String::from_utf8_lossy(&output.stdout);
    let mut result = Vec::new();
    for line in text.lines() {
        let mut tokens = line.split_whitespace();
        let Some(first) = tokens.next() else { continue };
        let Ok(hop) = first.parse::<u8>() else {
            continue;
        };
        let address = line
            .split_whitespace()
            .find_map(|s| s.parse::<IpAddr>().ok());
        let latency = line
            .split_whitespace()
            .find_map(|s| s.trim_end_matches("ms").parse::<f64>().ok());
        result.push(RouteHop {
            hop,
            address,
            latency_ms: latency,
            raw: line.to_string(),
        });
    }
    if result.is_empty() && !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).trim().to_string());
    }
    Ok(result)
}
