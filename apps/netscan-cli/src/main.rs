use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use std::{net::IpAddr, path::PathBuf};

#[derive(Parser)]
#[command(
    name = "netscan",
    version,
    about = "Authorized local network inventory and diagnostics"
)]
struct Cli {
    #[arg(long, global = true, help = "SQLite database path")]
    db: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}
#[derive(Subcommand)]
enum Command {
    Info,
    Interfaces {
        #[arg(long)]
        json: bool,
    },
    Discover {
        #[arg(long, help = "Explicit private/loopback CIDR, up to 1024 addresses")]
        cidr: String,
        #[arg(long, default_value_t = 400)]
        timeout_ms: u64,
        #[arg(long, default_value_t = 16)]
        concurrency: usize,
        #[arg(long)]
        json: bool,
    },
    Devices {
        #[arg(long)]
        json: bool,
    },
    DeviceEdit {
        id: i64,
        #[arg(long)]
        name: Option<String>,
        #[arg(long = "type")]
        kind: Option<String>,
        #[arg(long)]
        notes: Option<String>,
        #[arg(long)]
        tags: Option<String>,
        #[arg(long, conflicts_with = "unfavorite")]
        favorite: bool,
        #[arg(long)]
        unfavorite: bool,
    },
    History {
        #[arg(long)]
        json: bool,
    },
    Diff {
        from: i64,
        to: i64,
        #[arg(long)]
        json: bool,
    },
    Profiles {
        #[arg(long)]
        json: bool,
    },
    Scan {
        #[command(subcommand)]
        command: ScanCommand,
    },
    Diagnostics {
        #[command(subcommand)]
        command: DiagnosticCommand,
    },
    Export {
        #[arg(value_parser=["json","csv","html"])]
        format: String,
        #[arg(long)]
        output: Option<PathBuf>,
    },
    Oui {
        #[command(subcommand)]
        command: OuiCommand,
    },
    Monitor {
        #[arg(long, default_value_t = 5)]
        interval_secs: u64,
        #[arg(long)]
        once: bool,
    },
}
#[derive(Subcommand)]
enum OuiCommand {
    Update {
        #[arg(long)]
        path: Option<PathBuf>,
    },
    Lookup {
        mac: String,
        #[arg(long)]
        path: Option<PathBuf>,
    },
}
#[derive(Subcommand)]
enum ScanCommand {
    Ports {
        #[arg(long)]
        ip: IpAddr,
        #[arg(
            long,
            help = "Required authorized private or loopback CIDR that contains the target"
        )]
        scope: String,
        #[arg(long, help = "Ports, for example 22,80,443,8000-8010")]
        ports: String,
        #[arg(long, default_value_t = 500)]
        timeout_ms: u64,
        #[arg(long)]
        json: bool,
    },
}
#[derive(Subcommand)]
enum DiagnosticCommand {
    Dns {
        host: String,
        #[arg(long)]
        json: bool,
    },
    DnsRecord {
        host: String,
        record_type: String,
        #[arg(long)]
        json: bool,
    },
    Route {
        target: String,
        #[arg(long, default_value_t = 20)]
        max_hops: u8,
        #[arg(long, default_value_t = 1000)]
        timeout_ms: u64,
        #[arg(long)]
        json: bool,
    },
    Http {
        url: String,
        #[arg(long, default_value_t = 5000)]
        timeout_ms: u64,
        #[arg(long)]
        json: bool,
    },
}

fn db_path(p: Option<PathBuf>) -> PathBuf {
    if let Some(p) = p {
        return p;
    }
    #[cfg(windows)]
    {
        if let Some(base) = std::env::var_os("LOCALAPPDATA") {
            return PathBuf::from(base).join("NetScan").join("netscan.sqlite");
        }
    }
    #[cfg(not(windows))]
    {
        if let Some(base) = std::env::var_os("HOME") {
            return PathBuf::from(base).join(".local/share/netscan/netscan.sqlite");
        }
    }
    PathBuf::from("netscan.sqlite")
}
fn database(path: &PathBuf) -> Result<rusqlite::Connection> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("create database directory {}", parent.display()))?
    }
    netscan_storage::open(path).with_context(|| format!("open database {}", path.display()))
}
fn save_diagnostic(
    path: &PathBuf,
    kind: &str,
    target: &str,
    status: &str,
    elapsed: Option<f64>,
    result: Option<String>,
    error: Option<&str>,
) -> Result<()> {
    let c = database(path)?;
    netscan_storage::save_diagnostic(&c, kind, target, status, elapsed, result.as_deref(), error)?;
    Ok(())
}
fn save_diagnostic_error(path: &PathBuf, kind: &str, target: &str, error: &str) -> Result<()> {
    let c = database(path)?;
    netscan_storage::save_diagnostic(&c, kind, target, "error", None, None, Some(error))?;
    if kind.starts_with("dns") {
        netscan_storage::record_event(&c, None, None, "dns_error", "warning", error)?;
    }
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let path = db_path(cli.db);
    match cli.command {
        Command::Info => println!(
            "NetScan {} | default gateway: {}",
            env!("CARGO_PKG_VERSION"),
            netscan_network::default_gateway()
                .map(|g| g.to_string())
                .unwrap_or_else(|| "unknown".into())
        ),
        Command::Interfaces { json } => {
            let list = netscan_network::interfaces().map_err(anyhow::Error::msg)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&list)?)
            } else {
                println!(
                    "{:<24} {:<40} {:<8} LOOPBACK",
                    "INTERFACE", "ADDRESS", "PREFIX"
                );
                for i in list {
                    println!(
                        "{:<24} {:<40} /{:<7} {}",
                        i.name, i.address, i.prefix_len, i.is_loopback
                    )
                }
            }
        }
        Command::Discover {
            cidr,
            timeout_ms,
            concurrency,
            json,
        } => {
            let devices = netscan_discovery::discover(&cidr, timeout_ms, concurrency)
                .await
                .map_err(anyhow::Error::msg)?;
            let mut conn = database(&path)?;
            let id = netscan_storage::save_scan(&mut conn, &cidr, "manual", &cidr, &devices)?;
            let oui_path = path
                .parent()
                .unwrap_or(std::path::Path::new("."))
                .join("oui.csv");
            for d in &devices {
                if let Some(mac) = &d.mac_address
                    && let Some(vendor) =
                        netscan_device_intel::lookup(&oui_path, mac).ok().flatten()
                {
                    netscan_storage::set_vendor(&conn, mac, &vendor)?;
                }
            }
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(
                        &serde_json::json!({"scan_id":id,"cidr":cidr,"devices":devices})
                    )?
                )
            } else {
                println!(
                    "Scan #{id}: {} device(s) responded in {cidr}",
                    devices.len()
                );
                for d in devices {
                    println!(
                        "{}  {}  {:.1} ms",
                        d.ip_address,
                        d.hostname.unwrap_or_default(),
                        d.latency_ms.unwrap_or_default()
                    )
                }
            }
        }
        Command::Devices { json } => {
            let conn = database(&path)?;
            let rows = netscan_storage::device_rows(&conn)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&rows)?)
            } else {
                println!(
                    "ID   IP                               MAC               NAME / HOSTNAME          TYPE"
                );
                for (id, ip, mac, name, vendor, kind, _) in rows {
                    println!(
                        "{id:<4} {ip:<32} {:<17} {:<24} {:<24} {kind}",
                        mac.unwrap_or_default(),
                        name.unwrap_or_default(),
                        vendor.unwrap_or_default()
                    )
                }
            }
        }
        Command::DeviceEdit {
            id,
            name,
            kind,
            notes,
            tags,
            favorite,
            unfavorite,
        } => {
            let conn = database(&path)?;
            let favor = if favorite {
                Some(true)
            } else if unfavorite {
                Some(false)
            } else {
                None
            };
            netscan_storage::update_device_details(
                &conn,
                id,
                name.as_deref(),
                kind.as_deref(),
                notes.as_deref(),
                tags.as_deref(),
                favor,
            )?;
            println!("Updated device #{id}");
        }
        Command::History { json } => {
            let conn = database(&path)?;
            let rows = netscan_storage::scan_history(&conn)?;
            let diagnostics = netscan_storage::diagnostic_rows(&conn)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(
                        &serde_json::json!({"scans":rows,"diagnostics":diagnostics})
                    )?
                )
            } else {
                for (id, status, count) in rows {
                    println!("#{id:<5} {status:<12} {count} device(s)")
                }
                for (_, kind, target, status, elapsed, _, error, _) in diagnostics {
                    println!(
                        "{kind} {target}: {status} {}{}",
                        elapsed.map(|v| format!("{v:.1} ms")).unwrap_or_default(),
                        error.map(|e| format!(" | {e}")).unwrap_or_default()
                    )
                }
            }
        }
        Command::Diff { from, to, json } => {
            let conn = database(&path)?;
            let (added, removed, changed) = netscan_storage::scan_diff(&conn, from, to)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(
                        &serde_json::json!({"from":from,"to":to,"new_devices":added,"missing_devices":removed,"changed":changed})
                    )?
                )
            } else {
                println!(
                    "New: {} | Missing: {} | Changed: {}",
                    added.len(),
                    removed.len(),
                    changed.len()
                );
                for ip in added {
                    println!("+ {ip}")
                }
                for ip in removed {
                    println!("- {ip}")
                }
                for (k, old_ip, new_ip, old_host, new_host) in changed {
                    println!("~ {k}: {old_ip:?} -> {new_ip:?}, {old_host:?} -> {new_host:?}")
                }
            }
        }
        Command::Profiles { json } => {
            let conn = database(&path)?;
            let rows = netscan_storage::profile_rows(&conn)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&rows)?)
            } else {
                for (_, name, description, settings) in rows {
                    println!("{name}: {description} ({settings})")
                }
            }
        }
        Command::Scan {
            command:
                ScanCommand::Ports {
                    ip,
                    scope,
                    ports,
                    timeout_ms,
                    json,
                },
        } => {
            let allowed = netscan_network::validate_scope(&scope).map_err(anyhow::Error::msg)?;
            if !allowed.contains(&ip) {
                anyhow::bail!("target IP is outside the supplied authorized scope")
            }
            let ports = netscan_scanner::parse_ports(&ports).map_err(anyhow::Error::msg)?;
            let results = netscan_scanner::scan(ip, &ports, timeout_ms, 16).await;
            let mut conn = database(&path)?;
            let saved = results
                .iter()
                .map(|r| (r.port, r.open, r.latency_ms))
                .collect::<Vec<_>>();
            let scan_id = netscan_storage::save_port_scan(&mut conn, &scope, ip, &saved)?;
            let open = results
                .iter()
                .filter(|r| r.open)
                .map(|r| r.port)
                .collect::<Vec<_>>();
            if let Some((name, vendor)) = netscan_storage::device_profile(&conn, &scope, ip)? {
                let profile =
                    netscan_device_intel::classify(name.as_deref(), vendor.as_deref(), &open);
                netscan_storage::update_device_classification(
                    &conn,
                    &scope,
                    ip,
                    &profile.kind,
                    profile.confidence,
                )?;
            }
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(
                        &serde_json::json!({"scan_id":scan_id,"target":ip,"scope":scope,"results":results})
                    )?
                )
            } else {
                for r in results {
                    if r.open {
                        println!(
                            "{ip}:{} open ({:.1} ms)",
                            r.port,
                            r.latency_ms.unwrap_or_default()
                        )
                    }
                }
            }
        }
        Command::Diagnostics {
            command: DiagnosticCommand::Dns { host, json },
        } => {
            let r = match netscan_diagnostics::resolve_host(&host).await {
                Ok(v) => v,
                Err(e) => {
                    save_diagnostic_error(&path, "dns", &host, &e)?;
                    return Err(anyhow::Error::msg(e));
                }
            };
            save_diagnostic(
                &path,
                "dns",
                &host,
                "ok",
                Some(r.elapsed_ms),
                Some(serde_json::to_string(&r)?),
                None,
            )?;
            if json {
                println!("{}", serde_json::to_string_pretty(&r)?)
            } else {
                println!("{} ({:.1} ms)", r.query, r.elapsed_ms);
                for ip in r.addresses {
                    println!("{ip}")
                }
            }
        }
        Command::Diagnostics {
            command:
                DiagnosticCommand::DnsRecord {
                    host,
                    record_type,
                    json,
                },
        } => {
            let r = match netscan_diagnostics::resolve_record(&host, &record_type).await {
                Ok(v) => v,
                Err(e) => {
                    save_diagnostic_error(&path, "dns_record", &host, &e)?;
                    return Err(anyhow::Error::msg(e));
                }
            };
            save_diagnostic(
                &path,
                "dns_record",
                &host,
                "ok",
                Some(r.elapsed_ms),
                Some(serde_json::to_string(&r)?),
                None,
            )?;
            if json {
                println!("{}", serde_json::to_string_pretty(&r)?)
            } else {
                println!("{} {} ({:.1} ms)", r.query, r.record_type, r.elapsed_ms);
                for value in r.values {
                    println!("{value}")
                }
            }
        }
        Command::Diagnostics {
            command:
                DiagnosticCommand::Route {
                    target,
                    max_hops,
                    timeout_ms,
                    json,
                },
        } => {
            let r = match netscan_diagnostics::trace_route(&target, max_hops, timeout_ms).await {
                Ok(v) => v,
                Err(e) => {
                    save_diagnostic_error(&path, "route", &target, &e)?;
                    return Err(anyhow::Error::msg(e));
                }
            };
            save_diagnostic(
                &path,
                "route",
                &target,
                "ok",
                None,
                Some(serde_json::to_string(&r)?),
                None,
            )?;
            if json {
                println!("{}", serde_json::to_string_pretty(&r)?)
            } else {
                for h in r {
                    println!("{:>2}  {}", h.hop, h.raw)
                }
            }
        }
        Command::Diagnostics {
            command:
                DiagnosticCommand::Http {
                    url,
                    timeout_ms,
                    json,
                },
        } => {
            let r = match netscan_diagnostics::check_http(&url, timeout_ms).await {
                Ok(v) => v,
                Err(e) => {
                    save_diagnostic_error(&path, "http", &url, &e)?;
                    return Err(anyhow::Error::msg(e));
                }
            };
            save_diagnostic(
                &path,
                "http",
                &url,
                "ok",
                Some(r.elapsed_ms),
                Some(serde_json::to_string(&r)?),
                None,
            )?;
            if json {
                println!("{}", serde_json::to_string_pretty(&r)?)
            } else {
                println!(
                    "HTTP {} in {:.1} ms -> {}",
                    r.status, r.elapsed_ms, r.final_url
                );
                if let Some(tls) = r.tls {
                    println!(
                        "TLS subject: {}\nIssuer: {}\nExpires UTC epoch: {}\nExpired: {}",
                        tls.subject, tls.issuer, tls.expires_at_utc, tls.expired
                    )
                }
                if let Some(error) = r.tls_error {
                    println!("TLS certificate details unavailable: {error}")
                }
            }
        }
        Command::Export { format, output } => {
            let conn = database(&path)?;
            let rows = netscan_storage::device_rows(&conn)?
                .into_iter()
                .map(
                    |(id, ip, mac, name, vendor, kind, last_seen)| netscan_export::ExportDevice {
                        id,
                        ip,
                        mac,
                        name,
                        vendor,
                        kind,
                        last_seen,
                    },
                )
                .collect::<Vec<_>>();
            let data = netscan_export::render(&format, &rows).map_err(anyhow::Error::msg)?;
            if let Some(p) = output {
                std::fs::write(&p, data)?;
                println!("Exported to {}", p.display())
            } else {
                println!("{data}")
            }
        }
        Command::Oui {
            command: OuiCommand::Update { path: oui_path },
        } => {
            let oui_path = oui_path.unwrap_or_else(|| {
                path.parent()
                    .unwrap_or(std::path::Path::new("."))
                    .join("oui.csv")
            });
            let result = netscan_device_intel::update(&oui_path)
                .await
                .map_err(anyhow::Error::msg)?;
            let c = database(&path)?;
            netscan_storage::record_oui_update(
                &c,
                &result.sha256,
                result.updated_at_utc as i64,
                &result.sha256,
            )?;
            println!(
                "Updated {} OUI records; SHA-256 {}",
                result.entries, result.sha256
            );
        }
        Command::Monitor {
            interval_secs,
            once,
        } => {
            let conn = database(&path)?;
            let rows = netscan_storage::device_rows(&conn)?;
            let targets = rows
                .into_iter()
                .filter_map(|(id, ip, _, _, _, _, _)| {
                    ip.parse::<IpAddr>().ok().map(|addr| (id, addr))
                })
                .collect::<Vec<_>>();
            if targets.is_empty() {
                println!("No saved devices. Run netscan discover --cidr <private-cidr> first.");
                return Ok(());
            }
            let interval = std::time::Duration::from_secs(interval_secs.max(5));
            loop {
                let conn = database(&path)?;
                for (id, ip) in &targets {
                    let latency = netscan_network::ping(*ip, 1000).await;
                    netscan_storage::record_sample(
                        &conn,
                        *id,
                        latency,
                        if latency.is_some() {
                            "online"
                        } else {
                            "unknown"
                        },
                    )?;
                    println!(
                        "{ip}: {}",
                        latency
                            .map(|ms| format!("online · {ms:.1} ms"))
                            .unwrap_or_else(|| "unknown (no ICMP response)".into())
                    );
                }
                if once {
                    break;
                }
                tokio::select! {_ = tokio::time::sleep(interval)=>{},_ = tokio::signal::ctrl_c()=>{println!("Monitor stopped");break}}
            }
        }
        Command::Oui {
            command:
                OuiCommand::Lookup {
                    mac,
                    path: oui_path,
                },
        } => {
            let oui_path = oui_path.unwrap_or_else(|| {
                path.parent()
                    .unwrap_or(std::path::Path::new("."))
                    .join("oui.csv")
            });
            match netscan_device_intel::lookup(oui_path, &mac).map_err(anyhow::Error::msg)? {
                Some(v) => println!("{v}"),
                None => println!("No local OUI match (download/update OUI database first)."),
            };
        }
    }
    Ok(())
}
