//! SQLite storage setup and initial schema.
use netscan_core::Device;
use rusqlite::{Connection, OptionalExtension, Result, params};
use std::time::{SystemTime, UNIX_EPOCH};
mod embedded {
    use refinery::embed_migrations;
    embed_migrations!("../../migrations");
}

/// A persisted DNS or HTTP diagnostic row, ordered as ID, kind, target, status, timing, result, error, timestamp.
pub type DiagnosticRow = (
    i64,
    String,
    String,
    String,
    Option<f64>,
    Option<String>,
    Option<String>,
    i64,
);
/// A device inventory row used by the desktop and CLI.
pub type DeviceRow = (
    i64,
    String,
    Option<String>,
    Option<String>,
    Option<String>,
    String,
    i64,
);
/// Editable user-facing fields for one device.
pub type DeviceDetails = (Option<String>, String, Option<String>, String, bool);
/// Added IPs, removed IPs, and changed device/IP/hostname fields between two scans.
pub type ScanDiff = (
    Vec<String>,
    Vec<String>,
    Vec<(
        String,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
    )>,
);
/// Opens a database, enables WAL and foreign keys, and applies the idempotent base schema.
pub fn open(path: impl AsRef<std::path::Path>) -> Result<Connection> {
    let mut conn = Connection::open(path)?;
    conn.pragma_update(None, "journal_mode", "WAL")?;
    conn.pragma_update(None, "foreign_keys", "ON")?;
    embedded::migrations::runner()
        .run(&mut conn)
        .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?;
    Ok(conn)
}
fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

/// Stores a completed discovery run and updates device/address last-seen timestamps atomically.
pub fn save_scan(
    conn: &mut Connection,
    name: &str,
    interface: &str,
    cidr: &str,
    devices: &[Device],
) -> Result<i64> {
    let tx = conn.transaction()?;
    let ts = now();
    tx.execute("INSERT INTO networks(name,interface_name,cidr,created_at) VALUES(?1,?2,?3,?4) ON CONFLICT DO NOTHING", params![name,interface,cidr,ts])?;
    let network_id: i64 = tx.query_row(
        "SELECT id FROM networks WHERE interface_name=?1 AND cidr=?2 ORDER BY id LIMIT 1",
        params![interface, cidr],
        |r| r.get(0),
    )?;
    tx.execute("INSERT INTO scans(network_id,started_at,finished_at,status,devices_found) VALUES(?1,?2,?2,'complete',?3)", params![network_id,ts,devices.len() as i64])?;
    let scan_id = tx.last_insert_rowid();
    for d in devices {
        let ip = d.ip_address.to_string();
        let existing: Option<i64> = if let Some(mac) = &d.mac_address {
            tx.query_row(
                "SELECT d.id FROM devices d JOIN device_addresses a ON a.device_id=d.id WHERE d.mac_address=?1 AND a.network_id=?2 LIMIT 1",
                params![mac, network_id],
                |r| r.get(0),
            )
            .ok()
        } else {
            None
        };
        let id = existing.or_else(|| tx.query_row("SELECT device_id FROM device_addresses WHERE network_id=?1 AND ip_address=?2 LIMIT 1",params![network_id,ip],|r|r.get(0)).ok());
        let prior = if let Some(id) = id {
            tx.query_row(
                "SELECT last_seen,hostname FROM devices WHERE id=?1",
                [id],
                |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Option<String>>(1)?)),
            )
            .ok()
        } else {
            None
        };
        let prior_ip = if let Some(id) = id {
            tx.query_row("SELECT ip_address FROM device_addresses WHERE device_id=?1 AND network_id=?2 ORDER BY last_seen DESC LIMIT 1",params![id,network_id],|r|r.get::<_,String>(0)).ok()
        } else {
            None
        };
        let device_id = if let Some(id) = id {
            tx.execute("UPDATE devices SET hostname=COALESCE(?1,hostname),mac_address=COALESCE(?2,mac_address),last_seen=?3 WHERE id=?4",params![d.hostname,d.mac_address,ts,id])?;
            id
        } else {
            tx.execute("INSERT INTO devices(mac_address,hostname,device_type,confidence,first_seen,last_seen) VALUES(?1,?2,?3,?4,?5,?5)",params![d.mac_address,d.hostname,d.device_type,d.confidence,ts])?;
            tx.last_insert_rowid()
        };
        let event = match prior {
            None => Some(("device_discovered", format!("Device discovered at {ip}"))),
            Some((last_seen, _old_name)) if ts.saturating_sub(last_seen) > 30 => {
                Some(("device_returned", format!("Device returned at {ip}")))
            }
            Some((_, Some(old))) if d.hostname.as_ref().is_some_and(|new| *new != old) => Some((
                "hostname_changed",
                format!(
                    "Hostname changed from {old} to {}",
                    d.hostname.as_deref().unwrap_or("unknown")
                ),
            )),
            _ if prior_ip.as_ref().is_some_and(|old| old != &ip) => Some((
                "ip_changed",
                format!(
                    "IP changed from {} to {ip}",
                    prior_ip.as_deref().unwrap_or("unknown")
                ),
            )),
            _ => None,
        };
        if let Some((kind, description)) = event {
            tx.execute("INSERT INTO events(network_id,device_id,event_type,severity,description,created_at) VALUES(?1,?2,?3,'info',?4,?5)",params![network_id,device_id,kind,description,ts])?;
        }
        tx.execute("INSERT INTO device_addresses(device_id,network_id,ip_address,first_seen,last_seen) VALUES(?1,?2,?3,?4,?4) ON CONFLICT(device_id,network_id,ip_address) DO UPDATE SET last_seen=excluded.last_seen",params![device_id,network_id,ip,ts])?;
        tx.execute("INSERT INTO scan_results(scan_id,device_id,ip_address,hostname,latency_ms,status) VALUES(?1,?2,?3,?4,?5,'online')",params![scan_id,device_id,ip,d.hostname,d.latency_ms])?;
    }
    tx.commit()?;
    Ok(scan_id)
}

/// Stores a TCP scan and its per-port results under the explicitly approved CIDR.
pub fn save_port_scan(
    conn: &mut Connection,
    scope: &str,
    target: std::net::IpAddr,
    results: &[(u16, bool, Option<f64>)],
) -> Result<i64> {
    let tx = conn.transaction()?;
    let ts = now();
    tx.execute("INSERT INTO networks(name,interface_name,cidr,created_at) VALUES(?1,'manual',?1,?2) ON CONFLICT DO NOTHING",params![scope,ts])?;
    let network_id: i64 = tx.query_row(
        "SELECT id FROM networks WHERE interface_name='manual' AND cidr=?1 ORDER BY id LIMIT 1",
        [scope],
        |r| r.get(0),
    )?;
    let ip = target.to_string();
    let mut device: Option<i64> = tx
        .query_row(
            "SELECT device_id FROM device_addresses WHERE network_id=?1 AND ip_address=?2 LIMIT 1",
            params![network_id, ip],
            |r| r.get(0),
        )
        .ok();
    if device.is_none() && results.iter().any(|r| r.1) {
        tx.execute("INSERT INTO devices(device_type,confidence,first_seen,last_seen) VALUES('Unknown',0,?1,?1)",[ts])?;
        let id = tx.last_insert_rowid();
        tx.execute("INSERT INTO device_addresses(device_id,network_id,ip_address,first_seen,last_seen) VALUES(?1,?2,?3,?4,?4)",params![id,network_id,ip,ts])?;
        device = Some(id);
        tx.execute("INSERT INTO events(network_id,device_id,event_type,severity,description,created_at) VALUES(?1,?2,'device_discovered','info',?3,?4)",params![network_id,id,format!("TCP service responded at {ip}"),ts])?;
    }
    tx.execute("INSERT INTO scans(network_id,started_at,finished_at,status,devices_found) VALUES(?1,?2,?2,'complete',?3)",params![network_id,ts,i64::from(device.is_some())])?;
    let scan_id = tx.last_insert_rowid();
    tx.execute(
        "INSERT INTO scan_results(scan_id,device_id,ip_address,status) VALUES(?1,?2,?3,'scanned')",
        params![scan_id, device, ip],
    )?;
    if let Some(device_id) = device {
        for (port, open, latency) in results {
            let state = if *open { "open" } else { "closed" };
            let prior:Option<String>=tx.query_row("SELECT state FROM ports WHERE device_id=?1 AND port=?2 AND protocol='tcp' ORDER BY last_checked DESC LIMIT 1",params![device_id,*port],|r|r.get(0)).ok();
            tx.execute("INSERT INTO ports(device_id,port,protocol,state,service_name,last_checked) VALUES(?1,?2,'tcp',?3,NULL,?4)",params![device_id,*port,state,ts])?;
            if *open && prior.as_deref() != Some("open") {
                tx.execute("INSERT INTO events(network_id,device_id,event_type,severity,description,created_at) VALUES(?1,?2,'service_changed','info',?3,?4)",params![network_id,device_id,format!("TCP port {port} is open ({} ms)",latency.unwrap_or_default()),ts])?;
            }
        }
    }
    tx.commit()?;
    Ok(scan_id)
}

/// Appends a monitor observation; `unknown` is preserved when a probe has no reply.
pub fn record_sample(
    conn: &Connection,
    device_id: i64,
    latency_ms: Option<f64>,
    availability: &str,
) -> Result<()> {
    let ts = now();
    conn.execute("INSERT INTO monitoring_samples(device_id,timestamp,latency_ms,availability) VALUES(?1,?2,?3,?4)",params![device_id,ts,latency_ms,availability])?;
    if latency_ms.is_some_and(|v| v > 250.0) {
        let recent:bool=conn.query_row("SELECT EXISTS(SELECT 1 FROM events WHERE device_id=?1 AND event_type='high_latency' AND created_at>?2)",params![device_id,ts-300],|r|r.get(0))?;
        if !recent {
            conn.execute("INSERT INTO events(device_id,event_type,severity,description,created_at) VALUES(?1,'high_latency','warning',?2,?3)",params![device_id,format!("Latency exceeded 250 ms ({:.1} ms)",latency_ms.unwrap_or_default()),ts])?;
        }
    }
    Ok(())
}
pub fn latency_history(conn: &Connection, limit: usize) -> Result<Vec<[f64; 2]>> {
    let mut stmt=conn.prepare("SELECT timestamp,AVG(latency_ms) FROM monitoring_samples WHERE latency_ms IS NOT NULL GROUP BY timestamp ORDER BY timestamp DESC LIMIT ?1")?;
    let rows = stmt.query_map([limit.clamp(1, 1000) as i64], |r| {
        Ok([r.get::<_, i64>(0)? as f64, r.get::<_, f64>(1)?])
    })?;
    let mut points = rows.collect::<Result<Vec<_>>>()?;
    points.reverse();
    Ok(points)
}
pub fn save_diagnostic(
    conn: &Connection,
    kind: &str,
    target: &str,
    status: &str,
    elapsed_ms: Option<f64>,
    result: Option<&str>,
    error: Option<&str>,
) -> Result<()> {
    conn.execute("INSERT INTO diagnostic_checks(kind,target,status,elapsed_ms,result_json,error,created_at) VALUES(?1,?2,?3,?4,?5,?6,?7)",params![kind,target,status,elapsed_ms,result,error,now()])?;
    Ok(())
}
pub fn diagnostic_rows(conn: &Connection) -> Result<Vec<DiagnosticRow>> {
    let mut s=conn.prepare("SELECT id,kind,target,status,elapsed_ms,result_json,error,created_at FROM diagnostic_checks ORDER BY created_at DESC LIMIT 100")?;
    let rows = s.query_map([], |r| {
        Ok((
            r.get(0)?,
            r.get(1)?,
            r.get(2)?,
            r.get(3)?,
            r.get(4)?,
            r.get(5)?,
            r.get(6)?,
            r.get(7)?,
        ))
    })?;
    rows.collect()
}
pub fn health_inputs(
    conn: &Connection,
) -> Result<(usize, usize, Option<f64>, usize, usize, usize)> {
    let known: i64 = conn.query_row("SELECT count(*) FROM devices", [], |r| r.get(0))?;
    let since = now() - 60;
    let online:i64=conn.query_row("SELECT count(*) FROM (SELECT device_id,availability,MAX(timestamp) ts FROM monitoring_samples WHERE timestamp>=?1 GROUP BY device_id) WHERE availability='online'",[since],|r|r.get(0))?;
    let avg:Option<f64>=conn.query_row("SELECT AVG(latency_ms) FROM monitoring_samples WHERE timestamp>=?1 AND latency_ms IS NOT NULL",[since],|r|r.get(0))?;
    let day = now() - 86400;
    let dns:i64=conn.query_row("SELECT count(*) FROM diagnostic_checks WHERE kind LIKE 'dns%' AND status='error' AND created_at>=?1",[day],|r|r.get(0))?;
    let http:i64=conn.query_row("SELECT count(*) FROM diagnostic_checks WHERE kind='http' AND status='error' AND created_at>=?1",[day],|r|r.get(0))?;
    let changes:i64=conn.query_row("SELECT count(*) FROM events WHERE event_type IN ('device_discovered','device_returned','ip_changed','hostname_changed','network_changed','service_changed') AND created_at>=?1",[day],|r|r.get(0))?;
    Ok((
        known as usize,
        online as usize,
        avg,
        dns as usize,
        http as usize,
        changes as usize,
    ))
}

pub fn record_event(
    conn: &Connection,
    network_id: Option<i64>,
    device_id: Option<i64>,
    kind: &str,
    severity: &str,
    description: &str,
) -> Result<()> {
    conn.execute("INSERT INTO events(network_id,device_id,event_type,severity,description,created_at) VALUES(?1,?2,?3,?4,?5,?6)",params![network_id,device_id,kind,severity,description,now()])?;
    Ok(())
}

pub fn record_oui_update(
    conn: &Connection,
    version: &str,
    updated_at: i64,
    checksum: &str,
) -> Result<()> {
    conn.execute("DELETE FROM oui_metadata", [])?;
    conn.execute(
        "INSERT INTO oui_metadata(version,updated_at,checksum) VALUES(?1,?2,?3)",
        params![version, updated_at, checksum],
    )?;
    Ok(())
}
pub fn oui_metadata(conn: &Connection) -> Result<Option<(String, i64, String)>> {
    conn.query_row(
        "SELECT version,updated_at,checksum FROM oui_metadata ORDER BY id DESC LIMIT 1",
        [],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )
    .optional()
}

pub fn device_rows(conn: &Connection) -> Result<Vec<DeviceRow>> {
    let mut stmt=conn.prepare("SELECT d.id,a.ip_address,d.mac_address,COALESCE(d.custom_name,d.hostname),d.vendor,d.device_type,d.last_seen FROM devices d LEFT JOIN device_addresses a ON a.device_id=d.id ORDER BY d.last_seen DESC")?;
    let rows = stmt.query_map([], |r| {
        Ok((
            r.get(0)?,
            r.get(1)?,
            r.get(2)?,
            r.get(3)?,
            r.get(4)?,
            r.get(5)?,
            r.get(6)?,
        ))
    })?;
    rows.collect()
}
pub fn set_vendor(conn: &Connection, mac: &str, vendor: &str) -> Result<()> {
    conn.execute(
        "UPDATE devices SET vendor=?1 WHERE mac_address=?2",
        params![vendor, mac],
    )?;
    Ok(())
}
pub fn update_device_details(
    conn: &Connection,
    id: i64,
    custom_name: Option<&str>,
    device_type: Option<&str>,
    notes: Option<&str>,
    tags: Option<&str>,
    favorite: Option<bool>,
) -> Result<()> {
    conn.execute("UPDATE devices SET custom_name=COALESCE(?1,custom_name),device_type=COALESCE(?2,device_type),notes=COALESCE(?3,notes),tags=COALESCE(?4,tags),is_favorite=COALESCE(?5,is_favorite),confidence=CASE WHEN ?2 IS NOT NULL THEN 1.0 ELSE confidence END,type_manual=CASE WHEN ?2 IS NOT NULL THEN 1 ELSE type_manual END WHERE id=?6",params![custom_name,device_type,notes,tags,favorite.map(i64::from),id])?;
    Ok(())
}
pub fn update_device_classification(
    conn: &Connection,
    scope: &str,
    ip: std::net::IpAddr,
    kind: &str,
    confidence: f32,
) -> Result<()> {
    conn.execute("UPDATE devices SET device_type=?1,confidence=?2 WHERE type_manual=0 AND id=(SELECT a.device_id FROM device_addresses a JOIN networks n ON n.id=a.network_id WHERE a.ip_address=?3 AND n.cidr=?4 ORDER BY a.last_seen DESC LIMIT 1)",params![kind,confidence,ip.to_string(),scope])?;
    Ok(())
}
pub fn device_profile(
    conn: &Connection,
    scope: &str,
    ip: std::net::IpAddr,
) -> Result<Option<(Option<String>, Option<String>)>> {
    conn.query_row("SELECT COALESCE(d.custom_name,d.hostname),d.vendor FROM device_addresses a JOIN networks n ON n.id=a.network_id JOIN devices d ON d.id=a.device_id WHERE a.ip_address=?1 AND n.cidr=?2 ORDER BY a.last_seen DESC LIMIT 1",params![ip.to_string(),scope],|r|Ok((r.get(0)?,r.get(1)?))).optional()
}
pub fn device_detail(conn: &Connection, id: i64) -> Result<Option<DeviceDetails>> {
    conn.query_row(
        "SELECT custom_name,device_type,notes,tags,is_favorite FROM devices WHERE id=?1",
        [id],
        |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get::<_, i64>(4)? != 0,
            ))
        },
    )
    .optional()
}
pub fn scan_history(conn: &Connection) -> Result<Vec<(i64, String, i64)>> {
    let mut s = conn
        .prepare("SELECT id,status,devices_found FROM scans ORDER BY started_at DESC LIMIT 100")?;
    let r = s.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
    r.collect()
}
pub fn profile_rows(conn: &Connection) -> Result<Vec<(i64, String, String, String)>> {
    let mut s =
        conn.prepare("SELECT id,name,description,settings_json FROM scan_profiles ORDER BY name")?;
    let r = s.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?;
    r.collect()
}
pub fn scan_diff(conn: &Connection, from: i64, to: i64) -> Result<ScanDiff> {
    use std::collections::BTreeMap;
    fn snapshot(c: &Connection, id: i64) -> Result<BTreeMap<String, (String, Option<String>)>> {
        let mut s =
            c.prepare("SELECT device_id,ip_address,hostname FROM scan_results WHERE scan_id=?1")?;
        let rows = s.query_map([id], |r| {
            Ok((
                r.get::<_, Option<i64>>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, Option<String>>(2)?,
            ))
        })?;
        let mut map = BTreeMap::new();
        for row in rows {
            let (device, ip, host) = row?;
            let key = device
                .map(|v| format!("device:{v}"))
                .unwrap_or_else(|| format!("ip:{ip}"));
            map.insert(key, (ip, host));
        }
        Ok(map)
    }
    let a = snapshot(conn, from)?;
    let b = snapshot(conn, to)?;
    let added = b
        .iter()
        .filter(|(k, _)| !a.contains_key(*k))
        .map(|(_, v)| v.0.clone())
        .collect();
    let removed = a
        .iter()
        .filter(|(k, _)| !b.contains_key(*k))
        .map(|(_, v)| v.0.clone())
        .collect();
    let mut changed = Vec::new();
    for (k, old) in &a {
        if let Some(new) = b.get(k)
            && old != new
        {
            changed.push((
                k.clone(),
                Some(old.0.clone()),
                Some(new.0.clone()),
                old.1.clone(),
                new.1.clone(),
            ));
        }
    }
    Ok((added, removed, changed))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn initializes_schema_in_memory() {
        let mut c = Connection::open_in_memory().unwrap();
        embedded::migrations::runner().run(&mut c).unwrap();
        let n: i64 = c
            .query_row(
                "SELECT count(*) FROM sqlite_master WHERE type='table' AND name='devices'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(n, 1);
    }
    #[test]
    fn scan_and_device_are_persisted_atomically() {
        let mut c = Connection::open_in_memory().unwrap();
        embedded::migrations::runner().run(&mut c).unwrap();
        let device = Device {
            ip_address: "192.168.1.8".parse().unwrap(),
            mac_address: Some("02:00:00:00:00:08".into()),
            hostname: Some("test-node".into()),
            device_type: "Unknown".into(),
            confidence: 0.0,
            latency_ms: Some(2.5),
        };
        let scan_id = save_scan(&mut c, "home", "test0", "192.168.1.0/24", &[device]).unwrap();
        assert!(scan_id > 0);
        assert_eq!(device_rows(&c).unwrap().len(), 1);
        assert_eq!(scan_history(&c).unwrap()[0].2, 1);
        let event_count: i64 = c
            .query_row(
                "SELECT count(*) FROM events WHERE event_type='device_discovered'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(event_count, 1);
        let device_id = device_rows(&c).unwrap()[0].0;
        record_sample(&c, device_id, Some(300.0), "online").unwrap();
        record_sample(&c, device_id, Some(310.0), "online").unwrap();
        let warnings: i64 = c
            .query_row(
                "SELECT count(*) FROM events WHERE event_type='high_latency'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(warnings, 1);
        update_device_details(&c, device_id, None, Some("Server"), None, None, None).unwrap();
        update_device_classification(
            &c,
            "192.168.1.0/24",
            "192.168.1.8".parse().unwrap(),
            "Router",
            0.8,
        )
        .unwrap();
        assert_eq!(device_detail(&c, device_id).unwrap().unwrap().1, "Server");
    }
}
