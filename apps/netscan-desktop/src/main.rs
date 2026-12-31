#![cfg_attr(windows, windows_subsystem = "windows")]

use eframe::egui;
use netscan_core::Device;
use std::{
    path::PathBuf,
    sync::mpsc::{self, Receiver, Sender},
};
use tokio::runtime::Runtime;
use tokio::sync::watch;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Page {
    Dashboard,
    Devices,
    DeviceDetail,
    Topology,
    Scanner,
    Monitoring,
    Diagnostics,
    Events,
    History,
    Profiles,
    Settings,
}
impl Page {
    fn label(self, ru: bool) -> &'static str {
        match (self, ru) {
            (Self::Dashboard, true) => "\u{041e}\u{0431}\u{0437}\u{043e}\u{0440}",
            (Self::Devices, true) => {
                "\u{0423}\u{0441}\u{0442}\u{0440}\u{043e}\u{0439}\u{0441}\u{0442}\u{0432}\u{0430}"
            }
            (Self::DeviceDetail, true) => {
                "\u{0423}\u{0441}\u{0442}\u{0440}\u{043e}\u{0439}\u{0441}\u{0442}\u{0432}\u{043e}"
            }
            (Self::Topology, true) => {
                "\u{0422}\u{043e}\u{043f}\u{043e}\u{043b}\u{043e}\u{0433}\u{0438}\u{044f}"
            }
            (Self::Scanner, true) => "\u{0421}\u{043a}\u{0430}\u{043d}\u{0435}\u{0440}",
            (Self::Monitoring, true) => {
                "\u{041c}\u{043e}\u{043d}\u{0438}\u{0442}\u{043e}\u{0440}\u{0438}\u{043d}\u{0433}"
            }
            (Self::Diagnostics, true) => {
                "\u{0414}\u{0438}\u{0430}\u{0433}\u{043d}\u{043e}\u{0441}\u{0442}\u{0438}\u{043a}\u{0430}"
            }
            (Self::Events, true) => "\u{0421}\u{043e}\u{0431}\u{044b}\u{0442}\u{0438}\u{044f}",
            (Self::History, true) => "\u{0418}\u{0441}\u{0442}\u{043e}\u{0440}\u{0438}\u{044f}",
            (Self::Profiles, true) => "\u{041f}\u{0440}\u{043e}\u{0444}\u{0438}\u{043b}\u{0438}",
            (Self::Settings, true) => {
                "\u{041d}\u{0430}\u{0441}\u{0442}\u{0440}\u{043e}\u{0439}\u{043a}\u{0438}"
            }
            (Self::Dashboard, false) => "Dashboard",
            (Self::Devices, false) => "Devices",
            (Self::DeviceDetail, false) => "Device details",
            (Self::Topology, false) => "Topology",
            (Self::Scanner, false) => "Scanner",
            (Self::Monitoring, false) => "Monitoring",
            (Self::Diagnostics, false) => "Diagnostics",
            (Self::Events, false) => "Events",
            (Self::History, false) => "History",
            (Self::Profiles, false) => "Profiles",
            (Self::Settings, false) => "Settings",
        }
    }
}
enum Message {
    Discovery(Result<(i64, Vec<Device>), String>),
    Ports(Result<(String, Vec<netscan_scanner::PortResult>), String>),
    Dns(Result<netscan_diagnostics::DnsResult, String>),
    Http(Result<netscan_diagnostics::HttpResult, String>),
    Oui(Result<netscan_device_intel::UpdateInfo, String>),
}
struct Dashboard {
    page: Page,
    db: PathBuf,
    rt: Runtime,
    tx: Sender<Message>,
    rx: Receiver<Message>,
    interfaces: Vec<netscan_core::NetworkInterface>,
    gateway: Option<std::net::IpAddr>,
    devices: Vec<netscan_storage::DeviceRow>,
    selected_device: Option<i64>,
    detail_name: String,
    detail_type: String,
    detail_notes: String,
    detail_tags: String,
    detail_favorite: bool,
    history: Vec<(i64, String, i64)>,
    scope: String,
    target: String,
    ports: String,
    dns_host: String,
    url: String,
    status: String,
    oui_status: String,
    port_results: Vec<netscan_scanner::PortResult>,
    dns_result: Option<netscan_diagnostics::DnsResult>,
    http_result: Option<netscan_diagnostics::HttpResult>,
    monitor_stop: Option<watch::Sender<bool>>,
    russian: bool,
    working: bool,
}
impl Dashboard {
    fn db_path() -> PathBuf {
        #[cfg(windows)]
        {
            if let Some(p) = std::env::var_os("LOCALAPPDATA") {
                return PathBuf::from(p).join("NetScan").join("netscan.sqlite");
            }
        }
        #[cfg(not(windows))]
        {
            if let Some(p) = std::env::var_os("HOME") {
                return PathBuf::from(p).join(".local/share/netscan/netscan.sqlite");
            }
        }
        PathBuf::from("netscan.sqlite")
    }
    fn refresh(&mut self) {
        if let Ok(c) = netscan_storage::open(&self.db) {
            self.devices = netscan_storage::device_rows(&c).unwrap_or_default();
            self.history = netscan_storage::scan_history(&c).unwrap_or_default();
        }
    }
    fn start_discovery(&mut self) {
        let cidr = self.scope.clone();
        let db = self.db.clone();
        let tx = self.tx.clone();
        self.working = true;
        self.status = "Discovery running…".into();
        self.rt.spawn(async move {
            let result = async {
                let devices = netscan_discovery::discover(&cidr, 400, 16).await?;
                let mut c = netscan_storage::open(&db).map_err(|e| e.to_string())?;
                let id = netscan_storage::save_scan(&mut c, &cidr, "manual", &cidr, &devices)
                    .map_err(|e| e.to_string())?;
                let oui_path = db
                    .parent()
                    .unwrap_or(std::path::Path::new("."))
                    .join("oui.csv");
                for d in &devices {
                    if let Some(mac) = &d.mac_address
                        && let Some(vendor) =
                            netscan_device_intel::lookup(&oui_path, mac).ok().flatten()
                    {
                        let _ = netscan_storage::set_vendor(&c, mac, &vendor);
                    }
                }
                Ok((id, devices))
            }
            .await;
            let _ = tx.send(Message::Discovery(result));
        });
    }
    fn message(&mut self, m: Message) {
        self.working = false;
        match m {
            Message::Discovery(Ok((id, d))) => {
                self.status = format!("Scan #{id}: {} responders", d.len());
                self.refresh()
            }
            Message::Discovery(Err(e)) => self.status = format!("Discovery error: {e}"),
            Message::Ports(Ok((ip, r))) => {
                self.status = format!("TCP scan finished for {ip}");
                self.port_results = r
            }
            Message::Ports(Err(e)) => self.status = format!("Scan error: {e}"),
            Message::Dns(Ok(r)) => {
                self.status = "DNS query complete".into();
                if let Ok(c) = netscan_storage::open(&self.db) {
                    let _ = netscan_storage::save_diagnostic(
                        &c,
                        "dns",
                        &r.query,
                        "ok",
                        Some(r.elapsed_ms),
                        serde_json::to_string(&r).ok().as_deref(),
                        None,
                    );
                }
                self.dns_result = Some(r)
            }
            Message::Dns(Err(e)) => {
                self.status = format!("DNS error: {e}");
                if let Ok(c) = netscan_storage::open(&self.db) {
                    let _ = netscan_storage::save_diagnostic(
                        &c,
                        "dns",
                        &self.dns_host,
                        "error",
                        None,
                        None,
                        Some(&e),
                    );
                }
            }
            Message::Http(Ok(r)) => {
                self.status = format!("HTTP {}", r.status);
                if let Ok(c) = netscan_storage::open(&self.db) {
                    let _ = netscan_storage::save_diagnostic(
                        &c,
                        "http",
                        &r.url,
                        "ok",
                        Some(r.elapsed_ms),
                        serde_json::to_string(&r).ok().as_deref(),
                        None,
                    );
                }
                self.http_result = Some(r)
            }
            Message::Http(Err(e)) => {
                self.status = format!("HTTP error: {e}");
                if let Ok(c) = netscan_storage::open(&self.db) {
                    let _ = netscan_storage::save_diagnostic(
                        &c,
                        "http",
                        &self.url,
                        "error",
                        None,
                        None,
                        Some(&e),
                    );
                }
            }
            Message::Oui(Ok(info)) => {
                self.working = false;
                if let Ok(c) = netscan_storage::open(&self.db) {
                    let _ = netscan_storage::record_oui_update(
                        &c,
                        &info.sha256,
                        info.updated_at_utc as i64,
                        &info.sha256,
                    );
                }
                self.oui_status = format!(
                    "{} IEEE assignments · SHA-256 {}",
                    info.entries, info.sha256
                );
            }
            Message::Oui(Err(e)) => {
                self.working = false;
                self.oui_status = format!("OUI update failed: {e}");
            }
        }
    }
    fn start_monitor(&mut self) {
        let rows = self
            .devices
            .iter()
            .filter_map(|r| r.1.parse().ok().map(|ip| (r.0, ip)))
            .collect::<Vec<_>>();
        let db = self.db.clone();
        let (stop, mut rx) = watch::channel(false);
        self.monitor_stop = Some(stop);
        self.rt.spawn(async move {
            let Ok(c) = netscan_storage::open(&db) else { return };
            loop {
                for (id, ip) in &rows {
                    if *rx.borrow() { return; }
                    let latency = netscan_network::ping(*ip, 1000).await;
                    let _ = netscan_storage::record_sample(&c, *id, latency, if latency.is_some() { "online" } else { "unknown" });
                }
                tokio::select! { _ = tokio::time::sleep(std::time::Duration::from_secs(5)) => {}, _ = rx.changed() => if *rx.borrow() { return; } }
            }
        });
    }
}
impl Default for Dashboard {
    fn default() -> Self {
        let db = Self::db_path();
        if let Some(p) = db.parent() {
            let _ = std::fs::create_dir_all(p);
        }
        let _ = netscan_storage::open(&db);
        let russian = netscan_storage::open(&db)
            .ok()
            .and_then(|c| {
                c.query_row(
                    "SELECT value FROM user_settings WHERE key='language'",
                    [],
                    |r| r.get::<_, String>(0),
                )
                .ok()
            })
            .is_some_and(|v| v == "ru");
        let interfaces = netscan_network::interfaces().unwrap_or_default();
        let gateway = netscan_network::default_gateway();
        let scope = interfaces
            .iter()
            .find(|i| i.address.is_ipv4() && !i.is_loopback)
            .map(|i| format!("{}/{}", i.address, i.prefix_len))
            .unwrap_or_default();
        let (tx, rx) = mpsc::channel();
        let mut app = Self {
            page: Page::Dashboard,
            db,
            rt: Runtime::new().expect("Tokio runtime"),
            tx,
            rx,
            interfaces,
            gateway,
            devices: vec![],
            selected_device: None,
            detail_name: String::new(),
            detail_type: "Unknown".into(),
            detail_notes: String::new(),
            detail_tags: String::new(),
            detail_favorite: false,
            history: vec![],
            scope,
            target: "127.0.0.1".into(),
            ports: "22,53,80,443,8080".into(),
            dns_host: "example.com".into(),
            url: "https://example.com".into(),
            status: "Ready".into(),
            oui_status: "Local OUI database not checked".into(),
            port_results: vec![],
            dns_result: None,
            http_result: None,
            monitor_stop: None,
            russian,
            working: false,
        };
        app.refresh();
        app
    }
}
impl eframe::App for Dashboard {
    fn update(&mut self, ctx: &egui::Context, _: &mut eframe::Frame) {
        while let Ok(message) = self.rx.try_recv() {
            self.message(message);
        }
        let mut style = (*ctx.style()).clone();
        let mut visuals = egui::Visuals::dark();
        visuals.panel_fill = egui::Color32::from_rgb(13, 18, 28);
        visuals.window_fill = egui::Color32::from_rgb(19, 26, 39);
        visuals.faint_bg_color = egui::Color32::from_rgb(24, 33, 48);
        visuals.extreme_bg_color = egui::Color32::from_rgb(9, 13, 21);
        visuals.selection.bg_fill = egui::Color32::from_rgb(36, 104, 104);
        visuals.selection.stroke =
            egui::Stroke::new(1.0_f32, egui::Color32::from_rgb(91, 220, 190));
        visuals.widgets.inactive.bg_fill = egui::Color32::from_rgb(24, 33, 48);
        visuals.widgets.inactive.fg_stroke =
            egui::Stroke::new(1.0_f32, egui::Color32::from_rgb(177, 190, 207));
        visuals.widgets.hovered.bg_fill = egui::Color32::from_rgb(35, 49, 68);
        visuals.widgets.active.bg_fill = egui::Color32::from_rgb(32, 113, 108);
        visuals.widgets.open.bg_fill = egui::Color32::from_rgb(28, 41, 58);
        visuals.window_stroke = egui::Stroke::new(1.0_f32, egui::Color32::from_rgb(42, 55, 74));
        style.visuals = visuals;
        style.spacing.item_spacing = egui::vec2(10.0, 9.0);
        style.spacing.button_padding = egui::vec2(12.0, 8.0);
        style
            .text_styles
            .insert(egui::TextStyle::Heading, egui::FontId::proportional(27.0));
        ctx.set_style(style);
        ctx.request_repaint_after(std::time::Duration::from_millis(500));

        egui::SidePanel::left("nav")
            .exact_width(218.0)
            .frame(
                egui::Frame::side_top_panel(&ctx.style()).fill(egui::Color32::from_rgb(10, 15, 24)),
            )
            .show(ctx, |ui| {
                ui.add_space(12.0);
                ui.horizontal(|ui| {
                    ui.label(
                        egui::RichText::new("?")
                            .size(25.0)
                            .color(egui::Color32::from_rgb(91, 220, 190)),
                    );
                    ui.vertical(|ui| {
                        ui.label(egui::RichText::new("NETSCAN").strong().size(19.0));
                        ui.label(
                            egui::RichText::new("NETWORK INTELLIGENCE")
                                .small()
                                .color(egui::Color32::from_rgb(119, 142, 165)),
                        );
                    });
                });
                ui.add_space(18.0);
                for page in [
                    Page::Dashboard,
                    Page::Devices,
                    Page::Topology,
                    Page::Scanner,
                    Page::Monitoring,
                    Page::Diagnostics,
                    Page::Events,
                    Page::History,
                    Page::Profiles,
                    Page::Settings,
                ] {
                    if ui
                        .add_sized(
                            [ui.available_width(), 37.0],
                            egui::Button::new(page.label(self.russian)).selected(self.page == page),
                        )
                        .clicked()
                    {
                        self.page = page;
                    }
                }
                ui.with_layout(egui::Layout::bottom_up(egui::Align::LEFT), |ui| {
                    ui.separator();
                    ui.label(
                        egui::RichText::new(if self.working { "? Working" } else { "? Ready" })
                            .color(if self.working {
                                egui::Color32::from_rgb(244, 191, 92)
                            } else {
                                egui::Color32::from_rgb(91, 220, 190)
                            }),
                    );
                    ui.label(
                        egui::RichText::new(&self.status)
                            .small()
                            .color(egui::Color32::from_rgb(141, 158, 180)),
                    );
                });
            });

        egui::TopBottomPanel::top("page_header").show(ctx, |ui| {
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.label(
                    egui::RichText::new(self.page.label(self.russian))
                        .size(20.0)
                        .strong(),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(
                        egui::RichText::new(
                            self.gateway
                                .map(|g| g.to_string())
                                .unwrap_or_else(|| "Gateway unknown".into()),
                        )
                        .small()
                        .color(egui::Color32::from_rgb(147, 164, 185)),
                    );
                    ui.label(
                        egui::RichText::new("LOCAL NETWORK")
                            .small()
                            .color(egui::Color32::from_rgb(91, 220, 190)),
                    );
                });
            });
            ui.add_space(4.0);
        });

        egui::CentralPanel::default().show(ctx, |ui| {
            ui.add_space(8.0);
            if self.page == Page::Dashboard {
                ui.horizontal_wrapped(|ui| {
                    ui.label(egui::RichText::new("QUICK ACTIONS").small()
                        .color(egui::Color32::from_rgb(130, 150, 173)));
                    if ui.button("? Discover devices").clicked() { self.start_discovery(); }
                    if ui.button("? Scan ports").clicked() { self.page = Page::Scanner; }
                    if ui.button("? Diagnostics").clicked() { self.page = Page::Diagnostics; }
                    if ui.button("? Device inventory").clicked() { self.page = Page::Devices; }
                });
                ui.add_space(8.0);
            }
            let health = if self.page == Page::Dashboard {
                netscan_storage::open(&self.db).ok()
                    .and_then(|c| netscan_storage::health_inputs(&c).ok())
                    .map(|(known, online, latency, dns, http, changes)|
                        netscan_monitor::calculate_health(known, online, latency, dns, http, changes))
            } else { None };
            match self.page {
                Page::Dashboard => {
                    ui.horizontal_wrapped(|ui| {
                        card(ui, "Interfaces", self.interfaces.len().to_string());
                        card(ui, "Known devices", self.devices.len().to_string());
                        card(ui, "Saved scans", self.history.len().to_string());
                        card(ui, "Network health", health.as_ref().filter(|_| !self.devices.is_empty())
                            .map(|h| h.score.to_string()).unwrap_or_else(|| "Unknown".into()));
                    });
                    if let Some(h) = &health && !self.devices.is_empty() {
                        ui.label("Diagnostic trend only; this score is not a security rating.");
                        for reason in &h.reasons { ui.label(format!("? {reason}")); }
                    }
                    ui.separator();
                    ui.label(format!("Default gateway: {}", self.gateway.map(|g| g.to_string())
                        .unwrap_or_else(|| "unknown".into())));
                    ui.label("Local interfaces");
                    interface_table(ui, &self.interfaces);
                    ui.horizontal(|ui| {
                        ui.label("Authorized CIDR");
                        ui.text_edit_singleline(&mut self.scope);
                        if ui.add_enabled(!self.working, egui::Button::new("Discover devices")).clicked() {
                            self.start_discovery();
                        }
                    });
                }
                Page::Devices => {
                    ui.horizontal(|ui| {
                        ui.label(format!("{} devices", self.devices.len()));
                        if ui.button("Refresh").clicked() { self.refresh(); }
                    });
                    if let Some(id) = device_table(ui, &self.devices) {
                        self.selected_device = Some(id);
                        if let Ok(conn) = netscan_storage::open(&self.db)
                            && let Ok(Some((name, kind, notes, tags, favorite))) = netscan_storage::device_detail(&conn, id) {
                            self.detail_name = name.unwrap_or_default();
                            self.detail_type = kind;
                            self.detail_notes = notes.unwrap_or_default();
                            self.detail_tags = tags;
                            self.detail_favorite = favorite;
                        }
                        self.page = Page::DeviceDetail;
                    }
                }
                Page::DeviceDetail => {
                    if ui.button("? Back to devices").clicked() { self.page = Page::Devices; }
                    if let Some(id) = self.selected_device {
                        if let Some(row) = self.devices.iter().find(|r| r.0 == id) {
                            ui.heading(format!("{}  ?  {}", row.3.as_deref().unwrap_or("Unknown"), row.1));
                            ui.label(format!("MAC {}  ?  {}", row.2.as_deref().unwrap_or("unknown"),
                                row.4.as_deref().unwrap_or("vendor unknown")));
                        }
                        ui.add_space(8.0);
                        ui.horizontal(|ui| { ui.label("Custom name"); ui.text_edit_singleline(&mut self.detail_name); });
                        egui::ComboBox::from_label("Device type").selected_text(&self.detail_type).show_ui(ui, |ui| {
                            for kind in ["Computer", "Phone", "Router", "Server", "Printer", "IoT / Smart Home", "Television", "Gaming Console", "Unknown"] {
                                ui.selectable_value(&mut self.detail_type, kind.to_string(), kind);
                            }
                        });
                        ui.label("Notes");
                        ui.text_edit_multiline(&mut self.detail_notes);
                        ui.horizontal(|ui| {
                            ui.label("Tags"); ui.text_edit_singleline(&mut self.detail_tags);
                            ui.checkbox(&mut self.detail_favorite, "Favorite");
                        });
                        if ui.button("Save changes").clicked()
                            && let Ok(conn) = netscan_storage::open(&self.db) {
                            let _ = netscan_storage::update_device_details(&conn, id,
                                Some(&self.detail_name), Some(&self.detail_type), Some(&self.detail_notes),
                                Some(&self.detail_tags), Some(self.detail_favorite));
                            self.refresh();
                            self.status = format!("Device #{id} updated");
                        }
                    }
                }
                Page::Topology => {
                    ui.label("Observed nodes only; physical links are not inferred.");
                    for iface in &self.interfaces {
                        ui.label(format!("This computer  ?  {}  ?  {}", iface.name, iface.address));
                    }
                    for (_, ip, _, name, _, kind, _) in &self.devices {
                        ui.label(format!("{kind}  ?  {}  ?  {ip}", name.as_deref().unwrap_or("Unknown")));
                    }
                }
                Page::Scanner => {
                    ui.horizontal(|ui| {
                        ui.label("Target IP"); ui.text_edit_singleline(&mut self.target);
                        ui.label("Authorized CIDR"); ui.text_edit_singleline(&mut self.scope);
                    });
                    ui.horizontal(|ui| {
                        ui.label("TCP ports"); ui.text_edit_singleline(&mut self.ports);
                        if ui.add_enabled(!self.working, egui::Button::new("Run connect scan")).clicked() {
                            start_port_scan(self);
                        }
                    });
                    for result in &self.port_results {
                        if result.open {
                            ui.label(format!("TCP {} open  ?  {:.1} ms", result.port, result.latency_ms.unwrap_or_default()));
                        }
                    }
                }
                Page::Diagnostics => {
                    ui.horizontal(|ui| {
                        ui.label("DNS A / AAAA"); ui.text_edit_singleline(&mut self.dns_host);
                        if ui.add_enabled(!self.working, egui::Button::new("Resolve")).clicked() {
                            let host = self.dns_host.clone(); let tx = self.tx.clone(); self.working = true;
                            self.rt.spawn(async move { let _ = tx.send(Message::Dns(netscan_diagnostics::resolve_host(&host).await)); });
                        }
                    });
                    if let Some(result) = &self.dns_result {
                        ui.label(format!("{}  ?  {:.1} ms", result.query, result.elapsed_ms));
                        for address in &result.addresses { ui.monospace(address.to_string()); }
                    }
                    ui.separator();
                    ui.horizontal(|ui| {
                        ui.label("HTTP / HTTPS"); ui.text_edit_singleline(&mut self.url);
                        if ui.add_enabled(!self.working, egui::Button::new("Check URL")).clicked() {
                            let url = self.url.clone(); let tx = self.tx.clone(); self.working = true;
                            self.rt.spawn(async move { let _ = tx.send(Message::Http(netscan_diagnostics::check_http(&url, 5000).await)); });
                        }
                    });
                    if let Some(result) = &self.http_result {
                        ui.label(format!("HTTP {}  ?  {:.1} ms  ?  {} redirects", result.status, result.elapsed_ms, result.redirects));
                        ui.hyperlink_to(&result.final_url, &result.final_url);
                        if let Some(tls) = &result.tls {
                            ui.label(format!("TLS {}  ?  expires UTC {}  ?  expired {}", tls.subject, tls.expires_at_utc, tls.expired));
                        }
                        if let Some(error) = &result.tls_error { ui.label(format!("TLS details unavailable: {error}")); }
                    }
                }
                Page::Monitoring => {
                    ui.label("Samples are collected every five seconds. ICMP silence remains Unknown.");
                    if let Some(stop) = self.monitor_stop.take() {
                        if ui.button("Stop monitoring").clicked() {
                            let _ = stop.send(true); self.status = "Monitoring stopped".into();
                        } else { self.monitor_stop = Some(stop); }
                    } else if ui.button("Start monitoring").clicked() {
                        self.start_monitor(); self.status = "Monitoring active".into();
                    }
                    if let Ok(conn) = netscan_storage::open(&self.db)
                        && let Ok(points) = netscan_storage::latency_history(&conn, 120)
                        && !points.is_empty() {
                        let line = egui_plot::Line::new(egui_plot::PlotPoints::from(points)).name("Average latency (ms)");
                        egui_plot::Plot::new("latency_history").height(240.0).show(ui, |plot| plot.line(line));
                    }
                }
                Page::Events => {
                    ui.label("Recent network and diagnostic events");
                    if let Ok(conn) = netscan_storage::open(&self.db)
                        && let Ok(mut statement) = conn.prepare("SELECT event_type,severity,description,created_at FROM events ORDER BY created_at DESC LIMIT 100")
                        && let Ok(rows) = statement.query_map([], |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?, row.get::<_, String>(2)?, row.get::<_, i64>(3)?))) {
                        for row in rows.flatten() { ui.label(format!("{}  ?  {}  ?  {}  ?  UTC {}", row.1, row.0, row.2, row.3)); }
                    }
                }
                Page::History => {
                    if ui.button("Refresh history").clicked() { self.refresh(); }
                    ui.heading("Discovery and port scans");
                    for (id, status, count) in &self.history { ui.label(format!("Scan #{id}  ?  {status}  ?  {count} device(s)")); }
                    ui.separator(); ui.heading("Diagnostics");
                    if let Ok(conn) = netscan_storage::open(&self.db)
                        && let Ok(rows) = netscan_storage::diagnostic_rows(&conn) {
                        for (_, kind, target, status, elapsed, _, error, _) in rows {
                            ui.label(format!("{kind} {target}  ?  {status}  ?  {} {}", elapsed.map(|v| format!("{v:.1} ms")).unwrap_or_default(), error.unwrap_or_default()));
                        }
                    }
                }
                Page::Profiles => {
                    ui.label("Built-in TCP scan profiles");
                    for (name, description, ports) in [
                        ("Basic", "Common administration and web services", "22,53,80,443"),
                        ("Infrastructure", "Common infrastructure services", "22,53,80,443,445,3389"),
                        ("Web Services", "HTTP and alternate web services", "80,443,8000,8080,8443"),
                    ] {
                        egui::Frame::group(ui.style()).show(ui, |ui| {
                            ui.strong(name); ui.label(description); ui.monospace(ports);
                            if ui.button("Use profile in scanner").clicked() { self.ports = ports.into(); self.page = Page::Scanner; }
                        });
                    }
                }
                Page::Settings => {
                    ui.horizontal(|ui| {
                        ui.label("Language / ????");
                        if ui.selectable_label(!self.russian, "English").clicked() { self.russian = false; persist_setting(&self.db, "language", "en"); }
                        if ui.selectable_label(self.russian, "???????").clicked() { self.russian = true; persist_setting(&self.db, "language", "ru"); }
                    });
                    ui.label(format!("Database: {}", self.db.display()));
                    ui.label("Discovery accepts private or loopback CIDRs up to 1024 addresses.");
                    ui.separator(); ui.heading("IEEE OUI database"); ui.label(&self.oui_status);
                    if ui.add_enabled(!self.working, egui::Button::new("Update from IEEE")).clicked() {
                        let path = self.db.parent().unwrap_or(std::path::Path::new(".")).join("oui.csv");
                        let tx = self.tx.clone(); self.working = true;
                        self.rt.spawn(async move { let _ = tx.send(Message::Oui(netscan_device_intel::update(path).await)); });
                    }
                }
            }
        });
    }
}

fn start_port_scan(app: &mut Dashboard) {
    let ip = match app.target.parse::<std::net::IpAddr>() {
        Ok(ip) => ip,
        Err(error) => {
            app.status = format!("Invalid IP: {error}");
            return;
        }
    };
    let scope = match netscan_network::validate_scope(&app.scope) {
        Ok(scope) if scope.contains(&ip) => app.scope.clone(),
        Ok(_) => {
            app.status = "Target is outside the authorized CIDR".into();
            return;
        }
        Err(error) => {
            app.status = error;
            return;
        }
    };
    let ports = match netscan_scanner::parse_ports(&app.ports) {
        Ok(ports) => ports,
        Err(error) => {
            app.status = error;
            return;
        }
    };
    let tx = app.tx.clone();
    let db = app.db.clone();
    app.working = true;
    app.rt.spawn(async move {
        let results = netscan_scanner::scan(ip, &ports, 500, 16).await;
        let saved = results
            .iter()
            .map(|r| (r.port, r.open, r.latency_ms))
            .collect::<Vec<_>>();
        let result = netscan_storage::open(&db)
            .and_then(|mut conn| {
                netscan_storage::save_port_scan(&mut conn, &scope, ip, &saved)?;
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
                Ok(())
            })
            .map_err(|error| error.to_string())
            .map(|_| (ip.to_string(), results));
        let _ = tx.send(Message::Ports(result));
    });
}
fn card(ui: &mut egui::Ui, title: &str, value: String) {
    egui::Frame::group(ui.style())
        .fill(egui::Color32::from_rgb(20, 28, 41))
        .stroke(egui::Stroke::new(
            1.0_f32,
            egui::Color32::from_rgb(40, 54, 73),
        ))
        .inner_margin(egui::Margin::same(14.0))
        .show(ui, |ui| {
            ui.set_min_width(156.);
            ui.label(
                egui::RichText::new(title)
                    .small()
                    .color(egui::Color32::from_rgb(149, 166, 187)),
            );
            ui.label(
                egui::RichText::new(value)
                    .size(25.0)
                    .strong()
                    .color(egui::Color32::from_rgb(226, 237, 247)),
            );
        });
}
fn interface_table(ui: &mut egui::Ui, rows: &[netscan_core::NetworkInterface]) {
    egui::Grid::new("ifaces").striped(true).show(ui, |ui| {
        ui.strong("Name");
        ui.strong("Address");
        ui.strong("Prefix");
        ui.end_row();
        for i in rows {
            ui.label(&i.name);
            ui.monospace(i.address.to_string());
            ui.label(format!("/{}", i.prefix_len));
            ui.end_row();
        }
    });
}
fn device_table(ui: &mut egui::Ui, rows: &[netscan_storage::DeviceRow]) -> Option<i64> {
    let mut selected = None;
    egui::ScrollArea::both().show(ui, |ui| {
        egui::Grid::new("devices").striped(true).show(ui, |ui| {
            for h in [
                "IP",
                "MAC",
                "Hostname / name",
                "Vendor",
                "Type",
                "Last seen (UTC)",
            ] {
                ui.strong(h);
            }
            ui.end_row();
            for (id, ip, mac, name, vendor, kind, seen) in rows {
                if ui.selectable_label(false, ip).clicked() {
                    selected = Some(*id);
                }
                ui.monospace(mac.as_deref().unwrap_or("—"));
                ui.label(name.as_deref().unwrap_or("Unknown"));
                ui.label(vendor.as_deref().unwrap_or("Unknown"));
                ui.label(kind);
                ui.label(seen.to_string());
                ui.end_row();
            }
        });
    });
    selected
}
fn persist_setting(db: &std::path::Path, key: &str, value: &str) {
    if let Ok(c) = netscan_storage::open(db) {
        let _=c.execute("INSERT INTO user_settings(key,value) VALUES(?1,?2) ON CONFLICT(key) DO UPDATE SET value=excluded.value",[key,value]);
    }
}
fn main() -> eframe::Result<()> {
    eframe::run_native(
        "NetScan",
        eframe::NativeOptions::default(),
        Box::new(|_| Ok(Box::<Dashboard>::default())),
    )
}
