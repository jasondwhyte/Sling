use crate::model::{service_name, EngineSnapshot, HostAnnotation};
use serde::Serialize;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Serialize)]
struct ExportHostRow {
    ip: String,
    group: String,
    status: String,
    probe: String,
    rtt_ms: Option<f32>,
    min_rtt_ms: Option<f32>,
    avg_rtt_ms: Option<f32>,
    max_rtt_ms: Option<f32>,
    jitter_ms: f32,
    loss_pct: f32,
    sent: u64,
    received: u64,
    hostname: Option<String>,
    alias: Option<String>,
    pinned: bool,
    mac: Option<String>,
    vendor: Option<String>,
    device_kind: String,
    open_ports: Vec<u16>,
    services: Vec<String>,
}

#[derive(Debug, Serialize)]
struct ExportReport {
    tool: &'static str,
    version: &'static str,
    exported_unix_secs: u64,
    profile_id: String,
    total_targets: usize,
    alive: usize,
    degraded: usize,
    down: usize,
    median_rtt_ms: Option<f32>,
    hosts: Vec<ExportHostRow>,
}

fn collect_rows(
    snap: &EngineSnapshot,
    annotations: &HashMap<String, HostAnnotation>,
    only_seen_or_explicit: bool,
) -> Vec<ExportHostRow> {
    let mut rows = Vec::new();
    for ip in &snap.host_order {
        let Some(h) = snap.hosts.get(ip) else {
            continue;
        };
        if only_seen_or_explicit && !h.ever_seen && !h.is_explicit_endpoint {
            continue;
        }
        let key = ip.to_string();
        let ann = annotations.get(&key);
        rows.push(ExportHostRow {
            ip: key,
            group: h.group_name.clone(),
            status: h.status.label().to_string(),
            probe: h.probe_method.badge().to_string(),
            rtt_ms: h.last_rtt_ms.map(round2),
            min_rtt_ms: h.min_rtt_ms.map(round2),
            avg_rtt_ms: h.avg_rtt_ms.map(round2),
            max_rtt_ms: h.max_rtt_ms.map(round2),
            jitter_ms: round2(h.jitter_ms),
            loss_pct: round2(h.recent_loss_pct()),
            sent: h.sent_count,
            received: h.recv_count,
            hostname: h.hostname.clone(),
            alias: ann.and_then(|a| a.alias.clone()),
            pinned: ann.map(|a| a.pinned).unwrap_or(false),
            mac: h.mac.clone(),
            vendor: h.vendor.clone(),
            device_kind: h.device_kind.label().to_string(),
            open_ports: h.open_ports.clone(),
            services: h
                .open_ports
                .iter()
                .map(|&p| format!("{}:{}", p, service_name(p)))
                .collect(),
        });
    }
    rows
}

fn round2(v: f32) -> f32 {
    (v * 100.0).round() / 100.0
}

fn unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn build_json_export(
    snap: &EngineSnapshot,
    annotations: &HashMap<String, HostAnnotation>,
    only_seen_or_explicit: bool,
) -> Result<String, String> {
    let report = ExportReport {
        tool: "Sling",
        version: env!("CARGO_PKG_VERSION"),
        exported_unix_secs: unix_secs(),
        profile_id: snap.profile_id.clone(),
        total_targets: snap.total_targets,
        alive: snap.alive_count,
        degraded: snap.degraded_count,
        down: snap.down_count,
        median_rtt_ms: snap.median_rtt_ms.map(round2),
        hosts: collect_rows(snap, annotations, only_seen_or_explicit),
    };
    serde_json::to_string_pretty(&report).map_err(|e| format!("JSON serialize error: {}", e))
}

pub fn build_csv_export(
    snap: &EngineSnapshot,
    annotations: &HashMap<String, HostAnnotation>,
    only_seen_or_explicit: bool,
) -> String {
    let rows = collect_rows(snap, annotations, only_seen_or_explicit);
    let mut out = String::from(
        "ip,group,status,probe,rtt_ms,min_rtt_ms,avg_rtt_ms,max_rtt_ms,jitter_ms,loss_pct,hostname,alias,pinned,mac,vendor,device_kind,services\n",
    );
    for r in rows {
        let fields = [
            r.ip,
            r.group,
            r.status,
            r.probe,
            opt_f32(r.rtt_ms),
            opt_f32(r.min_rtt_ms),
            opt_f32(r.avg_rtt_ms),
            opt_f32(r.max_rtt_ms),
            format!("{:.2}", r.jitter_ms),
            format!("{:.1}", r.loss_pct),
            r.hostname.unwrap_or_default(),
            r.alias.unwrap_or_default(),
            if r.pinned { "true".into() } else { "false".into() },
            r.mac.unwrap_or_default(),
            r.vendor.unwrap_or_default(),
            r.device_kind,
            r.services.join(" "),
        ];
        for (i, f) in fields.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(&csv_escape(f));
        }
        out.push('\n');
    }
    out
}

pub fn build_single_host_json(
    snap: &EngineSnapshot,
    annotations: &HashMap<String, HostAnnotation>,
    ip: std::net::IpAddr,
) -> String {
    let mut filtered = snap.clone();
    filtered.host_order = vec![ip];
    let rows = collect_rows(&filtered, annotations, false);
    if let Some(first) = rows.first() {
        serde_json::to_string_pretty(first).unwrap_or_else(|_| "{}".to_string())
    } else {
        "{}".to_string()
    }
}

pub fn write_export_file(base_dir: &Path, ext: &str, contents: &str) -> Result<PathBuf, String> {
    let ts = unix_secs();
    let filename = format!("sling-export-{}.{}", ts, ext);
    let target = if base_dir.as_os_str().is_empty() {
        PathBuf::from(&filename)
    } else {
        base_dir.join(&filename)
    };
    fs::write(&target, contents).map_err(|e| format!("Failed to write {}: {}", target.display(), e))?;
    Ok(target)
}

fn opt_f32(v: Option<f32>) -> String {
    v.map(|x| format!("{:.2}", x)).unwrap_or_default()
}

fn csv_escape(s: &str) -> String {
    if s.contains(',') || s.contains('"') || s.contains('\n') || s.contains('\r') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}
