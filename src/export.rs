use crate::model::{service_name, EngineSnapshot, HostAnnotation, HostTelemetry};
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
    /// Label typed alongside the target in the profile (e.g. `1.1.1.1 # Cloudflare`).
    label: Option<String>,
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

fn row_for_host(
    h: &HostTelemetry,
    annotations: &HashMap<String, HostAnnotation>,
) -> ExportHostRow {
    let key = h.ip.to_string();
    let ann = annotations.get(&key);
    ExportHostRow {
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
        label: h.input_label.clone(),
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
    }
}

fn collect_rows(
    snap: &EngineSnapshot,
    annotations: &HashMap<String, HostAnnotation>,
    only_seen_or_explicit: bool,
) -> Vec<ExportHostRow> {
    snap.host_order
        .iter()
        .filter_map(|ip| snap.hosts.get(ip))
        .filter(|h| !only_seen_or_explicit || h.ever_seen || h.is_explicit_endpoint)
        .map(|h| row_for_host(h, annotations))
        .collect()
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
        "ip,group,status,probe,rtt_ms,min_rtt_ms,avg_rtt_ms,max_rtt_ms,jitter_ms,loss_pct,hostname,alias,label,pinned,mac,vendor,device_kind,services\n",
    );
    for r in rows {
        // (value, is_free_text). Free-text columns may carry network-supplied or
        // user-supplied strings and get spreadsheet formula neutralisation.
        let fields: [(String, bool); 18] = [
            (r.ip, false),
            (r.group, true),
            (r.status, false),
            (r.probe, false),
            (opt_f32(r.rtt_ms), false),
            (opt_f32(r.min_rtt_ms), false),
            (opt_f32(r.avg_rtt_ms), false),
            (opt_f32(r.max_rtt_ms), false),
            (format!("{:.2}", r.jitter_ms), false),
            (format!("{:.1}", r.loss_pct), false),
            (r.hostname.unwrap_or_default(), true),
            (r.alias.unwrap_or_default(), true),
            (r.label.unwrap_or_default(), true),
            (r.pinned.to_string(), false),
            (r.mac.unwrap_or_default(), false),
            (r.vendor.unwrap_or_default(), true),
            (r.device_kind, false),
            (r.services.join(" "), true),
        ];
        for (i, (f, free_text)) in fields.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            if *free_text {
                out.push_str(&csv_escape_text(f));
            } else {
                out.push_str(&csv_escape(f));
            }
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
    match snap.hosts.get(&ip) {
        Some(h) => serde_json::to_string_pretty(&row_for_host(h, annotations))
            .unwrap_or_else(|_| "{}".to_string()),
        None => "{}".to_string(),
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

/// RFC 4180 quoting: wrap in quotes when the field contains a delimiter, quote or newline.
fn csv_escape(s: &str) -> String {
    if s.contains(',') || s.contains('"') || s.contains('\n') || s.contains('\r') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

/// CSV escaping for free-text fields that may come from the network (mDNS, NetBIOS,
/// reverse DNS, OUI) or the user. A leading `=`, `+`, `-`, `@`, tab or carriage return
/// would let a spreadsheet interpret the cell as a formula, so prefix it with `'`
/// before the normal quoting rules apply.
fn csv_escape_text(s: &str) -> String {
    if s.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        csv_escape(&format!("'{}", s))
    } else {
        csv_escape(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{GroupAccent, HostTelemetry, ProbeMethod, TargetEntry};
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::Instant;

    #[test]
    fn csv_escape_keeps_rfc4180_rules() {
        assert_eq!(csv_escape("plain"), "plain");
        assert_eq!(csv_escape("a,b"), "\"a,b\"");
        assert_eq!(csv_escape("say \"hi\""), "\"say \"\"hi\"\"\"");
        assert_eq!(csv_escape("line\nbreak"), "\"line\nbreak\"");
        assert_eq!(csv_escape(""), "");
        // Internal numeric columns are never formula-neutralised.
        assert_eq!(csv_escape("-1.00"), "-1.00");
    }

    #[test]
    fn csv_escape_text_neutralises_formula_prefixes() {
        assert_eq!(csv_escape_text("=1+1"), "'=1+1");
        assert_eq!(csv_escape_text("+SUM(A1)"), "'+SUM(A1)");
        assert_eq!(csv_escape_text("-2+3"), "'-2+3");
        assert_eq!(csv_escape_text("@cmd"), "'@cmd");
        assert_eq!(csv_escape_text("\tTAB"), "'\tTAB");
        // Carriage return also triggers quoting after the prefix is added.
        assert_eq!(csv_escape_text("\rCR"), "\"'\rCR\"");
        // Prefix first, then normal quoting rules.
        assert_eq!(
            csv_escape_text("=HYPERLINK(\"http://x\",\"y\")"),
            "\"'=HYPERLINK(\"\"http://x\"\",\"\"y\"\")\""
        );
        // Harmless text is untouched; dangerous chars mid-string are fine.
        assert_eq!(csv_escape_text("nas-01.lan"), "nas-01.lan");
        assert_eq!(csv_escape_text("a,b"), "\"a,b\"");
        assert_eq!(csv_escape_text(""), "");
    }

    fn snapshot_with_hosts() -> (EngineSnapshot, IpAddr, IpAddr) {
        let now = Instant::now();
        let a = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
        let b = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20));
        let mut snap = EngineSnapshot {
            profile_id: "p".into(),
            ..Default::default()
        };
        for (ip, explicit, label) in [(a, true, Some("Cloudflare")), (b, false, None)] {
            let mut h = HostTelemetry::from_entry(&TargetEntry {
                ip,
                group_name: "=Edge".into(),
                group_index: 0,
                group_accent: GroupAccent::Cyan,
                is_explicit_endpoint: explicit,
                input_label: label.map(str::to_string),
                sector_slot: 0.5,
            });
            h.record_probe(Some(12.345), ProbeMethod::Icmp, now);
            snap.hosts.insert(ip, h);
            snap.host_order.push(ip);
        }
        let hb = snap.hosts.get_mut(&b).unwrap();
        hb.hostname = Some("@evil".into());
        hb.vendor = Some("-Vendor, Inc".into());
        hb.open_ports = vec![22];
        (snap, a, b)
    }

    #[test]
    fn single_host_json_exports_only_that_host() {
        let (snap, a, _b) = snapshot_with_hosts();
        let mut annotations = HashMap::new();
        annotations.insert(
            a.to_string(),
            HostAnnotation {
                alias: Some("edge-1".into()),
                pinned: true,
            },
        );
        let json = build_single_host_json(&snap, &annotations, a);
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(v["ip"], "1.1.1.1");
        assert_eq!(v["group"], "=Edge");
        assert_eq!(v["status"], "Online");
        assert_eq!(v["alias"], "edge-1");
        assert_eq!(v["label"], "Cloudflare");
        assert_eq!(v["pinned"], true);
        assert!(v["hostname"].is_null());
        assert!((v["rtt_ms"].as_f64().unwrap() - 12.35).abs() < 1e-6);
        assert_eq!(v["sent"], 1);
        assert_eq!(v["received"], 1);

        let missing = build_single_host_json(&snap, &annotations, "10.9.9.9".parse().unwrap());
        assert_eq!(missing, "{}");
    }

    #[test]
    fn csv_export_neutralises_free_text_columns() {
        let (snap, _a, _b) = snapshot_with_hosts();
        let csv = build_csv_export(&snap, &HashMap::new(), false);
        let lines: Vec<&str> = csv.lines().collect();
        assert_eq!(lines.len(), 3);
        assert!(lines[0].contains(",alias,label,pinned,"));
        assert_eq!(
            lines[2],
            "192.168.1.20,'=Edge,Online,ICMP,12.35,12.35,12.35,12.35,0.00,0.0,'@evil,,,false,,\"'-Vendor, Inc\",Host,22:SSH"
        );
        assert!(lines[1].contains(",Cloudflare,"));
    }
}
