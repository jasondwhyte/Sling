use serde::{Deserialize, Deserializer, Serialize};
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr};
use std::time::Instant;

pub const RTT_HISTORY_LEN: usize = 96;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LensMode {
    #[default]
    Split,
    Radar,
    Wafers,
    Table,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThemeMode {
    #[default]
    Obsidian,
    Daylight,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GroupAccent {
    #[default]
    Cyan,
    Emerald,
    Violet,
    Amber,
    Rose,
    Blue,
}

impl GroupAccent {
    pub const ALL: [GroupAccent; 6] = [
        GroupAccent::Cyan,
        GroupAccent::Emerald,
        GroupAccent::Violet,
        GroupAccent::Amber,
        GroupAccent::Rose,
        GroupAccent::Blue,
    ];

    pub fn rgb(self) -> [u8; 3] {
        match self {
            GroupAccent::Cyan => [6, 182, 212],
            GroupAccent::Emerald => [16, 185, 129],
            GroupAccent::Violet => [139, 92, 246],
            GroupAccent::Amber => [245, 158, 11],
            GroupAccent::Rose => [244, 63, 94],
            GroupAccent::Blue => [59, 130, 246],
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkGroup {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub accent: GroupAccent,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Raw target specs: CIDRs ("192.168.1.0/24"), IP ranges ("10.0.0.1-50"),
    /// single IPs ("1.1.1.1"), or hostnames ("dns.quad9.net").
    pub targets: Vec<String>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Profile {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub groups: Vec<NetworkGroup>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HostAnnotation {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alias: Option<String>,
    #[serde(default)]
    pub pinned: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    #[serde(default = "default_version")]
    pub schema_version: u32,
    #[serde(default)]
    pub theme: ThemeMode,
    #[serde(default)]
    pub lens: LensMode,
    #[serde(default)]
    pub active_profile_id: String,
    #[serde(default = "default_live_interval_ms")]
    pub live_interval_ms: u64,
    #[serde(default = "default_sweep_interval_secs")]
    pub background_sweep_secs: u64,
    #[serde(default)]
    pub profiles: Vec<Profile>,
    /// Per-host aliases / pins. Stored on disk as a JSON object keyed by the IP's string form;
    /// keys that do not parse as an IP address are skipped on load instead of failing the file.
    #[serde(default, deserialize_with = "deserialize_annotations")]
    pub annotations: HashMap<IpAddr, HostAnnotation>,
    /// Probe a handful of well-known TCP ports on discovered hosts to infer device badges.
    /// Hostname / MAC / vendor discovery runs regardless.
    #[serde(default = "default_true")]
    pub service_scan: bool,
    /// During discovery sweeps, try a quick TCP connect (443/80/22/445) on addresses that did
    /// not answer ICMP, to find hosts behind ICMP-blocking firewalls.
    #[serde(default = "default_true")]
    pub tcp_sweep_fallback: bool,
    /// Self-update from GitHub Releases.
    #[serde(default)]
    pub updates: UpdateSettings,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UpdateSettings {
    /// Look for a newer build at startup and every few hours.
    #[serde(default = "default_true")]
    pub auto_check: bool,
    /// GitHub token sent with update requests; needed while the repository is private.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub github_token: String,
}

impl Default for UpdateSettings {
    fn default() -> Self {
        Self {
            auto_check: true,
            github_token: String::new(),
        }
    }
}

/// Environment variable that supplies the update token when the config has none.
pub const UPDATE_TOKEN_ENV: &str = "SLING_GITHUB_TOKEN";

impl UpdateSettings {
    /// The token to send: the configured one, else `SLING_GITHUB_TOKEN`, else none.
    pub fn token(&self) -> Option<String> {
        let configured = self.github_token.trim();
        if !configured.is_empty() {
            return Some(configured.to_string());
        }
        std::env::var(UPDATE_TOKEN_ENV)
            .ok()
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty())
    }
}

/// Deserialize the annotation map, dropping entries whose key is not a valid IP address so a
/// single bad key never makes the whole config unloadable.
fn deserialize_annotations<'de, D>(deserializer: D) -> Result<HashMap<IpAddr, HostAnnotation>, D::Error>
where
    D: Deserializer<'de>,
{
    let raw = HashMap::<String, HostAnnotation>::deserialize(deserializer)?;
    Ok(raw
        .into_iter()
        .filter_map(|(k, v)| k.trim().parse::<IpAddr>().ok().map(|ip| (ip, v)))
        .collect())
}

fn default_version() -> u32 {
    1
}

fn default_live_interval_ms() -> u64 {
    1000
}

fn default_sweep_interval_secs() -> u64 {
    45
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostStatus {
    Unknown,
    Alive,
    Degraded,
    Down,
}

impl HostStatus {
    pub fn is_reachable(self) -> bool {
        matches!(self, HostStatus::Alive | HostStatus::Degraded)
    }

    pub fn label(self) -> &'static str {
        match self {
            HostStatus::Unknown => "Idle",
            HostStatus::Alive => "Online",
            HostStatus::Degraded => "Degraded",
            HostStatus::Down => "Offline",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeMethod {
    None,
    Icmp,
    TcpSyn,
    TcpRst,
}

impl ProbeMethod {
    pub fn badge(self) -> &'static str {
        match self {
            ProbeMethod::None => "--",
            ProbeMethod::Icmp => "ICMP",
            ProbeMethod::TcpSyn => "TCP",
            ProbeMethod::TcpRst => "TCP-RST",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceKind {
    Unknown,
    Router,
    Server,
    Windows,
    Web,
    Nas,
    Printer,
    Media,
    Beacon,
}

impl DeviceKind {
    pub fn label(self) -> &'static str {
        match self {
            DeviceKind::Unknown => "Host",
            DeviceKind::Router => "Gateway / Router",
            DeviceKind::Server => "Linux / SSH",
            DeviceKind::Windows => "Windows",
            DeviceKind::Web => "Web Service",
            DeviceKind::Nas => "NAS / Storage",
            DeviceKind::Printer => "Printer",
            DeviceKind::Media => "Camera / Media",
            DeviceKind::Beacon => "WAN Beacon",
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct RttSample {
    /// Milliseconds, or None when the probe timed out / dropped.
    pub rtt_ms: Option<f32>,
}

/// Unique identity for a resolved target inside a profile.
#[derive(Debug, Clone)]
pub struct TargetEntry {
    pub ip: IpAddr,
    pub group_name: String,
    pub group_index: usize,
    pub group_accent: GroupAccent,
    /// True if added explicitly as an endpoint/hostname rather than via a multi-host CIDR block.
    pub is_explicit_endpoint: bool,
    /// Optional label from the input (e.g., FQDN or comment).
    pub input_label: Option<String>,
    /// Deterministic angular slot [0.0, 1.0) inside its group's radar sector.
    pub sector_slot: f32,
}

/// Represents a 16x16 /24 wafer slice belonging to a group.
#[derive(Debug, Clone)]
pub struct WaferBlock {
    pub group_name: String,
    pub group_accent: GroupAccent,
    pub title: String,
    pub base_octets: [u8; 3],
    pub active_mask: [bool; 256],
}

impl WaferBlock {
    pub fn ip_at(&self, last_octet: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(
            self.base_octets[0],
            self.base_octets[1],
            self.base_octets[2],
            last_octet,
        ))
    }
}

#[derive(Debug, Clone)]
pub struct EndpointCardGroup {
    pub group_name: String,
    pub group_accent: GroupAccent,
    pub ips: Vec<IpAddr>,
}

#[derive(Debug, Clone)]
pub struct CompiledProfile {
    pub profile_id: String,
    pub group_meta: Vec<(String, String, GroupAccent)>,
    pub targets: Vec<TargetEntry>,
    pub wafers: Vec<WaferBlock>,
    pub endpoint_groups: Vec<EndpointCardGroup>,
    pub unresolved_specs: Vec<(String, String)>,
    /// Compiled with DNS disabled and at least one hostname-like spec was left unresolved,
    /// so a DNS-enabled compile could add targets.
    pub needs_dns: bool,
}

#[derive(Debug, Clone)]
pub struct HostTelemetry {
    pub ip: IpAddr,
    pub group_name: String,
    pub group_index: usize,
    pub group_accent: GroupAccent,
    pub is_explicit_endpoint: bool,
    pub input_label: Option<String>,
    pub sector_slot: f32,

    pub status: HostStatus,
    pub probe_method: ProbeMethod,
    pub last_rtt_ms: Option<f32>,
    pub min_rtt_ms: Option<f32>,
    pub max_rtt_ms: Option<f32>,
    pub avg_rtt_ms: Option<f32>,
    pub jitter_ms: f32,
    pub sent_count: u64,
    pub recv_count: u64,
    pub consecutive_losses: u32,
    pub history: VecDeque<RttSample>,
    pub last_reply_at: Option<Instant>,
    pub last_probe_at: Option<Instant>,
    pub ever_seen: bool,

    // Enrichment fields
    pub enriched: bool,
    pub enriching: bool,
    /// When the last enrichment result was applied; drives periodic re-enrichment.
    pub enriched_at: Option<Instant>,
    /// Bumped when the address is found to belong to a different device (its MAC changed);
    /// an enrichment started before that is stale and is discarded.
    pub identity_epoch: u32,
    pub hostname: Option<String>,
    pub mac: Option<String>,
    pub vendor: Option<String>,
    pub open_ports: Vec<u16>,
    pub device_kind: DeviceKind,
}

impl HostTelemetry {
    pub fn from_entry(entry: &TargetEntry) -> Self {
        let initial_kind = if entry.is_explicit_endpoint && !is_private_ip(entry.ip) {
            DeviceKind::Beacon
        } else {
            DeviceKind::Unknown
        };
        Self {
            ip: entry.ip,
            group_name: entry.group_name.clone(),
            group_index: entry.group_index,
            group_accent: entry.group_accent,
            is_explicit_endpoint: entry.is_explicit_endpoint,
            input_label: entry.input_label.clone(),
            sector_slot: entry.sector_slot,
            status: HostStatus::Unknown,
            probe_method: ProbeMethod::None,
            last_rtt_ms: None,
            min_rtt_ms: None,
            max_rtt_ms: None,
            avg_rtt_ms: None,
            jitter_ms: 0.0,
            sent_count: 0,
            recv_count: 0,
            consecutive_losses: 0,
            history: VecDeque::with_capacity(RTT_HISTORY_LEN),
            last_reply_at: None,
            last_probe_at: None,
            ever_seen: false,
            enriched: false,
            enriching: false,
            enriched_at: None,
            identity_epoch: 0,
            // Only discovered names (mDNS, NetBIOS, reverse DNS) belong here; the user's
            // label stays in `input_label` so it is never mistaken for a discovered name.
            hostname: None,
            mac: None,
            vendor: None,
            open_ports: Vec::new(),
            device_kind: initial_kind,
        }
    }

    pub fn record_probe(&mut self, rtt_ms: Option<f32>, method: ProbeMethod, now: Instant) -> bool {
        let was_ever_seen = self.ever_seen;
        self.sent_count = self.sent_count.saturating_add(1);
        self.last_probe_at = Some(now);

        if self.history.len() == RTT_HISTORY_LEN {
            self.history.pop_front();
        }
        self.history.push_back(RttSample { rtt_ms });

        match rtt_ms {
            Some(rtt) => {
                let rtt = rtt.max(0.05);
                if let Some(prev) = self.last_rtt_ms {
                    // RFC 3550 EWMA jitter estimate
                    let diff = (rtt - prev).abs();
                    self.jitter_ms = self.jitter_ms + (diff - self.jitter_ms) / 8.0;
                }
                self.recv_count = self.recv_count.saturating_add(1);
                self.consecutive_losses = 0;
                self.last_rtt_ms = Some(rtt);
                self.probe_method = method;
                self.last_reply_at = Some(now);
                self.ever_seen = true;

                self.min_rtt_ms = Some(match self.min_rtt_ms {
                    Some(m) => m.min(rtt),
                    None => rtt,
                });
                self.max_rtt_ms = Some(match self.max_rtt_ms {
                    Some(m) => m.max(rtt),
                    None => rtt,
                });

                let mut sum = 0.0f32;
                let mut cnt = 0u32;
                for s in &self.history {
                    if let Some(v) = s.rtt_ms {
                        sum += v;
                        cnt += 1;
                    }
                }
                if cnt > 0 {
                    self.avg_rtt_ms = Some(sum / cnt as f32);
                }

                let loss = self.recent_loss_pct();
                self.status = if loss >= 15.0 || rtt >= 180.0 {
                    HostStatus::Degraded
                } else {
                    HostStatus::Alive
                };
            }
            None => {
                self.consecutive_losses = self.consecutive_losses.saturating_add(1);
                if self.ever_seen || self.is_explicit_endpoint {
                    if self.consecutive_losses >= 3 {
                        self.status = HostStatus::Down;
                    } else if self.status == HostStatus::Alive {
                        self.status = HostStatus::Degraded;
                    } else if self.is_explicit_endpoint && self.recv_count == 0 {
                        self.status = HostStatus::Down;
                    }
                }
            }
        }

        !was_ever_seen && self.ever_seen
    }

    pub fn recent_loss_pct(&self) -> f32 {
        if self.history.is_empty() {
            return 0.0;
        }
        let window = self.history.iter().rev().take(20);
        let mut total = 0usize;
        let mut lost = 0usize;
        for s in window {
            total += 1;
            if s.rtt_ms.is_none() {
                lost += 1;
            }
        }
        if total == 0 {
            0.0
        } else {
            (lost as f32 / total as f32) * 100.0
        }
    }

    /// Re-derive `device_kind` from what is currently known about the host (ports, vendor,
    /// discovered hostname, falling back to the user's label).
    pub fn refresh_device_kind(&mut self) {
        self.device_kind = classify_device(
            self.ip,
            self.is_explicit_endpoint,
            &self.open_ports,
            self.vendor.as_deref(),
            self.hostname.as_deref().or(self.input_label.as_deref()),
        );
    }

    /// Best human-facing name: user alias, then the label typed with the target,
    /// then a discovered hostname. User-supplied names always win over the network.
    pub fn display_name<'a>(&'a self, annotation: Option<&'a HostAnnotation>) -> &'a str {
        let non_blank = |s: Option<&'a str>| s.filter(|v| !v.trim().is_empty());
        non_blank(annotation.and_then(|a| a.alias.as_deref()))
            .or_else(|| non_blank(self.input_label.as_deref()))
            .or_else(|| non_blank(self.hostname.as_deref()))
            .unwrap_or("")
    }
}

pub fn is_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_private() || v4.is_loopback() || v4.is_link_local() || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xC0) == 64)
        }
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unique_local() || v6.is_unicast_link_local(),
    }
}

#[derive(Debug, Clone, Default)]
pub struct EngineSnapshot {
    pub profile_id: String,
    pub total_targets: usize,
    pub alive_count: usize,
    pub degraded_count: usize,
    pub down_count: usize,
    pub median_rtt_ms: Option<f32>,
    pub sweep_in_progress: bool,
    pub sweep_progress: f32,
    pub probes_per_sec: f32,
    pub paused: bool,
    pub icmp_mode_label: String,
    pub hosts: HashMap<IpAddr, HostTelemetry>,
    pub host_order: Vec<IpAddr>,
    pub wafers: Vec<WaferBlock>,
    pub endpoint_groups: Vec<EndpointCardGroup>,
    pub group_meta: Vec<(String, String, GroupAccent)>,
    /// Whether enrichment probes signature TCP ports (`AppConfig::service_scan`).
    pub service_scan: bool,
}

pub fn service_name(port: u16) -> &'static str {
    match port {
        21 => "FTP",
        22 => "SSH",
        23 => "TELNET",
        53 => "DNS",
        80 => "HTTP",
        139 => "SMB",
        443 => "HTTPS",
        445 => "SMB",
        548 => "AFP",
        554 => "RTSP",
        631 => "IPP",
        3389 => "RDP",
        5000 => "NAS/API",
        8080 => "HTTP-ALT",
        8443 => "HTTPS-ALT",
        _ => "TCP",
    }
}

/// Vendors (as named in `oui.rs`) whose devices are almost always of one kind.
const PRINTER_VENDORS: &[&str] = &["brother", "epson", "canon", "lexmark", "xerox", "ricoh", "kyocera"];
const CAMERA_VENDORS: &[&str] = &["hikvision", "dahua", "axis", "reolink", "ring"];
const NAS_VENDORS: &[&str] = &["synology", "qnap"];
const ROUTER_VENDORS: &[&str] = &[
    "ubiquiti", "mikrotik", "cisco", "netgear", "tp-link", "fortinet", "juniper", "palo alto",
    "zyxel", "avm fritz", "sonicwall", "watchguard",
];

/// Hostname / label words that identify a device kind.
const PRINTER_WORDS: &[&str] = &["printer", "mfp", "laserjet", "officejet", "deskjet"];
const CAMERA_WORDS: &[&str] = &["cam", "camera", "ipcam", "nvr", "dvr", "doorbell"];
const NAS_WORDS: &[&str] = &["nas", "diskstation", "truenas", "unraid"];
const ROUTER_WORDS: &[&str] = &["gateway", "gw", "router", "rtr", "fw", "firewall", "pfsense", "opnsense"];

/// True when `vendor` (an `oui.rs` vendor name) is one of `names`, compared case-insensitively
/// as a whole name, so "Ring" never matches a vendor that merely contains those letters.
fn vendor_is(vendor: &str, names: &[&str]) -> bool {
    names.iter().any(|n| vendor.eq_ignore_ascii_case(n))
}

/// True when some word of `name` is one of `words`, optionally followed by digits
/// (`cam`, `cam2`, `office-printer01`). Words are split on anything that is not a letter or
/// digit, so `cameron-laptop` or `financeserver` never match `cam` or `nas`.
fn has_word(name: &str, words: &[&str]) -> bool {
    name.split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| !w.is_empty())
        .any(|w| {
            let w = w.to_ascii_lowercase();
            words.iter().any(|kw| {
                w.strip_prefix(kw)
                    .is_some_and(|rest| rest.chars().all(|c| c.is_ascii_digit()))
            })
        })
}

pub fn classify_device(
    ip: IpAddr,
    is_explicit_endpoint: bool,
    open_ports: &[u16],
    vendor: Option<&str>,
    hostname: Option<&str>,
) -> DeviceKind {
    if is_explicit_endpoint && !is_private_ip(ip) {
        return DeviceKind::Beacon;
    }

    let has = |p: u16| open_ports.contains(&p);
    let vendor = vendor.unwrap_or("");
    let host = hostname.unwrap_or("");

    if has(631) || vendor_is(vendor, PRINTER_VENDORS) || has_word(host, PRINTER_WORDS) {
        return DeviceKind::Printer;
    }
    if has(554) || vendor_is(vendor, CAMERA_VENDORS) || has_word(host, CAMERA_WORDS) {
        return DeviceKind::Media;
    }
    if has(548) || (has(5000) && (has(445) || has(22))) || vendor_is(vendor, NAS_VENDORS) || has_word(host, NAS_WORDS) {
        return DeviceKind::Nas;
    }
    if has(3389) || (has(445) && has(139) && !has(22)) {
        return DeviceKind::Windows;
    }
    let is_dot1 = matches!(ip, IpAddr::V4(v4) if v4.octets()[3] == 1 || v4.octets()[3] == 254);
    if (is_dot1 && (has(53) || has(80) || has(443))) || vendor_is(vendor, ROUTER_VENDORS) || has_word(host, ROUTER_WORDS) {
        return DeviceKind::Router;
    }
    if has(22) {
        return DeviceKind::Server;
    }
    if has(443) || has(80) || has(8080) || has(8443) {
        return DeviceKind::Web;
    }
    if has(445) {
        return DeviceKind::Windows;
    }
    DeviceKind::Unknown
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(ip: [u8; 4], explicit: bool, label: Option<&str>) -> TargetEntry {
        TargetEntry {
            ip: IpAddr::V4(Ipv4Addr::from(ip)),
            group_name: "G".into(),
            group_index: 0,
            group_accent: GroupAccent::Cyan,
            is_explicit_endpoint: explicit,
            input_label: label.map(str::to_string),
            sector_slot: 0.5,
        }
    }

    #[test]
    fn from_entry_does_not_seed_hostname_from_label() {
        let h = HostTelemetry::from_entry(&entry([1, 1, 1, 1], true, Some("Cloudflare")));
        assert_eq!(h.hostname, None);
        assert_eq!(h.input_label.as_deref(), Some("Cloudflare"));
        assert_eq!(h.display_name(None), "Cloudflare");
    }

    #[test]
    fn display_name_prefers_alias_then_label_then_hostname() {
        let mut h = HostTelemetry::from_entry(&entry([1, 1, 1, 1], true, Some("Cloudflare")));
        h.hostname = Some("one.one.one.one".into());
        let alias = HostAnnotation {
            alias: Some("My DNS".into()),
            pinned: false,
        };
        let blank_alias = HostAnnotation {
            alias: Some("   ".into()),
            pinned: true,
        };

        assert_eq!(h.display_name(Some(&alias)), "My DNS");
        assert_eq!(h.display_name(Some(&blank_alias)), "Cloudflare");
        assert_eq!(h.display_name(None), "Cloudflare");

        h.input_label = None;
        assert_eq!(h.display_name(None), "one.one.one.one");
        h.input_label = Some(" ".into());
        assert_eq!(h.display_name(None), "one.one.one.one");

        h.hostname = None;
        assert_eq!(h.display_name(None), "");
    }

    #[test]
    fn record_probe_status_transitions() {
        let now = Instant::now();
        let mut h = HostTelemetry::from_entry(&entry([192, 168, 1, 10], false, None));
        assert_eq!(h.status, HostStatus::Unknown);

        // Fill the 20-sample loss window with replies so it is clean.
        assert!(h.record_probe(Some(5.0), ProbeMethod::Icmp, now), "first reply is a discovery");
        for _ in 0..19 {
            assert!(!h.record_probe(Some(5.0), ProbeMethod::Icmp, now));
        }
        assert_eq!(h.status, HostStatus::Alive);

        h.record_probe(None, ProbeMethod::Icmp, now);
        assert_eq!(h.status, HostStatus::Degraded);
        h.record_probe(None, ProbeMethod::Icmp, now);
        assert_eq!(h.status, HostStatus::Degraded);
        h.record_probe(None, ProbeMethod::Icmp, now);
        assert_eq!(h.status, HostStatus::Down);
        assert_eq!(h.consecutive_losses, 3);

        // A reply makes the host reachable again; with 3/20 recent losses (15%) it is
        // still reported as Degraded until the loss window clears.
        h.record_probe(Some(5.0), ProbeMethod::Icmp, now);
        assert!(h.status.is_reachable());
        assert_eq!(h.consecutive_losses, 0);
        assert_eq!(h.status, HostStatus::Degraded);
        for _ in 0..19 {
            h.record_probe(Some(5.0), ProbeMethod::Icmp, now);
        }
        assert_eq!(h.status, HostStatus::Alive);
        assert_eq!(h.sent_count, 43);
        assert_eq!(h.recv_count, 40);
    }

    #[test]
    fn record_probe_reply_after_single_loss_is_alive() {
        let now = Instant::now();
        let mut h = HostTelemetry::from_entry(&entry([192, 168, 1, 11], false, None));
        for _ in 0..20 {
            h.record_probe(Some(5.0), ProbeMethod::Icmp, now);
        }
        h.record_probe(None, ProbeMethod::Icmp, now);
        assert_eq!(h.status, HostStatus::Degraded);
        h.record_probe(Some(5.0), ProbeMethod::Icmp, now);
        assert_eq!(h.status, HostStatus::Alive);
    }

    #[test]
    fn explicit_endpoint_never_replied_goes_down_on_first_loss() {
        let now = Instant::now();
        let mut h = HostTelemetry::from_entry(&entry([8, 8, 8, 8], true, Some("Google")));
        h.record_probe(None, ProbeMethod::None, now);
        assert_eq!(h.status, HostStatus::Down);
        assert!(!h.ever_seen);

        // A swept (non-explicit) host that was never seen stays Unknown on loss.
        let mut swept = HostTelemetry::from_entry(&entry([192, 168, 1, 12], false, None));
        swept.record_probe(None, ProbeMethod::None, now);
        assert_eq!(swept.status, HostStatus::Unknown);
    }

    #[test]
    fn annotations_load_from_string_keys_and_save_as_string_keys() {
        let raw = r#"{"annotations": {"192.168.1.20": {"alias": "nas", "pinned": true}, "fe80::1": {"pinned": true}}}"#;
        let cfg: AppConfig = serde_json::from_str(raw).unwrap();
        let v4: IpAddr = "192.168.1.20".parse().unwrap();
        let v6: IpAddr = "fe80::1".parse().unwrap();
        assert_eq!(cfg.annotations.len(), 2);
        let nas = &cfg.annotations[&v4];
        assert_eq!(nas.alias.as_deref(), Some("nas"));
        assert!(nas.pinned);
        assert_eq!(cfg.annotations[&v6].alias, None);
        assert!(cfg.annotations[&v6].pinned);

        let out: serde_json::Value = serde_json::to_value(&cfg).unwrap();
        let ann = out["annotations"].as_object().unwrap();
        let mut keys: Vec<&str> = ann.keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(keys, vec!["192.168.1.20", "fe80::1"]);
        assert_eq!(ann["192.168.1.20"]["alias"], "nas");
        assert_eq!(ann["192.168.1.20"]["pinned"], true);
        assert_eq!(ann["fe80::1"]["pinned"], true);

        // The written form loads back identically.
        let again: AppConfig = serde_json::from_value(out).unwrap();
        assert_eq!(again.annotations.len(), 2);
        assert_eq!(again.annotations[&v4].alias.as_deref(), Some("nas"));
    }

    #[test]
    fn annotations_with_unparseable_keys_are_skipped_not_fatal() {
        let raw = r#"{
            "active_profile_id": "p",
            "annotations": {
                "not-an-ip": {"alias": "junk"},
                "192.168.1.300": {"pinned": true},
                "10.0.0.5": {"alias": "keep"}
            }
        }"#;
        let cfg: AppConfig = serde_json::from_str(raw).expect("bad keys must not fail the config");
        assert_eq!(cfg.active_profile_id, "p");
        assert_eq!(cfg.annotations.len(), 1);
        let keep: IpAddr = "10.0.0.5".parse().unwrap();
        assert_eq!(cfg.annotations[&keep].alias.as_deref(), Some("keep"));
    }

    #[test]
    fn service_scan_defaults_on_and_round_trips() {
        let cfg: AppConfig = serde_json::from_str("{}").unwrap();
        assert!(cfg.service_scan, "a missing field keeps the existing behaviour (scan on)");

        let off: AppConfig = serde_json::from_str(r#"{"service_scan": false}"#).unwrap();
        assert!(!off.service_scan);
        let json = serde_json::to_string(&off).unwrap();
        assert!(json.contains(r#""service_scan":false"#), "{}", json);
        let back: AppConfig = serde_json::from_str(&json).unwrap();
        assert!(!back.service_scan);
    }

    fn lan(last: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(192, 168, 1, last))
    }

    #[test]
    fn hostname_keywords_match_whole_words_only() {
        let kind = |name: &str| classify_device(lan(40), false, &[], None, Some(name));
        assert_eq!(kind("cameron-laptop"), DeviceKind::Unknown);
        assert_eq!(kind("financeserver"), DeviceKind::Unknown);
        assert_eq!(kind("swiftfwd"), DeviceKind::Unknown);
        assert_eq!(kind("garage-cam"), DeviceKind::Media);
        assert_eq!(kind("CAM2.local"), DeviceKind::Media);
        assert_eq!(kind("office-printer01"), DeviceKind::Printer);
        assert_eq!(kind("nas.lan"), DeviceKind::Nas);
        assert_eq!(kind("edge-fw1"), DeviceKind::Router);
        assert_eq!(kind("core_gateway"), DeviceKind::Router);
    }

    #[test]
    fn vendor_keywords_match_whole_vendor_names() {
        let kind = |vendor: &str| classify_device(lan(41), false, &[], Some(vendor), None);
        assert_eq!(kind("Ring"), DeviceKind::Media);
        assert_eq!(kind("Hikvision"), DeviceKind::Media);
        assert_eq!(kind("Epson"), DeviceKind::Printer);
        assert_eq!(kind("Juniper"), DeviceKind::Router);
        assert_eq!(kind("Palo Alto"), DeviceKind::Router);
        assert_eq!(kind("Synology"), DeviceKind::Nas);
        // Substrings of a vendor name are not matches.
        assert_eq!(kind("Behringer"), DeviceKind::Unknown);
        assert_eq!(kind("Ciscoe"), DeviceKind::Unknown);
    }

    #[test]
    fn every_classifier_vendor_exists_in_the_oui_table() {
        let known: std::collections::HashSet<String> =
            crate::oui::vendor_names().map(|v| v.to_ascii_lowercase()).collect();
        for list in [PRINTER_VENDORS, CAMERA_VENDORS, NAS_VENDORS, ROUTER_VENDORS] {
            for v in list {
                assert!(known.contains(*v), "classifier vendor '{}' is not in the OUI table", v);
            }
        }
    }

    #[test]
    fn refresh_device_kind_uses_label_when_no_hostname() {
        let mut h = HostTelemetry::from_entry(&entry([192, 168, 1, 50], true, Some("Back door cam")));
        h.refresh_device_kind();
        assert_eq!(h.device_kind, DeviceKind::Media);
        h.hostname = Some("desk-01".into());
        h.refresh_device_kind();
        assert_eq!(h.device_kind, DeviceKind::Unknown);
    }
}
