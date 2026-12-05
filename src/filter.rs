use crate::model::{service_name, HostAnnotation, HostStatus, HostTelemetry};

#[derive(Debug, Clone)]
pub enum FilterToken {
    Loss,
    Alive,
    Down,
    /// Never answered (swept addresses with no host behind them yet).
    Idle,
    Degraded,
    Pinned,
    RttLt(f32),
    RttLte(f32),
    RttGt(f32),
    RttGte(f32),
    Port(u16),
    Group(String),
    Vendor(String),
    Text(String),
}

#[derive(Debug, Clone, Default)]
pub struct HostFilter {
    pub tokens: Vec<FilterToken>,
}

impl HostFilter {
    pub fn parse(raw: &str) -> Self {
        let mut tokens = Vec::new();
        for part in raw.split_whitespace() {
            let low = part.to_ascii_lowercase();
            if low == "loss" || low == "drop" || low == "loss>0" {
                tokens.push(FilterToken::Loss);
            } else if low == "alive" || low == "up" || low == "online" {
                tokens.push(FilterToken::Alive);
            } else if low == "down" || low == "dead" || low == "offline" {
                tokens.push(FilterToken::Down);
            } else if low == "idle" || low == "unknown" || low == "unseen" {
                tokens.push(FilterToken::Idle);
            } else if low == "degraded" || low == "warn" || low == "slow" {
                tokens.push(FilterToken::Degraded);
            } else if low == "pinned" || low == "pin" || low == "star" {
                tokens.push(FilterToken::Pinned);
            } else if let Some(val) = low.strip_prefix("port:").or_else(|| low.strip_prefix("p:")) {
                if let Ok(port) = val.parse::<u16>() {
                    tokens.push(FilterToken::Port(port));
                } else {
                    tokens.push(FilterToken::Text(low));
                }
            } else if let Some(val) = low.strip_prefix("group:").or_else(|| low.strip_prefix("g:")) {
                if !val.is_empty() {
                    tokens.push(FilterToken::Group(val.to_string()));
                }
            } else if let Some(val) = low.strip_prefix("vendor:").or_else(|| low.strip_prefix("v:")) {
                if !val.is_empty() {
                    tokens.push(FilterToken::Vendor(val.to_string()));
                }
            } else if let Some(ms) = parse_ms_cmp(&low, "<=") {
                tokens.push(FilterToken::RttLte(ms));
            } else if let Some(ms) = parse_ms_cmp(&low, ">=") {
                tokens.push(FilterToken::RttGte(ms));
            } else if let Some(ms) = parse_ms_cmp(&low, "<") {
                tokens.push(FilterToken::RttLt(ms));
            } else if let Some(ms) = parse_ms_cmp(&low, ">") {
                tokens.push(FilterToken::RttGt(ms));
            } else {
                tokens.push(FilterToken::Text(low));
            }
        }
        Self { tokens }
    }

    pub fn is_empty(&self) -> bool {
        self.tokens.is_empty()
    }

    pub fn matches(&self, host: &HostTelemetry, ann: Option<&HostAnnotation>) -> bool {
        if self.tokens.is_empty() {
            return true;
        }
        for tok in &self.tokens {
            let ok = match tok {
                FilterToken::Loss => host.recent_loss_pct() > 0.0 || host.consecutive_losses > 0,
                FilterToken::Alive => host.status.is_reachable(),
                // "down" is a host that answered before and is offline now; "idle" is one that
                // never answered, including a configured endpoint already marked Down.
                FilterToken::Down => host.status == HostStatus::Down && host.ever_seen,
                FilterToken::Idle => !host.ever_seen && !host.status.is_reachable(),
                FilterToken::Degraded => host.status == HostStatus::Degraded,
                FilterToken::Pinned => ann.map(|a| a.pinned).unwrap_or(false),
                FilterToken::RttLt(v) => host.last_rtt_ms.map(|r| r < *v).unwrap_or(false),
                FilterToken::RttLte(v) => host.last_rtt_ms.map(|r| r <= *v).unwrap_or(false),
                FilterToken::RttGt(v) => host.last_rtt_ms.map(|r| r > *v).unwrap_or(false),
                FilterToken::RttGte(v) => host.last_rtt_ms.map(|r| r >= *v).unwrap_or(false),
                FilterToken::Port(p) => host.open_ports.contains(p),
                FilterToken::Group(g) => host.group_name.to_ascii_lowercase().contains(g),
                FilterToken::Vendor(v) => host
                    .vendor
                    .as_deref()
                    .map(|s| s.to_ascii_lowercase().contains(v))
                    .unwrap_or(false),
                FilterToken::Text(q) => {
                    let q = q.as_str();
                    let has = |s: Option<&str>| s.map(|s| s.to_ascii_lowercase().contains(q)).unwrap_or(false);
                    host.ip.to_string().contains(q)
                        || host.group_name.to_ascii_lowercase().contains(q)
                        || has(host.hostname.as_deref())
                        || has(host.input_label.as_deref())
                        || has(host.vendor.as_deref())
                        || has(host.mac.as_deref())
                        || has(ann.and_then(|a| a.alias.as_deref()))
                        || host.device_kind.label().to_ascii_lowercase().contains(q)
                        || host.open_ports.iter().any(|&p| {
                            p.to_string() == q || service_name(p).to_ascii_lowercase().contains(q)
                        })
                }
            };
            if !ok {
                return false;
            }
        }
        true
    }
}

fn parse_ms_cmp(token: &str, op: &str) -> Option<f32> {
    let rest = token.strip_prefix(op)?;
    let num = rest.strip_suffix("ms").unwrap_or(rest);
    num.parse::<f32>().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{GroupAccent, ProbeMethod, TargetEntry};
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::Instant;

    #[test]
    fn evaluates_compound_queries() {
        let entry = TargetEntry {
            ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20)),
            group_name: "Core LAN".into(),
            group_index: 0,
            group_accent: GroupAccent::Cyan,
            is_explicit_endpoint: false,
            input_label: None,
            sector_slot: 0.25,
        };
        let mut h = HostTelemetry::from_entry(&entry);
        h.record_probe(Some(3.4), ProbeMethod::Icmp, Instant::now());
        h.open_ports.push(22);
        h.vendor = Some("Raspberry Pi".into());

        assert!(HostFilter::parse("<5ms port:22").matches(&h, None));
        assert!(HostFilter::parse("vendor:rasp alive").matches(&h, None));
        assert!(!HostFilter::parse(">10ms").matches(&h, None));
        assert!(!HostFilter::parse("loss").matches(&h, None));
    }

    #[test]
    fn free_text_matches_input_label_and_alias() {
        let entry = TargetEntry {
            ip: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            group_name: "Edge".into(),
            group_index: 0,
            group_accent: GroupAccent::Cyan,
            is_explicit_endpoint: true,
            input_label: Some("Cloudflare Primary".into()),
            sector_slot: 0.5,
        };
        let h = HostTelemetry::from_entry(&entry);
        assert_eq!(h.hostname, None, "labels are not copied into hostname");

        assert!(HostFilter::parse("cloudflare").matches(&h, None));
        assert!(HostFilter::parse("PRIMARY").matches(&h, None));
        assert!(!HostFilter::parse("google").matches(&h, None));

        let ann = HostAnnotation {
            alias: Some("my-dns".into()),
            pinned: false,
        };
        assert!(HostFilter::parse("my-dns").matches(&h, Some(&ann)));
        assert!(HostFilter::parse("cloudflare").matches(&h, Some(&ann)));
    }

    #[test]
    fn down_matches_only_hosts_that_went_offline() {
        let entry = |last: u8, explicit: bool| TargetEntry {
            ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, last)),
            group_name: "LAN".into(),
            group_index: 0,
            group_accent: GroupAccent::Cyan,
            is_explicit_endpoint: explicit,
            input_label: None,
            sector_slot: 0.5,
        };
        let now = Instant::now();
        let never_seen = HostTelemetry::from_entry(&entry(30, false));
        let mut went_down = HostTelemetry::from_entry(&entry(31, false));
        went_down.record_probe(Some(1.0), ProbeMethod::Icmp, now);
        for _ in 0..3 {
            went_down.record_probe(None, ProbeMethod::Icmp, now);
        }

        // A configured endpoint is marked Down after its first miss, but it never answered.
        let mut silent_endpoint = HostTelemetry::from_entry(&entry(32, true));
        silent_endpoint.record_probe(None, ProbeMethod::Icmp, now);
        assert_eq!(silent_endpoint.status, HostStatus::Down);

        let down = HostFilter::parse("down");
        assert!(down.matches(&went_down, None));
        assert!(!down.matches(&never_seen, None), "an empty address is not 'down'");
        assert!(!down.matches(&silent_endpoint, None), "it never went offline");

        let idle = HostFilter::parse("idle");
        assert!(idle.matches(&never_seen, None));
        assert!(idle.matches(&silent_endpoint, None));
        assert!(!idle.matches(&went_down, None));
    }
}
