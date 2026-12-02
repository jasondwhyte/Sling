use crate::model::{service_name, HostAnnotation, HostStatus, HostTelemetry};

#[derive(Debug, Clone)]
pub enum FilterToken {
    Loss,
    Alive,
    Down,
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
                FilterToken::Down => matches!(host.status, HostStatus::Down | HostStatus::Unknown),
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
                    let ip_s = host.ip.to_string();
                    if ip_s.contains(q) {
                        true
                    } else if host.group_name.to_ascii_lowercase().contains(q) {
                        true
                    } else if host
                        .hostname
                        .as_deref()
                        .map(|s| s.to_ascii_lowercase().contains(q))
                        .unwrap_or(false)
                    {
                        true
                    } else if host
                        .vendor
                        .as_deref()
                        .map(|s| s.to_ascii_lowercase().contains(q))
                        .unwrap_or(false)
                    {
                        true
                    } else if host
                        .mac
                        .as_deref()
                        .map(|s| s.to_ascii_lowercase().contains(q))
                        .unwrap_or(false)
                    {
                        true
                    } else if ann
                        .and_then(|a| a.alias.as_deref())
                        .map(|s| s.to_ascii_lowercase().contains(q))
                        .unwrap_or(false)
                    {
                        true
                    } else if host.device_kind.label().to_ascii_lowercase().contains(q) {
                        true
                    } else {
                        host.open_ports.iter().any(|&p| {
                            p.to_string() == *q || service_name(p).to_ascii_lowercase().contains(q)
                        })
                    }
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
}
