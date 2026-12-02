use crate::model::{CompiledProfile, EndpointCardGroup, Profile, TargetEntry, WaferBlock};
use std::collections::{BTreeMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, ToSocketAddrs};

/// Hard safety cap per single CIDR block so a typo like 10.0.0.0/8 won't OOM.
pub const MAX_HOSTS_PER_SPEC: usize = 4096; // up to /20 (16 wafers)
/// Hard cap across a whole profile.
pub const MAX_HOSTS_PER_PROFILE: usize = 8192;

#[derive(Debug, Clone)]
pub enum ParsedTargetSpec {
    CidrV4 {
        ips: Vec<Ipv4Addr>,
    },
    RangeV4 {
        ips: Vec<Ipv4Addr>,
    },
    Single {
        ip: IpAddr,
        label: Option<String>,
    },
}

/// Split arbitrary bulk text (newlines, commas, semicolons) into cleaned target specs.
/// Supports optional `# comment` suffixes or `ip # label` annotations.
pub fn parse_bulk_specs(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for raw_line in text.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        // If the line uses inline "target # label", keep it as one entry.
        if trimmed.contains('#') && !trimmed.contains(',') && !trimmed.contains(';') {
            out.push(trimmed.to_string());
            continue;
        }
        for token in trimmed.split(|c| c == ',' || c == ';') {
            let t = token.trim();
            if !t.is_empty() && !t.starts_with('#') {
                out.push(t.to_string());
            }
        }
    }
    out
}

/// Split optional inline label syntax like "1.1.1.1 # Cloudflare DNS" or "1.1.1.1 (Cloudflare)".
fn split_spec_and_label(raw: &str) -> (&str, Option<String>) {
    let s = raw.trim();
    if let Some(idx) = s.find('#') {
        let spec = s[..idx].trim();
        let lbl = s[idx + 1..].trim();
        return (
            spec,
            if lbl.is_empty() {
                None
            } else {
                Some(lbl.to_string())
            },
        );
    }
    if let Some(idx) = s.find(' ') {
        let spec = s[..idx].trim();
        let rest = s[idx + 1..].trim().trim_matches(|c| c == '(' || c == ')');
        if !rest.is_empty() {
            return (spec, Some(rest.to_string()));
        }
    }
    (s, None)
}

pub fn parse_target_spec(raw: &str, allow_dns: bool) -> Result<ParsedTargetSpec, String> {
    let (spec, inline_label) = split_spec_and_label(raw);
    if spec.is_empty() {
        return Err("Empty target".to_string());
    }

    // 1. IPv4 CIDR: e.g. 192.168.1.0/24
    if let Some((ip_part, prefix_part)) = spec.split_once('/') {
        let ip: Ipv4Addr = ip_part
            .trim()
            .parse()
            .map_err(|_| format!("Invalid IPv4 CIDR '{}'", spec))?;
        let prefix: u8 = prefix_part
            .trim()
            .parse()
            .map_err(|_| format!("Invalid CIDR prefix '{}'", spec))?;
        if prefix > 32 {
            return Err(format!("Prefix /{} out of range in '{}'", prefix, spec));
        }
        if prefix < 20 {
            return Err(format!(
                "CIDR '{}' exceeds /20 ({} hosts) safety cap",
                spec,
                1u64 << (32 - prefix)
            ));
        }
        let mask: u32 = if prefix == 0 {
            0
        } else {
            !0u32 << (32 - prefix)
        };
        let net_u32 = u32::from(ip) & mask;
        let bcast_u32 = net_u32 | !mask;

        let (start, end) = if prefix >= 31 {
            (net_u32, bcast_u32)
        } else {
            // Skip network (.0) and broadcast (.255) for standard subnets
            (net_u32 + 1, bcast_u32 - 1)
        };
        let count = (end - start + 1) as usize;
        if count > MAX_HOSTS_PER_SPEC {
            return Err(format!("CIDR '{}' exceeds {} host limit", spec, MAX_HOSTS_PER_SPEC));
        }
        let ips = (start..=end).map(Ipv4Addr::from).collect();
        return Ok(ParsedTargetSpec::CidrV4 { ips });
    }

    // 2. IPv4 dash range: "192.168.1.10-50" or "192.168.1.10-192.168.1.50"
    if let Some((left, right)) = spec.split_once('-') {
        if let Ok(start_ip) = left.trim().parse::<Ipv4Addr>() {
            let end_ip = if let Ok(full_end) = right.trim().parse::<Ipv4Addr>() {
                Some(full_end)
            } else if let Ok(last_octet) = right.trim().parse::<u8>() {
                let o = start_ip.octets();
                Some(Ipv4Addr::new(o[0], o[1], o[2], last_octet))
            } else {
                None
            };
            if let Some(end_ip) = end_ip {
                let s = u32::from(start_ip);
                let e = u32::from(end_ip);
                if e < s {
                    return Err(format!("Inverted IP range '{}'", spec));
                }
                let count = (e - s + 1) as usize;
                if count > MAX_HOSTS_PER_SPEC {
                    return Err(format!("Range '{}' exceeds {} host limit", spec, MAX_HOSTS_PER_SPEC));
                }
                let ips = (s..=e).map(Ipv4Addr::from).collect();
                return Ok(ParsedTargetSpec::RangeV4 { ips });
            }
        }
    }

    // 3. Direct IPv4 / IPv6 address
    if let Ok(ip) = spec.parse::<IpAddr>() {
        return Ok(ParsedTargetSpec::Single {
            ip,
            label: inline_label,
        });
    }

    // 4. Hostname / FQDN
    if allow_dns {
        let lookup = format!("{}:80", spec);
        if let Ok(mut iter) = lookup.to_socket_addrs() {
            // Prefer IPv4 if available for ICMP consistency, otherwise take first resolved IP.
            let mut first_v6: Option<IpAddr> = None;
            for addr in iter.by_ref() {
                match addr.ip() {
                    IpAddr::V4(v4) => {
                        return Ok(ParsedTargetSpec::Single {
                            ip: IpAddr::V4(v4),
                            label: Some(inline_label.unwrap_or_else(|| spec.to_string())),
                        });
                    }
                    IpAddr::V6(v6) => {
                        if first_v6.is_none() {
                            first_v6 = Some(IpAddr::V6(v6));
                        }
                    }
                }
            }
            if let Some(ip) = first_v6 {
                return Ok(ParsedTargetSpec::Single {
                    ip,
                    label: Some(inline_label.unwrap_or_else(|| spec.to_string())),
                });
            }
        }
    }

    Err(format!("Could not parse or resolve '{}'", spec))
}

/// Compile a Profile into deduplicated TargetEntries, /24 WaferBlocks, and EndpointCardGroups.
pub fn compile_profile(profile: &Profile, allow_dns: bool) -> CompiledProfile {
    let enabled_groups: Vec<_> = profile.groups.iter().filter(|g| g.enabled).collect();
    let mut group_meta = Vec::new();
    let mut targets = Vec::new();
    let mut wafers = Vec::new();
    let mut endpoint_groups = Vec::new();
    let mut unresolved_specs = Vec::new();
    let mut seen_ips: HashSet<IpAddr> = HashSet::new();

    for (g_idx, group) in enabled_groups.iter().enumerate() {
        group_meta.push((group.id.clone(), group.name.clone(), group.accent));

        // Collect all /24 wafers belonging to CIDR/range specs in this group.
        let mut wafer_map: BTreeMap<[u8; 3], [bool; 256]> = BTreeMap::new();
        let mut group_endpoints: Vec<IpAddr> = Vec::new();
        let mut group_targets: Vec<(IpAddr, bool, Option<String>)> = Vec::new();

        for raw in &group.targets {
            if seen_ips.len() >= MAX_HOSTS_PER_PROFILE {
                break;
            }
            match parse_target_spec(raw, allow_dns) {
                Ok(ParsedTargetSpec::CidrV4 { ips, .. })
                | Ok(ParsedTargetSpec::RangeV4 { ips }) => {
                    for v4 in ips {
                        if seen_ips.len() >= MAX_HOSTS_PER_PROFILE {
                            break;
                        }
                        let ip = IpAddr::V4(v4);
                        if seen_ips.insert(ip) {
                            let o = v4.octets();
                            let mask = wafer_map.entry([o[0], o[1], o[2]]).or_insert([false; 256]);
                            mask[o[3] as usize] = true;
                            group_targets.push((ip, false, None));
                        }
                    }
                }
                Ok(ParsedTargetSpec::Single { ip, label }) => {
                    if seen_ips.insert(ip) {
                        group_endpoints.push(ip);
                        group_targets.push((ip, true, label));
                    }
                }
                Err(err) => {
                    unresolved_specs.push((group.name.clone(), err));
                }
            }
        }

        let total_in_group = group_targets.len().max(1);
        for (idx, (ip, is_explicit, label)) in group_targets.into_iter().enumerate() {
            // Deterministic golden-ratio-like distribution across the angular sector so
            // hosts don't stack directly on top of each other on the Orbital Radar.
            let slot = if total_in_group <= 16 {
                (idx as f32 + 0.5) / total_in_group as f32
            } else {
                // Bit-reversal / Weyl sequence spreads sequential IPs smoothly across the arc
                ((idx as f32 * 0.618_034) + 0.13).fract()
            };
            targets.push(TargetEntry {
                ip,
                group_name: group.name.clone(),
                group_index: g_idx,
                group_accent: group.accent,
                is_explicit_endpoint: is_explicit,
                input_label: label,
                sector_slot: slot,
            });
        }

        for (base_octets, active_mask) in wafer_map {
            let title = format!("{}.{}.{}.0/24", base_octets[0], base_octets[1], base_octets[2]);
            wafers.push(WaferBlock {
                group_name: group.name.clone(),
                group_accent: group.accent,
                title,
                base_octets,
                active_mask,
            });
        }

        if !group_endpoints.is_empty() {
            endpoint_groups.push(EndpointCardGroup {
                group_name: group.name.clone(),
                group_accent: group.accent,
                ips: group_endpoints,
            });
        }
    }

    CompiledProfile {
        profile_id: profile.id.clone(),
        group_meta,
        targets,
        wafers,
        endpoint_groups,
        unresolved_specs,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{GroupAccent, NetworkGroup};

    #[test]
    fn parses_cidr_24_and_26() {
        let p = parse_target_spec("192.168.10.0/24", false).unwrap();
        match p {
            ParsedTargetSpec::CidrV4 { ips, .. } => {
                assert_eq!(ips.len(), 254);
                assert_eq!(ips[0], Ipv4Addr::new(192, 168, 10, 1));
                assert_eq!(ips[253], Ipv4Addr::new(192, 168, 10, 254));
            }
            _ => panic!("expected cidr"),
        }

        let p2 = parse_target_spec("10.0.5.64/26", false).unwrap();
        match p2 {
            ParsedTargetSpec::CidrV4 { ips, .. } => {
                assert_eq!(ips.len(), 62);
                assert_eq!(ips[0], Ipv4Addr::new(10, 0, 5, 65));
                assert_eq!(ips[61], Ipv4Addr::new(10, 0, 5, 126));
            }
            _ => panic!("expected cidr"),
        }
    }

    #[test]
    fn rejects_oversized_cidr() {
        assert!(parse_target_spec("10.0.0.0/8", false).is_err());
        assert!(parse_target_spec("172.16.0.0/16", false).is_err());
    }

    #[test]
    fn parses_ip_ranges_and_inline_labels() {
        let r = parse_target_spec("10.1.2.10-15", false).unwrap();
        match r {
            ParsedTargetSpec::RangeV4 { ips } => assert_eq!(ips.len(), 6),
            _ => panic!("expected range"),
        }

        let s = parse_target_spec("1.1.1.1 # Cloudflare Edge", false).unwrap();
        match s {
            ParsedTargetSpec::Single { ip, label } => {
                assert_eq!(ip, IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
                assert_eq!(label.as_deref(), Some("Cloudflare Edge"));
            }
            _ => panic!("expected single"),
        }
    }

    #[test]
    fn compiles_wafers_and_endpoints_cleanly() {
        let profile = Profile {
            id: "test".into(),
            name: "Test".into(),
            description: String::new(),
            groups: vec![
                NetworkGroup {
                    id: "lan".into(),
                    name: "LAN".into(),
                    accent: GroupAccent::Cyan,
                    enabled: true,
                    targets: vec!["192.168.1.0/23".into()],
                },
                NetworkGroup {
                    id: "wan".into(),
                    name: "WAN".into(),
                    accent: GroupAccent::Emerald,
                    enabled: true,
                    targets: vec!["1.1.1.1 # Cloudflare".into(), "8.8.8.8".into()],
                },
            ],
        };
        let compiled = compile_profile(&profile, false);
        assert_eq!(compiled.wafers.len(), 2);
        assert_eq!(compiled.endpoint_groups.len(), 1);
        assert_eq!(compiled.endpoint_groups[0].ips.len(), 2);
        assert_eq!(compiled.targets.len(), 510 + 2);
    }
}
