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
///
/// Everything after the first `#` on a line is the label of the last target before
/// it (so `1.1.1.1 # edge, primary` stays one target); targets before the `#` may
/// still be comma/semicolon separated.
pub fn parse_bulk_specs(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for raw_line in text.lines() {
        let (targets_part, label) = match raw_line.split_once('#') {
            Some((before, after)) => (before, after.trim()),
            None => (raw_line, ""),
        };
        let mut tokens: Vec<String> = targets_part
            .split([',', ';'])
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .map(str::to_string)
            .collect();
        if !label.is_empty() {
            if let Some(last) = tokens.last_mut() {
                last.push_str(" # ");
                last.push_str(label);
            }
        }
        out.extend(tokens);
    }
    out
}

/// Split optional inline label syntax like "1.1.1.1 # Cloudflare DNS" or "1.1.1.1 (Cloudflare)".
/// Whitespace around a range dash or CIDR slash ("10.0.0.1 - 10.0.0.50") is part of the spec,
/// not the start of a label.
fn split_spec_and_label(raw: &str) -> (String, Option<String>) {
    let s = raw.trim();
    if let Some((spec_part, lbl)) = s.split_once('#') {
        let (spec, _rest) = join_spec_tokens(spec_part);
        let lbl = lbl.trim();
        return (
            spec,
            if lbl.is_empty() {
                None
            } else {
                Some(lbl.to_string())
            },
        );
    }
    let (spec, rest) = join_spec_tokens(s);
    let rest = rest.trim().trim_matches(|c| c == '(' || c == ')');
    if rest.is_empty() {
        (spec, None)
    } else {
        (spec, Some(rest.to_string()))
    }
}

/// Take the first whitespace-separated token of `s` as the spec, gluing on following
/// tokens while they continue a `-` range or `/` prefix (e.g. `10.0.0.1 - 50`,
/// `10.0.0.0 /24`). The operand after the operator must start with a digit so labels
/// such as `host -primary` are not swallowed. Returns (spec, remaining text).
fn join_spec_tokens(s: &str) -> (String, &str) {
    let s = s.trim();
    let is_op = |c: char| c == '-' || c == '/';
    let starts_digit = |t: &str| t.chars().next().is_some_and(|c| c.is_ascii_digit());

    let mut rest = s;
    let first_end = rest.find(char::is_whitespace).unwrap_or(rest.len());
    let mut spec = rest[..first_end].to_string();
    rest = rest[first_end..].trim_start();

    loop {
        let tok_end = rest.find(char::is_whitespace).unwrap_or(rest.len());
        let tok = &rest[..tok_end];
        if tok.is_empty() {
            break;
        }
        let after_tok = rest[tok_end..].trim_start();
        let spec_ends_with_op = spec.ends_with(is_op);
        if spec_ends_with_op && starts_digit(tok) {
            // "10.0.0.1-" + "50"
            spec.push_str(tok);
            rest = after_tok;
        } else if !spec_ends_with_op && tok.len() == 1 && tok.starts_with(is_op) {
            // "10.0.0.1" + "-" + "50"
            let next_end = after_tok.find(char::is_whitespace).unwrap_or(after_tok.len());
            let next = &after_tok[..next_end];
            if !starts_digit(next) {
                break;
            }
            spec.push_str(tok);
            spec.push_str(next);
            rest = after_tok[next_end..].trim_start();
        } else if !spec_ends_with_op && tok.starts_with(is_op) && starts_digit(&tok[1..]) {
            // "10.0.0.1" + "-50"
            spec.push_str(tok);
            rest = after_tok;
        } else {
            break;
        }
    }
    (spec, rest)
}

pub fn parse_target_spec(raw: &str, allow_dns: bool) -> Result<ParsedTargetSpec, String> {
    let (spec_owned, inline_label) = split_spec_and_label(raw);
    let spec = spec_owned.as_str();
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

/// Record (once per profile) that the profile-wide host cap cut off further targets.
fn report_truncation(
    reported: &mut bool,
    unresolved_specs: &mut Vec<(String, String)>,
    group_name: &str,
) {
    if *reported {
        return;
    }
    *reported = true;
    unresolved_specs.push((
        group_name.to_string(),
        format!(
            "Profile limit of {} hosts reached: kept the first {} targets; the rest of this group and any later groups were skipped",
            MAX_HOSTS_PER_PROFILE, MAX_HOSTS_PER_PROFILE
        ),
    ));
}

/// Compile a Profile into deduplicated TargetEntries, /24 WaferBlocks, and EndpointCardGroups.
/// Unparseable specs, endpoints already covered by an earlier target, and truncation at
/// `MAX_HOSTS_PER_PROFILE` are reported in `unresolved_specs`.
pub fn compile_profile(profile: &Profile, allow_dns: bool) -> CompiledProfile {
    let enabled_groups: Vec<_> = profile.groups.iter().filter(|g| g.enabled).collect();
    let mut group_meta = Vec::new();
    let mut targets = Vec::new();
    let mut wafers = Vec::new();
    let mut endpoint_groups = Vec::new();
    let mut unresolved_specs = Vec::new();
    let mut seen_ips: HashSet<IpAddr> = HashSet::new();
    let mut truncation_reported = false;
    let mut needs_dns = false;

    for (g_idx, group) in enabled_groups.iter().enumerate() {
        group_meta.push((group.id.clone(), group.name.clone(), group.accent));

        // Collect all /24 wafers belonging to CIDR/range specs in this group.
        let mut wafer_map: BTreeMap<[u8; 3], [bool; 256]> = BTreeMap::new();
        let mut group_endpoints: Vec<IpAddr> = Vec::new();
        let mut group_targets: Vec<(IpAddr, bool, Option<String>)> = Vec::new();

        for raw in &group.targets {
            if seen_ips.len() >= MAX_HOSTS_PER_PROFILE {
                report_truncation(&mut truncation_reported, &mut unresolved_specs, &group.name);
                break;
            }
            match parse_target_spec(raw, allow_dns) {
                Ok(ParsedTargetSpec::CidrV4 { ips, .. })
                | Ok(ParsedTargetSpec::RangeV4 { ips }) => {
                    for v4 in ips {
                        let ip = IpAddr::V4(v4);
                        if seen_ips.len() >= MAX_HOSTS_PER_PROFILE {
                            if !seen_ips.contains(&ip) {
                                report_truncation(
                                    &mut truncation_reported,
                                    &mut unresolved_specs,
                                    &group.name,
                                );
                            }
                            break;
                        }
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
                    } else {
                        unresolved_specs.push((
                            group.name.clone(),
                            format!(
                                "Endpoint {} ('{}') skipped: already covered by an earlier target in this profile",
                                ip,
                                raw.trim()
                            ),
                        ));
                    }
                }
                Err(err) => {
                    if !allow_dns && looks_like_hostname(&split_spec_and_label(raw).0) {
                        needs_dns = true;
                    }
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
        needs_dns,
    }
}

/// True for specs that could be a DNS name (letters, digits, `-`, `_`, `.`, with at least
/// one letter), i.e. ones a DNS-enabled compile might resolve. Malformed CIDRs and ranges
/// (no letters, or containing `/`) never qualify.
pub fn looks_like_hostname(spec: &str) -> bool {
    !spec.is_empty()
        && spec.len() <= 253
        && spec.chars().any(|c| c.is_ascii_alphabetic())
        && spec
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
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
        assert!(compiled.unresolved_specs.is_empty());
    }

    fn group(id: &str, targets: &[&str]) -> NetworkGroup {
        NetworkGroup {
            id: id.into(),
            name: id.to_uppercase(),
            accent: GroupAccent::Cyan,
            enabled: true,
            targets: targets.iter().map(|s| s.to_string()).collect(),
        }
    }

    fn profile(groups: Vec<NetworkGroup>) -> Profile {
        Profile {
            id: "p".into(),
            name: "P".into(),
            description: String::new(),
            groups,
        }
    }

    fn range_len(spec: &str) -> usize {
        match parse_target_spec(spec, false) {
            Ok(ParsedTargetSpec::RangeV4 { ips }) => ips.len(),
            other => panic!("expected range for {:?}, got {:?}", spec, other),
        }
    }

    #[test]
    fn parses_ranges_with_spaces_around_dash() {
        assert_eq!(range_len("10.0.0.1 - 10.0.0.50"), 50);
        assert_eq!(range_len("10.0.0.1 -10.0.0.50"), 50);
        assert_eq!(range_len("10.0.0.1- 10.0.0.50"), 50);
        assert_eq!(range_len("10.0.0.1 - 50"), 50);
        assert_eq!(range_len("10.0.0.1-50"), 50);
        assert_eq!(range_len("10.0.0.1 - 10.0.0.50 # lab"), 50);
        assert_eq!(range_len("  10.0.0.1  -  10.0.0.50  "), 50);

        match parse_target_spec("192.168.10.0 / 24", false).unwrap() {
            ParsedTargetSpec::CidrV4 { ips } => assert_eq!(ips.len(), 254),
            other => panic!("expected cidr, got {:?}", other),
        }

        // Labels still work for single IPs, including ones beginning with a dash.
        match parse_target_spec("1.1.1.1 (Cloudflare)", false).unwrap() {
            ParsedTargetSpec::Single { label, .. } => assert_eq!(label.as_deref(), Some("Cloudflare")),
            other => panic!("expected single, got {:?}", other),
        }
        match parse_target_spec("1.1.1.1 - primary", false).unwrap() {
            ParsedTargetSpec::Single { label, .. } => assert_eq!(label.as_deref(), Some("- primary")),
            other => panic!("expected single, got {:?}", other),
        }
    }

    #[test]
    fn bulk_specs_keep_label_text_after_hash() {
        assert_eq!(
            parse_bulk_specs("1.1.1.1 # edge, primary"),
            vec!["1.1.1.1 # edge, primary".to_string()]
        );
        assert_eq!(
            parse_bulk_specs("8.8.8.8, 1.1.1.1 # edge; primary, backup\n9.9.9.9;10.0.0.0/24\n# comment, line\n\n"),
            vec![
                "8.8.8.8".to_string(),
                "1.1.1.1 # edge; primary, backup".to_string(),
                "9.9.9.9".to_string(),
                "10.0.0.0/24".to_string(),
            ]
        );
        assert_eq!(parse_bulk_specs("1.1.1.1 #  "), vec!["1.1.1.1".to_string()]);

        let specs = parse_bulk_specs("1.1.1.1 # edge, primary");
        match parse_target_spec(&specs[0], false).unwrap() {
            ParsedTargetSpec::Single { label, .. } => {
                assert_eq!(label.as_deref(), Some("edge, primary"))
            }
            other => panic!("expected single, got {:?}", other),
        }
    }

    #[test]
    fn compile_reports_endpoint_already_covered() {
        let compiled = compile_profile(
            &profile(vec![
                group("lan", &["192.168.1.0/24"]),
                group("core", &["192.168.1.1 # router", "192.168.2.1"]),
            ]),
            false,
        );
        // Dedup behaviour unchanged: the IP stays with the CIDR that claimed it first.
        assert_eq!(compiled.targets.len(), 254 + 1);
        assert_eq!(compiled.endpoint_groups.len(), 1);
        assert_eq!(compiled.endpoint_groups[0].ips.len(), 1);

        assert_eq!(compiled.unresolved_specs.len(), 1);
        let (grp, msg) = &compiled.unresolved_specs[0];
        assert_eq!(grp, "CORE");
        assert!(msg.contains("192.168.1.1"), "msg: {}", msg);
        assert!(msg.contains("already covered"), "msg: {}", msg);
    }

    #[test]
    fn compile_reports_profile_truncation_once() {
        // Each /20 yields 4094 hosts; three of them exceed the 8192 profile cap.
        let compiled = compile_profile(
            &profile(vec![
                group("a", &["10.0.0.0/20"]),
                group("b", &["10.0.16.0/20"]),
                group("c", &["10.0.32.0/20", "10.0.48.1"]),
                group("d", &["10.0.64.0/24"]),
            ]),
            false,
        );
        assert_eq!(compiled.targets.len(), MAX_HOSTS_PER_PROFILE);
        assert_eq!(compiled.unresolved_specs.len(), 1, "{:?}", compiled.unresolved_specs);
        let (grp, msg) = &compiled.unresolved_specs[0];
        assert_eq!(grp, "C");
        assert!(msg.contains(&format!("kept the first {}", MAX_HOSTS_PER_PROFILE)), "msg: {}", msg);
    }

    #[test]
    fn compile_exactly_at_cap_reports_nothing() {
        // 4094 + 4094 + 4 = 8192 exactly: nothing was dropped.
        let compiled = compile_profile(
            &profile(vec![
                group("a", &["10.0.0.0/20"]),
                group("b", &["10.0.16.0/20", "10.0.32.1-4"]),
            ]),
            false,
        );
        assert_eq!(compiled.targets.len(), MAX_HOSTS_PER_PROFILE);
        assert!(compiled.unresolved_specs.is_empty(), "{:?}", compiled.unresolved_specs);
    }

    #[test]
    fn non_dns_compile_flags_hostname_specs_only() {
        // IPs, CIDRs and ranges never need DNS.
        let plain = compile_profile(
            &profile(vec![group("a", &["192.168.1.0/24", "10.0.0.1-5", "1.1.1.1 # Cloudflare", "fe80::1"])]),
            false,
        );
        assert!(!plain.needs_dns);

        // Malformed numeric specs are reported but are not hostnames.
        let malformed = compile_profile(
            &profile(vec![group("a", &["10.0.0.0/33", "10.0.0.300", "192.168.1.10-300"])]),
            false,
        );
        assert!(!malformed.needs_dns);
        assert_eq!(malformed.unresolved_specs.len(), 3, "{:?}", malformed.unresolved_specs);

        // A hostname (with or without a label) needs the DNS follow-up.
        let named = compile_profile(
            &profile(vec![group("a", &["1.1.1.1", "dns.quad9.net # Quad9"])]),
            false,
        );
        assert!(named.needs_dns);
        assert_eq!(named.targets.len(), 1);

        // Hostnames in disabled groups are not compiled at all.
        let mut disabled = group("b", &["nas.local"]);
        disabled.enabled = false;
        let off = compile_profile(&profile(vec![group("a", &["1.1.1.1"]), disabled]), false);
        assert!(!off.needs_dns);
    }

    #[test]
    fn hostname_heuristic() {
        assert!(looks_like_hostname("nas.local"));
        assert!(looks_like_hostname("my-printer"));
        assert!(looks_like_hostname("dns.quad9.net"));
        assert!(!looks_like_hostname(""));
        assert!(!looks_like_hostname("10.0.0.300"));
        assert!(!looks_like_hostname("10.0.0.0/33"));
        assert!(!looks_like_hostname("bad host"));
        assert!(!looks_like_hostname("http://example.com"));
    }
}
