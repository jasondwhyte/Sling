use crate::model::{AppConfig, GroupAccent, LensMode, NetworkGroup, Profile, ThemeMode};
use std::collections::HashMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, UdpSocket};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct ConfigStorage {
    pub path: PathBuf,
    pub is_portable_sidecar: bool,
}

/// Detect the primary active local IPv4 address using a zero-packet UDP route lookup.
pub fn detect_primary_lan_ipv4() -> Option<Ipv4Addr> {
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    // UDP connect asks the kernel routing table which source interface reaches 1.1.1.1 without sending packets.
    if sock.connect("1.1.1.1:80").is_err() {
        let _ = sock.connect("10.255.255.255:80");
    }
    match sock.local_addr().ok()?.ip() {
        IpAddr::V4(v4) if !v4.is_loopback() && !v4.is_unspecified() => Some(v4),
        _ => None,
    }
}

pub fn build_starter_config() -> AppConfig {
    let lan_ip = detect_primary_lan_ipv4();
    let (lan_cidr, lan_desc) = match lan_ip {
        Some(ip) => {
            let o = ip.octets();
            (
                format!("{}.{}.{}.0/24", o[0], o[1], o[2]),
                format!("Auto-seeded from local IP {}", ip),
            )
        }
        None => (
            "192.168.1.0/24".to_string(),
            "Default private LAN template".to_string(),
        ),
    };

    let starter_profile = Profile {
        id: "starter".to_string(),
        name: "Starter Telemetry".to_string(),
        description: lan_desc,
        groups: vec![
            NetworkGroup {
                id: "local-lan".to_string(),
                name: "Primary LAN".to_string(),
                accent: GroupAccent::Cyan,
                enabled: true,
                targets: vec![lan_cidr],
            },
            NetworkGroup {
                id: "global-edge".to_string(),
                name: "Global Edge".to_string(),
                accent: GroupAccent::Emerald,
                enabled: true,
                targets: vec![
                    "1.1.1.1 # Cloudflare".to_string(),
                    "1.0.0.1 # Cloudflare Alt".to_string(),
                    "8.8.8.8 # Google DNS".to_string(),
                    "8.8.4.4 # Google Alt".to_string(),
                    "9.9.9.9 # Quad9".to_string(),
                    "208.67.222.222 # OpenDNS".to_string(),
                ],
            },
        ],
    };

    let multi_vlan_template = Profile {
        id: "multi-subnet".to_string(),
        name: "Multi-Subnet Lab".to_string(),
        description: "Template for parallel VLAN + Edge monitoring".to_string(),
        groups: vec![
            NetworkGroup {
                id: "core-lan".to_string(),
                name: "Core LAN".to_string(),
                accent: GroupAccent::Cyan,
                enabled: true,
                targets: vec!["192.168.1.0/24".to_string()],
            },
            NetworkGroup {
                id: "mgmt-vlan".to_string(),
                name: "Mgmt VLAN".to_string(),
                accent: GroupAccent::Violet,
                enabled: true,
                targets: vec!["10.0.0.0/24".to_string()],
            },
            NetworkGroup {
                id: "wan-beacons".to_string(),
                name: "WAN Beacons".to_string(),
                accent: GroupAccent::Amber,
                enabled: true,
                targets: vec![
                    "1.1.1.1 # Cloudflare".to_string(),
                    "8.8.8.8 # Google".to_string(),
                    "9.9.9.9 # Quad9".to_string(),
                ],
            },
        ],
    };

    AppConfig {
        schema_version: 1,
        theme: ThemeMode::Obsidian,
        lens: LensMode::Split,
        active_profile_id: starter_profile.id.clone(),
        live_interval_ms: 1000,
        background_sweep_secs: 45,
        profiles: vec![starter_profile, multi_vlan_template],
        annotations: HashMap::new(),
    }
}

/// Resolve portable sidecar path (`<exe_dir>/sling.json`) if present or writable;
/// otherwise fall back cleanly to standard OS user config path.
pub fn resolve_config_storage(cli_override: Option<&Path>) -> ConfigStorage {
    if let Some(p) = cli_override {
        return ConfigStorage {
            path: p.to_path_buf(),
            is_portable_sidecar: true,
        };
    }

    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let sidecar = dir.join("sling.json");
            if sidecar.exists() || dir_is_writable(dir) {
                return ConfigStorage {
                    path: sidecar,
                    is_portable_sidecar: true,
                };
            }
        }
    }

    ConfigStorage {
        path: fallback_os_config_path(),
        is_portable_sidecar: false,
    }
}

fn dir_is_writable(dir: &Path) -> bool {
    let probe = dir.join(".sling_write_probe.tmp");
    match fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&probe)
    {
        Ok(_) => {
            let _ = fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

fn fallback_os_config_path() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        if let Ok(appdata) = std::env::var("APPDATA") {
            return PathBuf::from(appdata).join("Sling").join("sling.json");
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
            if !xdg.trim().is_empty() {
                return PathBuf::from(xdg).join("sling").join("sling.json");
            }
        }
        if let Ok(home) = std::env::var("HOME") {
            return PathBuf::from(home)
                .join(".config")
                .join("sling")
                .join("sling.json");
        }
    }
    PathBuf::from("sling.json")
}

pub fn load_or_create_config(storage: &ConfigStorage) -> (AppConfig, bool) {
    if storage.path.exists() {
        if let Ok(raw) = fs::read_to_string(&storage.path) {
            if let Ok(mut cfg) = serde_json::from_str::<AppConfig>(&raw) {
                if cfg.profiles.is_empty() {
                    cfg = build_starter_config();
                }
                if !cfg.profiles.iter().any(|p| p.id == cfg.active_profile_id) {
                    cfg.active_profile_id = cfg.profiles[0].id.clone();
                }
                return (cfg, false);
            }
        }
    }
    let cfg = build_starter_config();
    let _ = save_config(storage, &cfg);
    (cfg, true)
}

pub fn save_config(storage: &ConfigStorage, cfg: &AppConfig) -> Result<(), String> {
    if let Some(parent) = storage.path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| format!("create_dir_all failed: {}", e))?;
        }
    }
    let json = serde_json::to_string_pretty(cfg)
        .map_err(|e| format!("Failed to serialize config: {}", e))?;
    let tmp = storage.path.with_extension("json.tmp");
    fs::write(&tmp, &json).map_err(|e| format!("Failed writing {}: {}", tmp.display(), e))?;
    if let Err(_) = fs::rename(&tmp, &storage.path) {
        fs::write(&storage.path, &json)
            .map_err(|e| format!("Failed writing {}: {}", storage.path.display(), e))?;
        let _ = fs::remove_file(&tmp);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn starter_config_serializes_roundtrip() {
        let cfg = build_starter_config();
        let json = serde_json::to_string_pretty(&cfg).unwrap();
        let parsed: AppConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.active_profile_id, cfg.active_profile_id);
        assert!(parsed.profiles.len() >= 2);
    }
}
