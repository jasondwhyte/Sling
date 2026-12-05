use crate::model::{AppConfig, GroupAccent, LensMode, NetworkGroup, Profile, ThemeMode};
use std::collections::HashMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, UdpSocket};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Highest `schema_version` this build understands. Files with a newer version are
/// backed up rather than loaded (and possibly overwritten with lossy data).
pub const SUPPORTED_SCHEMA_VERSION: u32 = 1;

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
        schema_version: SUPPORTED_SCHEMA_VERSION,
        theme: ThemeMode::Obsidian,
        lens: LensMode::Split,
        active_profile_id: starter_profile.id.clone(),
        live_interval_ms: 1000,
        background_sweep_secs: 45,
        profiles: vec![starter_profile, multi_vlan_template],
        annotations: HashMap::new(),
        service_scan: true,
        tcp_sweep_fallback: true,
        updates: Default::default(),
    }
}

/// Where the config lives:
///
/// 1. `--config <path>` when given.
/// 2. A `sling.json` next to the executable if one exists (portable mode on any OS; create an
///    empty file there to opt in).
/// 3. On Windows, a new `sling.json` next to the executable when that folder is writable, so
///    the portable `.exe` keeps its settings with it.
/// 4. Otherwise the OS config folder (`%APPDATA%\Sling`, `$XDG_CONFIG_HOME/sling` or
///    `~/.config/sling`). On Linux and macOS the binary usually sits in a shared `bin` folder,
///    which is no place for settings even when it happens to be writable.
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
            if sidecar.exists() || (cfg!(windows) && dir_is_writable(dir)) {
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

/// Folder that export snapshots are saved to: next to a portable config, otherwise the user's
/// Downloads folder (or home folder), falling back to the config folder.
pub fn export_dir(storage: &ConfigStorage) -> PathBuf {
    let config_dir = || {
        storage
            .path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."))
    };
    if storage.is_portable_sidecar {
        return config_dir();
    }
    let home = std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" })
        .filter(|h| !h.is_empty())
        .map(PathBuf::from);
    let downloads = std::env::var_os("XDG_DOWNLOAD_DIR")
        .filter(|d| !d.is_empty())
        .map(PathBuf::from)
        .or_else(|| home.as_ref().map(|h| h.join("Downloads")));
    downloads
        .filter(|d| d.is_dir())
        .or(home.filter(|h| h.is_dir()))
        .unwrap_or_else(config_dir)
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

/// Result of [`load_or_create_config`].
#[derive(Debug, Clone)]
pub struct LoadedConfig {
    pub config: AppConfig,
    /// The config is the built-in starter config rather than one loaded from disk.
    /// (Not used by the GUI today; kept for callers and tests.)
    #[allow(dead_code)]
    pub created_starter: bool,
    /// Human-readable message when an existing file could not be used (unreadable,
    /// unparsable, or written by a newer Sling) or the starter config could not be written.
    pub warning: Option<String>,
    /// The existing file could not be parsed *and* could not be backed up, so it was left
    /// untouched. Writing the config would destroy it; callers must not save in this state.
    pub saving_blocked: bool,
}

/// Load the config at `storage.path`, creating a starter config when none exists.
///
/// When an existing file cannot be used, the original is moved/copied to
/// `<name>.bak-<unix secs>` before anything is written; if no backup can be made the
/// original is left untouched, the starter config is returned in memory only and
/// `saving_blocked` is set.
pub fn load_or_create_config(storage: &ConfigStorage) -> LoadedConfig {
    load_or_create_config_with(storage, backup_existing_file)
}

fn load_or_create_config_with(
    storage: &ConfigStorage,
    backup: impl Fn(&Path) -> Result<PathBuf, String>,
) -> LoadedConfig {
    let path = &storage.path;
    // A missing or empty file (e.g. one created by hand to opt into portable mode) gets a
    // fresh starter config without a backup or warning.
    let is_blank = fs::read_to_string(path).is_ok_and(|raw| raw.trim().is_empty());
    if !path.exists() || is_blank {
        let cfg = build_starter_config();
        let warning = save_config(storage, &cfg)
            .err()
            .map(|e| format!("Could not write starter config to {}: {}", path.display(), e));
        return LoadedConfig {
            config: cfg,
            created_starter: true,
            warning,
            saving_blocked: false,
        };
    }

    let problem = match fs::read_to_string(path) {
        Err(e) => format!("could not be read ({})", e),
        Ok(raw) => match parse_config(&raw) {
            Ok(mut cfg) => {
                if cfg.profiles.is_empty() {
                    cfg = build_starter_config();
                }
                if !cfg.profiles.iter().any(|p| p.id == cfg.active_profile_id) {
                    cfg.active_profile_id = cfg.profiles[0].id.clone();
                }
                return LoadedConfig {
                    config: cfg,
                    created_starter: false,
                    warning: None,
                    saving_blocked: false,
                };
            }
            Err(reason) => reason,
        },
    };

    let cfg = build_starter_config();
    let mut saving_blocked = false;
    let warning = match backup(path) {
        Ok(backup) => match save_config(storage, &cfg) {
            Ok(()) => format!(
                "Config {} {}. It was backed up to {} and a fresh starter config was created.",
                path.display(),
                problem,
                backup.display()
            ),
            Err(e) => format!(
                "Config {} {}. It was backed up to {}, but writing a fresh starter config failed: {}",
                path.display(),
                problem,
                backup.display(),
                e
            ),
        },
        Err(e) => {
            saving_blocked = true;
            format!(
                "Config {} {}, and it could not be backed up ({}). The file was left untouched; \
                 a starter config is in use for this session only.",
                path.display(),
                problem,
                e
            )
        }
    };
    LoadedConfig {
        config: cfg,
        created_starter: true,
        warning: Some(warning),
        saving_blocked,
    }
}

/// Parse config JSON, rejecting files written by a newer schema version.
fn parse_config(raw: &str) -> Result<AppConfig, String> {
    let value: serde_json::Value =
        serde_json::from_str(raw).map_err(|e| format!("could not be parsed ({})", e))?;
    if let Some(ver) = value.get("schema_version").and_then(|v| v.as_u64()) {
        if ver > SUPPORTED_SCHEMA_VERSION as u64 {
            return Err(format!(
                "uses schema version {}, newer than the supported version {}",
                ver, SUPPORTED_SCHEMA_VERSION
            ));
        }
    }
    serde_json::from_value::<AppConfig>(value).map_err(|e| format!("could not be parsed ({})", e))
}

/// Move (or, failing that, copy) `path` to `<name>.bak-<unix secs>` and return the backup path.
fn backup_existing_file(path: &Path) -> Result<PathBuf, String> {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "sling.json".to_string());
    let base = format!("{}.bak-{}", file_name, secs);
    let mut backup = path.with_file_name(&base);
    let mut n = 1u32;
    while backup.exists() {
        backup = path.with_file_name(format!("{}-{}", base, n));
        n += 1;
    }
    match fs::rename(path, &backup) {
        Ok(()) => Ok(backup),
        Err(rename_err) => match fs::copy(path, &backup) {
            Ok(_) => Ok(backup),
            Err(copy_err) => Err(format!(
                "rename failed: {}; copy failed: {}",
                rename_err, copy_err
            )),
        },
    }
}

pub fn save_config(storage: &ConfigStorage, cfg: &AppConfig) -> Result<(), String> {
    if let Some(parent) = storage.path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| format!("create_dir_all failed: {}", e))?;
        }
    }
    let json = serde_json::to_string_pretty(cfg)
        .map_err(|e| format!("Failed to serialize config: {}", e))?;
    // A config holding the update token is readable by its owner only.
    let private = !cfg.updates.github_token.trim().is_empty();
    let tmp = storage.path.with_extension("json.tmp");
    write_config_file(&tmp, json.as_bytes(), private)
        .map_err(|e| format!("Failed writing {}: {}", tmp.display(), e))?;
    if fs::rename(&tmp, &storage.path).is_err() {
        write_config_file(&storage.path, json.as_bytes(), private)
            .map_err(|e| format!("Failed writing {}: {}", storage.path.display(), e))?;
        let _ = fs::remove_file(&tmp);
    }
    Ok(())
}

/// Write `data` to `path`. With `private`, on Unix the file is created with mode 0600, and
/// an existing file is narrowed to 0600 before anything is written to it.
fn write_config_file(path: &Path, data: &[u8], private: bool) -> std::io::Result<()> {
    use std::io::Write;
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path)?;
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    let _ = private;
    file.write_all(data)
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

    /// Unique scratch directory under the system temp dir, removed on drop.
    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let dir = std::env::temp_dir().join(format!(
                "sling-test-{}-{}-{}",
                tag,
                std::process::id(),
                nanos
            ));
            fs::create_dir_all(&dir).unwrap();
            TempDir(dir)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn backups_in(dir: &Path) -> Vec<PathBuf> {
        fs::read_dir(dir)
            .unwrap()
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| {
                p.file_name()
                    .map(|n| n.to_string_lossy().starts_with("sling.json.bak-"))
                    .unwrap_or(false)
            })
            .collect()
    }

    fn storage_in(dir: &Path) -> ConfigStorage {
        ConfigStorage {
            path: dir.join("sling.json"),
            is_portable_sidecar: true,
        }
    }

    #[test]
    fn missing_config_creates_starter_without_warning() {
        let tmp = TempDir::new("missing");
        let storage = storage_in(&tmp.0);
        let LoadedConfig { config: cfg, created_starter: created, warning, saving_blocked } = load_or_create_config(&storage);
        assert!(!saving_blocked);
        assert!(created);
        assert!(warning.is_none());
        assert!(storage.path.exists());
        assert!(backups_in(&tmp.0).is_empty());
        let LoadedConfig { config: reloaded, created_starter: created2, warning: warning2, .. } = load_or_create_config(&storage);
        assert!(!created2);
        assert!(warning2.is_none());
        assert_eq!(reloaded.active_profile_id, cfg.active_profile_id);
    }

    #[test]
    fn corrupted_config_is_backed_up_before_overwrite() {
        let tmp = TempDir::new("corrupt");
        let storage = storage_in(&tmp.0);
        let original: &[u8] = b"{ \"profiles\": [ this is not json \xff";
        fs::write(&storage.path, original).unwrap();

        let LoadedConfig { config: cfg, created_starter: created, warning, saving_blocked } = load_or_create_config(&storage);
        assert!(!saving_blocked);
        assert!(created);
        let warning = warning.expect("expected a warning for a corrupt config");
        assert!(warning.contains("backed up"), "warning: {}", warning);

        let backups = backups_in(&tmp.0);
        assert_eq!(backups.len(), 1);
        assert_eq!(fs::read(&backups[0]).unwrap(), original);

        // The original path now holds a valid starter config.
        let written: AppConfig =
            serde_json::from_str(&fs::read_to_string(&storage.path).unwrap()).unwrap();
        assert_eq!(written.active_profile_id, cfg.active_profile_id);
    }

    #[test]
    fn newer_schema_version_is_backed_up_not_loaded() {
        let tmp = TempDir::new("newer");
        let storage = storage_in(&tmp.0);
        let mut future = build_starter_config();
        future.schema_version = SUPPORTED_SCHEMA_VERSION + 1;
        future.profiles[0].name = "From The Future".to_string();
        let original = serde_json::to_string_pretty(&future).unwrap();
        fs::write(&storage.path, &original).unwrap();

        let LoadedConfig { config: cfg, created_starter: created, warning, saving_blocked } = load_or_create_config(&storage);
        assert!(!saving_blocked);
        assert!(created);
        assert_eq!(cfg.schema_version, SUPPORTED_SCHEMA_VERSION);
        assert!(cfg.profiles.iter().all(|p| p.name != "From The Future"));
        let warning = warning.expect("expected a warning for a newer schema");
        assert!(warning.contains("schema version"), "warning: {}", warning);

        let backups = backups_in(&tmp.0);
        assert_eq!(backups.len(), 1);
        assert_eq!(fs::read_to_string(&backups[0]).unwrap(), original);
    }

    #[test]
    fn unparseable_config_that_cannot_be_backed_up_blocks_saving() {
        let tmp = TempDir::new("nobackup");
        let storage = storage_in(&tmp.0);
        let original = "{ definitely not json";
        fs::write(&storage.path, original).unwrap();

        let loaded = load_or_create_config_with(&storage, |_| Err("read-only volume".to_string()));
        assert!(loaded.saving_blocked);
        assert!(loaded.created_starter);
        let warning = loaded.warning.expect("expected a warning");
        assert!(warning.contains("could not be backed up"), "warning: {}", warning);
        // The original file is untouched and nothing else was written.
        assert_eq!(fs::read_to_string(&storage.path).unwrap(), original);
        assert!(backups_in(&tmp.0).is_empty());
    }

    #[test]
    fn bad_annotation_key_does_not_trigger_backup_and_reset() {
        let tmp = TempDir::new("badkey");
        let storage = storage_in(&tmp.0);
        let mut cfg = build_starter_config();
        cfg.profiles[0].name = "Mine".to_string();
        let mut value = serde_json::to_value(&cfg).unwrap();
        value["annotations"] = serde_json::json!({
            "nonsense": {"alias": "x"},
            "192.168.1.20": {"alias": "nas", "pinned": true}
        });
        fs::write(&storage.path, serde_json::to_string_pretty(&value).unwrap()).unwrap();

        let loaded = load_or_create_config(&storage);
        assert!(!loaded.created_starter);
        assert!(!loaded.saving_blocked);
        assert!(loaded.warning.is_none());
        assert!(backups_in(&tmp.0).is_empty());
        assert_eq!(loaded.config.profiles[0].name, "Mine");
        assert_eq!(loaded.config.annotations.len(), 1);
        let nas: IpAddr = "192.168.1.20".parse().unwrap();
        assert_eq!(loaded.config.annotations[&nas].alias.as_deref(), Some("nas"));
    }

    #[cfg(unix)]
    #[test]
    fn config_with_update_token_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = TempDir::new("token");
        let storage = storage_in(&tmp.0);
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        let mut cfg = build_starter_config();
        save_config(&storage, &cfg).unwrap();
        fs::set_permissions(&storage.path, fs::Permissions::from_mode(0o644)).unwrap();

        cfg.updates.github_token = "github_pat_secret".to_string();
        save_config(&storage, &cfg).unwrap();
        assert_eq!(mode(&storage.path), 0o600);

        // The fallback path (rename failed) narrows an existing file before writing to it.
        fs::set_permissions(&storage.path, fs::Permissions::from_mode(0o644)).unwrap();
        write_config_file(&storage.path, b"{}", true).unwrap();
        assert_eq!(mode(&storage.path), 0o600);
        assert_eq!(fs::read(&storage.path).unwrap(), b"{}");
    }

    #[test]
    fn empty_config_file_is_treated_as_new() {
        let tmp = TempDir::new("empty");
        let storage = storage_in(&tmp.0);
        fs::write(&storage.path, "  \n").unwrap();
        let loaded = load_or_create_config(&storage);
        assert!(loaded.created_starter);
        assert!(loaded.warning.is_none());
        assert!(backups_in(&tmp.0).is_empty(), "nothing to back up");
        assert!(fs::read_to_string(&storage.path).unwrap().contains("schema_version"));
    }

    #[test]
    fn portable_exports_go_next_to_the_config() {
        let tmp = TempDir::new("exports");
        let storage = storage_in(&tmp.0);
        assert_eq!(export_dir(&storage), tmp.0);
        let os = ConfigStorage {
            path: tmp.0.join("cfg").join("sling.json"),
            is_portable_sidecar: false,
        };
        // Not portable: never the hidden config folder unless nothing else exists.
        let dir = export_dir(&os);
        assert!(dir.is_dir() || dir == tmp.0.join("cfg"), "{}", dir.display());
    }
}
