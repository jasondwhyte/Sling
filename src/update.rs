//! Self-update from GitHub Releases.
//!
//! CI publishes every build of `main` as a GitHub release tagged `build-<N>`, where N is the
//! commit count of `main`, with one binary per platform attached. CI stamps N into the release
//! binaries at compile time (`SLING_BUILD`); local builds carry 0. A release is an update when
//! its N is larger than ours. Installing downloads the platform's binary next to the running
//! executable, checks its size and the SHA-256 digest GitHub reports for it, swaps it in and
//! restarts Sling on the new file.

use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

/// Repository whose releases Sling updates from: the one CI built this binary in
/// (`SLING_REPO`, set from `github.repository`), else Sling's home repository.
pub const REPO: &str = match option_env!("SLING_REPO") {
    Some(repo) if !repo.is_empty() => repo,
    _ => "jasondwhyte/Sling",
};
const API_ROOT: &str = "https://api.github.com";
/// Release tags are `build-<N>`.
const TAG_PREFIX: &str = "build-";
/// How many of the newest releases one check looks at.
const RELEASES_PER_CHECK: u32 = 30;
/// Refuse downloads larger than this, whatever the release claims.
const MAX_DOWNLOAD_BYTES: u64 = 256 * 1024 * 1024;

/// Build number stamped in by CI, or 0 for a local build.
pub fn current_build() -> u64 {
    parse_build_number(option_env!("SLING_BUILD").unwrap_or(""))
}

fn parse_build_number(raw: &str) -> u64 {
    raw.trim().parse().unwrap_or(0)
}

/// "0.1.0 build 57", or "0.1.0 dev build" for builds that were not released by CI.
pub fn version_label() -> String {
    match current_build() {
        0 => format!("{} dev build", env!("CARGO_PKG_VERSION")),
        n => format!("{} build {}", env!("CARGO_PKG_VERSION"), n),
    }
}

/// Name of the release asset for this platform, if CI publishes one.
pub fn platform_asset_name() -> Option<&'static str> {
    if cfg!(all(windows, target_arch = "x86_64")) {
        Some("sling-windows-x86_64.exe")
    } else if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        Some("sling-linux-x86_64")
    } else {
        None
    }
}

/// A published build that this platform can install.
#[derive(Debug, Clone, PartialEq)]
pub struct ReleaseInfo {
    pub build: u64,
    /// Release title, e.g. "Sling 0.1.0 (build 57)".
    pub title: String,
    /// Release notes (Markdown as written by CI).
    pub notes: String,
    /// Release page on github.com.
    pub page_url: String,
    /// API URL of this platform's asset.
    pub asset_url: String,
    pub asset_size: u64,
    /// SHA-256 of the asset as reported by GitHub; `None` when GitHub reported none.
    pub sha256: Option<[u8; 32]>,
}

#[derive(Debug, Deserialize)]
struct GhRelease {
    tag_name: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    html_url: String,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
    #[serde(default)]
    assets: Vec<GhAsset>,
}

#[derive(Debug, Deserialize)]
struct GhAsset {
    url: String,
    name: String,
    size: u64,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    digest: Option<String>,
}

/// Parse a `build-<N>` tag.
fn build_from_tag(tag: &str) -> Option<u64> {
    tag.strip_prefix(TAG_PREFIX)?.parse().ok().filter(|n| *n > 0)
}

/// Parse GitHub's `sha256:<hex>` asset digest.
fn parse_sha256_digest(digest: &str) -> Option<[u8; 32]> {
    let hex = digest.trim().strip_prefix("sha256:")?;
    if hex.len() != 64 || !hex.is_ascii() {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

/// The newest published (not draft, not pre-release) `build-<N>` release that carries
/// `asset_name` in uploaded state.
fn newest_release_with_asset(releases: Vec<GhRelease>, asset_name: &str) -> Option<ReleaseInfo> {
    releases
        .into_iter()
        .filter(|r| !r.draft && !r.prerelease)
        .filter_map(|r| {
            let build = build_from_tag(&r.tag_name)?;
            let asset = r.assets.into_iter().find(|a| {
                a.name == asset_name && a.state.as_deref().is_none_or(|s| s == "uploaded")
            })?;
            Some(ReleaseInfo {
                build,
                title: r
                    .name
                    .filter(|n| !n.trim().is_empty())
                    .unwrap_or_else(|| format!("Build {}", build)),
                notes: r.body.unwrap_or_default(),
                page_url: r.html_url,
                asset_url: asset.url,
                asset_size: asset.size,
                sha256: asset.digest.as_deref().and_then(parse_sha256_digest),
            })
        })
        .max_by_key(|r| r.build)
}

#[cfg(windows)]
fn tls_config() -> ureq::tls::TlsConfig {
    use ureq::tls::{RootCerts, TlsConfig, TlsProvider};
    TlsConfig::builder()
        .provider(TlsProvider::NativeTls)
        .root_certs(RootCerts::PlatformVerifier)
        .build()
}

// rustls marks its *ring* provider deprecated because it lacks post-quantum key exchange.
// That is no concern for fetching release metadata and binaries whose SHA-256 is checked,
// and *ring* builds with nothing but a C compiler, which keeps CI and local builds simple.
#[cfg(not(windows))]
#[allow(deprecated)]
fn tls_config() -> ureq::tls::TlsConfig {
    use std::sync::Arc;
    use ureq::tls::{RootCerts, TlsConfig, TlsProvider};
    TlsConfig::builder()
        .provider(TlsProvider::Rustls)
        .root_certs(RootCerts::PlatformVerifier)
        .unversioned_rustls_crypto_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .build()
}

/// An HTTP agent for GitHub. API calls get an overall deadline; downloads instead time out
/// when the connection stalls, so a slow but working link can finish.
fn agent(download: bool) -> ureq::Agent {
    let builder = ureq::Agent::config_builder()
        .tls_config(tls_config())
        .user_agent(format!("sling/{}", env!("CARGO_PKG_VERSION")))
        .timeout_connect(Some(Duration::from_secs(15)));
    let builder = if download {
        builder.timeout_per_read(Some(Duration::from_secs(30)))
    } else {
        builder.timeout_global(Some(Duration::from_secs(30)))
    };
    builder.build().new_agent()
}

fn api_get(
    agent: &ureq::Agent,
    url: &str,
    accept: &str,
    token: Option<&str>,
) -> Result<ureq::http::Response<ureq::Body>, String> {
    let send = |token: Option<&str>| {
        let mut req = agent
            .get(url)
            .header("Accept", accept)
            .header("X-GitHub-Api-Version", "2022-11-28");
        if let Some(t) = token {
            req = req.header("Authorization", format!("Bearer {}", t));
        }
        req.call()
    };
    match send(token) {
        // GitHub answers 401 for an expired or revoked token even on a public repository,
        // so a token left over from when the repository was private must not block
        // updates: retry without it, and report the rejected token only if that fails too.
        Err(ureq::Error::StatusCode(401)) if token.is_some() => {
            send(None).map_err(|_| describe_error(ureq::Error::StatusCode(401), true))
        }
        result => result.map_err(|e| describe_error(e, token.is_some())),
    }
}

fn describe_error(err: ureq::Error, has_token: bool) -> String {
    match err {
        ureq::Error::StatusCode(401) => {
            "GitHub rejected the token (401). It may have expired or been revoked.".to_string()
        }
        ureq::Error::StatusCode(403) | ureq::Error::StatusCode(429) => {
            "GitHub refused the request (rate limit or missing permission). Try again later."
                .to_string()
        }
        ureq::Error::StatusCode(404) if has_token => format!(
            "The token cannot see {} (404). It needs read access to Contents on that repository.",
            REPO
        ),
        ureq::Error::StatusCode(404) => format!(
            "Cannot see {}'s releases (404). If the repository is private, add a GitHub token.",
            REPO
        ),
        ureq::Error::StatusCode(code) => format!("GitHub answered HTTP {}.", code),
        ureq::Error::HostNotFound => "Cannot reach GitHub (host not found).".to_string(),
        ureq::Error::Timeout(_) => "GitHub did not answer in time.".to_string(),
        other => format!("Cannot reach GitHub: {}", other),
    }
}

/// Ask GitHub for the newest build published for this platform.
pub fn fetch_newest_release(token: Option<&str>) -> Result<Option<ReleaseInfo>, String> {
    let Some(asset_name) = platform_asset_name() else {
        return Err("No update builds are published for this platform.".to_string());
    };
    let url = format!(
        "{}/repos/{}/releases?per_page={}",
        API_ROOT, REPO, RELEASES_PER_CHECK
    );
    let agent = agent(false);
    let resp = api_get(&agent, &url, "application/vnd.github+json", token)?;
    let raw = resp
        .into_body()
        .with_config()
        .limit(8 * 1024 * 1024)
        .read_to_string()
        .map_err(|e| format!("Could not read GitHub's answer: {}", e))?;
    let releases: Vec<GhRelease> = serde_json::from_str(&raw)
        .map_err(|e| format!("Could not read GitHub's answer: {}", e))?;
    Ok(newest_release_with_asset(releases, asset_name))
}

/// Path the running executable lives at.
fn running_exe() -> Result<PathBuf, String> {
    let exe = std::env::current_exe()
        .map_err(|e| format!("Cannot locate Sling's own executable: {}", e))?;
    // Linux reports "<path> (deleted)" once the file has been replaced underneath us.
    if exe.to_string_lossy().ends_with(" (deleted)") {
        return Err("Sling's executable was replaced while running. Restart Sling first.".to_string());
    }
    Ok(exe)
}

fn exe_file_name(exe: &Path) -> String {
    exe.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "sling".to_string())
}

/// Where a download is staged: hidden, next to the executable, so the final swap is a rename
/// within one folder. Every call gives a new name (build, process id, sequence number), so two
/// installs, even from two Sling windows, never share a file.
fn download_path(exe: &Path, build: u64) -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    exe.with_file_name(format!(
        ".{}.update-{}-{}-{}",
        exe_file_name(exe),
        build,
        std::process::id(),
        seq
    ))
}

/// Where Windows parks the replaced executable until it can be deleted.
fn parked_path(exe: &Path, attempt: u32) -> PathBuf {
    let name = exe_file_name(exe);
    if attempt == 0 {
        exe.with_file_name(format!("{}.old", name))
    } else {
        exe.with_file_name(format!("{}.old-{}", name, attempt))
    }
}

/// Download `release`, verify it and put it in place of the running executable. `progress`
/// gets (bytes so far, total) as the download runs. Returns the executable path to restart.
pub fn install_release(
    release: &ReleaseInfo,
    token: Option<&str>,
    progress: &dyn Fn(u64, u64),
) -> Result<PathBuf, String> {
    let Some(expected_sha) = release.sha256 else {
        return Err(format!(
            "GitHub reports no checksum for build {}, so Sling will not install it.",
            release.build
        ));
    };
    if release.asset_size == 0 || release.asset_size > MAX_DOWNLOAD_BYTES {
        return Err(format!(
            "Build {} has an unexpected size ({} bytes).",
            release.build, release.asset_size
        ));
    }
    let exe = running_exe()?;
    let tmp = download_path(&exe, release.build);
    let result = download_verified(release, token, expected_sha, &tmp, progress)
        .and_then(|()| swap_in(&exe, &tmp).map_err(|e| describe_swap_error(&exe, e)));
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result.map(|()| exe)
}

/// Download `release` to a temporary file, verify it and delete it again: the update path
/// minus the swap, for `--check-update --download`.
pub fn verify_release_download(release: &ReleaseInfo, token: Option<&str>) -> Result<(), String> {
    let Some(expected_sha) = release.sha256 else {
        return Err(format!("GitHub reports no checksum for build {}.", release.build));
    };
    let dest = std::env::temp_dir().join(format!(
        "sling-update-check-{}-{}",
        std::process::id(),
        release.build
    ));
    let result = download_verified(release, token, expected_sha, &dest, &|_, _| {});
    let _ = fs::remove_file(&dest);
    result
}

pub fn hex_digest(bytes: &[u8]) -> String {
    hex(bytes)
}

fn download_verified(
    release: &ReleaseInfo,
    token: Option<&str>,
    expected_sha: [u8; 32],
    dest: &Path,
    progress: &dyn Fn(u64, u64),
) -> Result<(), String> {
    // `create_new`: never truncate a file someone else is using.
    let mut file = fs::File::options().write(true).create_new(true).open(dest).map_err(|e| {
        format!(
            "Cannot write to {}: {}. Move Sling to a folder you can write to.",
            dest.parent().unwrap_or(dest).display(),
            e
        )
    })?;
    let agent = agent(true);
    let resp = api_get(&agent, &release.asset_url, "application/octet-stream", token)?;
    let mut reader = resp
        .into_body()
        .into_with_config()
        .limit(release.asset_size + 1)
        .reader();
    let (written, actual_sha) = copy_hashing(&mut reader, &mut file, release.asset_size, progress)
        .map_err(|e| format!("Download failed: {}", e))?;
    file.sync_all()
        .map_err(|e| format!("Could not save the download: {}", e))?;
    drop(file);
    verify_download(written, actual_sha, release.asset_size, expected_sha)?;
    make_executable(dest).map_err(|e| format!("Could not mark the download executable: {}", e))?;
    Ok(())
}

/// Copy `reader` into `out` while hashing, stopping if more than `expected_len` bytes arrive.
fn copy_hashing(
    reader: &mut dyn Read,
    out: &mut dyn Write,
    expected_len: u64,
    progress: &dyn Fn(u64, u64),
) -> io::Result<(u64, [u8; 32])> {
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        total += n as u64;
        if total > expected_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the server sent more data than the release lists",
            ));
        }
        hasher.update(&buf[..n]);
        out.write_all(&buf[..n])?;
        progress(total, expected_len);
    }
    let mut digest = [0u8; 32];
    digest.copy_from_slice(&hasher.finalize());
    Ok((total, digest))
}

fn verify_download(
    written: u64,
    actual_sha: [u8; 32],
    expected_len: u64,
    expected_sha: [u8; 32],
) -> Result<(), String> {
    if written != expected_len {
        return Err(format!(
            "Download incomplete: got {} of {} bytes.",
            written, expected_len
        ));
    }
    if actual_sha != expected_sha {
        return Err(format!(
            "Download corrupted: SHA-256 {} does not match the published {}.",
            hex(&actual_sha),
            hex(&expected_sha)
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn make_executable(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o755))
}

#[cfg(not(unix))]
fn make_executable(_path: &Path) -> io::Result<()> {
    Ok(())
}

/// Put `new_file` where `exe` is. Windows will not overwrite a running executable but does
/// let it be renamed, so the old one is parked beside it first (and put back if the second
/// rename fails); elsewhere a rename replaces the file while the running process keeps its
/// copy open.
fn swap_in(exe: &Path, new_file: &Path) -> io::Result<()> {
    if cfg!(windows) {
        let mut parked = None;
        let mut last_err = None;
        for attempt in 0..8 {
            let candidate = parked_path(exe, attempt);
            // A parked file left from an earlier update may still be deletable.
            let _ = fs::remove_file(&candidate);
            if candidate.exists() {
                continue;
            }
            match fs::rename(exe, &candidate) {
                Ok(()) => {
                    parked = Some(candidate);
                    break;
                }
                Err(e) => last_err = Some(e),
            }
        }
        let Some(parked) = parked else {
            return Err(last_err.unwrap_or_else(|| {
                io::Error::other("no free name to move the running executable aside")
            }));
        };
        if let Err(e) = fs::rename(new_file, exe) {
            let _ = fs::rename(&parked, exe);
            return Err(e);
        }
        Ok(())
    } else {
        fs::rename(new_file, exe)
    }
}

fn describe_swap_error(exe: &Path, err: io::Error) -> String {
    format!(
        "Could not replace {}: {}. Move Sling to a folder you can write to.",
        exe.display(),
        err
    )
}

/// A download nothing has written to for this long was abandoned (a running download writes
/// at least every 30 s or times out), so startup cleanup may delete it.
const STALE_DOWNLOAD_AGE: Duration = Duration::from_secs(10 * 60);

/// Remove what an earlier update left beside the executable: the parked old executable on
/// Windows (deletable once that process has exited) and abandoned downloads. Downloads still
/// being written, by another Sling window that is installing an update, are left alone. Runs
/// in the background and retries for a few seconds while the previous process shuts down.
pub fn clean_up_after_update() {
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    std::thread::Builder::new()
        .name("sling-update-cleanup".into())
        .spawn(move || {
            for _ in 0..20 {
                if remove_leftovers(&exe) == 0 {
                    return;
                }
                std::thread::sleep(Duration::from_millis(500));
            }
        })
        .ok();
}

/// Delete update leftovers beside `exe`; returns how many could not be deleted yet.
fn remove_leftovers(exe: &Path) -> usize {
    let Some(dir) = exe.parent() else {
        return 0;
    };
    let name = exe_file_name(exe);
    let parked_prefix = format!("{}.old", name);
    let download_prefix = format!(".{}.update-", name);
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    entries
        .filter_map(|e| e.ok())
        .filter(|e| {
            let n = e.file_name().to_string_lossy().into_owned();
            match leftover_kind(&n, &parked_prefix, &download_prefix) {
                Some(Leftover::Parked) => true,
                Some(Leftover::Download) => e
                    .metadata()
                    .and_then(|m| m.modified())
                    .ok()
                    .and_then(|t| t.elapsed().ok())
                    .is_some_and(|age| age >= STALE_DOWNLOAD_AGE),
                None => false,
            }
        })
        .filter(|e| fs::remove_file(e.path()).is_err())
        .count()
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Leftover {
    /// `<exe>.old` or `<exe>.old-<n>`: a replaced executable parked by [`swap_in`].
    Parked,
    /// `.<exe>.update-<build>-<pid>-<seq>`: a download from [`download_path`].
    Download,
}

fn is_number(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

/// Which kind of update leftover `file_name` is, matching only names the updater creates.
fn leftover_kind(file_name: &str, parked_prefix: &str, download_prefix: &str) -> Option<Leftover> {
    let parked = file_name == parked_prefix
        || file_name
            .strip_prefix(parked_prefix)
            .and_then(|rest| rest.strip_prefix('-'))
            .is_some_and(is_number);
    if parked {
        Some(Leftover::Parked)
    } else if file_name
        .strip_prefix(download_prefix)
        .is_some_and(|rest| rest.split('-').count() == 3 && rest.split('-').all(is_number))
    {
        Some(Leftover::Download)
    } else {
        None
    }
}

/// Executable to launch once the window has closed, set after a successful install.
static RESTART_EXE: Mutex<Option<PathBuf>> = Mutex::new(None);

pub fn request_restart(exe: PathBuf) {
    *RESTART_EXE.lock().unwrap_or_else(|e| e.into_inner()) = Some(exe);
}

/// Called after the window has closed (and the config has been saved): start the new build
/// with the same arguments.
pub fn restart_if_requested() {
    let exe = RESTART_EXE.lock().unwrap_or_else(|e| e.into_inner()).take();
    if let Some(exe) = exe {
        if let Err(e) = std::process::Command::new(&exe)
            .args(std::env::args_os().skip(1))
            .spawn()
        {
            eprintln!("sling: could not restart {}: {}", exe.display(), e);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn release_json(tag: &str, assets: serde_json::Value) -> serde_json::Value {
        serde_json::json!({
            "tag_name": tag,
            "name": format!("Sling 0.1.0 ({})", tag),
            "body": "notes",
            "html_url": format!("https://github.com/{}/releases/tag/{}", REPO, tag),
            "draft": false,
            "prerelease": false,
            "assets": assets,
        })
    }

    fn asset(name: &str, digest: Option<&str>) -> serde_json::Value {
        serde_json::json!({
            "url": format!("https://api.github.com/repos/{}/releases/assets/1", REPO),
            "name": name,
            "size": 1234,
            "state": "uploaded",
            "digest": digest,
        })
    }

    fn parse(v: serde_json::Value) -> Vec<GhRelease> {
        serde_json::from_value(v).unwrap()
    }

    const DIGEST: &str = "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";

    #[test]
    fn build_numbers_parse_or_fall_back_to_zero() {
        assert_eq!(parse_build_number("57"), 57);
        assert_eq!(parse_build_number(" 12\n"), 12);
        assert_eq!(parse_build_number(""), 0);
        assert_eq!(parse_build_number("abc"), 0);
        assert_eq!(build_from_tag("build-57"), Some(57));
        assert_eq!(build_from_tag("build-0"), None);
        assert_eq!(build_from_tag("v0.1.0"), None);
        assert_eq!(build_from_tag("build-x"), None);
    }

    #[test]
    fn digest_parses_github_format_only() {
        let d = parse_sha256_digest(DIGEST).unwrap();
        assert_eq!(hex(&d), DIGEST.trim_start_matches("sha256:"));
        assert!(parse_sha256_digest("sha1:abcd").is_none());
        assert!(parse_sha256_digest("sha256:zz").is_none());
        assert!(parse_sha256_digest(&format!("{}0", DIGEST)).is_none());
        assert!(parse_sha256_digest("sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00aé").is_none());
    }

    #[test]
    fn newest_build_with_our_asset_wins() {
        let name = "sling-windows-x86_64.exe";
        let releases = parse(serde_json::json!([
            release_json("build-60", serde_json::json!([asset("sling-linux-x86_64", Some(DIGEST))])),
            release_json("build-58", serde_json::json!([asset(name, Some(DIGEST))])),
            release_json("build-59", serde_json::json!([asset(name, None)])),
            release_json("v9.9.9", serde_json::json!([asset(name, Some(DIGEST))])),
            release_json("build-41", serde_json::json!([asset(name, Some(DIGEST))])),
        ]));
        let r = newest_release_with_asset(releases, name).unwrap();
        // build-60 lacks our asset; build-59 is newest with it, even without a digest (the
        // install step refuses it then, rather than silently offering an older build).
        assert_eq!(r.build, 59);
        assert!(r.sha256.is_none());
        assert_eq!(r.title, "Sling 0.1.0 (build-59)");
    }

    #[test]
    fn drafts_prereleases_and_unfinished_assets_are_skipped() {
        let name = "sling-linux-x86_64";
        let mut draft = release_json("build-70", serde_json::json!([asset(name, Some(DIGEST))]));
        draft["draft"] = true.into();
        let mut pre = release_json("build-69", serde_json::json!([asset(name, Some(DIGEST))]));
        pre["prerelease"] = true.into();
        let mut partial = asset(name, Some(DIGEST));
        partial["state"] = "starter".into();
        let half = release_json("build-68", serde_json::json!([partial]));
        let ok = release_json("build-67", serde_json::json!([asset(name, Some(DIGEST))]));
        let r = newest_release_with_asset(parse(serde_json::json!([draft, pre, half, ok])), name)
            .unwrap();
        assert_eq!(r.build, 67);
        assert_eq!(r.sha256, parse_sha256_digest(DIGEST));
        assert!(newest_release_with_asset(Vec::new(), name).is_none());
    }

    #[test]
    fn copy_hashing_verifies_length_and_digest() {
        let data = b"test";
        let sha = parse_sha256_digest(DIGEST).unwrap(); // SHA-256("test")
        let mut out = Vec::new();
        let seen = std::cell::Cell::new(0);
        let (n, got) = copy_hashing(&mut &data[..], &mut out, 4, &|done, _| seen.set(done)).unwrap();
        assert_eq!((n, got, out.as_slice(), seen.get()), (4, sha, &data[..], 4));
        assert!(verify_download(n, got, 4, sha).is_ok());
        assert!(verify_download(n, got, 5, sha).unwrap_err().contains("incomplete"));
        assert!(verify_download(n, [0; 32], 4, sha).unwrap_err().contains("corrupted"));
        // More bytes than the release lists stops the copy.
        assert!(copy_hashing(&mut &data[..], &mut Vec::new(), 3, &|_, _| {}).is_err());
    }

    /// Serve `responses` (status, body) to successive connections on a local port and record
    /// whether each request carried an Authorization header.
    fn serve(responses: Vec<(u16, &'static str)>) -> (String, std::thread::JoinHandle<Vec<bool>>) {
        use std::io::BufRead;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/releases", listener.local_addr().unwrap());
        let handle = std::thread::spawn(move || {
            let mut saw_auth = Vec::new();
            for (status, body) in responses {
                let (stream, _) = listener.accept().unwrap();
                let mut reader = io::BufReader::new(stream.try_clone().unwrap());
                let mut auth = false;
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    if line.to_ascii_lowercase().starts_with("authorization:") {
                        auth = true;
                    }
                    if line == "\r\n" || line.is_empty() {
                        break;
                    }
                }
                saw_auth.push(auth);
                let mut stream = stream;
                write!(
                    stream,
                    "HTTP/1.1 {} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    status,
                    body.len(),
                    body
                )
                .unwrap();
            }
            saw_auth
        });
        (url, handle)
    }

    #[test]
    fn rejected_token_falls_back_to_anonymous_access() {
        // Public repository, stale token: the anonymous retry succeeds.
        let (url, server) = serve(vec![(401, "{}"), (200, "[]")]);
        let resp = api_get(&agent(false), &url, "application/json", Some("stale")).unwrap();
        assert_eq!(resp.status(), 200);
        assert_eq!(server.join().unwrap(), vec![true, false]);

        // Private repository, stale token: the token is reported, not the anonymous 404.
        let (url, server) = serve(vec![(401, "{}"), (404, "{}")]);
        let err = api_get(&agent(false), &url, "application/json", Some("stale")).unwrap_err();
        assert!(err.contains("rejected the token"), "{}", err);
        assert_eq!(server.join().unwrap(), vec![true, false]);

        // Without a token there is nothing to retry.
        let (url, server) = serve(vec![(404, "{}")]);
        let err = api_get(&agent(false), &url, "application/json", None).unwrap_err();
        assert!(err.contains("404"), "{}", err);
        assert_eq!(server.join().unwrap(), vec![false]);
    }

    #[test]
    fn each_install_gets_its_own_staging_file() {
        let exe = std::env::temp_dir().join("sling");
        let a = download_path(&exe, 57);
        let b = download_path(&exe, 57);
        assert_ne!(a, b);
        let parked = "sling.old";
        let download = ".sling.update-";
        for p in [&a, &b] {
            let n = p.file_name().unwrap().to_string_lossy().into_owned();
            assert_eq!(leftover_kind(&n, parked, download), Some(Leftover::Download), "{}", n);
        }
    }

    #[test]
    fn leftovers_are_recognised_by_name() {
        let parked = "sling.exe.old";
        let download = ".sling.exe.update-";
        let kind = |n: &str| leftover_kind(n, parked, download);
        assert_eq!(kind("sling.exe.old"), Some(Leftover::Parked));
        assert_eq!(kind("sling.exe.old-3"), Some(Leftover::Parked));
        assert_eq!(kind(".sling.exe.update-57-4242-0"), Some(Leftover::Download));
        assert_eq!(kind(".sling.exe.update-57"), None);
        assert_eq!(kind(".sling.exe.update-57-4242-"), None);
        assert_eq!(kind("sling.exe"), None);
        assert_eq!(kind("sling.exe.older"), None);
        assert_eq!(kind("sling.exe.old-x"), None);
        assert_eq!(kind("sling.json"), None);
        assert_eq!(kind(".sling.exe.update-notes"), None);
        assert_eq!(kind(".sling.exe.update-"), None);
        assert_eq!(kind(".sling.exe.update-57-4242-0.bak"), None);
    }

    fn scratch_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "sling-update-test-{}-{}-{}",
            tag,
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Copy a small system program into `dir` under `name` and start it so that it keeps
    /// running for a couple of seconds: the swap must work on an executable that is in use.
    fn start_running_copy(dir: &Path, name: &str) -> (PathBuf, std::process::Child) {
        let exe = dir.join(name);
        if cfg!(windows) {
            let sys = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
            fs::copy(Path::new(&sys).join("System32").join("ping.exe"), &exe).unwrap();
            let child = std::process::Command::new(&exe)
                .args(["-n", "4", "127.0.0.1"])
                .stdout(std::process::Stdio::null())
                .spawn()
                .unwrap();
            (exe, child)
        } else {
            let sleep = ["/bin/sleep", "/usr/bin/sleep"]
                .into_iter()
                .find(|p| Path::new(p).exists())
                .unwrap();
            fs::copy(sleep, &exe).unwrap();
            make_executable(&exe).unwrap();
            let child = std::process::Command::new(&exe).arg("3").spawn().unwrap();
            (exe, child)
        }
    }

    #[test]
    fn swap_replaces_a_running_executable_and_cleanup_removes_leftovers() {
        let dir = scratch_dir("swap");
        let name = if cfg!(windows) { "sling.exe" } else { "sling" };
        let (exe, mut child) = start_running_copy(&dir, name);
        let new_file = download_path(&exe, 99);
        fs::write(&new_file, b"new build").unwrap();

        swap_in(&exe, &new_file).unwrap();
        assert_eq!(fs::read(&exe).unwrap(), b"new build");
        assert!(!new_file.exists());
        if cfg!(windows) {
            assert!(parked_path(&exe, 0).exists(), "old executable is parked beside the new one");
        }

        // A second update while the first parked file is still in use picks another name.
        if cfg!(windows) {
            let again = download_path(&exe, 100);
            fs::write(&again, b"newer build").unwrap();
            swap_in(&exe, &again).unwrap();
            assert_eq!(fs::read(&exe).unwrap(), b"newer build");
        }

        let _ = child.kill();
        let _ = child.wait();
        // An abandoned download is removed; one still being written (fresh) is not, nor is a
        // file that only looks similar.
        let abandoned = download_path(&exe, 101);
        fs::write(&abandoned, b"partial").unwrap();
        fs::File::options()
            .write(true)
            .open(&abandoned)
            .unwrap()
            .set_modified(SystemTime::now() - STALE_DOWNLOAD_AGE - Duration::from_secs(60))
            .unwrap();
        let active = download_path(&exe, 102);
        fs::write(&active, b"downloading").unwrap();
        let unrelated = dir.join(format!(".{}.update-notes-1-2", name));
        fs::write(&unrelated, b"keep").unwrap();
        let mut left = remove_leftovers(&exe);
        for _ in 0..20 {
            if left == 0 {
                break;
            }
            std::thread::sleep(Duration::from_millis(250));
            left = remove_leftovers(&exe);
        }
        assert_eq!(left, 0);
        let mut remaining: Vec<String> = fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        remaining.sort();
        let file_name = |p: &Path| p.file_name().unwrap().to_string_lossy().into_owned();
        let mut expected = vec![name.to_string(), file_name(&active), file_name(&unrelated)];
        expected.sort();
        assert_eq!(remaining, expected);
        let _ = fs::remove_dir_all(&dir);
    }
}
