# Sling

**Sling** is a tiny, fast, zero-root, native GPU-accelerated multi-network ping and discovery instrument for **Windows** and **Linux Debian/Arch (Wayland & X11)**.

## Highlights

- **Multi-Lens Precision Telemetry UI (60 fps)**
  - **Orbital Latency Radar**: Concentric logarithmic RTT rings (`1ms` – `250ms+`), radial group sectors, smooth spring-interpolated nodes, real-time echo ripples, and jitter halos.
  - **`16x16` Subnet Silicon Wafers**: Every `/24` CIDR rendered as a hex-addressed `0x00–0xFF` matrix coloured by live RTT temperature that scales with the window, paired with compact WAN Endpoint Beacon cards.
  - **Sortable Table Lens & Contextual Sparkline Inspector**: Clicking any host opens a focused live `250ms` turbo-ping sparkline inspector with Min/Avg/Max/Jitter/Loss metrics, MAC/vendor, service pills, custom aliases, and pinning.
  - **Obsidian & Daylight Themes**: Deep matte obsidian telemetry aesthetic with a one-click Daylight toggle (`T`).
- **Profile-Based Multi-Subnet Monitor**
  - Define named profiles with groups of CIDRs (`/20`–`/32`), IP ranges (`10.0.0.1-50`), single IPs with `# labels`, and hostnames.
  - Auto-seeds an instant-alive Starter Profile (primary local LAN `/24` + Global Edge beacons) on first run. On Windows it is stored in a portable `sling.json` next to `sling.exe` (when that folder is writable); on Linux in `~/.config/sling/sling.json`. Put a `sling.json` (even an empty one) next to the binary to use portable mode on any OS, or pass `--config <path>`.
- **Zero-Root Hybrid Probing + Smart Micro-Enrichment**
  - **Windows**: Unprivileged Win32 `IcmpSendEcho` (`iphlpapi.dll`) + `GetIpNetTable` ARP.
  - **Linux (Debian/Arch)**: Unprivileged `SOCK_DGRAM` `IPPROTO_ICMP` (with `SOCK_RAW` fallback) + `/proc/net/arp`.
  - **Universal TCP Handshake RTT Fallback**: Detects firewalled hosts via `SYN-ACK` and `TCP-RST` timing.
  - **Micro-Enrichment**: Async mDNS PTR (`5353`), NetBIOS Node Status (`137`), reverse DNS, embedded IEEE OUI vendor lookup, and 15 signature service ports mapped to custom GPU vector device glyphs.
- **Smart Filter & Portable Export**
  - `Ctrl+K` / `/` instant query bar supporting fuzzy search and predicates (`<5ms`, `>50ms`, `loss`, `alive`, `down` (went offline), `idle` (never answered), `pinned`, `port:22`, `vendor:apple`, `group:lan`).
  - Export clean JSON or CSV snapshots to the clipboard or to disk (your Downloads folder, or next to a portable `sling.json`).

## Keyboard Shortcuts

| Key | Action |
| --- | --- |
| `Ctrl+K` / `/` | Focus smart filter bar |
| `1` `2` `3` `4` | Switch lens: Split / Radar / Wafers / Table |
| `S` | Trigger full CIDR discovery sweep |
| `Space` | Pause / Resume live Smart Pulse |
| `T` | Toggle Obsidian / Daylight theme |
| `Ctrl+,` | Settings (service port checks, TCP sweep fallback, ping interval, background sweep, updates) |
| `Esc` | Close modal, clear filter, or close Host Inspector |

## Automatic Updates

Every merge to `main` is built by CI and published as a GitHub release tagged `build-<N>` (N is the commit count of `main`) with `sling-windows-x86_64.exe`, `sling-linux-x86_64` and `SHA256SUMS` attached.

Download the newest build from <https://github.com/jasondwhyte/Sling/releases/latest>.

- Sling looks for a newer build at startup and every 6 hours (Settings → Updates, can be turned off) and shows an **Update** button in the header when one exists. Nothing installs until you click **Install**.
- Installing downloads the new binary next to the running one, checks its size and the SHA-256 digest GitHub reports for it, swaps it in and restarts Sling with the same arguments. On Windows the old executable is parked as `sling.exe.old` and deleted on the next start. The folder Sling runs from must be writable.
- Each build updates from the repository CI built it in (`jasondwhyte/Sling` for official builds). No sign-in is needed for a public repository; for a private one (a private fork, say) add a fine-grained personal access token with read-only **Contents** access in Settings → Updates (saved in `sling.json`) or set `SLING_GITHUB_TOKEN`.
- Builds 21 and 24 were made before the repository moved and still ask for updates under its old name, `analogproblems/Sling`. GitHub redirects that name to `jasondwhyte/Sling`, so they find newer builds without any change; builds made after the move ask `jasondwhyte/Sling` directly.
- Upgrading from build 21, which checked the then-private repository with a token: clear the token in Settings → Updates and unset `SLING_GITHUB_TOKEN` once the repository is public. Build 21 stops finding updates when a saved token expires or is revoked; later builds retry without a rejected token.
- `sling --check-update` runs the same check from the command line; add `--download` to also download and verify the newest build without installing it.
- Builds made with a plain `cargo build` report themselves as a "dev build" and are offered the newest release.

## Build From Source

```bash
# Linux (Debian/Arch Wayland + X11)
cargo build --release

# Windows x86_64
cargo build --release
```

Portable release binaries are written to `target/release/sling` and `target/release/sling.exe`.
