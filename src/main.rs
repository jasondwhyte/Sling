#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod cidr;
mod config;
mod engine;
mod export;
mod filter;
mod model;
mod oui;
#[rustfmt::skip]
mod oui_data;
mod ui;

use crate::config::{load_or_create_config, resolve_config_storage};
use crate::model::ThemeMode;
use crate::ui::SlingApp;
use eframe::egui;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

fn attach_parent_console_if_windows() {
    #[cfg(target_os = "windows")]
    {
        #[link(name = "kernel32")]
        extern "system" {
            fn AttachConsole(dw_process_id: u32) -> i32;
        }
        const ATTACH_PARENT_PROCESS: u32 = 0xFFFF_FFFF;
        unsafe {
            let _ = AttachConsole(ATTACH_PARENT_PROCESS);
        }
    }
}

fn main() -> eframe::Result<()> {
    let mut cli_config_path: Option<PathBuf> = None;
    let mut cli_theme_override: Option<ThemeMode> = None;
    let mut run_self_test = false;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-V" | "--version" => {
                attach_parent_console_if_windows();
                println!(
                    "sling {} ({}/{})",
                    env!("CARGO_PKG_VERSION"),
                    std::env::consts::OS,
                    std::env::consts::ARCH
                );
                return Ok(());
            }
            "-h" | "--help" => {
                attach_parent_console_if_windows();
                println!(
                    "Sling {} — Multi-Network Orbital Radar & 16x16 Wafer Telemetry\n\n\
                     USAGE:\n  sling [OPTIONS]\n\n\
                     OPTIONS:\n  \
                       --config <PATH>        Use a specific portable JSON profile config\n  \
                       --theme <obsidian|daylight>\n  \
                       --self-test            Run headless probing & export verification\n  \
                       -V, --version          Print version\n  \
                       -h, --help             Print help",
                    env!("CARGO_PKG_VERSION")
                );
                return Ok(());
            }
            "--config" | "--profile-file" => {
                if let Some(p) = args.next() {
                    cli_config_path = Some(PathBuf::from(p));
                }
            }
            "--theme" => {
                if let Some(t) = args.next() {
                    match t.to_ascii_lowercase().as_str() {
                        "light" | "daylight" => cli_theme_override = Some(ThemeMode::Daylight),
                        "dark" | "obsidian" => cli_theme_override = Some(ThemeMode::Obsidian),
                        _ => {}
                    }
                }
            }
            "--self-test" => {
                run_self_test = true;
            }
            _ => {}
        }
    }

    if run_self_test {
        attach_parent_console_if_windows();
        return run_headless_self_test();
    }

    let storage = resolve_config_storage(cli_config_path.as_deref());
    let mut loaded = load_or_create_config(&storage);
    if let Some(warning) = &loaded.warning {
        eprintln!("sling: {}", warning);
    }
    if let Some(t) = cli_theme_override {
        loaded.config.theme = t;
    }

    let icon = Arc::new(generate_window_icon());

    let native_options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("Sling — Multi-Network Radar & Telemetry")
            .with_app_id("sling")
            .with_inner_size([1240.0, 760.0])
            .with_min_inner_size([840.0, 540.0])
            .with_icon(icon),
        // No MSAA: egui feathers its own tessellated shapes, and requesting
        // samples makes startup fail outright on GL stacks without multisampled
        // configs (software GL, some VMs and remote desktops).
        multisampling: 0,
        ..Default::default()
    };

    eframe::run_native(
        "Sling",
        native_options,
        Box::new(move |cc| Ok(Box::new(SlingApp::new(cc, loaded, storage)))),
    )
}

fn run_headless_self_test() -> eframe::Result<()> {
    let mode = engine::probe::icmp_mode_label();
    // Reverse DNS runs first, before anything else opens a socket, so on Windows it exercises
    // Sling's own Winsock initialisation rather than std's.
    let loopback = std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
    let rdns = engine::probe::system_reverse_dns(loopback);
    let (rtt, method) = engine::probe::hybrid_probe(
        loopback,
        Duration::from_millis(300),
        &[80, 443, 22],
        Duration::from_millis(150),
    );
    let lan = config::detect_primary_lan_ipv4();
    let cfg = config::build_starter_config();
    let compiled = cidr::compile_profile(&cfg.profiles[0], false);
    let report = serde_json::json!({
        "tool": "sling",
        "version": env!("CARGO_PKG_VERSION"),
        "os": std::env::consts::OS,
        "icmp_mode": mode,
        "loopback_rtt_ms": rtt,
        "loopback_method": method.badge(),
        "loopback_rdns": rdns,
        "detected_lan": lan.map(|ip| ip.to_string()),
        "starter_targets": compiled.targets.len(),
        "starter_wafers": compiled.wafers.len(),
    });
    println!("{}", report);
    if rtt.is_none() {
        eprintln!("Self-test failed: loopback probe returned None");
        std::process::exit(1);
    }
    Ok(())
}

/// Procedurally render a crisp 64x64 RGBA Sling orbital app icon (zero external assets).
fn generate_window_icon() -> egui::IconData {
    let size = 64usize;
    let mut rgba = vec![0u8; size * size * 4];
    let c = (size as f32 - 1.0) * 0.5;

    for y in 0..size {
        for x in 0..size {
            let dx = x as f32 - c;
            let dy = y as f32 - c;
            let dist = (dx * dx + dy * dy).sqrt();
            let idx = (y * size + x) * 4;

            // Rounded obsidian badge background
            if dist <= 30.5 {
                let mut r = 10.0f32;
                let mut g = 14.0f32;
                let mut b = 22.0f32;
                let mut a = 255.0f32;

                // Soft anti-aliased edge
                if dist > 29.0 {
                    a = ((30.5 - dist) / 1.5).clamp(0.0, 1.0) * 255.0;
                }

                // Outer cyan orbital ring
                let outer_ring = (dist - 22.0).abs();
                if outer_ring < 2.2 {
                    let k = (1.0 - outer_ring / 2.2).powf(1.4);
                    r += (6.0 - r) * k;
                    g += (182.0 - g) * k;
                    b += (212.0 - b) * k;
                }

                // Inner emerald orbital ring
                let inner_ring = (dist - 12.5).abs();
                if inner_ring < 1.8 {
                    let k = (1.0 - inner_ring / 1.8).powf(1.5) * 0.8;
                    r += (16.0 - r) * k;
                    g += (185.0 - g) * k;
                    b += (129.0 - b) * k;
                }

                // Center core dot
                if dist < 5.5 {
                    let k = (1.0 - dist / 5.5).powf(1.1);
                    r += (56.0 - r) * k;
                    g += (189.0 - g) * k;
                    b += (248.0 - b) * k;
                }

                // Orbiting emerald beacon dot at ~40 degrees
                let bx = c + 22.0 * (-0.7f32).cos();
                let by = c + 22.0 * (-0.7f32).sin();
                let bd = ((x as f32 - bx).powi(2) + (y as f32 - by).powi(2)).sqrt();
                if bd < 6.5 {
                    let k = (1.0 - bd / 6.5).powf(1.2);
                    r += (16.0 - r) * k;
                    g += (220.0 - g) * k;
                    b += (150.0 - b) * k;
                }

                rgba[idx] = r.clamp(0.0, 255.0) as u8;
                rgba[idx + 1] = g.clamp(0.0, 255.0) as u8;
                rgba[idx + 2] = b.clamp(0.0, 255.0) as u8;
                rgba[idx + 3] = a.clamp(0.0, 255.0) as u8;
            }
        }
    }

    egui::IconData {
        rgba,
        width: size as u32,
        height: size as u32,
    }
}
