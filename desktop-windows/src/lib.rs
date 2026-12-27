//! NetTrafiq — Real-Time Network Visibility & Control (Native Windows GPU App).

pub mod api;
pub mod autostart;
pub mod collector;
pub mod control;
pub mod dns_cache;
pub mod elevate;
pub mod enforce;
pub mod geoip;
pub mod geoip_download;
pub mod integrity;
pub mod policy;
pub mod public_ip;
pub mod risk_notify;
pub mod security;
pub mod single_instance;
pub mod storage;
pub mod tray;
pub mod ui;
pub mod update_check;
pub mod watch;

use api::DesktopEngine;
use eframe::egui;
use std::sync::Arc;
use ui::NetTrafiqApp;

pub const APP_NAME: &str = "NetTrafiq";
pub const APP_SUBTITLE: &str = "Real-Time Network Visibility & Control";
pub const MAIN_WINDOW_TITLE: &str = "NetTrafiq — Real-Time Network Visibility & Control";

fn resolve_port() -> u16 {
    std::env::var("NETTRAFIQ_PORT")
        .or_else(|_| std::env::var("NETMON_PORT"))
        .ok()
        .and_then(|v| v.trim().parse::<u16>().ok())
        .unwrap_or(8765)
}

pub fn run() {
    let args: Vec<String> = std::env::args().collect();
    if let Some(code) = elevate::maybe_run_from_args(&args) {
        std::process::exit(code);
    }
    let start_minimized = args
        .iter()
        .any(|a| a.eq_ignore_ascii_case("--minimized") || a.eq_ignore_ascii_case("--tray"));

    // Prevent duplicate instances; if already running, bring existing window to foreground
    let _single_instance_guard = match single_instance::acquire(MAIN_WINDOW_TITLE) {
        Some(g) => g,
        None => return,
    };

    let port = resolve_port();
    let engine = match DesktopEngine::start(port) {
        Ok(eng) => eng,
        Err(err) => {
            eprintln!("[nettrafiq] failed to start telemetry engine: {err}");
            return;
        }
    };

    let mut viewport = egui::ViewportBuilder::default()
        .with_title(MAIN_WINDOW_TITLE)
        .with_inner_size([1360.0, 840.0])
        .with_min_inner_size([980.0, 640.0])
        .with_visible(!start_minimized);
    if let Some(icon) = tray::load_window_icon() {
        viewport = viewport.with_icon(Arc::new(icon));
    }

    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };

    let eng_for_app = Arc::clone(&engine);
    let res = eframe::run_native(
        MAIN_WINDOW_TITLE,
        options,
        Box::new(move |cc| Ok(Box::new(NetTrafiqApp::new(cc, eng_for_app, start_minimized)))),
    );

    engine.stop();
    if let Err(err) = res {
        eprintln!("[nettrafiq] native UI exited with error: {err}");
    }
}
