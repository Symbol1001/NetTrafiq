//! Windows native System Tray icon & popup menu backed by direct Win32 `SharedAppControl`.

use crate::control::SharedAppControl;
use eframe::egui;
use std::sync::Arc;
use std::thread;
use tray_icon::menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};

const TRAY_PNG_BYTES: &[u8] = include_bytes!("../icons/32x32.png");

pub struct SystemTrayManager {
    tray: TrayIcon,
    last_tooltip: String,
}

impl SystemTrayManager {
    pub fn init(control: Arc<SharedAppControl>) -> Result<Self, String> {
        let icon = load_tray_icon()?;

        let show_item = MenuItem::with_id("show", "顯示 NetTrafiq 主視窗", true, None);
        let float_item = MenuItem::with_id("toggle_float", "顯示 / 隱藏 桌面懸浮網速條", true, None);
        let hide_item = MenuItem::with_id("hide", "隱藏主視窗至系統匣", true, None);
        let track_item = MenuItem::with_id("notify_track", "追蹤最近通知", true, None);
        let block_item = MenuItem::with_id("notify_block", "封鎖最近通知", true, None);
        let sep = PredefinedMenuItem::separator();
        let quit_item = MenuItem::with_id("quit", "結束 NetTrafiq", true, None);

        let menu = Menu::new();
        menu.append_items(&[
            &show_item,
            &float_item,
            &hide_item,
            &sep,
            &track_item,
            &block_item,
            &sep,
            &quit_item,
        ])
        .map_err(|e| format!("tray menu build: {e}"))?;

        let tray = TrayIconBuilder::new()
            .with_menu(Box::new(menu))
            .with_tooltip("NetTrafiq — Real-Time Network Visibility & Control")
            .with_icon(icon)
            .build()
            .map_err(|e| format!("tray build: {e}"))?;

        // Background thread: execute tray icon click directly via Win32 (works even while hidden!)
        let ctl_click = Arc::clone(&control);
        thread::spawn(move || {
            let rx = TrayIconEvent::receiver();
            while let Ok(ev) = rx.recv() {
                if ctl_click.is_quitting() {
                    break;
                }
                let trigger = matches!(
                    ev,
                    TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } | TrayIconEvent::DoubleClick {
                        button: MouseButton::Left,
                        ..
                    }
                );
                if trigger {
                    ctl_click.show_main_window();
                }
            }
        });

        // Background thread: execute tray menu actions directly via Win32 (works even while hidden!)
        let ctl_menu = Arc::clone(&control);
        thread::spawn(move || {
            let rx = MenuEvent::receiver();
            while let Ok(ev) = rx.recv() {
                match ev.id.0.as_str() {
                    "show" => ctl_menu.show_main_window(),
                    "hide" => ctl_menu.hide_main_window(),
                    "toggle_float" => ctl_menu.toggle_floating_visible(),
                    "notify_track" => {
                        ctl_menu
                            .engine
                            .risk_notify
                            .queue_command(crate::risk_notify::NotifyUiCommand::Track);
                        ctl_menu.show_main_window();
                    }
                    "notify_block" => {
                        ctl_menu
                            .engine
                            .risk_notify
                            .queue_command(crate::risk_notify::NotifyUiCommand::Block);
                        ctl_menu.show_main_window();
                    }
                    "quit" => {
                        ctl_menu.quit_app();
                        break;
                    }
                    _ => {}
                }
            }
        });

        control
            .engine
            .risk_notify
            .set_tray_hwnd(tray.window_handle() as isize);

        Ok(Self {
            tray,
            last_tooltip: String::new(),
        })
    }

    pub fn update_tooltip(&mut self, text: String) {
        if self.last_tooltip != text {
            let _ = self.tray.set_tooltip(Some(&text));
            self.last_tooltip = text;
        }
    }
}

fn load_tray_icon() -> Result<Icon, String> {
    let img = image::load_from_memory(TRAY_PNG_BYTES)
        .map_err(|e| format!("decode tray icon: {e}"))?
        .into_rgba8();
    let (w, h) = img.dimensions();
    Icon::from_rgba(img.into_raw(), w, h).map_err(|e| format!("create tray icon: {e}"))
}

pub fn load_window_icon() -> Option<egui::IconData> {
    let bytes = include_bytes!("../icons/128x128.png");
    let img = image::load_from_memory(bytes).ok()?.into_rgba8();
    let (w, h) = img.dimensions();
    Some(egui::IconData {
        rgba: img.into_raw(),
        width: w,
        height: h,
    })
}
