//! Thread-safe shared application controller with direct Win32 HWND wake/hide/show/quit support.
//!
//! On Windows, `winit`/`eframe` stops receiving `WM_PAINT` for hidden (`SW_HIDE`) windows,
//! so relying solely on `egui::Context::request_repaint()` while the root window is hidden in
//! the system tray will never wake `App::update()`. Calling Win32 `ShowWindow` / `SetForegroundWindow`
//! directly on the cached HWNDs ensures tray clicks, menu actions, and floating-bar controls work
//! instantaneously even when the main window is hidden.

use crate::api::DesktopEngine;
use crate::ui::format::RateUnit;
use crate::ui::i18n::Language;
use crate::ui::theme::ThemeMode;
use crate::MAIN_WINDOW_TITLE;
use eframe::egui::{self, ViewportCommand, ViewportId};
use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU8, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

pub const FLOATING_BAR_TITLE: &str = "NetTrafiq 即時網速";

pub fn floating_viewport_id() -> ViewportId {
    ViewportId::from_hash_of("nettrafiq_desktop_floating_speed_bar")
}

pub struct SharedAppControl {
    pub engine: Arc<DesktopEngine>,
    pub egui_ctx: egui::Context,
    pub main_hwnd: AtomicIsize,
    pub float_hwnd: AtomicIsize,
    pub main_visible: AtomicBool,
    pub floating_visible: AtomicBool,
    pub floating_compact: AtomicBool,
    pub floating_opacity: AtomicU8,
    pub paused: AtomicBool,
    pub unit_bits: AtomicBool,
    pub theme_mode: AtomicU8,
    pub language: AtomicU8,
    pub quitting: AtomicBool,
}

impl SharedAppControl {
    pub fn new(
        engine: Arc<DesktopEngine>,
        egui_ctx: egui::Context,
        initial_theme: ThemeMode,
        initial_lang: Language,
    ) -> Arc<Self> {
        let main_hwnd = win_hwnd::find_own_window_by_title(MAIN_WINDOW_TITLE);
        Arc::new(Self {
            engine,
            egui_ctx,
            main_hwnd: AtomicIsize::new(main_hwnd),
            float_hwnd: AtomicIsize::new(0),
            main_visible: AtomicBool::new(true),
            floating_visible: AtomicBool::new(false),
            floating_compact: AtomicBool::new(false),
            floating_opacity: AtomicU8::new(235),
            paused: AtomicBool::new(false),
            unit_bits: AtomicBool::new(false),
            theme_mode: AtomicU8::new(initial_theme.to_u8()),
            language: AtomicU8::new(initial_lang.to_u8()),
            quitting: AtomicBool::new(false),
        })
    }

    pub fn theme(&self) -> ThemeMode {
        ThemeMode::from_u8(self.theme_mode.load(Ordering::Relaxed))
    }

    pub fn set_theme(&self, mode: ThemeMode) {
        self.theme_mode.store(mode.to_u8(), Ordering::Relaxed);
        self.request_repaint_visible();
    }

    pub fn lang(&self) -> Language {
        Language::from_u8(self.language.load(Ordering::Relaxed))
    }

    pub fn set_lang(&self, lang: Language) {
        self.language.store(lang.to_u8(), Ordering::Relaxed);
        self.request_repaint_visible();
    }

    pub fn refresh_main_hwnd(&self) -> isize {
        let mut h = self.main_hwnd.load(Ordering::Relaxed);
        if h == 0 {
            h = win_hwnd::find_own_window_by_title(MAIN_WINDOW_TITLE);
            if h != 0 {
                self.main_hwnd.store(h, Ordering::Relaxed);
            }
        }
        h
    }

    pub fn refresh_float_hwnd(&self) -> isize {
        let mut h = self.float_hwnd.load(Ordering::Relaxed);
        if h == 0 {
            h = win_hwnd::find_own_window_by_title(FLOATING_BAR_TITLE);
            if h != 0 {
                self.float_hwnd.store(h, Ordering::Relaxed);
            }
        }
        h
    }

    pub fn rate_unit(&self) -> RateUnit {
        if self.unit_bits.load(Ordering::Relaxed) {
            RateUnit::BitsPerSec
        } else {
            RateUnit::BytesPerSec
        }
    }

    pub fn toggle_unit(&self) {
        let cur = self.unit_bits.load(Ordering::Relaxed);
        self.unit_bits.store(!cur, Ordering::Relaxed);
        self.request_repaint_visible();
    }

    pub fn is_paused(&self) -> bool {
        self.paused.load(Ordering::Relaxed)
    }

    pub fn toggle_paused(&self) {
        let cur = self.paused.load(Ordering::Relaxed);
        self.paused.store(!cur, Ordering::Relaxed);
        self.engine.risk_notify.set_paused(!cur);
        self.request_repaint_visible();
    }

    pub fn is_main_visible(&self) -> bool {
        self.main_visible.load(Ordering::SeqCst)
    }

    pub fn is_win32_main_visible(&self) -> bool {
        let hwnd = self.refresh_main_hwnd();
        hwnd != 0 && win_hwnd::is_visible(hwnd)
    }

    pub fn is_floating_visible(&self) -> bool {
        self.floating_visible.load(Ordering::SeqCst)
    }

    pub fn is_quitting(&self) -> bool {
        self.quitting.load(Ordering::SeqCst)
    }

    /// Immediately show, unminimize, and focus the main window (works even from tray thread while hidden).
    pub fn show_main_window(&self) {
        self.main_visible.store(true, Ordering::SeqCst);
        self.engine.risk_notify.set_main_visible(true);
        let hwnd = self.refresh_main_hwnd();
        if hwnd != 0 {
            win_hwnd::show_and_focus(hwnd);
        }
        self.egui_ctx
            .send_viewport_cmd_to(ViewportId::ROOT, ViewportCommand::Visible(true));
        self.egui_ctx
            .send_viewport_cmd_to(ViewportId::ROOT, ViewportCommand::Minimized(false));
        self.egui_ctx
            .send_viewport_cmd_to(ViewportId::ROOT, ViewportCommand::Focus);
        self.egui_ctx.request_repaint_of(ViewportId::ROOT);
    }

    /// Immediately hide the main window to the system tray.
    pub fn hide_main_window(&self) {
        self.main_visible.store(false, Ordering::SeqCst);
        self.engine.risk_notify.set_main_visible(false);
        let hwnd = self.refresh_main_hwnd();
        if hwnd != 0 {
            win_hwnd::hide_window(hwnd);
        }
        self.egui_ctx
            .send_viewport_cmd_to(ViewportId::ROOT, ViewportCommand::Visible(false));
    }

    /// Show or hide the always-on-top desktop floating speed bar (works even when main window is hidden).
    pub fn set_floating_visible(&self, visible: bool) {
        self.floating_visible.store(visible, Ordering::SeqCst);
        let fhwnd = self.refresh_float_hwnd();
        let vid = floating_viewport_id();
        if visible {
            if fhwnd != 0 {
                win_hwnd::show_no_activate(fhwnd);
            }
            self.egui_ctx
                .send_viewport_cmd_to(vid, ViewportCommand::Visible(true));
            self.egui_ctx.request_repaint_of(vid);
        } else {
            if fhwnd != 0 {
                win_hwnd::hide_window(fhwnd);
            }
            self.egui_ctx
                .send_viewport_cmd_to(vid, ViewportCommand::Visible(false));
        }
        if self.is_main_visible() {
            self.egui_ctx.request_repaint_of(ViewportId::ROOT);
        }
    }

    pub fn toggle_floating_visible(&self) {
        let next = !self.is_floating_visible();
        self.set_floating_visible(next);
    }

    /// Cleanly shut down engine (flushes SQLite) and exit immediately whether visible or hidden in tray.
    pub fn quit_app(&self) {
        self.quit_inner(false);
    }

    /// Quit after a successful `relaunch_as_admin`: skip firewall cleanup so we
    /// never show a second UAC, and exit quickly so the elevated instance can
    /// acquire the single-instance mutex.
    pub fn quit_for_elevated_relaunch(&self) {
        self.quit_inner(true);
    }

    fn quit_inner(&self, for_elevated_relaunch: bool) {
        if self.quitting.swap(true, Ordering::SeqCst) {
            return;
        }
        self.floating_visible.store(false, Ordering::SeqCst);
        if for_elevated_relaunch {
            self.engine.stop_for_elevated_relaunch();
        } else {
            self.engine.stop();
        }

        let fhwnd = self.refresh_float_hwnd();
        if fhwnd != 0 {
            win_hwnd::hide_window(fhwnd);
        }

        let hwnd = self.refresh_main_hwnd();
        if hwnd != 0 {
            // Wake & post WM_CLOSE so winit exits cleanly if active
            win_hwnd::post_close(hwnd);
        }
        self.egui_ctx
            .send_viewport_cmd_to(ViewportId::ROOT, ViewportCommand::Close);
        self.egui_ctx.request_repaint_of(ViewportId::ROOT);

        // Fallback exit if the root window was hidden and winit did not immediately tear down.
        // Relaunch path exits sooner so the elevated child can take the mutex.
        let fallback_ms = if for_elevated_relaunch { 80 } else { 180 };
        thread::spawn(move || {
            thread::sleep(Duration::from_millis(fallback_ms));
            std::process::exit(0);
        });
    }

    pub fn request_repaint_visible(&self) {
        if self.is_main_visible() {
            self.egui_ctx.request_repaint_of(ViewportId::ROOT);
        }
        if self.is_floating_visible() {
            self.egui_ctx.request_repaint_of(floating_viewport_id());
        }
    }
}

#[cfg(windows)]
mod win_hwnd {
    use windows_sys::Win32::Foundation::HWND;
    use windows_sys::Win32::System::Threading::GetCurrentProcessId;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        FindWindowW, GetWindowThreadProcessId, IsWindowVisible, PostMessageW, SetForegroundWindow,
        ShowWindow, SW_HIDE, SW_RESTORE, SW_SHOW, SW_SHOWNOACTIVATE, WM_CLOSE,
    };

    fn to_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub fn find_own_window_by_title(title: &str) -> isize {
        let title_w = to_wide(title);
        unsafe {
            let hwnd = FindWindowW(std::ptr::null(), title_w.as_ptr());
            if hwnd.is_null() {
                return 0;
            }
            let mut pid: u32 = 0;
            GetWindowThreadProcessId(hwnd, &mut pid);
            if pid == GetCurrentProcessId() {
                hwnd as isize
            } else {
                0
            }
        }
    }

    pub fn show_and_focus(raw: isize) {
        let hwnd = raw as HWND;
        unsafe {
            ShowWindow(hwnd, SW_SHOW);
            ShowWindow(hwnd, SW_RESTORE);
            SetForegroundWindow(hwnd);
        }
    }

    pub fn show_no_activate(raw: isize) {
        let hwnd = raw as HWND;
        unsafe {
            ShowWindow(hwnd, SW_SHOWNOACTIVATE);
        }
    }

    pub fn hide_window(raw: isize) {
        let hwnd = raw as HWND;
        unsafe {
            ShowWindow(hwnd, SW_HIDE);
        }
    }

    pub fn post_close(raw: isize) {
        let hwnd = raw as HWND;
        unsafe {
            PostMessageW(hwnd, WM_CLOSE, 0, 0);
        }
    }

    pub fn is_visible(raw: isize) -> bool {
        let hwnd = raw as HWND;
        unsafe { IsWindowVisible(hwnd) != 0 }
    }
}

#[cfg(not(windows))]
mod win_hwnd {
    pub fn find_own_window_by_title(_title: &str) -> isize {
        0
    }
    pub fn show_and_focus(_raw: isize) {}
    pub fn show_no_activate(_raw: isize) {}
    pub fn hide_window(_raw: isize) {}
    pub fn post_close(_raw: isize) {}
    pub fn is_visible(_raw: isize) -> bool {
        false
    }
}
