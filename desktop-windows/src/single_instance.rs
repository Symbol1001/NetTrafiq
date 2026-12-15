//! Pure Win32 single-instance guard (Named Mutex + bring existing window to foreground).

#[cfg(windows)]
mod win {
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ALREADY_EXISTS, HANDLE};
    use windows_sys::Win32::System::Threading::CreateMutexW;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        FindWindowW, SetForegroundWindow, ShowWindow, SW_RESTORE, SW_SHOW,
    };

    pub struct SingleInstanceGuard {
        handle: HANDLE,
    }

    impl Drop for SingleInstanceGuard {
        fn drop(&mut self) {
            if !self.handle.is_null() {
                unsafe {
                    CloseHandle(self.handle);
                }
            }
        }
    }

    fn to_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub fn acquire(window_title: &str) -> Option<SingleInstanceGuard> {
        let mutex_name = to_wide("Local\\NetTrafiqWindowsNativeSingleInstance");
        let is_relaunch = std::env::args().any(|a| a == "--elevated-relaunch");
        // ~15s window so a slow non-admin teardown cannot strand the elevated child.
        let max_attempts = if is_relaunch { 125 } else { 1 };

        for attempt in 0..max_attempts {
            unsafe {
                let handle = CreateMutexW(std::ptr::null(), 0, mutex_name.as_ptr());
                if handle.is_null() {
                    return Some(SingleInstanceGuard {
                        handle: std::ptr::null_mut(),
                    });
                }
                if GetLastError() == ERROR_ALREADY_EXISTS {
                    CloseHandle(handle);
                    if attempt + 1 < max_attempts {
                        std::thread::sleep(std::time::Duration::from_millis(120));
                        continue;
                    }
                    // Bring existing NetTrafiq window to front
                    let title_w = to_wide(window_title);
                    let hwnd = FindWindowW(std::ptr::null(), title_w.as_ptr());
                    if !hwnd.is_null() {
                        ShowWindow(hwnd, SW_SHOW);
                        ShowWindow(hwnd, SW_RESTORE);
                        SetForegroundWindow(hwnd);
                    }
                    return None;
                }
                return Some(SingleInstanceGuard { handle });
            }
        }
        None
    }
}

#[cfg(not(windows))]
mod win {
    pub struct SingleInstanceGuard;
    pub fn acquire(_window_title: &str) -> Option<SingleInstanceGuard> {
        Some(SingleInstanceGuard)
    }
}

pub use win::{acquire, SingleInstanceGuard};
