//! Opt-in Windows user-level startup registration (HKCU Run key).
//!
//! Strictly NEVER enabled by default — only modified when the user explicitly toggles
//! "Start with Windows (minimized to tray)" in the UI.

#[cfg(windows)]
use std::ptr;
#[cfg(windows)]
use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
#[cfg(windows)]
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
    HKEY, HKEY_CURRENT_USER, KEY_QUERY_VALUE, KEY_SET_VALUE, REG_SZ,
};

#[cfg(windows)]
const RUN_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
#[cfg(windows)]
const VALUE_NAME: &str = "NetTrafiq";

#[cfg(windows)]
fn to_wide_nul(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Format the command line stored in HKCU\...\Run (`"<exe>" --minimized`).
pub fn build_run_command(exe_path: &str) -> String {
    format!("\"{}\" --minimized", exe_path.trim())
}

/// Returns true if the current user's Windows Run registry entry for NetTrafiq exists.
#[cfg(windows)]
pub fn is_autostart_enabled() -> bool {
    let subkey = to_wide_nul(RUN_SUBKEY);
    let val_name = to_wide_nul(VALUE_NAME);
    let mut hkey: HKEY = ptr::null_mut();
    unsafe {
        if RegOpenKeyExW(
            HKEY_CURRENT_USER,
            subkey.as_ptr(),
            0,
            KEY_QUERY_VALUE,
            &mut hkey,
        ) != ERROR_SUCCESS
        {
            return false;
        }
        let mut ty: u32 = 0;
        let mut cb: u32 = 0;
        let status = RegQueryValueExW(
            hkey,
            val_name.as_ptr(),
            ptr::null_mut(),
            &mut ty,
            ptr::null_mut(),
            &mut cb,
        );
        RegCloseKey(hkey);
        status == ERROR_SUCCESS && cb > 2
    }
}

#[cfg(not(windows))]
pub fn is_autostart_enabled() -> bool {
    false
}

/// Enable or disable HKCU Run autostart (with `--minimized`).
#[cfg(windows)]
pub fn set_autostart_enabled(enable: bool) -> Result<(), String> {
    let subkey = to_wide_nul(RUN_SUBKEY);
    let val_name = to_wide_nul(VALUE_NAME);
    let mut hkey: HKEY = ptr::null_mut();
    unsafe {
        let open_res = RegOpenKeyExW(
            HKEY_CURRENT_USER,
            subkey.as_ptr(),
            0,
            KEY_SET_VALUE,
            &mut hkey,
        );
        if open_res != ERROR_SUCCESS {
            return Err(format!("Failed to open HKCU Run registry key (code {open_res})"));
        }

        let res = if enable {
            let exe = std::env::current_exe()
                .map_err(|e| format!("Failed to locate NetTrafiq.exe: {e}"))?;
            let cmd = build_run_command(&exe.to_string_lossy());
            let wide = to_wide_nul(&cmd);
            let byte_len = (wide.len() * std::mem::size_of::<u16>()) as u32;
            let st = RegSetValueExW(
                hkey,
                val_name.as_ptr(),
                0,
                REG_SZ,
                wide.as_ptr() as *const u8,
                byte_len,
            );
            if st == ERROR_SUCCESS {
                Ok(())
            } else {
                Err(format!("Failed to write HKCU Run value (code {st})"))
            }
        } else {
            let st = RegDeleteValueW(hkey, val_name.as_ptr());
            if st == ERROR_SUCCESS || st == ERROR_FILE_NOT_FOUND {
                Ok(())
            } else {
                Err(format!("Failed to delete HKCU Run value (code {st})"))
            }
        };

        RegCloseKey(hkey);
        res
    }
}

#[cfg(not(windows))]
pub fn set_autostart_enabled(_enable: bool) -> Result<(), String> {
    Err("Autostart is only supported on Windows".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_quoted_minimized_command() {
        assert_eq!(
            build_run_command(r"C:\Program Files\NetTrafiq\NetTrafiq.exe"),
            r#""C:\Program Files\NetTrafiq\NetTrafiq.exe" --minimized"#
        );
    }
}
