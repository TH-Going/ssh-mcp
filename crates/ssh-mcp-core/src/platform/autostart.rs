use std::path::Path;

use crate::error::{CoreError, CoreResult};

#[cfg(target_os = "windows")]
mod win {
    use super::*;
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW,
        RegSetValueExW, HKEY, HKEY_CURRENT_USER, KEY_READ, KEY_SET_VALUE, REG_OPTION_NON_VOLATILE,
        REG_SZ,
    };

    const RUN_SUBKEY: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Run";
    const VALUE_NAME: &str = "SshMcpConsole";

    fn to_wide_null(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
    }

    pub fn is_enabled() -> bool {
        let subkey = to_wide_null(RUN_SUBKEY);
        let value_name = to_wide_null(VALUE_NAME);
        let mut hkey: HKEY = null_mut();
        let open_status = unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                subkey.as_ptr(),
                0,
                KEY_READ,
                &mut hkey,
            )
        };
        if open_status != ERROR_SUCCESS {
            return false;
        }
        let mut data_len: u32 = 0;
        let query_status = unsafe {
            RegQueryValueExW(
                hkey,
                value_name.as_ptr(),
                null(),
                null_mut(),
                null_mut(),
                &mut data_len,
            )
        };
        unsafe {
            RegCloseKey(hkey);
        }
        query_status == ERROR_SUCCESS && data_len > 2
    }

    pub fn set_enabled(enabled: bool, exe_path: &Path) -> CoreResult<()> {
        let subkey = to_wide_null(RUN_SUBKEY);
        let value_name = to_wide_null(VALUE_NAME);
        let mut hkey: HKEY = null_mut();
        let status = unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                subkey.as_ptr(),
                0,
                null(),
                REG_OPTION_NON_VOLATILE,
                KEY_SET_VALUE,
                null(),
                &mut hkey,
                null_mut(),
            )
        };
        if status != ERROR_SUCCESS {
            return Err(CoreError::Internal(format!(
                "无法打开 Windows 注册表启动项 (code={status})"
            )));
        }

        let res = if enabled {
            let cmd = format!("\"{}\" --minimized", exe_path.display());
            let wide = to_wide_null(&cmd);
            let bytes_len = (wide.len() * 2) as u32;
            let write_status = unsafe {
                RegSetValueExW(
                    hkey,
                    value_name.as_ptr(),
                    0,
                    REG_SZ,
                    wide.as_ptr() as *const u8,
                    bytes_len,
                )
            };
            if write_status != ERROR_SUCCESS {
                Err(CoreError::Internal(format!(
                    "写入开机自启注册表失败 (code={write_status})"
                )))
            } else {
                Ok(())
            }
        } else {
            let _ = unsafe { RegDeleteValueW(hkey, value_name.as_ptr()) };
            Ok(())
        };

        unsafe {
            RegCloseKey(hkey);
        }
        res
    }
}

#[cfg(target_os = "macos")]
mod macos {
    use super::*;
    use std::path::PathBuf;

    use crate::platform::user_home_dir;

    const AGENT_LABEL: &str = "com.sshmcp.console";
    const PLIST_FILENAME: &str = "com.sshmcp.console.plist";

    fn launch_agent_plist_path() -> Option<PathBuf> {
        user_home_dir().map(|home| {
            home.join("Library")
                .join("LaunchAgents")
                .join(PLIST_FILENAME)
        })
    }

    fn escape_xml(input: &str) -> String {
        let mut out = String::with_capacity(input.len() + 16);
        for ch in input.chars() {
            match ch {
                '&' => out.push_str("&amp;"),
                '<' => out.push_str("&lt;"),
                '>' => out.push_str("&gt;"),
                '"' => out.push_str("&quot;"),
                '\'' => out.push_str("&apos;"),
                c => out.push(c),
            }
        }
        out
    }

    pub fn is_enabled() -> bool {
        launch_agent_plist_path()
            .map(|p| p.exists())
            .unwrap_or(false)
    }

    pub fn set_enabled(enabled: bool, exe_path: &Path) -> CoreResult<()> {
        let plist_path = launch_agent_plist_path().ok_or_else(|| {
            CoreError::Internal("无法定位 macOS 用户目录以配置开机自启".to_string())
        })?;

        if !enabled {
            if plist_path.exists() {
                std::fs::remove_file(&plist_path).map_err(|e| {
                    CoreError::Internal(format!("移除 macOS LaunchAgent 自启配置失败: {e}"))
                })?;
            }
            return Ok(());
        }

        if let Some(parent) = plist_path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| {
                CoreError::Internal(format!("创建 ~/Library/LaunchAgents 目录失败: {e}"))
            })?;
        }

        let exe_escaped = escape_xml(&exe_path.to_string_lossy());
        let plist = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>{AGENT_LABEL}</string>
  <key>ProgramArguments</key>
  <array>
    <string>{exe_escaped}</string>
    <string>--minimized</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>ProcessType</key>
  <string>Interactive</string>
</dict>
</plist>
"#
        );

        std::fs::write(&plist_path, plist.as_bytes()).map_err(|e| {
            CoreError::Internal(format!("写入 macOS LaunchAgent 开机自启配置失败: {e}"))
        })?;
        Ok(())
    }
}

pub fn is_autostart_enabled() -> bool {
    #[cfg(target_os = "windows")]
    {
        win::is_enabled()
    }
    #[cfg(target_os = "macos")]
    {
        macos::is_enabled()
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        false
    }
}

pub fn set_autostart_enabled(enabled: bool, exe_path: &Path) -> CoreResult<()> {
    #[cfg(target_os = "windows")]
    {
        win::set_enabled(enabled, exe_path)
    }
    #[cfg(target_os = "macos")]
    {
        macos::set_enabled(enabled, exe_path)
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        let _ = (enabled, exe_path);
        Ok(())
    }
}

pub fn sync_autostart_path_if_enabled(exe_path: &Path) {
    if is_autostart_enabled() {
        let _ = set_autostart_enabled(true, exe_path);
    }
}
