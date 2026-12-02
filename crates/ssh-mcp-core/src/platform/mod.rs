pub mod acl;
pub mod autostart;
pub mod dpapi;

use std::path::PathBuf;

/// Returns the current user's home directory across Windows, macOS, and Linux.
pub fn user_home_dir() -> Option<PathBuf> {
    #[cfg(target_os = "windows")]
    let home = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME"));
    #[cfg(not(target_os = "windows"))]
    let home = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"));

    home.filter(|s| !s.is_empty()).map(PathBuf::from)
}

/// Expands a leading `~`, `~/...`, or `~\...` against the current user's home directory.
pub fn expand_tilde_path(raw: &str) -> PathBuf {
    let trimmed = raw.trim();
    if trimmed == "~" {
        if let Some(home) = user_home_dir() {
            return home;
        }
    } else if let Some(rest) = trimmed.strip_prefix("~/").or_else(|| trimmed.strip_prefix("~\\")) {
        if let Some(home) = user_home_dir() {
            return home.join(rest);
        }
    }
    PathBuf::from(trimmed)
}

/// Returns the platform-appropriate default application data directory:
/// - `SSH_MCP_DATA_DIR` env override (all platforms)
/// - Windows: `%LOCALAPPDATA%\sshMcp`
/// - macOS: `~/Library/Application Support/sshMcp`
/// - Other Unix: `$XDG_DATA_HOME/sshMcp` or `~/.local/share/sshMcp`
pub fn default_data_dir() -> PathBuf {
    if let Ok(override_dir) = std::env::var("SSH_MCP_DATA_DIR") {
        let trimmed = override_dir.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }

    #[cfg(target_os = "windows")]
    {
        if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
            let trimmed = local_app_data.trim();
            if !trimmed.is_empty() {
                return PathBuf::from(trimmed).join("sshMcp");
            }
        }
    }

    #[cfg(target_os = "macos")]
    {
        if let Some(home) = user_home_dir() {
            return home
                .join("Library")
                .join("Application Support")
                .join("sshMcp");
        }
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
            let trimmed = xdg.trim();
            if !trimmed.is_empty() {
                return PathBuf::from(trimmed).join("sshMcp");
            }
        }
        if let Some(home) = user_home_dir() {
            return home.join(".local").join("share").join("sshMcp");
        }
    }

    std::env::temp_dir().join("sshMcp")
}
