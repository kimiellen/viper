//! XDG layout (DESIGN.md §11.3; Linux, macOS follows the same path logic).
//!
//! | Content | Path |
//! |---|---|
//! | Data   | `$XDG_DATA_HOME/viper/` (default `~/.local/share/viper/`): vault.json, .bak, audit.log, clients.json |
//! | Config | `$XDG_CONFIG_HOME/viper/` (default `~/.config/viper/`): unlock.mode (DESIGN.md §7) |
//! | Runtime | `$XDG_RUNTIME_DIR/viper/` (0700; macOS fallback `~/.local/run/viper/`): socket, pid/lock |

use std::path::PathBuf;

/// `$XDG_DATA_HOME/viper` (default `~/.local/share/viper`).
pub fn data_dir() -> PathBuf {
    basedir("XDG_DATA_HOME", ".local/share")
}

/// `$XDG_CONFIG_HOME/viper` (default `~/.config/viper`).
pub fn config_dir() -> PathBuf {
    basedir("XDG_CONFIG_HOME", ".config")
}

/// `$XDG_RUNTIME_DIR/viper` (default `~/.local/run/viper`; the fallback is
/// the macOS case, where XDG_RUNTIME_DIR does not exist).
pub fn runtime_dir() -> PathBuf {
    basedir("XDG_RUNTIME_DIR", ".local/run")
}

/// The core's unix socket (`$XDG_RUNTIME_DIR/viper/core.sock`).
pub fn socket_path() -> PathBuf {
    runtime_dir().join("core.sock")
}

/// The unlock-mode config file (`$XDG_CONFIG_HOME/viper/unlock.mode`):
/// exactly one token, `manual` or `login` (DESIGN.md §7).
pub fn unlock_mode_path() -> PathBuf {
    config_dir().join("unlock.mode")
}

/// The viper-cli long-term identity private key (0600), kept in the data
/// directory alongside the vault.
pub fn cli_identity_path() -> PathBuf {
    data_dir().join("cli.identity")
}

/// The shim's dedicated identity private key (0600) — the only client the
/// capability matrix binds `full` to (ADR-0003). The core reads this file
/// at approval time to derive the `full` fingerprint; the shim creates it
/// on its first run.
pub fn shim_identity_path() -> PathBuf {
    data_dir().join("shim.identity")
}

/// The PAM channel's dedicated identity private key (0600) — the client
/// the capability matrix binds `session-unlock` to (DESIGN.md §7.2/§8).
/// `pam_viper.so` reads it to prove its identity to the core (as the user
/// after setuid in the sddm context); the core derives the fingerprint at
/// approval time, mirroring the shim identity mechanism.
pub fn pam_identity_path() -> PathBuf {
    data_dir().join("pam.identity")
}

fn basedir(env_var: &str, fallback_suffix: &str) -> PathBuf {
    let env = std::env::var_os(env_var).map(PathBuf::from);
    basedir_from(env, home_dir(), fallback_suffix)
}

fn basedir_from(env: Option<PathBuf>, home: PathBuf, fallback_suffix: &str) -> PathBuf {
    match env {
        Some(dir) if dir.is_absolute() => dir.join("viper"),
        _ => home.join(fallback_suffix).join("viper"),
    }
}

fn home_dir() -> PathBuf {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn absolute_env_dir_wins() {
        assert_eq!(
            basedir_from(Some("/tmp/x".into()), "/home/u".into(), ".local/run"),
            PathBuf::from("/tmp/x/viper")
        );
    }

    #[test]
    fn missing_or_relative_env_falls_back_to_home() {
        assert_eq!(
            basedir_from(None, "/home/u".into(), ".local/share"),
            PathBuf::from("/home/u/.local/share/viper")
        );
        assert_eq!(
            basedir_from(Some("relative".into()), "/home/u".into(), ".config"),
            PathBuf::from("/home/u/.config/viper")
        );
    }

    #[test]
    fn socket_lives_in_runtime_dir() {
        assert!(socket_path().ends_with("viper/core.sock"));
        assert!(cli_identity_path().ends_with("viper/cli.identity"));
        assert!(unlock_mode_path().ends_with("viper/unlock.mode"));
    }
}
