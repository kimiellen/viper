//! Unlock-mode config (DESIGN.md §7, GLOSSARY 解锁模式): the file
//! `$XDG_CONFIG_HOME/viper/unlock.mode` holds exactly one token —
//! `manual` or `login`. The core reads it once at boot; switching modes
//! is a deliberate `viper-cli unlock-mode` act (double-verified, §7), so
//! there is no reload.

use std::path::Path;

use viper_vault::paths;
use viper_vault::wire::UnlockMode;

/// Load the configured unlock mode. A missing file is the normal
/// pre-v1.1 install state: silent `manual` default. An unreadable or
/// invalid file is a LOUD fallback to `manual` — manual always works
/// (the extension prompts for the master password), while a typo must
/// never silently activate session-driven unlock/lock behavior.
pub fn load_unlock_mode() -> UnlockMode {
    load_from(&paths::unlock_mode_path())
}

fn load_from(path: &Path) -> UnlockMode {
    match std::fs::read_to_string(path) {
        Ok(contents) => match contents.trim() {
            "manual" => UnlockMode::Manual,
            "login" => UnlockMode::Login,
            other => {
                eprintln!(
                    "viper-core: {} contains {other:?} (expected `manual` or `login`); \
                     falling back to the manual unlock mode",
                    path.display()
                );
                UnlockMode::Manual
            }
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => UnlockMode::Manual,
        Err(e) => {
            eprintln!(
                "viper-core: cannot read {} ({e}); falling back to the manual unlock mode",
                path.display()
            );
            UnlockMode::Manual
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_file_defaults_to_manual() {
        let tmp = tempfile::tempdir().unwrap();
        assert_eq!(
            load_from(&tmp.path().join("unlock.mode")),
            UnlockMode::Manual
        );
    }

    #[test]
    fn manual_and_login_tokens_parse() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("unlock.mode");
        std::fs::write(&path, "manual\n").unwrap();
        assert_eq!(load_from(&path), UnlockMode::Manual);
        std::fs::write(&path, "login\n").unwrap();
        assert_eq!(load_from(&path), UnlockMode::Login);
    }

    #[test]
    fn invalid_content_falls_back_to_manual() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("unlock.mode");
        std::fs::write(&path, "fingerprint\n").unwrap();
        assert_eq!(load_from(&path), UnlockMode::Manual);
        std::fs::write(&path, "").unwrap();
        assert_eq!(load_from(&path), UnlockMode::Manual);
    }

    #[test]
    fn a_directory_is_unreadable_and_falls_back_to_manual() {
        let tmp = tempfile::tempdir().unwrap();
        assert_eq!(load_from(tmp.path()), UnlockMode::Manual);
    }
}
