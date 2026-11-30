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

/// Write the unlock-mode config (DESIGN.md §7): exactly one token, 0600,
/// creating the config directory when needed. Reached only through the
/// verified `set-unlock-mode` request — never on boot (the core never
/// self-modifies its configuration).
pub fn write_unlock_mode(path: &Path, mode: UnlockMode) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let token = match mode {
        UnlockMode::Manual => "manual\n",
        UnlockMode::Login => "login\n",
    };
    std::fs::write(path, token)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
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
    fn write_creates_the_directory_and_roundtrips() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("config/viper/unlock.mode");
        write_unlock_mode(&path, UnlockMode::Login).unwrap();
        assert_eq!(load_from(&path), UnlockMode::Login);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "login\n");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "unlock.mode must be 0600");
        }
        write_unlock_mode(&path, UnlockMode::Manual).unwrap();
        assert_eq!(load_from(&path), UnlockMode::Manual);
    }

    #[test]
    fn a_directory_is_unreadable_and_falls_back_to_manual() {
        let tmp = tempfile::tempdir().unwrap();
        assert_eq!(load_from(tmp.path()), UnlockMode::Manual);
    }
}
