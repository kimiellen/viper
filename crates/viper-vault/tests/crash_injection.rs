//! Crash-injection (DESIGN.md §6.4, spec story 27): the process dies
//! (SIGABRT — destructors skipped, like kill -9) between each step of the
//! write protocol. On restart the vault must recover either the old or the
//! new version — never a torn file.
//!
//! The write under test happens in a RE-INVOKED copy of this test binary
//! (`crash_write_child` below, steered by `VIPER_CRASH_CHILD` /
//! `VIPER_CRASH_DIR`); the crash itself is driven by the test-only
//! `VIPER_CRASH_AT` hook in [`viper_vault::disk`]. The parent process then
//! boots a fresh [`VaultStore`] over the crashed directory and asserts
//! recovery.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use viper_vault::crypto::KdfParams;
use viper_vault::disk::{VaultStore, CRASH_AT_ENV};
use viper_vault::model::{Bookmark, Vault};
use viper_vault::ser;

/// Every crash point of the write protocol (DESIGN.md §6.2):
/// .bak copy -> tmp write -> fsync(tmp) -> rename -> fsync(dir).
const STEPS: [&str; 5] = [
    "after-bak",
    "after-tmp-write",
    "after-tmp-fsync",
    "after-rename",
    "after-dir-fsync",
];

const CHILD_ENV: &str = "VIPER_CRASH_CHILD";
const CHILD_DIR_ENV: &str = "VIPER_CRASH_DIR";

fn versioned_vault(titles: &[&str]) -> Vault {
    let (mut vault, _key) = Vault::create(b"crash-injection pw", KdfParams::for_testing()).unwrap();
    for (i, title) in titles.iter().enumerate() {
        vault
            .add_bookmark(Bookmark::new(
                format!("id-{i}"),
                title.to_string(),
                1_700_000_000_000 + i as u64,
            ))
            .unwrap();
    }
    vault
}

/// v1 on disk, then a write of v2 that dies at the requested step. Only
/// reachable when the hook exists; otherwise exits 42 (no signal), failing
/// the parent's died-by-signal assertion.
fn run_child(dir: &Path, step: &str) -> ! {
    let store = VaultStore::open(dir).unwrap();
    let v1 = versioned_vault(&["version-1"]);
    store.store(&v1).unwrap();

    let v2 = versioned_vault(&["version-1", "version-2"]);
    std::env::set_var(CRASH_AT_ENV, step);
    let _ = store.store(&v2);
    eprintln!("crash hook did not fire at step {step}");
    std::process::exit(42);
}

/// Entry point for the re-invoked child. In the parent run (no env) this
/// returns immediately.
#[test]
fn crash_write_child() {
    let Ok(step) = std::env::var(CHILD_ENV) else {
        return;
    };
    let dir = PathBuf::from(std::env::var(CHILD_DIR_ENV).expect("child dir"));
    run_child(&dir, &step);
}

#[cfg(unix)]
#[test]
fn kill_between_write_steps_recovers_old_or_new_never_torn() {
    use std::os::unix::process::ExitStatusExt;

    let exe = std::env::current_exe().unwrap();
    for step in STEPS {
        let dir = tempfile::tempdir().unwrap();
        let status = Command::new(&exe)
            .arg("crash_write_child")
            .arg("--exact")
            .arg("--nocapture")
            .env(CHILD_ENV, step)
            .env(CHILD_DIR_ENV, dir.path())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .expect("spawn crash child");
        assert!(
            status.signal().is_some(),
            "step {step}: the child must die by signal mid-write, got {status}"
        );

        // Restart over the crashed directory: the flock is free (the writer
        // died), the vault must parse — old OR new, never torn.
        let store = VaultStore::open(dir.path()).unwrap();
        let vault = store
            .load()
            .unwrap_or_else(|e| panic!("step {step}: vault.json is torn: {e}"));
        let titles: Vec<&str> = vault.bookmarks.iter().map(|b| b.title.as_str()).collect();
        assert!(
            titles == ["version-1"] || titles == ["version-1", "version-2"],
            "step {step}: recovered vault must be exactly the old or the new version, got {titles:?}"
        );

        // The recovered vault is a fully valid model that round-trips.
        let reserialized = ser::serialize(&vault).unwrap();
        ser::parse(&reserialized).unwrap();

        // Restart cleans up the crashed writer's tmp file.
        let leftovers: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .filter(|n| n.contains(".tmp"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "step {step}: tmp files left after restart: {leftovers:?}"
        );

        // The manual-recovery copy, when present, is itself intact.
        let bak = dir.path().join("vault.json.bak");
        if bak.exists() {
            let bytes = std::fs::read_to_string(&bak).unwrap();
            ser::parse(&bytes)
                .unwrap_or_else(|e| panic!("step {step}: vault.json.bak is torn: {e}"));
        }
    }
}
