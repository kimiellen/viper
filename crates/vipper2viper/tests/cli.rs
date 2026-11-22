//! Seam: the `vipper2viper` bin end-to-end — real process, real disk.
//! One command migrates a VaultExport v2 file into a vault directory;
//! re-running is a no-op; invalid input exits non-zero and writes nothing.

use std::io::Write;
use std::process::{Command, Output, Stdio};

const VALID: &str = include_str!("fixtures/valid.json");

fn run_cli(export: &std::path::Path, data_dir: &std::path::Path, stdin: &str) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_vipper2viper"))
        .arg(export)
        .arg("--data-dir")
        .arg(data_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn vipper2viper");
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(stdin.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn cli_migrates_then_second_run_is_noop() {
    let dir = tempfile::tempdir().unwrap();
    let export = dir.path().join("export.json");
    std::fs::write(&export, VALID).unwrap();
    let data_dir = dir.path().join("data");

    let out1 = run_cli(&export, &data_dir, "fake-master-password\n");
    assert!(
        out1.status.success(),
        "first run failed: {}",
        String::from_utf8_lossy(&out1.stderr)
    );
    let stderr1 = String::from_utf8(out1.stderr).unwrap();
    assert!(
        stderr1.contains("migrated 3 bookmark(s)"),
        "entry counts must be reported to stderr: {stderr1}"
    );
    let vault_path = data_dir.join("vault.json");
    assert!(vault_path.is_file(), "vault.json must exist");
    // Vault files are owner-only.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&vault_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "vault.json must be 0600, got {mode:o}");
    }

    let before = std::fs::read(&vault_path).unwrap();
    let out2 = run_cli(&export, &data_dir, "fake-master-password\n");
    assert!(out2.status.success());
    let stderr2 = String::from_utf8(out2.stderr).unwrap();
    assert!(
        stderr2.contains("nothing written"),
        "second run must report a no-op: {stderr2}"
    );
    assert_eq!(
        std::fs::read(&vault_path).unwrap(),
        before,
        "second run must leave vault.json byte-identical"
    );
}

#[test]
fn cli_rejects_invalid_export_and_writes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let export = dir.path().join("bad.json");
    std::fs::write(&export, "{ definitely not a vault export").unwrap();
    let data_dir = dir.path().join("data");

    let out = run_cli(&export, &data_dir, "fake-master-password\n");
    assert!(!out.status.success(), "invalid export must exit non-zero");
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(stderr.contains("invalid VaultExport"), "{stderr}");
    assert!(
        !data_dir.join("vault.json").exists(),
        "iron rule 3: a single invalid byte means nothing is written"
    );
}

#[test]
fn cli_rejects_wrong_password_on_rerun() {
    let dir = tempfile::tempdir().unwrap();
    let export = dir.path().join("export.json");
    std::fs::write(&export, VALID).unwrap();
    let data_dir = dir.path().join("data");

    assert!(run_cli(&export, &data_dir, "right-password\n").status.success());
    let before = std::fs::read(data_dir.join("vault.json")).unwrap();

    let out = run_cli(&export, &data_dir, "wrong-password\n");
    assert!(!out.status.success());
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(stderr.contains("master password"), "{stderr}");
    assert_eq!(std::fs::read(data_dir.join("vault.json")).unwrap(), before);
}
