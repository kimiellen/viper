//! Seam 1: atomic disk protocol (DESIGN.md §6).
//!
//! tmp file -> fsync -> atomic rename -> dir fsync; previous good copy kept
//! as vault.json.bak; flock single-writer; parse failure is a stall, never
//! an auto-created empty vault (iron rules 1 and 3).

use viper_vault::crypto::{self, KdfParams};
use viper_vault::disk::VaultStore;
use viper_vault::model::{Bookmark, Vault, VaultRecord};
use viper_vault::ser;
use viper_vault::Error;

fn create_vault() -> (Vault, crypto::VaultKey) {
    Vault::create(b"master password", KdfParams::for_testing()).unwrap()
}

fn sample_vault() -> Vault {
    let (mut vault, key) = create_vault();
    let mut b = Bookmark::new("id-1".to_string(), "mail".to_string(), 1_700_000_000_000);
    b.add_record(VaultRecord::secret(
        "password",
        crypto::encrypt_field(&key, b"s3cr3t").unwrap(),
    ))
    .unwrap();
    vault.add_bookmark(b).unwrap();
    vault
}

#[test]
fn create_encrypt_write_read_back_byte_identical() {
    // The ticket's headline demo: 建库 → 加密 → 写盘 → 读回逐字节一致.
    let dir = tempfile::tempdir().unwrap();
    let vault = sample_vault();

    let store = VaultStore::open(dir.path()).unwrap();
    assert!(!store.exists());
    store.store(&vault).unwrap();
    assert!(store.exists());

    let on_disk = std::fs::read_to_string(store.vault_path()).unwrap();
    assert_eq!(
        on_disk,
        ser::serialize(&vault).unwrap(),
        "bytes on disk must be the deterministic serialization"
    );
    let loaded = store.load().unwrap();
    assert_eq!(loaded, vault);
}

#[test]
fn rewrite_keeps_previous_good_copy_as_bak() {
    let dir = tempfile::tempdir().unwrap();
    let store = VaultStore::open(dir.path()).unwrap();

    let v1 = sample_vault();
    store.store(&v1).unwrap();
    let bytes_v1 = std::fs::read(store.vault_path()).unwrap();

    let mut v2 = v1.clone();
    v2.add_bookmark(Bookmark::new("id-2".to_string(), "bank".to_string(), 1))
        .unwrap();
    store.store(&v2).unwrap();

    let bak = std::fs::read(store.vault_path().with_extension("json.bak")).unwrap();
    assert_eq!(bak, bytes_v1, ".bak must hold the previous good copy");
    assert_eq!(
        std::fs::read(store.vault_path()).unwrap(),
        ser::serialize(&v2).unwrap().into_bytes()
    );
}

#[test]
fn no_tmp_files_left_after_write() {
    let dir = tempfile::tempdir().unwrap();
    let store = VaultStore::open(dir.path()).unwrap();
    store.store(&sample_vault()).unwrap();
    let leftovers: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| n.contains(".tmp"))
        .collect();
    assert!(leftovers.is_empty(), "tmp files left behind: {leftovers:?}");
}

#[test]
fn flock_enforces_single_writer() {
    let dir = tempfile::tempdir().unwrap();
    let first = VaultStore::open(dir.path()).unwrap();
    let second = VaultStore::open(dir.path());
    assert!(
        matches!(second, Err(Error::Locked)),
        "second writer must be rejected while the lock is held, got {second:?}"
    );
    drop(first);
    assert!(
        VaultStore::open(dir.path()).is_ok(),
        "lock must be released on drop"
    );
}

#[test]
fn corrupted_vault_stalls_instead_of_auto_creating() {
    // Iron rule 1: a vault that fails to parse (including git conflict
    // markers) must surface an error — never an empty vault.
    let dir = tempfile::tempdir().unwrap();
    let store = VaultStore::open(dir.path()).unwrap();
    store.store(&sample_vault()).unwrap();
    std::fs::write(
        store.vault_path(),
        "{\n<<<<<<< HEAD\n  \"header\": {}\n=======\n>>>>>>> other\n}",
    )
    .unwrap();
    assert!(matches!(store.load(), Err(Error::Parse(_))));
}

#[test]
fn invalid_model_writes_nothing() {
    // Iron rule 3: validation happens before a single byte is written.
    let dir = tempfile::tempdir().unwrap();
    let store = VaultStore::open(dir.path()).unwrap();

    let mut bad = sample_vault();
    // Bypass the enforcing API via the public fields to build an invalid model.
    bad.bookmarks
        .push(Bookmark::new("id-2".to_string(), "mail".to_string(), 2)); // duplicate title
    let err = store.store(&bad).unwrap_err();
    assert!(matches!(err, Error::Duplicate(_)));
    assert!(
        !store.exists(),
        "nothing may be written for an invalid model"
    );
    assert!(
        !store.vault_path().with_extension("json.bak").exists(),
        "no .bak may be produced for a rejected write"
    );
}

#[test]
fn open_cleans_up_stale_tmp_from_a_crashed_writer() {
    // A core killed mid-write leaves `.vault.json.<pid>.tmp` behind; the
    // next opener (holding the flock, so no live writer can exist) removes
    // it instead of letting it rot next to vault.json.
    let dir = tempfile::tempdir().unwrap();
    let stale = dir.path().join(".vault.json.99999.tmp");
    std::fs::write(&stale, b"torn tmp from a dead writer").unwrap();
    let store = VaultStore::open(dir.path()).unwrap();
    assert!(!stale.exists(), "stale tmp must be cleaned up on open");
    store.store(&sample_vault()).unwrap();
    assert!(store.exists());
}

#[cfg(unix)]
#[test]
fn vault_file_is_owner_only() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let store = VaultStore::open(dir.path()).unwrap();
    store.store(&sample_vault()).unwrap();
    let mode = std::fs::metadata(store.vault_path())
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600, "vault.json must be 0600");
}
