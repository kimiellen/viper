//! Iron rule 1 (DESIGN.md §6.3, spec story 28): any vault.json that fails
//! to parse — git conflict markers, truncation, invalid UTF-8, unknown
//! format version, broken uniqueness — puts the core into the read-only
//! error state. Nothing is ever auto-created or auto-restored over the bad
//! file; `.bak` recovery is a manual, out-of-band step.

use viper_core::state::Core;
use viper_vault::channel::Identity;
use viper_vault::crypto::{self, KdfParams};
use viper_vault::disk::VaultStore;
use viper_vault::model::{Bookmark, Vault, VaultRecord};
use viper_vault::ser;
use viper_vault::wire::{ErrorCode, Request, Response, VaultState};

fn sample_vault() -> Vault {
    let (mut vault, key) = Vault::create(b"pw", KdfParams::for_testing()).unwrap();
    let mut b = Bookmark::new("id-1".to_string(), "mail".to_string(), 1);
    b.add_record(VaultRecord::secret(
        "api-key",
        crypto::encrypt_field(&key, b"s3cr3t").unwrap(),
    ))
    .unwrap();
    vault.add_bookmark(b).unwrap();
    vault
}

fn boot(dir: &std::path::Path) -> Core {
    let store = VaultStore::open(dir).unwrap();
    Core::boot(store, KdfParams::for_testing())
}

/// Boot the core and approve a `full`-capability client through the
/// out-of-band bootstrap (the shim identity, ADR-0003) — the iron-rule
/// tests exercise vault semantics, which pending clients never reach.
/// Returns the approved client fingerprint. `shim.identity` and
/// `clients.json` persist in the data dir, so the fingerprint stays
/// approved across the "restart" re-boots below.
fn boot_full(dir: &std::path::Path) -> (Core, String) {
    let shim = Identity::generate();
    shim.save(&dir.join("shim.identity")).unwrap();
    let fp = shim.fingerprint();
    let mut core = boot(dir);
    core.register_client(&fp, "test shim");
    assert_eq!(
        core.handle(
            &Request::ApproveClient {
                fingerprint: fp.clone()
            },
            &fp
        ),
        Response::Ok,
        "bootstrap approval of the shim identity"
    );
    (core, fp)
}

fn vault_path(dir: &std::path::Path) -> std::path::PathBuf {
    dir.join("vault.json")
}

/// The bad file boots read-only, rejects every mutating request, and is
/// left byte-identical — with no stray vault created next to it.
fn assert_read_only_stall(dir: &std::path::Path, bad_bytes: &[u8]) {
    let (mut core, fp) = boot_full(dir);
    assert_eq!(core.state(), VaultState::Corrupt);
    for request in [
        Request::Create {
            master_password: "pw".into(),
        },
        Request::Unlock {
            master_password: "pw".into(),
        },
        Request::PutSecret {
            bookmark_title: "b".into(),
            record_name: "n".into(),
            content: "c".into(),
        },
        Request::Get {
            reference: "x/y".into(),
            wait_seconds: None,
        },
    ] {
        assert!(
            matches!(
                core.handle(&request, &fp),
                Response::Error {
                    code: ErrorCode::Corrupt,
                    ..
                }
            ),
            "{request:?} must be refused in the read-only error state"
        );
    }
    assert_eq!(
        std::fs::read(vault_path(dir)).unwrap(),
        bad_bytes,
        "the bad file must be left byte-identical"
    );
}

#[test]
fn conflict_markers_boot_read_only() {
    let dir = tempfile::tempdir().unwrap();
    let bad = b"{\n<<<<<<< HEAD\n  \"header\": {}\n=======\n>>>>>>> other\n}\n";
    std::fs::write(vault_path(dir.path()), bad).unwrap();
    assert_read_only_stall(dir.path(), bad);
}

#[test]
fn truncated_vault_boots_read_only() {
    let dir = tempfile::tempdir().unwrap();
    let bytes = ser::serialize(&sample_vault()).unwrap().into_bytes();
    let bad = &bytes[..bytes.len() / 2];
    std::fs::write(vault_path(dir.path()), bad).unwrap();
    assert_read_only_stall(dir.path(), bad);
}

#[test]
fn invalid_utf8_boots_read_only() {
    let dir = tempfile::tempdir().unwrap();
    let bad = b"\xff\xfe{\"header\":";
    std::fs::write(vault_path(dir.path()), bad).unwrap();
    assert_read_only_stall(dir.path(), bad);
}

#[test]
fn unknown_format_version_boots_read_only() {
    let dir = tempfile::tempdir().unwrap();
    let mut json: serde_json::Value =
        serde_json::from_str(&ser::serialize(&sample_vault()).unwrap()).unwrap();
    json["header"]["version"] = serde_json::json!(99);
    let bad = serde_json::to_string_pretty(&json).unwrap().into_bytes();
    std::fs::write(vault_path(dir.path()), &bad).unwrap();
    assert_read_only_stall(dir.path(), &bad);
}

#[test]
fn duplicate_titles_in_file_boot_read_only() {
    // A hand-edited / badly merged file can violate uniqueness; loading it
    // must stall (iron rules 1 + 3 apply to the read path too).
    let dir = tempfile::tempdir().unwrap();
    let mut json: serde_json::Value =
        serde_json::from_str(&ser::serialize(&sample_vault()).unwrap()).unwrap();
    let mut second = json["bookmarks"][0].clone();
    second["id"] = serde_json::json!("id-2"); // same title, different id
    json["bookmarks"].as_array_mut().unwrap().push(second);
    let bad = serde_json::to_string_pretty(&json).unwrap().into_bytes();
    std::fs::write(vault_path(dir.path()), &bad).unwrap();
    assert_read_only_stall(dir.path(), &bad);
}

#[test]
fn good_bak_is_never_auto_restored() {
    // vault.json is corrupt but vault.json.bak holds a perfect copy. The
    // core must still stall: restoring from .bak is a MANUAL step
    // (DESIGN.md §6.3), never an automatic one.
    let dir = tempfile::tempdir().unwrap();
    let good = ser::serialize(&sample_vault()).unwrap().into_bytes();
    std::fs::write(dir.path().join("vault.json.bak"), &good).unwrap();
    let bad = b"<<<<<<< HEAD\nconflicted";
    std::fs::write(vault_path(dir.path()), bad).unwrap();

    let (mut core, fp) = boot_full(dir.path());
    assert_eq!(core.state(), VaultState::Corrupt);
    assert!(matches!(
        core.handle(
            &Request::Unlock {
                master_password: "pw".into()
            },
            &fp
        ),
        Response::Error {
            code: ErrorCode::Corrupt,
            ..
        }
    ));
    // Both files untouched.
    assert_eq!(std::fs::read(vault_path(dir.path())).unwrap(), bad);
    assert_eq!(
        std::fs::read(dir.path().join("vault.json.bak")).unwrap(),
        good
    );
}

#[test]
fn external_modification_between_restarts_is_caught() {
    // The user pulls a conflicting vault over a good one while the core is
    // down; the next boot must stall, not serve stale memory or overwrite.
    let dir = tempfile::tempdir().unwrap();
    {
        let store = VaultStore::open(dir.path()).unwrap();
        store.store(&sample_vault()).unwrap();
        let core = Core::boot(store, KdfParams::for_testing());
        assert_eq!(core.state(), VaultState::Locked);
    } // core down

    let bad = b"<<<<<<< HEAD\n=======\n>>>>>>> conflict\n";
    std::fs::write(vault_path(dir.path()), bad).unwrap();
    assert_read_only_stall(dir.path(), bad);
}

// ---------------------------------------------------------------------------
// Iron rule 2 (DESIGN.md §6.3, spec story 29): a failed disk write (full
// disk, unwritable directory) never crashes the core and never loses the
// in-memory change — the core keeps serving, reports the error, and retries
// the flush until the disk recovers.
// ---------------------------------------------------------------------------

#[cfg(unix)]
fn set_mode(path: &std::path::Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

#[cfg(unix)]
fn put(core: &mut Core, fp: &str, title: &str, name: &str, content: &str) -> Response {
    core.handle(
        &Request::PutSecret {
            bookmark_title: title.into(),
            record_name: name.into(),
            content: content.into(),
        },
        fp,
    )
}

#[cfg(unix)]
fn get(core: &mut Core, fp: &str, reference: &str) -> Response {
    core.handle(
        &Request::Get {
            reference: reference.into(),
            wait_seconds: None,
        },
        fp,
    )
}

#[cfg(unix)]
#[test]
fn write_failure_keeps_serving_from_memory_and_retry_recovers() {
    let dir = tempfile::tempdir().unwrap();
    let (mut core, fp) = boot_full(dir.path());
    assert_eq!(
        core.handle(
            &Request::Create {
                master_password: "pw".into()
            },
            &fp
        ),
        Response::Ok
    );
    let Response::PutSecret { reference: r1 } = put(&mut core, &fp, "b", "first", "v1") else {
        panic!("first put failed")
    };

    // Disk full / unwritable: the next write fails…
    set_mode(dir.path(), 0o555);
    let err = put(&mut core, &fp, "b", "second", "v2");
    assert!(
        matches!(
            err,
            Response::Error {
                code: ErrorCode::DiskWrite,
                ..
            }
        ),
        "the failed write must be reported, got {err:?}"
    );

    // …but the core keeps serving the change from memory (no exit, no loss).
    assert_eq!(core.state(), VaultState::Unlocked);
    let r2 = format!("{}/second", r1.split('/').next().unwrap());
    assert_eq!(
        get(&mut core, &fp, &r2),
        Response::Secret {
            reference: r2.clone(),
            content: "v2".into()
        }
    );
    // And the old record is still there.
    assert!(matches!(
        get(&mut core, &fp, &r1),
        Response::Secret { content, .. } if content == "v1"
    ));

    // Disk recovers: the retry flush persists the in-memory state…
    set_mode(dir.path(), 0o755);
    assert!(
        core.flush_if_dirty(),
        "a retry after disk recovery must flush the pending change"
    );
    assert!(
        !core.flush_if_dirty(),
        "nothing left to retry after a successful flush"
    );

    // …and a full restart recovers BOTH records (the in-session change was
    // never lost). The shim identity and clients.json persist in the data
    // dir, so `fp` is still approved after the re-boot.
    drop(core); // release the flock before the "restart"
    let mut core = boot(dir.path());
    assert_eq!(core.state(), VaultState::Locked);
    assert_eq!(
        core.handle(
            &Request::Unlock {
                master_password: "pw".into()
            },
            &fp
        ),
        Response::Ok
    );
    assert!(matches!(
        get(&mut core, &fp, &r2),
        Response::Secret { content, .. } if content == "v2"
    ));
}

#[cfg(unix)]
#[test]
fn failed_create_keeps_the_new_vault_in_memory_and_retries() {
    // Even the very first write can hit a full disk: the created vault must
    // not evaporate — it lives in memory (unlocked), reports the error, and
    // the retry persists it.
    let dir = tempfile::tempdir().unwrap();
    // Open first (creates the lock file), THEN make the dir read-only.
    let (mut core, fp) = boot_full(dir.path());
    set_mode(dir.path(), 0o555);

    let err = core.handle(
        &Request::Create {
            master_password: "pw".into(),
        },
        &fp,
    );
    assert!(
        matches!(
            err,
            Response::Error {
                code: ErrorCode::DiskWrite,
                ..
            }
        ),
        "the failed initial write must be reported, got {err:?}"
    );
    assert_eq!(
        core.state(),
        VaultState::Unlocked,
        "the vault stays alive in memory despite the failed write"
    );

    set_mode(dir.path(), 0o755);
    assert!(core.flush_if_dirty(), "retry must persist the created vault");

    drop(core); // release the flock before the "restart"
    let mut core = boot(dir.path());
    assert_eq!(core.state(), VaultState::Locked);
    assert_eq!(
        core.handle(
            &Request::Unlock {
                master_password: "pw".into()
            },
            &fp
        ),
        Response::Ok
    );
}

#[cfg(unix)]
#[test]
fn retry_after_lock_still_flushes_the_pending_change() {
    // Write fails, the user locks before the disk recovers: the pending
    // change must survive the lock (the in-memory model is the source of
    // truth) and the retry must still flush it.
    let dir = tempfile::tempdir().unwrap();
    let (mut core, fp) = boot_full(dir.path());
    core.handle(
        &Request::Create {
            master_password: "pw".into(),
        },
        &fp,
    );

    set_mode(dir.path(), 0o555);
    let Response::Error { .. } = put(&mut core, &fp, "b", "n", "secret-after-full-disk") else {
        panic!("write must fail while the disk is unwritable")
    };
    assert_eq!(core.handle(&Request::Lock, &fp), Response::Ok);
    assert_eq!(core.state(), VaultState::Locked);

    set_mode(dir.path(), 0o755);
    assert!(core.flush_if_dirty(), "retry works from the locked state too");

    drop(core); // release the flock before the "restart"
    let mut core = boot(dir.path());
    assert_eq!(
        core.handle(
            &Request::Unlock {
                master_password: "pw".into()
            },
            &fp
        ),
        Response::Ok
    );
    let vault = ser::parse(&std::fs::read_to_string(vault_path(dir.path())).unwrap()).unwrap();
    assert_eq!(vault.bookmarks.len(), 1);
    assert_eq!(vault.bookmarks[0].records.len(), 1);
}
