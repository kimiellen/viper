//! Plaintext export / import through the core (spec stories 30, 36–39;
//! ADR-0001 恢复合同).
//!
//! - `export-plaintext`: unlocked only; the core decrypts every `$enc`
//!   field and returns the deliberately-unencrypted document.
//! - `import-plaintext`: the whole document is validated first
//!   (structure + global title uniqueness + per-bookmark record-name
//!   uniqueness — iron rule 3); a bad file writes NOT A SINGLE BYTE.
//!   On success the sensitive fields are re-encrypted under the CURRENT
//!   key and the vault is atomically replaced.
//! - `destroy-vault`: the clear-local-data step of the password-change
//!   flow (clear → create → import).
//! - Export, import and destroy are audit-logged.

use viper_core::state::Core;
use viper_vault::channel::Identity;
use viper_vault::crypto::KdfParams;
use viper_vault::disk::VaultStore;
use viper_vault::plaintext::PlaintextExport;
use viper_vault::wire::{RecordInput, Request, Response};

fn boot(dir: &std::path::Path) -> Core {
    let store = VaultStore::open(dir).unwrap();
    Core::boot(store, KdfParams::for_testing())
}

/// Boot and approve a `full`-capability shim client (see iron_rules.rs).
fn boot_full(dir: &std::path::Path) -> (Core, String) {
    let shim = Identity::generate();
    shim.save(&dir.join("shim.identity")).unwrap();
    let fp = shim.fingerprint();
    let mut core = boot(dir);
    core.register_client(&fp, "test shim");
    assert_eq!(
        core.handle(&Request::ApproveClient { fingerprint: fp.clone() }, &fp),
        Response::Ok,
    );
    (core, fp)
}

fn vault_path(dir: &std::path::Path) -> std::path::PathBuf {
    dir.join("vault.json")
}

fn audit_path(dir: &std::path::Path) -> std::path::PathBuf {
    dir.join("audit.log")
}

fn audit_text(dir: &std::path::Path) -> String {
    std::fs::read_to_string(audit_path(dir)).unwrap_or_default()
}

/// Create a bookmark carrying one record of each template. Returns the
/// bookmark id.
fn seed_bookmark(core: &mut Core, fp: &str, title: &str) -> String {
    let created = core.handle(
        &Request::CreateBookmark {
            title: title.to_string(),
            remarks: "r".to_string(),
            tags: vec![],
            linked_infos: vec![],
            urls: vec![],
        },
        fp,
    );
    let Response::BookmarkCreated { bookmark_id } = created else {
        panic!("create-bookmark failed: {created:?}");
    };
    for record in [
        RecordInput::Note {
            name: "readme".to_string(),
            content: "plain note".to_string(),
        },
        RecordInput::Secret {
            name: "api-key".to_string(),
            content: "s3cr3t".to_string(),
            socket_exposure: None,
        },
        RecordInput::SshKey {
            name: "deploy".to_string(),
            private_key: "PRIVATE".to_string(),
            public_key: "ssh-ed25519 AAAA".to_string(),
            comment: "c".to_string(),
            socket_exposure: None,
        },
    ] {
        let r = core.handle(
            &Request::CreateRecord {
                bookmark_id: bookmark_id.clone(),
                record,
            },
            fp,
        );
        assert!(matches!(r, Response::RecordCreated { .. }), "{r:?}");
    }
    bookmark_id
}

fn export_json(core: &mut Core, fp: &str) -> String {
    let response = core.handle(&Request::ExportPlaintext, fp);
    let Response::Exported { json, exported_at } = response else {
        panic!("export failed: {response:?}");
    };
    assert!(exported_at > 0);
    json
}

#[test]
fn export_requires_an_unlocked_vault() {
    let dir = tempfile::tempdir().unwrap();
    let (mut core, fp) = boot_full(dir.path());
    // No vault at all.
    let r = core.handle(&Request::ExportPlaintext, &fp);
    assert!(matches!(
        r,
        Response::Error { code: viper_vault::wire::ErrorCode::NoVault, .. }
    ));
    // Created then locked.
    assert_eq!(
        core.handle(&Request::Create { master_password: "pw".into() }, &fp),
        Response::Ok
    );
    assert_eq!(core.handle(&Request::Lock, &fp), Response::Ok);
    let r = core.handle(&Request::ExportPlaintext, &fp);
    assert!(matches!(
        r,
        Response::Error { code: viper_vault::wire::ErrorCode::Locked, .. }
    ));
}

#[test]
fn export_returns_the_fully_decrypted_document() {
    let dir = tempfile::tempdir().unwrap();
    let (mut core, fp) = boot_full(dir.path());
    assert_eq!(
        core.handle(&Request::Create { master_password: "pw".into() }, &fp),
        Response::Ok
    );
    seed_bookmark(&mut core, &fp, "mail");

    let json = export_json(&mut core, &fp);
    let doc = PlaintextExport::parse(&json).unwrap();
    assert_eq!(doc.app, "viper");
    assert!(doc.exported_at > 0);
    let b = doc.bookmarks.iter().find(|b| b.title == "mail").unwrap();
    assert_eq!(b.records[0].content(), "plain note");
    assert_eq!(b.records[1].content(), "s3cr3t");
    assert_eq!(b.records[2].content(), "PRIVATE");
    assert!(!json.contains("$enc"));

    // The export is audit-logged.
    let audit = audit_text(dir.path());
    assert!(audit.contains("\"$export\""), "audit log: {audit}");
    assert!(audit.contains("\"ok\""));
}

#[test]
fn export_import_destroy_roundtrip_reencrypts_everything() {
    let dir = tempfile::tempdir().unwrap();
    let (mut core, fp) = boot_full(dir.path());
    assert_eq!(
        core.handle(&Request::Create { master_password: "pw-old".into() }, &fp),
        Response::Ok
    );
    let bookmark_id = seed_bookmark(&mut core, &fp, "mail");
    let old_bytes = std::fs::read_to_string(vault_path(dir.path())).unwrap();
    let json = export_json(&mut core, &fp);

    // Clear local data (password-change step 1).
    assert_eq!(core.handle(&Request::DestroyVault, &fp), Response::Ok);
    assert!(!vault_path(dir.path()).exists());
    assert!(!dir.path().join("vault.json.bak").exists());
    let status = core.handle(&Request::Status, &fp);
    assert!(matches!(
        status,
        Response::Status {
            state: viper_vault::wire::VaultState::NoVault,
            ..
        }
    ));

    // New master password (step 2), import the plaintext export (step 3).
    assert_eq!(
        core.handle(&Request::Create { master_password: "pw-new".into() }, &fp),
        Response::Ok
    );
    assert_eq!(
        core.handle(&Request::ImportPlaintext { json: json.clone() }, &fp),
        Response::Ok
    );

    // Data is fully usable again.
    for (name, want) in [("readme", "plain note"), ("api-key", "s3cr3t"), ("deploy", "PRIVATE")] {
        let r = core.handle(
            &Request::Get {
                reference: format!("{bookmark_id}/{name}"),
                wait_seconds: None,
            },
            &fp,
        );
        let Response::Secret { content, .. } = r else {
            panic!("get {name} failed: {r:?}");
        };
        assert_eq!(content, want);
    }

    // Every ciphertext changed: no old envelope survives in the new file.
    let new_bytes = std::fs::read_to_string(vault_path(dir.path())).unwrap();
    let old_doc: serde_json::Value = serde_json::from_str(&old_bytes).unwrap();
    let new_doc: serde_json::Value = serde_json::from_str(&new_bytes).unwrap();
    assert_ne!(
        old_doc.pointer("/bookmarks/0/records/1/content"),
        new_doc.pointer("/bookmarks/0/records/1/content")
    );
    // The KDF salt changed with the master password.
    assert_ne!(
        old_doc.pointer("/header/kdf/salt"),
        new_doc.pointer("/header/kdf/salt")
    );

    // All three events are in the audit log.
    let audit = audit_text(dir.path());
    for needle in ["\"$export\"", "\"$destroy-vault\"", "\"$import\""] {
        assert!(audit.contains(needle), "audit log missing {needle}: {audit}");
    }
}

#[test]
fn bad_import_writes_not_a_single_byte() {
    let dir = tempfile::tempdir().unwrap();
    let (mut core, fp) = boot_full(dir.path());
    assert_eq!(
        core.handle(&Request::Create { master_password: "pw".into() }, &fp),
        Response::Ok
    );
    let bookmark_id = seed_bookmark(&mut core, &fp, "mail");
    let mut before = std::fs::read(vault_path(dir.path())).unwrap();

    // Every flavour of bad document is rejected with nothing written:
    // garbage JSON, wrong envelope constants, duplicate titles (iron rule
    // 3: full validation before a single byte).
    let good = export_json(&mut core, &fp);
    let dup = {
        let mut doc = PlaintextExport::parse(&good).unwrap();
        let mut copy = doc.bookmarks[0].clone();
        copy.id = "other-id".to_string(); // same title, different id
        doc.bookmarks.push(copy);
        doc.to_json().unwrap()
    };
    for bad in [
        "not json".to_string(),
        good.replace("\"app\": \"viper\"", "\"app\": \"other\""),
        dup,
    ] {
        let r = core.handle(&Request::ImportPlaintext { json: bad }, &fp);
        assert!(
            matches!(r, Response::Error { .. }),
            "bad import must be rejected: {r:?}"
        );
        assert_eq!(
            std::fs::read(vault_path(dir.path())).unwrap(),
            before,
            "a rejected import changed vault.json"
        );
        // The in-memory model is untouched too.
        let r = core.handle(
            &Request::Get {
                reference: format!("{bookmark_id}/api-key"),
                wait_seconds: None,
            },
            &fp,
        );
        assert!(matches!(r, Response::Secret { .. }), "{r:?}");
        // A served get is a 使用 (wave-1): it auto-touches lastUsedAt and
        // writes through — re-baseline so the NEXT bad import is still
        // compared against a clean snapshot.
        before = std::fs::read(vault_path(dir.path())).unwrap();
    }

    // Failed imports are audited with a non-ok result.
    let audit = audit_text(dir.path());
    assert!(audit.contains("\"$import\""));
}

#[test]
fn import_requires_an_unlocked_vault() {
    let dir = tempfile::tempdir().unwrap();
    let (mut core, fp) = boot_full(dir.path());
    let doc = PlaintextExport {
        app: "viper".to_string(),
        version: 1,
        exported_at: 1,
        bookmarks: vec![],
        tags: vec![],
        linked_infos: vec![],
        settings: serde_json::Map::new(),
    }
    .to_json()
    .unwrap();
    // No vault: the flow is create → import, never import into nothing.
    let r = core.handle(&Request::ImportPlaintext { json: doc.clone() }, &fp);
    assert!(matches!(r, Response::Error { .. }));
    assert!(!vault_path(dir.path()).exists());
    // Locked vault: no key to re-encrypt with.
    assert_eq!(
        core.handle(&Request::Create { master_password: "pw".into() }, &fp),
        Response::Ok
    );
    assert_eq!(core.handle(&Request::Lock, &fp), Response::Ok);
    let before = std::fs::read(vault_path(dir.path())).unwrap();
    let r = core.handle(&Request::ImportPlaintext { json: doc }, &fp);
    assert!(matches!(
        r,
        Response::Error { code: viper_vault::wire::ErrorCode::Locked, .. }
    ));
    assert_eq!(std::fs::read(vault_path(dir.path())).unwrap(), before);
}

#[test]
fn destroy_recovers_from_the_corrupt_state() {
    let dir = tempfile::tempdir().unwrap();
    // Iron rule 1: a garbage vault.json stalls the core read-only…
    std::fs::write(vault_path(dir.path()), "<<<<<<< HEAD\n").unwrap();
    let (mut core, fp) = boot_full(dir.path());
    let status = core.handle(&Request::Status, &fp);
    assert!(matches!(
        status,
        Response::Status {
            state: viper_vault::wire::VaultState::Corrupt,
            ..
        }
    ));
    // …and an explicit destroy is the manual recovery: the stall clears
    // and a fresh vault can be created (recovery contract entry point).
    assert_eq!(core.handle(&Request::DestroyVault, &fp), Response::Ok);
    assert!(!vault_path(dir.path()).exists());
    assert_eq!(
        core.handle(&Request::Create { master_password: "pw".into() }, &fp),
        Response::Ok
    );
    let audit = audit_text(dir.path());
    assert!(audit.contains("\"$destroy-vault\""));
}
