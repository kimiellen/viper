//! Plaintext export/import (spec stories 30, 36–39; ADR-0001 恢复合同).
//!
//! The export document is deliberately unencrypted JSON — the data belongs
//! to the user, never to viper. Import validates the WHOLE document first
//! (structure + global title uniqueness + per-bookmark record-name
//! uniqueness — iron rule 3), then re-encrypts every sensitive field under
//! the current vault key. The password-change flow (export → clear →
//! create new master password → import) relies on this roundtrip
//! preserving all data while every ciphertext changes.

use viper_vault::crypto::{self, KdfParams};
use viper_vault::model::{
    Account, Bookmark, LinkedInfo, SocketExposure, Tag, UrlRule, Vault, VaultRecord,
};
use viper_vault::plaintext::{self, PlaintextExport};

/// A vault exercising every field kind: accounts, all three record
/// templates, tags, linked infos, urls, an archived bookmark.
fn sample_vault() -> (Vault, crypto::VaultKey) {
    let (mut vault, key) = Vault::create(b"old-password", KdfParams::for_testing()).unwrap();
    vault.tags.push(Tag {
        id: "tag-1".to_string(),
        name: "work".to_string(),
        color: "blue".to_string(),
    });
    vault.linked_infos.push(LinkedInfo {
        id: "li-1".to_string(),
        name: "backup email".to_string(),
        value: "me@example.com".to_string(),
    });

    let mut b = Bookmark::new("id-1".to_string(), "mail".to_string(), 1_000);
    b.remarks = "primary".to_string();
    b.tags = vec!["tag-1".to_string()];
    b.linked_infos = vec!["li-1".to_string()];
    b.urls.push(UrlRule {
        url: "https://mail.example.com".to_string(),
        match_: viper_vault::model::MatchRule::Host,
    });
    b.accounts.push(Account {
        username: "alice".to_string(),
        password: crypto::encrypt_field(&key, b"account-pw").unwrap(),
    });
    b.add_record(VaultRecord::note("readme", "plain note"))
        .unwrap();
    let mut secret = VaultRecord::secret(
        "api-key",
        crypto::encrypt_field(&key, b"s3cr3t").unwrap(),
    );
    if let VaultRecord::Secret { socket_exposure, .. } = &mut secret {
        *socket_exposure = SocketExposure::allow(vec!["fp-x".to_string()]);
    }
    b.add_record(secret).unwrap();
    b.add_record(VaultRecord::ssh_key(
        "deploy",
        crypto::encrypt_field(&key, b"PRIVATE").unwrap(),
        "ssh-ed25519 AAAA",
        "deploy key",
    ))
    .unwrap();
    b.updated_at = 2_000;
    b.last_used_at = 3_000;
    vault.add_bookmark(b).unwrap();

    let mut archived = Bookmark::new("id-2".to_string(), "old".to_string(), 500);
    archived.status = viper_vault::model::BookmarkStatus::Archived;
    vault.add_bookmark(archived).unwrap();

    (vault, key)
}

#[test]
fn export_decrypts_every_ciphertext_field() {
    let (vault, key) = sample_vault();
    let export = PlaintextExport::from_vault(&vault, &key, 42).unwrap();
    assert_eq!(export.exported_at, 42);
    let b = &export.bookmarks[0];
    assert_eq!(b.accounts[0].password, "account-pw");
    assert_eq!(b.records[0].content(), "plain note");
    assert_eq!(b.records[1].content(), "s3cr3t");
    assert_eq!(b.records[2].content(), "PRIVATE");
}

#[test]
fn export_document_is_plaintext_json_with_envelope_metadata() {
    let (vault, key) = sample_vault();
    let export = PlaintextExport::from_vault(&vault, &key, 42).unwrap();
    let json = export.to_json().unwrap();
    assert!(json.contains("\"app\": \"viper\""));
    assert!(json.contains("\"version\": 1"));
    assert!(json.contains("\"exportedAt\": 42"));
    assert!(json.contains("\"s3cr3t\""));
    // No $enc envelope survives into the export.
    assert!(!json.contains("$enc"));
    assert!(json.ends_with('\n'));
}

#[test]
fn roundtrip_preserves_data_and_reencrypts_all_ciphertext() {
    let (vault, old_key) = sample_vault();
    let json = PlaintextExport::from_vault(&vault, &old_key, 42)
        .unwrap()
        .to_json()
        .unwrap();

    // Recovery contract: the new vault has a fresh KDF (new master
    // password); the import re-encrypts under ITS key.
    let new_kdf = KdfParams::for_testing();
    let (fresh, new_key) = Vault::create(b"new-password", new_kdf.clone()).unwrap();
    let parsed = PlaintextExport::parse(&json).unwrap();
    let restored = parsed.into_vault(fresh.header.clone(), &new_key).unwrap();

    // Everything non-cryptographic is identical.
    assert_eq!(restored.bookmarks.len(), vault.bookmarks.len());
    for (old, new) in vault.bookmarks.iter().zip(restored.bookmarks.iter()) {
        assert_eq!(old.id, new.id);
        assert_eq!(old.title, new.title);
        assert_eq!(old.remarks, new.remarks);
        assert_eq!(old.tags, new.tags);
        assert_eq!(old.linked_infos, new.linked_infos);
        assert_eq!(old.urls, new.urls);
        assert_eq!(old.status, new.status);
        assert_eq!(old.created_at, new.created_at);
        assert_eq!(old.accounts.len(), new.accounts.len());
        assert_eq!(old.records.len(), new.records.len());
        // Every ciphertext changed (fresh nonces under a fresh key).
        for (oa, na) in old.accounts.iter().zip(new.accounts.iter()) {
            assert_ne!(oa.password, na.password);
            assert_eq!(
                crypto::decrypt_field(&new_key, &na.password).unwrap().as_slice(),
                crypto::decrypt_field(&old_key, &oa.password).unwrap().as_slice()
            );
        }
        for (or, nr) in old.records.iter().zip(new.records.iter()) {
            assert_eq!(or.name(), nr.name());
            match (or, nr) {
                (VaultRecord::Note { content: a, .. }, VaultRecord::Note { content: b, .. }) => {
                    assert_eq!(a, b)
                }
                (
                    VaultRecord::Secret {
                        content: a,
                        socket_exposure: ea,
                        ..
                    },
                    VaultRecord::Secret {
                        content: b,
                        socket_exposure: eb,
                        ..
                    },
                ) => {
                    assert_ne!(a, b);
                    assert_eq!(ea, eb);
                    assert_eq!(
                        crypto::decrypt_field(&new_key, b).unwrap().as_slice(),
                        crypto::decrypt_field(&old_key, a).unwrap().as_slice()
                    );
                }
                (
                    VaultRecord::SshKey {
                        private_key: a,
                        public_key: pa,
                        comment: ca,
                        socket_exposure: ea,
                        ..
                    },
                    VaultRecord::SshKey {
                        private_key: b,
                        public_key: pb,
                        comment: cb,
                        socket_exposure: eb,
                        ..
                    },
                ) => {
                    assert_ne!(a, b);
                    assert_eq!(pa, pb);
                    assert_eq!(ca, cb);
                    assert_eq!(ea, eb);
                    assert_eq!(
                        crypto::decrypt_field(&new_key, b).unwrap().as_slice(),
                        crypto::decrypt_field(&old_key, a).unwrap().as_slice()
                    );
                }
                _ => panic!("record template changed across the roundtrip"),
            }
        }
    }
    assert_eq!(restored.tags, vault.tags);
    assert_eq!(restored.linked_infos, vault.linked_infos);
    // The header is the NEW vault's (new KDF), not the export's source.
    assert_eq!(restored.header.kdf.salt, new_kdf.salt);
    // The old key can no longer read the restored ciphertext.
    let env = &restored.bookmarks[0].accounts[0].password;
    assert!(crypto::decrypt_field(&old_key, env).is_err());
}

#[test]
fn parse_rejects_wrong_envelope_constants() {
    let (vault, key) = sample_vault();
    let json = PlaintextExport::from_vault(&vault, &key, 42)
        .unwrap()
        .to_json()
        .unwrap();
    let bad_app = json.replace("\"app\": \"viper\"", "\"app\": \"vipper\"");
    assert!(PlaintextExport::parse(&bad_app).is_err());
    let bad_version = json.replace("\"version\": 1", "\"version\": 2");
    assert!(PlaintextExport::parse(&bad_version).is_err());
    assert!(PlaintextExport::parse("not json").is_err());
}

#[test]
fn parse_rejects_duplicate_titles_record_names_and_dangling_refs() {
    let (vault, key) = sample_vault();
    let json = PlaintextExport::from_vault(&vault, &key, 42)
        .unwrap()
        .to_json()
        .unwrap();

    // Global title uniqueness (iron rule 3): duplicate titles are rejected,
    // never silently deduplicated on the restore path.
    let dup_title = json.replace("\"title\": \"old\"", "\"title\": \"mail\"");
    assert!(PlaintextExport::parse(&dup_title).is_err());

    // Per-bookmark record-name uniqueness.
    let dup_record = json.replace(
        "\"name\": \"deploy\"",
        "\"name\": \"api-key\"",
    );
    assert!(PlaintextExport::parse(&dup_record).is_err());

    // Referential integrity: bookmark tag/linkedInfo ids must exist.
    let bad_tag_ref = json.replace("\"tags\": [\n        \"tag-1\"", "\"tags\": [\n        \"nope\"");
    assert!(PlaintextExport::parse(&bad_tag_ref).is_err());

    // Duplicate bookmark ids.
    let dup_id = json.replace("\"id\": \"id-2\"", "\"id\": \"id-1\"");
    assert!(PlaintextExport::parse(&dup_id).is_err());
}

#[test]
fn parse_rejects_empty_titles_and_record_names() {
    let (vault, key) = sample_vault();
    let json = PlaintextExport::from_vault(&vault, &key, 42)
        .unwrap()
        .to_json()
        .unwrap();
    let empty_title = json.replace("\"title\": \"old\"", "\"title\": \"\"");
    assert!(PlaintextExport::parse(&empty_title).is_err());
    let empty_name = json.replace("\"name\": \"readme\"", "\"name\": \"\"");
    assert!(PlaintextExport::parse(&empty_name).is_err());
}

#[test]
fn exported_json_is_deterministic() {
    let (vault, key) = sample_vault();
    let a = PlaintextExport::from_vault(&vault, &key, 42)
        .unwrap()
        .to_json()
        .unwrap();
    let b = PlaintextExport::from_vault(&vault, &key, 42)
        .unwrap()
        .to_json()
        .unwrap();
    assert_eq!(a, b);
    // And it parses back to an equal document.
    let parsed = plaintext::PlaintextExport::parse(&a).unwrap();
    assert_eq!(parsed.to_json().unwrap(), a);
}
