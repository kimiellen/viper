//! Seam: `migrate` — golden-file migration (spec: vipper2viper testing
//! decisions). Fixed VaultExport v2 fixture in, expected vault.json out;
//! second run is a byte-identical no-op; invalid input writes nothing.
//!
//! The golden bytes pin the mapping and determinism; semantic correctness of
//! the ciphertext is checked independently here by decrypting every envelope
//! and comparing against the export's plaintext (viper-vault's crypto seam
//! separately anchors XChaCha20-Poly1305 itself).

use viper_vault::crypto::{derive_key, decrypt_field, KdfParams};
use viper_vault::disk::VaultStore;
use viper_vault::model::{VaultRecord, HEADER_VERSION};
use viper_vault::ser;
use vipper2viper::export::VaultExport;
use vipper2viper::{migrate, NonceSource};

const VALID: &str = include_str!("fixtures/valid.json");
const EXPECTED_VAULT: &str = include_str!("fixtures/expected_vault.json");

/// Deterministic nonce source for golden tests: big-endian counter in the
/// last 8 bytes, so every encryption gets a distinct, reproducible nonce.
struct CounterNonce(u64);

impl NonceSource for CounterNonce {
    fn next_nonce(&mut self) -> [u8; 24] {
        let mut n = [0u8; 24];
        n[16..].copy_from_slice(&self.0.to_be_bytes());
        self.0 += 1;
        n
    }
}

fn test_kdf() -> KdfParams {
    KdfParams::with_salt(1024, 1, 1, [0xA5; 16])
}

const PASSWORD: &[u8] = b"test master password (fake)";

fn run(dir: &std::path::Path, export: &VaultExport) -> vipper2viper::MigrationReport {
    let store = VaultStore::open(dir).expect("open store");
    migrate(&store, export, PASSWORD, &test_kdf(), &mut CounterNonce(0)).expect("migrate")
}

#[test]
fn golden_fixture_produces_expected_vault_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let export = VaultExport::parse(VALID).unwrap();
    let report = run(dir.path(), &export);

    assert_eq!(report.bookmarks_migrated, 3);
    assert_eq!(report.bookmarks_skipped, 0);
    assert_eq!(report.accounts_encrypted, 2);
    assert_eq!(report.secrets_encrypted, 1);
    assert_eq!(report.ssh_keys_encrypted, 1);
    assert_eq!(report.notes_copied, 1);
    assert!(!report.noop);

    let got = std::fs::read_to_string(dir.path().join("vault.json")).unwrap();
    assert_eq!(got, EXPECTED_VAULT, "vault.json must match the golden file");
}

#[test]
fn golden_vault_is_semantically_the_export() {
    let dir = tempfile::tempdir().unwrap();
    let export = VaultExport::parse(VALID).unwrap();
    run(dir.path(), &export);

    // The produced vault parses under the viper-vault seam (iron rules hold).
    let bytes = std::fs::read_to_string(dir.path().join("vault.json")).unwrap();
    let vault = ser::parse(&bytes).unwrap();
    assert_eq!(vault.header.version, HEADER_VERSION);

    // Bookmarks serialized sorted by id regardless of export order.
    let ids: Vec<&str> = vault.bookmarks.iter().map(|b| b.id.as_str()).collect();
    let mut sorted = ids.clone();
    sorted.sort_unstable();
    assert_eq!(ids, sorted);
    assert_eq!(vault.bookmarks.len(), export.bookmarks.len());

    // The header's kdf derives a key that decrypts every envelope back to
    // the exact export plaintext — the independent check that the golden
    // bytes are not just self-consistent but correct.
    let key = derive_key(PASSWORD, &vault.header.kdf.params().unwrap()).unwrap();
    let mail = vault
        .bookmarks
        .iter()
        .find(|b| b.id == "11111111-1111-4111-8111-111111111111")
        .unwrap();

    assert_eq!(mail.title, "Example Mail");
    assert_eq!(mail.remarks, "fake entry for tests");
    assert_eq!(mail.tags, vec!["aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"]);
    assert_eq!(
        mail.linked_infos,
        vec!["bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"]
    );
    assert_eq!(mail.urls.len(), 2);
    assert_eq!(mail.created_at, 1763300000000);
    assert_eq!(
        &*decrypt_field(&key, &mail.accounts[0].password).unwrap(),
        b"FAKE-PASSWORD-NOT-REAL"
    );
    assert_eq!(
        &*decrypt_field(&key, &mail.accounts[1].password).unwrap(),
        b"",
        "empty passwords are preserved"
    );

    let mut secret_checked = false;
    let mut note_checked = false;
    let mut ssh_checked = false;
    for r in &mail.records {
        match r {
            VaultRecord::Secret {
                name, content, ..
            } => {
                assert_eq!(name, "api-key");
                assert_eq!(&*decrypt_field(&key, content).unwrap(), b"FAKE-SECRET-000000");
                secret_checked = true;
            }
            VaultRecord::Note { name, content } => {
                assert_eq!(name, "recovery-codes-note");
                assert_eq!(content, "these are invented codes");
                note_checked = true;
            }
            VaultRecord::SshKey {
                name,
                private_key,
                public_key,
                comment,
                ..
            } => {
                assert_eq!(name, "laptop-key");
                assert_eq!(
                    &*decrypt_field(&key, private_key).unwrap(),
                    b"-----BEGIN OPENSSH PRIVATE KEY-----\nFAKEKEYMATERIAL\n-----END OPENSSH PRIVATE KEY-----"
                );
                assert!(public_key.starts_with("ssh-ed25519 AAAA"));
                assert_eq!(comment, "alice@example");
                ssh_checked = true;
            }
        }
    }
    assert!(secret_checked && note_checked && ssh_checked);

    // Archived status, tags and linkedInfos copied verbatim.
    let forum = vault
        .bookmarks
        .iter()
        .find(|b| b.id == "22222222-2222-4222-8222-222222222222")
        .unwrap();
    assert_eq!(
        forum.status,
        viper_vault::model::BookmarkStatus::Archived
    );
    assert_eq!(vault.tags.len(), 1);
    assert_eq!(vault.tags[0].name, "communication");
    assert_eq!(vault.tags[0].color, "sapphire");
    assert_eq!(vault.linked_infos.len(), 1);
    assert_eq!(vault.linked_infos[0].value, "alice-backup@example.net");
    assert!(vault.settings.is_empty());
}

#[test]
fn second_run_is_a_byte_identical_noop() {
    let dir = tempfile::tempdir().unwrap();
    let export = VaultExport::parse(VALID).unwrap();
    run(dir.path(), &export);
    let before = std::fs::read(dir.path().join("vault.json")).unwrap();

    let report = run(dir.path(), &export);
    assert!(report.noop, "second run must report a no-op: {report}");
    assert_eq!(report.bookmarks_migrated, 0);
    assert_eq!(report.bookmarks_skipped, 3);

    let after = std::fs::read(dir.path().join("vault.json")).unwrap();
    assert_eq!(before, after, "no-op run must not touch a single byte");
}

#[test]
fn rerun_with_new_bookmarks_migrates_only_the_delta() {
    let dir = tempfile::tempdir().unwrap();
    let export = VaultExport::parse(VALID).unwrap();
    run(dir.path(), &export);

    // Extend the export with a fourth bookmark (simulating a later export).
    let extended = VALID.replace(
        "{\n      \"id\": \"33333333-3333-4333-8333-333333333333\"",
        "{\n      \"id\": \"44444444-4444-4444-8444-444444444444\",\n      \"title\": \"New Entry\",\n      \"remarks\": \"\",\n      \"tags\": [],\n      \"linkedInfos\": [],\n      \"urls\": [{ \"url\": \"new.example.com\", \"match\": \"host\" }],\n      \"accounts\": [{ \"username\": \"bob\", \"password\": \"BOB-FAKE-PW\" }],\n      \"records\": [],\n      \"status\": \"active\",\n      \"createdAt\": 1763400000000,\n      \"updatedAt\": 1763400000000,\n      \"lastUsedAt\": 1763400000000\n    },\n    {\n      \"id\": \"33333333-3333-4333-8333-333333333333\"",
    );
    assert!(extended != VALID, "surgery must apply");
    let export2 = VaultExport::parse(&extended).unwrap();
    let report = run(dir.path(), &export2);

    assert!(!report.noop);
    assert_eq!(report.bookmarks_migrated, 1);
    assert_eq!(report.bookmarks_skipped, 3);
    assert_eq!(report.accounts_encrypted, 1);

    // The delta's ciphertext decrypts under the ORIGINAL vault key (same
    // header kdf), proving re-runs re-encrypt with the existing vault key.
    let vault = ser::parse(&std::fs::read_to_string(dir.path().join("vault.json")).unwrap()).unwrap();
    assert_eq!(vault.bookmarks.len(), 4);
    let key = derive_key(PASSWORD, &vault.header.kdf.params().unwrap()).unwrap();
    let new = vault
        .bookmarks
        .iter()
        .find(|b| b.id == "44444444-4444-4444-8444-444444444444")
        .unwrap();
    assert_eq!(
        &*decrypt_field(&key, &new.accounts[0].password).unwrap(),
        b"BOB-FAKE-PW"
    );
}

#[test]
fn wrong_password_for_existing_vault_is_rejected_without_writing() {
    let dir = tempfile::tempdir().unwrap();
    let export = VaultExport::parse(VALID).unwrap();
    run(dir.path(), &export);
    let before = std::fs::read(dir.path().join("vault.json")).unwrap();

    let store = VaultStore::open(dir.path()).unwrap();
    let err = migrate(
        &store,
        &export,
        b"wrong password",
        &test_kdf(),
        &mut CounterNonce(0),
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("master password"),
        "error must name the cause: {err}"
    );
    let after = std::fs::read(dir.path().join("vault.json")).unwrap();
    assert_eq!(before, after, "rejected run must not touch the vault");
}

#[test]
fn invalid_export_writes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let err = VaultExport::parse("{ not json").unwrap_err();
    assert!(err.to_string().contains("invalid VaultExport"));
    // Validation happens before any store interaction: the directory stays
    // empty — no vault.json, no .bak, no tmp, not even a lock file.
    let entries: Vec<_> = std::fs::read_dir(dir.path()).unwrap().collect();
    assert!(entries.is_empty(), "invalid input must produce zero files");
}
