//! Seam: `migrate` — automatic dedup of clashing titles / record names with
//! numeric suffixes, never blocking (spec story 13; DESIGN.md §4 唯一性约束).

use viper_vault::crypto::{derive_key, decrypt_field, KdfParams};
use viper_vault::disk::VaultStore;
use viper_vault::ser;
use vipper2viper::export::VaultExport;
use vipper2viper::{migrate, NonceSource};

const VALID: &str = include_str!("fixtures/valid.json");

struct CounterNonce(u64);
impl NonceSource for CounterNonce {
    fn next_nonce(&mut self) -> [u8; 24] {
        let mut n = [0u8; 24];
        n[16..].copy_from_slice(&self.0.to_be_bytes());
        self.0 += 1;
        n
    }
}

fn run(dir: &std::path::Path, export: &VaultExport) -> vipper2viper::MigrationReport {
    let store = VaultStore::open(dir).unwrap();
    migrate(
        &store,
        export,
        b"pw",
        &KdfParams::with_salt(1024, 1, 1, [0xA5; 16]),
        &mut CounterNonce(0),
    )
    .unwrap()
}

/// VALID with the third bookmark retitled to clash with "Old Forum", and a
/// duplicate record name inside the Example Mail bookmark.
fn clashing_export() -> String {
    let s = VALID.replacen(
        "\"title\": \"Empty Corner Case\"",
        "\"title\": \"Old Forum\"",
        1,
    );
    assert!(s != VALID, "title surgery must apply");
    let s = s.replacen(
        "{ \"template\": \"note\", \"name\": \"recovery-codes-note\", \"content\": \"these are invented codes\" },",
        "{ \"template\": \"note\", \"name\": \"recovery-codes-note\", \"content\": \"these are invented codes\" },\n        { \"template\": \"secret\", \"name\": \"api-key\", \"content\": \"FAKE-SECRET-111111\" },",
        1,
    );
    assert!(s.contains("FAKE-SECRET-111111"), "record surgery must apply");
    s
}

#[test]
fn clashing_titles_and_record_names_get_numeric_suffixes() {
    let dir = tempfile::tempdir().unwrap();
    let export = VaultExport::parse(&clashing_export()).unwrap();
    let report = run(dir.path(), &export);

    assert_eq!(report.bookmarks_migrated, 3);
    assert_eq!(
        report.renamed_titles,
        vec![("Old Forum".to_string(), "Old Forum (2)".to_string())]
    );
    assert_eq!(
        report.renamed_records,
        vec![(
            "11111111-1111-4111-8111-111111111111".to_string(),
            "api-key".to_string(),
            "api-key (2)".to_string()
        )]
    );
    let text = report.to_string();
    assert!(text.contains("Old Forum"), "{text}");
    assert!(text.contains("api-key (2)"), "{text}");

    // The produced vault validates under the vault seam (uniqueness holds)
    // and both clashing entries survived with all data intact.
    let vault = ser::parse(&std::fs::read_to_string(dir.path().join("vault.json")).unwrap()).unwrap();
    let titles: Vec<&str> = vault.bookmarks.iter().map(|b| b.title.as_str()).collect();
    assert!(titles.contains(&"Old Forum"));
    assert!(titles.contains(&"Old Forum (2)"));

    let key = derive_key(b"pw", &vault.header.kdf.params().unwrap()).unwrap();
    let mail = vault
        .bookmarks
        .iter()
        .find(|b| b.id == "11111111-1111-4111-8111-111111111111")
        .unwrap();
    let names: Vec<&str> = mail.records.iter().map(|r| r.name()).collect();
    assert_eq!(names, ["api-key", "recovery-codes-note", "api-key (2)", "laptop-key"]);
    let renamed = mail
        .records
        .iter()
        .find(|r| r.name() == "api-key (2)")
        .unwrap();
    let viper_vault::model::VaultRecord::Secret { content, .. } = renamed else {
        panic!("expected secret record");
    };
    assert_eq!(
        &*decrypt_field(&key, content).unwrap(),
        b"FAKE-SECRET-111111",
        "the deduplicated record keeps its own secret"
    );
}

#[test]
fn dedup_is_stable_across_reruns() {
    // Re-running the same clashing export must not rename again or add
    // duplicates: ids already present are skipped (idempotency).
    let dir = tempfile::tempdir().unwrap();
    let export = VaultExport::parse(&clashing_export()).unwrap();
    run(dir.path(), &export);
    let before = std::fs::read(dir.path().join("vault.json")).unwrap();
    let report = run(dir.path(), &export);
    assert!(report.noop);
    assert!(report.renamed_titles.is_empty());
    let after = std::fs::read(dir.path().join("vault.json")).unwrap();
    assert_eq!(before, after);
}
