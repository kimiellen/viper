//! Seam: `VaultExport::parse` — structural + referential validation of the
//! VaultExport v2 input (iron rule 3, DESIGN.md §6.3; spec story 42).
//! Every invalid input must be rejected before any migration is attempted.

use vipper2viper::VaultExport;

const VALID: &str = include_str!("fixtures/valid.json");

#[test]
fn valid_export_parses() {
    let export = VaultExport::parse(VALID).expect("fixture must validate");
    assert_eq!(export.bookmarks.len(), 3);
    assert_eq!(export.tags.len(), 1);
    assert_eq!(export.linked_infos.len(), 1);
}

#[test]
fn rejects_malformed_json() {
    let err = VaultExport::parse("{ not json").unwrap_err();
    assert!(err.to_string().contains("invalid VaultExport"), "{err}");
}

#[test]
fn rejects_wrong_app() {
    let bad = VALID.replace("\"app\": \"vipper\"", "\"app\": \"other\"");
    let err = VaultExport::parse(&bad).unwrap_err();
    assert!(err.to_string().contains("\"vipper\""), "{err}");
}

#[test]
fn rejects_wrong_version() {
    let bad = VALID.replace("\"version\": 2", "\"version\": 3");
    let err = VaultExport::parse(&bad).unwrap_err();
    assert!(err.to_string().contains("version"), "{err}");
}

#[test]
fn rejects_missing_required_key() {
    // Remove the title key of the first bookmark (structure: all 12 keys
    // are required; a missing one is a structural error).
    let bad = VALID.replacen("      \"title\": \"Old Forum\",\n", "", 1);
    assert!(bad != VALID, "surgery must apply");
    let err = VaultExport::parse(&bad).unwrap_err();
    assert!(err.to_string().contains("title"), "{err}");
}

#[test]
fn rejects_duplicate_bookmark_ids() {
    let bad = VALID.replace(
        "33333333-3333-4333-8333-333333333333",
        "22222222-2222-4222-8222-222222222222",
    );
    let err = VaultExport::parse(&bad).unwrap_err();
    assert!(err.to_string().contains("bookmark id"), "{err}");
}

#[test]
fn rejects_dangling_tag_reference() {
    let bad = VALID.replace(
        "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa\", \"name\": \"communication\"",
        "cccccccc-cccc-4ccc-8ccc-cccccccccccc\", \"name\": \"communication\"",
    );
    let err = VaultExport::parse(&bad).unwrap_err();
    assert!(err.to_string().contains("tag"), "{err}");
}

#[test]
fn rejects_dangling_linked_info_reference() {
    let bad = VALID.replace(
        "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb\", \"name\": \"backup-email\"",
        "dddddddd-dddd-4ddd-8ddd-dddddddddddd\", \"name\": \"backup-email\"",
    );
    let err = VaultExport::parse(&bad).unwrap_err();
    assert!(err.to_string().contains("linkedInfo"), "{err}");
}

#[test]
fn rejects_unknown_record_template() {
    let bad = VALID.replace("\"template\": \"note\"", "\"template\": \"wifi\"");
    let err = VaultExport::parse(&bad).unwrap_err();
    assert!(err.to_string().contains("invalid VaultExport"), "{err}");
}

#[test]
fn rejects_duplicate_tag_ids() {
    let dup = VALID.replacen(
        "  \"tags\": [\n    { \"id\": \"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa\", \"name\": \"communication\", \"color\": \"sapphire\" }\n  ],",
        "  \"tags\": [\n    { \"id\": \"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa\", \"name\": \"communication\", \"color\": \"sapphire\" },\n    { \"id\": \"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa\", \"name\": \"other\", \"color\": \"ruby\" }\n  ],",
        1,
    );
    assert!(dup != VALID, "surgery must apply");
    let err = VaultExport::parse(&dup).unwrap_err();
    assert!(err.to_string().contains("tag id"), "{err}");
}
