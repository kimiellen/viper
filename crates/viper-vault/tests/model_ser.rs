//! Seam 1: data model + deterministic serialization (DESIGN.md §4, §6.1).
//!
//! Fixed key order, bookmarks sorted by id, 2-space pretty JSON, single
//! trailing newline. Same model -> byte-identical bytes; serialize -> parse
//! is identity. Unmodified encrypted fields keep stable ciphertext.

use viper_vault::crypto::{self, EncryptedEnvelope, KdfParams};
use viper_vault::model::{
    Account, Bookmark, ExposureMode, MatchRule, SocketExposure, UrlRule, Vault, VaultRecord,
    HEADER_VERSION,
};
use viper_vault::ser;
use viper_vault::Error;

fn test_vault() -> (Vault, crypto::VaultKey) {
    Vault::create(b"master password", KdfParams::for_testing()).expect("create vault")
}

fn bookmark(id: &str, title: &str) -> Bookmark {
    Bookmark::new(id.to_string(), title.to_string(), 1_700_000_000_000)
}

#[test]
fn create_sets_header_version_and_kdf() {
    let (vault, _key) = test_vault();
    assert_eq!(vault.header.version, HEADER_VERSION);
    assert_eq!(vault.header.kdf.algo, "argon2id");
}

#[test]
fn production_create_uses_spec_kdf_params() {
    // Creating with production params must not derive (slow); header only records them.
    let vault = Vault::new(KdfParams::production());
    assert_eq!(vault.header.kdf.m, 65536);
    assert_eq!(vault.header.kdf.t, 3);
    assert_eq!(vault.header.kdf.p, 4);
}

#[test]
fn unlock_derives_key_from_header_kdf() {
    let (vault, key) = test_vault();
    let serialized = ser::serialize(&vault).unwrap();
    let parsed = ser::parse(&serialized).unwrap();
    let key2 = parsed.unlock(b"master password").unwrap();
    let env = crypto::encrypt_field(&key, b"shared secret").unwrap();
    assert_eq!(
        &*crypto::decrypt_field(&key2, &env).unwrap(),
        b"shared secret"
    );
}

#[test]
fn unlock_with_wrong_password_cannot_decrypt() {
    let (vault, key) = test_vault();
    let env = crypto::encrypt_field(&key, b"data").unwrap();
    let wrong = vault.unlock(b"not the password").unwrap();
    assert!(matches!(
        crypto::decrypt_field(&wrong, &env),
        Err(Error::Decryption)
    ));
}

#[test]
fn serialization_is_byte_identical_for_same_model() {
    let (mut vault, key) = test_vault();
    let mut b = bookmark("b-id", "beta");
    b.records.push(VaultRecord::note("notes", "plain text"));
    b.records.push(VaultRecord::secret(
        "api-key",
        crypto::encrypt_field(&key, b"sk-live-123").unwrap(),
    ));
    let a = bookmark("a-id", "alpha");
    vault.add_bookmark(b).unwrap();
    vault.add_bookmark(a).unwrap();
    let s1 = ser::serialize(&vault).unwrap();
    let s2 = ser::serialize(&vault).unwrap();
    assert_eq!(s1, s2, "same model must serialize byte-identically");
}

#[test]
fn bookmarks_serialize_sorted_by_id_regardless_of_insertion_order() {
    let (mut v1, _k) = test_vault();
    v1.add_bookmark(bookmark("c-id", "c")).unwrap();
    v1.add_bookmark(bookmark("a-id", "a")).unwrap();
    v1.add_bookmark(bookmark("b-id", "b")).unwrap();

    let (mut v2, _k) = test_vault_with_salt(&v1);
    v2.add_bookmark(bookmark("b-id", "b")).unwrap();
    v2.add_bookmark(bookmark("c-id", "c")).unwrap();
    v2.add_bookmark(bookmark("a-id", "a")).unwrap();

    assert_eq!(
        ser::serialize(&v1).unwrap(),
        ser::serialize(&v2).unwrap(),
        "insertion order must not affect the serialized bytes"
    );
}

/// Rebuild a vault with identical kdf header (same salt) for order-independence tests.
fn test_vault_with_salt(other: &Vault) -> (Vault, crypto::VaultKey) {
    let params = other.header.kdf.params().unwrap();
    let key = crypto::derive_key(b"master password", &params).unwrap();
    (Vault::new(params), key)
}

#[test]
fn serialization_matches_golden_layout() {
    // Independent source of truth: hand-written expected bytes pin key order,
    // 2-space indent, envelope shape, and the single trailing newline.
    let (mut vault, _k) = test_vault();
    let mut b = bookmark("00000000-0000-0000-0000-000000000001", "email");
    b.remarks = "personal".to_string();
    b.urls.push(UrlRule {
        url: "https://mail.example.com".to_string(),
        match_: MatchRule::Host,
    });
    b.accounts.push(Account {
        username: "me@example.com".to_string(),
        password: EncryptedEnvelope::from_parts("v2", &base64_encode(&[7u8; 24]), b"ciphertext")
            .unwrap(),
    });
    b.records
        .push(VaultRecord::note("recovery", "written on paper"));
    vault.add_bookmark(b).unwrap();

    let got = ser::serialize(&vault).unwrap();
    let salt = &vault.header.kdf.salt;
    let (m, t, p) = (vault.header.kdf.m, vault.header.kdf.t, vault.header.kdf.p);
    let expected = format!(
        r#"{{
  "header": {{
    "version": 1,
    "kdf": {{
      "algo": "argon2id",
      "m": {m},
      "t": {t},
      "p": {p},
      "salt": "{salt}"
    }}
  }},
  "bookmarks": [
    {{
      "id": "00000000-0000-0000-0000-000000000001",
      "title": "email",
      "remarks": "personal",
      "tags": [],
      "linkedInfos": [],
      "urls": [
        {{
          "url": "https://mail.example.com",
          "match": "host"
        }}
      ],
      "accounts": [
        {{
          "username": "me@example.com",
          "password": {{
            "$enc": "v2",
            "nonce": "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcH",
            "data": "Y2lwaGVydGV4dA=="
          }}
        }}
      ],
      "records": [
        {{
          "template": "note",
          "name": "recovery",
          "content": "written on paper"
        }}
      ],
      "status": "active",
      "createdAt": 1700000000000,
      "updatedAt": 1700000000000,
      "lastUsedAt": 1700000000000
    }}
  ],
  "tags": [],
  "linkedInfos": [],
  "settings": {{}}
}}
"#
    );
    assert_eq!(got, expected);
}

fn base64_encode(bytes: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

#[test]
fn serialize_parse_roundtrip_is_identity() {
    let (mut vault, key) = test_vault();
    let mut b = bookmark("id-1", "bank");
    b.tags = vec!["finance".to_string()];
    b.records.push(VaultRecord::ssh_key(
        "deploy",
        crypto::encrypt_field(&key, b"PRIVATE KEY").unwrap(),
        "ssh-ed25519 AAAA...",
        "deploy key",
    ));
    b.records.push(VaultRecord::secret(
        "pin",
        crypto::encrypt_field(&key, b"1234").unwrap(),
    ));
    vault.add_bookmark(b).unwrap();
    vault.add_bookmark(bookmark("id-2", "empty")).unwrap();

    let s = ser::serialize(&vault).unwrap();
    let parsed = ser::parse(&s).unwrap();
    assert_eq!(parsed, vault);
}

#[test]
fn unmodified_fields_keep_stable_ciphertext() {
    // git-diff prerequisite (ADR-0002): editing one field must not change
    // any other field's ciphertext bytes.
    let (mut vault, key) = test_vault();
    let env_a = crypto::encrypt_field(&key, b"secret A").unwrap();
    let env_b = crypto::encrypt_field(&key, b"secret B").unwrap();
    let mut b = bookmark("id-1", "services");
    b.records.push(VaultRecord::secret("a", env_a.clone()));
    b.records.push(VaultRecord::secret("b", env_b.clone()));
    vault.add_bookmark(b).unwrap();
    let before = ser::serialize(&vault).unwrap();

    // Mutate record "a" (re-encrypted with a fresh nonce), leave "b" alone.
    let bm = vault.bookmarks.iter_mut().find(|x| x.id == "id-1").unwrap();
    bm.records[0] = VaultRecord::secret("a", crypto::encrypt_field(&key, b"secret A v2").unwrap());
    let after = ser::serialize(&vault).unwrap();

    assert_ne!(before, after, "the edited field must change");
    assert!(
        after.contains(env_b.data_b64()) && after.contains(env_b.nonce_b64()),
        "unmodified field ciphertext must be byte-stable"
    );
    assert!(
        !after.contains(env_a.data_b64()),
        "modified field must be re-encrypted"
    );
}

#[test]
fn duplicate_title_is_rejected() {
    let (mut vault, _k) = test_vault();
    vault.add_bookmark(bookmark("id-1", "mail")).unwrap();
    let err = vault.add_bookmark(bookmark("id-2", "mail")).unwrap_err();
    assert!(matches!(err, Error::Duplicate(_)));
}

#[test]
fn duplicate_record_name_within_bookmark_is_rejected() {
    let (mut vault, _k) = test_vault();
    let mut b = bookmark("id-1", "mail");
    b.add_record(VaultRecord::note("note", "first")).unwrap();
    let err = b
        .add_record(VaultRecord::note("note", "second"))
        .unwrap_err();
    assert!(matches!(err, Error::Duplicate(_)));
    vault.add_bookmark(b).unwrap();
}

#[test]
fn socket_exposure_defaults_to_deny_and_serializes_as_three_state() {
    let r = VaultRecord::secret(
        "api",
        EncryptedEnvelope::from_parts("v2", &base64_encode(&[1u8; 24]), b"x").unwrap(),
    );
    let VaultRecord::Secret {
        socket_exposure, ..
    } = &r
    else {
        panic!("expected secret record");
    };
    assert_eq!(socket_exposure.mode, ExposureMode::Deny);

    let mut r = VaultRecord::secret(
        "api",
        EncryptedEnvelope::from_parts("v2", &base64_encode(&[1u8; 24]), b"x").unwrap(),
    );
    if let VaultRecord::Secret {
        socket_exposure, ..
    } = &mut r
    {
        *socket_exposure = SocketExposure::allow(vec!["fp-abc".to_string()]);
    }
    let json = serde_json::to_value(&r).unwrap();
    assert_eq!(json["socketExposure"]["mode"], "allow");
    assert_eq!(json["socketExposure"]["clients"][0], "fp-abc");
}

/// Vaults written before the `settings` map existed (and third-party
/// writers) must still load: the field defaults to an empty map instead of
/// tripping iron rule 1.
#[test]
fn parse_accepts_a_vault_without_settings() {
    let (vault, _key) = test_vault();
    let json = ser::serialize(&vault).unwrap();
    let mut lines: Vec<&str> = json.lines().collect();
    let idx = lines
        .iter()
        .position(|l| l.trim_start().starts_with("\"settings\""))
        .expect("serialized vault carries a settings key");
    lines.remove(idx);
    // Drop the comma the removed field left on the previous line.
    if idx > 0 {
        lines[idx - 1] = lines[idx - 1].trim_end_matches(',');
    }
    let stripped = lines.join("\n");
    assert!(!stripped.contains("settings"));
    let parsed = ser::parse(&stripped).expect("missing settings defaults to empty");
    assert!(parsed.settings.is_empty());
}

#[test]
fn parse_rejects_garbage_and_conflict_markers() {
    // Iron rule 1 (DESIGN.md §6.3): parse failure must surface as an error,
    // never as an auto-created empty vault.
    assert!(matches!(ser::parse("not json"), Err(Error::Parse(_))));
    let conflicted = "{\n<<<<<<< HEAD\n  \"header\": {}\n=======\n>>>>>>> other\n}";
    assert!(matches!(ser::parse(conflicted), Err(Error::Parse(_))));
}

#[test]
fn parse_rejects_unsupported_header_version() {
    let (vault, _k) = test_vault();
    let mut s = ser::serialize(&vault).unwrap();
    s = s.replace("\"version\": 1", "\"version\": 99");
    assert!(matches!(ser::parse(&s), Err(Error::Parse(_))));
}

/// Iron rule 1, hardened (review fix 3): a syntactically VALID vault.json
/// whose `$enc` envelopes carry corrupt base64 / wrong-length nonces must
/// be rejected AT PARSE TIME — the daemon enters the read-only error
/// state at boot instead of panicking at the first decrypt.
#[test]
fn parse_rejects_corrupt_envelopes() {
    let (mut vault, key) = test_vault();
    let mut b = bookmark("b-id", "beta");
    b.accounts.push(Account {
        username: "alice".to_string(),
        password: crypto::encrypt_field(&key, b"pw").unwrap(),
    });
    b.records.push(VaultRecord::secret(
        "api-key",
        crypto::encrypt_field(&key, b"sk").unwrap(),
    ));
    b.records.push(VaultRecord::ssh_key(
        "deploy",
        crypto::encrypt_field(&key, b"private").unwrap(),
        "ssh-ed25519 AAAA",
        "",
    ));
    vault.add_bookmark(b).unwrap();
    let good = ser::serialize(&vault).unwrap();
    assert!(ser::parse(&good).is_ok(), "the sane vault parses");

    // Every envelope location, with bad base64 and (for the nonce) a
    // valid-base64 value of the wrong length.
    for pointer in [
        "/bookmarks/0/accounts/0/password/nonce",
        "/bookmarks/0/accounts/0/password/data",
        "/bookmarks/0/records/0/content/nonce",
        "/bookmarks/0/records/0/content/data",
        "/bookmarks/0/records/1/privateKey/nonce",
        "/bookmarks/0/records/1/privateKey/data",
    ] {
        let mut doc: serde_json::Value = serde_json::from_str(&good).unwrap();
        *doc.pointer_mut(pointer).unwrap() = serde_json::Value::String("!!!not-base64!!!".into());
        let text = serde_json::to_string_pretty(&doc).unwrap();
        assert!(
            matches!(ser::parse(&text), Err(Error::Parse(_))),
            "{pointer} with bad base64 must fail at parse time"
        );
    }
    // A nonce that is valid base64 but not 24 bytes.
    for pointer in [
        "/bookmarks/0/accounts/0/password/nonce",
        "/bookmarks/0/records/0/content/nonce",
        "/bookmarks/0/records/1/privateKey/nonce",
    ] {
        let mut doc: serde_json::Value = serde_json::from_str(&good).unwrap();
        *doc.pointer_mut(pointer).unwrap() = serde_json::Value::String("AAAA".into());
        let text = serde_json::to_string_pretty(&doc).unwrap();
        assert!(
            matches!(ser::parse(&text), Err(Error::Parse(_))),
            "{pointer} with a wrong-length nonce must fail at parse time"
        );
    }
}
