//! Seam 1: property tests (spec §Testing Decisions).
//!
//! - serialize -> parse is identity for arbitrary valid vaults.
//! - the canonical form is a fixed point.
//! - serialization is deterministic under in-memory reordering.
//!
//! Generated models always satisfy the vault invariants (unique titles,
//! unique per-bookmark record names) by deriving names from loop indices.

use proptest::prelude::*;
use viper_vault::crypto::{EncryptedEnvelope, KdfParams};
use viper_vault::model::{
    Bookmark, BookmarkStatus, ExposureMode, LinkedInfo, MatchRule, SocketExposure, Tag, UrlRule,
    Vault, VaultRecord,
};
use viper_vault::ser;

fn ident() -> impl Strategy<Value = String> {
    "[a-z0-9][a-z0-9-]{0,15}"
}

fn envelope() -> impl Strategy<Value = EncryptedEnvelope> {
    (
        prop::array::uniform24(any::<u8>()),
        prop::collection::vec(any::<u8>(), 0..64),
    )
        .prop_map(|(nonce, data)| {
            EncryptedEnvelope::from_raw_parts("v2".to_string(), nonce, data).unwrap()
        })
}

fn socket_exposure() -> impl Strategy<Value = SocketExposure> {
    prop_oneof![
        Just(SocketExposure::default()),
        Just(SocketExposure {
            mode: ExposureMode::Ask,
            clients: vec![],
        }),
        prop::collection::vec(ident(), 1..3).prop_map(SocketExposure::allow),
    ]
}

/// Record content without a name; names are assigned from the vec index in
/// `build_vault`, guaranteeing per-bookmark name uniqueness.
#[derive(Debug, Clone)]
enum RecordPayload {
    Note(String),
    Secret(EncryptedEnvelope, SocketExposure),
    SshKey(EncryptedEnvelope, String, String, SocketExposure),
}

fn record_payload() -> impl Strategy<Value = RecordPayload> {
    prop_oneof![
        any::<String>().prop_map(RecordPayload::Note),
        (envelope(), socket_exposure()).prop_map(|(e, x)| RecordPayload::Secret(e, x)),
        (
            envelope(),
            any::<String>(),
            any::<String>(),
            socket_exposure()
        )
            .prop_map(|(e, pk, c, x)| RecordPayload::SshKey(e, pk, c, x)),
    ]
}

/// Per-bookmark generated data; ids/titles come from the bookmark index.
type BookmarkData = (
    Vec<RecordPayload>,
    Vec<String>, // tags (ids)
    Vec<String>, // linked info ids
    Vec<(String, MatchRule)>,
    BookmarkStatus,
    String, // remarks
);

fn bookmark_data() -> impl Strategy<Value = BookmarkData> {
    (
        prop::collection::vec(record_payload(), 0..4),
        prop::collection::vec(ident(), 0..3),
        prop::collection::vec(ident(), 0..2),
        prop::collection::vec(
            (
                ident(),
                prop::sample::select(vec![MatchRule::Host, MatchRule::Exact, MatchRule::Prefix]),
            ),
            0..3,
        ),
        prop::sample::select(vec![BookmarkStatus::Active, BookmarkStatus::Archived]),
        any::<String>(),
    )
}

fn build_vault(data: Vec<BookmarkData>) -> Vault {
    let (mut vault, _key) = Vault::create(b"prop master", KdfParams::for_testing()).unwrap();
    for (i, (records, tags, linked, urls, status, remarks)) in data.into_iter().enumerate() {
        let mut b = Bookmark::new(
            format!("id-{i:04}"),
            format!("title-{i:04}"),
            1_700_000_000_000 + i as u64,
        );
        b.records = records
            .into_iter()
            .enumerate()
            .map(|(j, payload)| {
                let name = format!("record-{i}-{j}");
                match payload {
                    RecordPayload::Note(content) => VaultRecord::note(name, content),
                    RecordPayload::Secret(content, exposure) => {
                        let mut r = VaultRecord::secret(name, content);
                        if let VaultRecord::Secret {
                            socket_exposure, ..
                        } = &mut r
                        {
                            *socket_exposure = exposure;
                        }
                        r
                    }
                    RecordPayload::SshKey(private_key, public_key, comment, exposure) => {
                        let mut r = VaultRecord::ssh_key(name, private_key, public_key, comment);
                        if let VaultRecord::SshKey {
                            socket_exposure, ..
                        } = &mut r
                        {
                            *socket_exposure = exposure;
                        }
                        r
                    }
                }
            })
            .collect();
        b.tags = tags;
        b.linked_infos = linked;
        b.urls = urls
            .into_iter()
            .map(|(u, match_)| UrlRule {
                url: format!("https://{u}.example.com"),
                match_,
            })
            .collect();
        b.status = status;
        b.remarks = remarks;
        vault.add_bookmark(b).unwrap();
    }
    vault
}

fn vault() -> impl Strategy<Value = Vault> {
    prop::collection::vec(bookmark_data(), 0..5).prop_map(build_vault)
}

proptest! {
    /// serialize -> parse is identity (DESIGN.md §6.4).
    #[test]
    fn serialize_parse_roundtrip_is_identity(v in vault()) {
        let mut sorted = v.clone();
        sorted.bookmarks.sort_by(|a, b| a.id.cmp(&b.id));
        let bytes = ser::serialize(&v).unwrap();
        let parsed = ser::parse(&bytes).unwrap();
        prop_assert_eq!(parsed, sorted);
    }

    /// The canonical form is a fixed point: parsing and re-serializing
    /// changes nothing.
    #[test]
    fn canonical_form_is_a_fixed_point(v in vault()) {
        let once = ser::serialize(&v).unwrap();
        let twice = ser::serialize(&ser::parse(&once).unwrap()).unwrap();
        prop_assert_eq!(once, twice);
    }

    /// Determinism under reordering: reversed in-memory bookmarks serialize
    /// to identical bytes (DESIGN.md §6.1).
    #[test]
    fn reordering_bookmarks_does_not_change_bytes(v in vault()) {
        let mut reversed = v.clone();
        reversed.bookmarks.reverse();
        prop_assert_eq!(ser::serialize(&v).unwrap(), ser::serialize(&reversed).unwrap());
    }

    /// Arbitrary bytes never panic the parser (mini-fuzz; spec parser-fuzz
    /// seam at proptest scale).
    #[test]
    fn parser_never_panics_on_arbitrary_bytes(bytes in prop::collection::vec(any::<u8>(), 0..512)) {
        let s = String::from_utf8_lossy(&bytes);
        let _ = ser::parse(&s); // must return, never panic
    }
}

#[test]
fn vault_key_debug_is_redacted() {
    let key = viper_vault::crypto::derive_key(b"hunter2", &KdfParams::for_testing()).unwrap();
    let dbg = format!("{key:?}");
    assert!(
        dbg.contains("redacted"),
        "VaultKey Debug must not leak bytes: {dbg}"
    );
}

#[test]
fn model_supports_tags_and_linked_infos() {
    let (mut vault, _k) = Vault::create(b"pw", KdfParams::for_testing()).unwrap();
    vault.tags.push(Tag {
        id: "tag-1".to_string(),
        name: "finance".to_string(),
        color: "sapphire".to_string(),
    });
    vault.linked_infos.push(LinkedInfo {
        id: "li-1".to_string(),
        name: "docs".to_string(),
        value: "https://example.com/docs".to_string(),
    });
    let mut b = Bookmark::new("id-1".to_string(), "bank".to_string(), 0);
    b.tags = vec!["tag-1".to_string()];
    b.linked_infos = vec!["li-1".to_string()];
    vault.add_bookmark(b).unwrap();
    let parsed = ser::parse(&ser::serialize(&vault).unwrap()).unwrap();
    assert_eq!(parsed.tags[0].name, "finance");
    assert_eq!(parsed.linked_infos[0].value, "https://example.com/docs");
    assert_eq!(parsed.bookmarks[0].linked_infos, vec!["li-1".to_string()]);
}
