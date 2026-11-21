//! Parser fuzz (DESIGN.md §6.4, spec §Testing Decisions): arbitrary byte
//! streams must never panic the load path, and a failed parse must leave
//! the file byte-identical (no partial application — iron rule 1: nothing
//! is ever written over the bad file by the load path).
//!
//! The fuzz entry point is `VaultStore::load` over real bytes on disk, not
//! just `ser::parse` over `&str`, so invalid UTF-8 and filesystem-level
//! realities are covered too.

use proptest::prelude::*;
use viper_vault::crypto::{self, KdfParams};
use viper_vault::disk::VaultStore;
use viper_vault::model::{Bookmark, Vault, VaultRecord};
use viper_vault::ser;

/// A small but complete valid vault.json (all three record templates).
fn valid_vault_bytes() -> Vec<u8> {
    let (mut vault, key) = Vault::create(b"fuzz pw", KdfParams::for_testing()).unwrap();
    let mut b = Bookmark::new("id-1".to_string(), "mail".to_string(), 1_700_000_000_000);
    b.add_record(VaultRecord::note("readme", "plain note")).unwrap();
    b.add_record(VaultRecord::secret(
        "api-key",
        crypto::encrypt_field(&key, b"s3cr3t").unwrap(),
    ))
    .unwrap();
    b.add_record(VaultRecord::ssh_key(
        "deploy",
        crypto::encrypt_field(&key, b"PRIVATE KEY").unwrap(),
        "ssh-ed25519 AAAA",
        "deploy key",
    ))
    .unwrap();
    vault.add_bookmark(b).unwrap();
    ser::serialize(&vault).unwrap().into_bytes()
}

fn load_from_bytes(bytes: &[u8]) -> (VaultStore, viper_vault::Result<Vault>, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let store = VaultStore::open(dir.path()).unwrap();
    std::fs::write(store.vault_path(), bytes).unwrap();
    let result = store.load();
    (store, result, dir)
}

proptest! {
    /// Arbitrary bytes (including invalid UTF-8, NULs, huge whitespace):
    /// load returns Ok or Err, never panics; whatever parses round-trips;
    /// whatever fails leaves the file byte-identical.
    #[test]
    fn arbitrary_bytes_never_panic_never_rewrite(bytes in prop::collection::vec(any::<u8>(), 0..2048)) {
        let (store, result, _dir) = load_from_bytes(&bytes);
        match result {
            Ok(vault) => {
                // A successful parse is a complete, valid model.
                let reserialized = ser::serialize(&vault).unwrap();
                ser::parse(&reserialized).unwrap();
            }
            Err(_) => {
                prop_assert_eq!(
                    std::fs::read(store.vault_path()).unwrap(),
                    bytes,
                    "a rejected file must be left byte-identical"
                );
            }
        }
    }

    /// Truncated valid vaults (crash mid-write of a non-atomic writer, a
    /// full disk, …): same contract.
    #[test]
    fn truncated_vault_never_panics(cut in 0usize..4096) {
        let bytes = valid_vault_bytes();
        let cut = cut.min(bytes.len());
        let (_store, result, _dir) = load_from_bytes(&bytes[..cut]);
        if let Ok(vault) = result {
            let reserialized = ser::serialize(&vault).unwrap();
            ser::parse(&reserialized).unwrap();
        }
    }

    /// Random single-byte corruption of a valid vault (bit rot, bad
    /// sectors, hand edits): same contract.
    #[test]
    fn corrupted_bytes_never_panic(flips in prop::collection::vec((any::<usize>(), any::<u8>()), 1..16)) {
        let mut bytes = valid_vault_bytes();
        for (pos, value) in flips {
            let pos = pos % bytes.len();
            bytes[pos] = value;
        }
        let (_store, result, _dir) = load_from_bytes(&bytes);
        if let Ok(vault) = result {
            let reserialized = ser::serialize(&vault).unwrap();
            ser::parse(&reserialized).unwrap();
        }
    }

    /// Git conflict markers spliced anywhere into a valid vault (the
    /// iron-rule-1 headline case, spec story 28). They usually break the
    /// parse — but spliced inside a string they may parse fine; either way,
    /// no panic and no write.
    #[test]
    fn conflict_marker_splice_never_panics(
        pos in any::<usize>(),
        marker in prop::sample::select(vec![
            "<<<<<<< HEAD\n".to_string(),
            "=======\n".to_string(),
            ">>>>>>> other-branch\n".to_string(),
            "<<<<<<< Updated upstream\n=======\n>>>>>>> Stashed changes\n".to_string(),
        ]),
    ) {
        let bytes = valid_vault_bytes();
        let pos = pos % bytes.len();
        let mut spliced = String::from_utf8_lossy(&bytes).into_owned();
        spliced.insert_str(pos.min(spliced.len()), &marker);
        let before = spliced.as_bytes().to_vec();
        let (store, _result, _dir) = load_from_bytes(&before);
        prop_assert_eq!(
            std::fs::read(store.vault_path()).unwrap(),
            before,
            "the spliced file must be left byte-identical"
        );
    }
}
