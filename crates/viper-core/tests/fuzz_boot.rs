//! Boot-time fuzz (DESIGN.md §6.4 parser fuzz at the core seam): whatever
//! bytes vault.json contains, booting the core must never panic and must
//! never write a single byte over the file (iron rule 1) — not even a
//! "helpful" auto-creation.

use proptest::prelude::*;
use viper_core::state::Core;
use viper_vault::crypto::KdfParams;
use viper_vault::disk::VaultStore;
use viper_vault::wire::{Request, VaultState};

proptest! {
    #[test]
    fn boot_never_panics_and_never_overwrites(bytes in prop::collection::vec(any::<u8>(), 0..1024)) {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("vault.json"), &bytes).unwrap();
        let store = VaultStore::open(dir.path()).unwrap();
        let mut core = Core::boot(store, KdfParams::for_testing());

        // State probing and requests must be handled, not panic.
        let _ = core.state();
        let _ = core.handle(&Request::Status, "fuzz-client");

        // A file that failed to parse is in the read-only error state; one
        // that parsed is locked. Either way it is byte-identical on disk.
        let state = core.state();
        prop_assert!(matches!(
            state,
            VaultState::Corrupt | VaultState::Locked
        ));
        prop_assert_eq!(
            std::fs::read(dir.path().join("vault.json")).unwrap(),
            bytes,
            "boot must never write over vault.json"
        );
    }
}
