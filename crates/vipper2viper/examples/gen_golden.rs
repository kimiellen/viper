//! Throwaway golden generator (development aid; not part of the shipped tool).
use viper_vault::crypto::KdfParams;
use viper_vault::disk::VaultStore;
use vipper2viper::{migrate, NonceSource, VaultExport};

struct CounterNonce(u64);
impl NonceSource for CounterNonce {
    fn next_nonce(&mut self) -> [u8; 24] {
        let mut n = [0u8; 24];
        n[16..].copy_from_slice(&self.0.to_be_bytes());
        self.0 += 1;
        n
    }
}

fn main() {
    let export = VaultExport::parse(include_str!("../tests/fixtures/valid.json")).unwrap();
    let dir = std::env::temp_dir().join(format!("vipper2viper-golden-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let store = VaultStore::open(&dir).unwrap();
    let report = migrate(
        &store,
        &export,
        b"test master password (fake)",
        &KdfParams::with_salt(1024, 1, 1, [0xA5; 16]),
        &mut CounterNonce(0),
    )
    .unwrap();
    eprintln!("{report}");
    let out = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/expected_vault.json");
    std::fs::copy(dir.join("vault.json"), &out).unwrap();
    println!("wrote {}", out.display());
}
