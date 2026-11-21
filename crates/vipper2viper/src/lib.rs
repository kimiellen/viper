//! vipper2viper: one-shot migration from vipper's VaultExport v2 plaintext
//! JSON to a viper vault (DESIGN.md §10; vocabulary per GLOSSARY.md).
//!
//! Iron rule 3 (DESIGN.md §6.3): the export is validated in full —
//! structure, id uniqueness, tag/linkedInfo referential integrity — before a
//! single byte is written. Title and record-name clashes on this automatic
//! path are deduplicated with numeric suffixes, never blocking (spec story
//! 13). Re-runs are idempotent: bookmarks already present (by id) are
//! skipped and a fully-migrated vault is left byte-untouched.

pub mod export;
pub mod migrate;

mod error;
pub use error::{Error, Result};
pub use export::VaultExport;
pub use migrate::{migrate, MigrationReport, NonceSource, RandomNonce};
