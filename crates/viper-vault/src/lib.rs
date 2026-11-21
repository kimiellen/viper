//! viper-vault: data model + crypto + atomic disk protocol.
//!
//! Design authority: DESIGN.md §4 (data model), §5 (crypto), §6 (disk protocol);
//! ADR-0001 (single-layer Argon2id, no KEK), ADR-0002 (deterministic serialization
//! is a git-diff prerequisite). Vocabulary: GLOSSARY.md.

pub mod crypto;
pub mod disk;
pub mod model;
pub mod ser;

mod error;
pub use error::{Error, Result};
