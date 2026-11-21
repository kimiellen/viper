//! Deterministic serialization (DESIGN.md §6.1, ADR-0002).
//!
//! Pretty-printed JSON with 2-space indent, fixed key order (serde struct
//! field order), bookmarks sorted by id, and a single trailing newline.
//! This is the prerequisite for readable git diffs and clean text merges.

use crate::error::{Error, Result};
use crate::model::{Vault, HEADER_VERSION};

/// Serialize a vault to its canonical byte form. The same model always
/// produces byte-identical output, regardless of in-memory bookmark order.
pub fn serialize(vault: &Vault) -> Result<String> {
    let normalized = vault.normalized();
    let mut out =
        serde_json::to_string_pretty(&normalized).map_err(|e| Error::Serialize(e.to_string()))?;
    out.push('\n');
    Ok(out)
}

/// Parse vault.json bytes. Failure is a stall, never a re-creation
/// (iron rule 1, DESIGN.md §6.3): callers must surface [`Error::Parse`]
/// instead of overwriting the file. Structural uniqueness invariants are
/// validated here too (iron rule 3).
pub fn parse(bytes: &str) -> Result<Vault> {
    let vault: Vault = serde_json::from_str(bytes).map_err(|e| Error::Parse(e.to_string()))?;
    if vault.header.version != HEADER_VERSION {
        return Err(Error::Parse(format!(
            "unsupported header.version {} (this build understands {HEADER_VERSION})",
            vault.header.version
        )));
    }
    vault.validate()?;
    Ok(vault)
}
