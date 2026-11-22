//! Deterministic serialization (DESIGN.md §6.1, ADR-0002).
//!
//! Pretty-printed JSON with 2-space indent, fixed key order (serde struct
//! field order), bookmarks sorted by id, and a single trailing newline.
//! This is the prerequisite for readable git diffs and clean text merges.

use crate::error::{Error, Result};
use crate::model::{Vault, VaultRecord, HEADER_VERSION};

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
/// validated here too (iron rule 3), and every `$enc` envelope is
/// validated (base64 + 24-byte nonce) so a syntactically valid but
/// corrupt file stalls AT LOAD — the alternative is a daemon that boots
/// and then errors (previously: panicked) at the first decrypt.
pub fn parse(bytes: &str) -> Result<Vault> {
    let vault: Vault = serde_json::from_str(bytes).map_err(|e| Error::Parse(e.to_string()))?;
    if vault.header.version != HEADER_VERSION {
        return Err(Error::Parse(format!(
            "unsupported header.version {} (this build understands {HEADER_VERSION})",
            vault.header.version
        )));
    }
    vault.validate()?;
    validate_envelopes(&vault)?;
    Ok(vault)
}

/// Iron rule 1: every envelope in the vault must be structurally sound
/// (valid base64, 24-byte nonce). The error message names the record so
/// the user can find the corrupt entry by hand.
fn validate_envelopes(vault: &Vault) -> Result<()> {
    let check = |env: &crate::crypto::EncryptedEnvelope, what: String| -> Result<()> {
        env.validate()
            .map_err(|e| Error::Parse(format!("{what}: {e}")))
    };
    for b in &vault.bookmarks {
        for account in &b.accounts {
            check(
                &account.password,
                format!("bookmark {:?} account {:?}", b.id, account.username),
            )?;
        }
        for record in &b.records {
            match record {
                VaultRecord::Note { .. } => {}
                VaultRecord::Secret { name, content, .. } => {
                    check(content, format!("bookmark {:?} record {:?}", b.id, name))?;
                }
                VaultRecord::SshKey {
                    name, private_key, ..
                } => {
                    check(private_key, format!("bookmark {:?} record {:?}", b.id, name))?;
                }
            }
        }
    }
    Ok(())
}
