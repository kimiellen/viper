//! VaultExport v2: vipper's plaintext export format (DESIGN.md §10; schema
//! derived from a real export — see .scratch/v1/notes/vaultexport-v2-schema.md).
//!
//! Validation is total (iron rule 3): envelope constants, required keys and
//! types (via serde), bookmark/tag/linkedInfo id uniqueness, and tag /
//! linkedInfo referential integrity. Title and per-bookmark record-name
//! uniqueness are NOT checked here: clashes on this automatic path are
//! deduplicated with numeric suffixes during migration (spec story 13).

use std::collections::HashSet;

use serde::Deserialize;

use viper_vault::model::{BookmarkStatus, MatchRule};

use crate::error::{Error, Result};

/// VaultExport v2 root. Unknown extra keys are tolerated (forward
/// compatibility); every documented key is required.
#[derive(Clone, Debug, Deserialize)]
pub struct VaultExport {
    /// Must be `"vipper"`.
    pub app: String,
    /// Must be `2` ("VaultExport v2").
    pub version: u32,
    /// Epoch milliseconds; export-envelope metadata, not stored in vault.json.
    #[serde(rename = "exportedAt")]
    pub exported_at: u64,
    /// Order is not guaranteed; vault.json stores bookmarks sorted by id.
    pub bookmarks: Vec<ExportBookmark>,
    /// Global tag definitions referenced by id from bookmarks.
    pub tags: Vec<ExportTag>,
    /// Global linked-info definitions referenced by id from bookmarks.
    #[serde(rename = "linkedInfos")]
    pub linked_infos: Vec<ExportLinkedInfo>,
}

impl VaultExport {
    /// Parse and fully validate an export. Any failure is fatal for the run.
    pub fn parse(bytes: &str) -> Result<Self> {
        let export: VaultExport =
            serde_json::from_str(bytes).map_err(|e| Error::Export(e.to_string()))?;
        export.validate()?;
        Ok(export)
    }

    fn validate(&self) -> Result<()> {
        if self.app != "vipper" {
            return Err(Error::Export(format!(
                "app must be \"vipper\", got {:?}",
                self.app
            )));
        }
        if self.version != 2 {
            return Err(Error::Export(format!(
                "version must be 2 (VaultExport v2), got {}",
                self.version
            )));
        }

        let tag_ids = check_unique_ids(self.tags.iter().map(|t| &t.id), "tag id")?;
        let linked_ids =
            check_unique_ids(self.linked_infos.iter().map(|l| &l.id), "linkedInfo id")?;
        let bookmark_ids =
            check_unique_ids(self.bookmarks.iter().map(|b| &b.id), "bookmark id")?;
        let _ = bookmark_ids;

        for b in &self.bookmarks {
            for t in &b.tags {
                if !tag_ids.contains(t.as_str()) {
                    return Err(Error::Export(format!(
                        "bookmark {:?} references unknown tag id {:?}",
                        b.id, t
                    )));
                }
            }
            for l in &b.linked_infos {
                if !linked_ids.contains(l.as_str()) {
                    return Err(Error::Export(format!(
                        "bookmark {:?} references unknown linkedInfo id {:?}",
                        b.id, l
                    )));
                }
            }
        }
        Ok(())
    }
}

fn check_unique_ids<'a>(
    ids: impl Iterator<Item = &'a String>,
    what: &str,
) -> Result<HashSet<&'a str>> {
    let mut seen = HashSet::new();
    for id in ids {
        if !seen.insert(id.as_str()) {
            return Err(Error::Export(format!("duplicate {what} {id:?}")));
        }
    }
    Ok(seen)
}

/// An exported bookmark: every observed export has all 12 keys, so all are
/// required here.
#[derive(Clone, Debug, Deserialize)]
pub struct ExportBookmark {
    /// UUID; immutable anchor carried verbatim into vault.json.
    pub id: String,
    /// Globally unique in practice; clashes are deduplicated at migration.
    pub title: String,
    pub remarks: String,
    pub tags: Vec<String>,
    #[serde(rename = "linkedInfos")]
    pub linked_infos: Vec<String>,
    pub urls: Vec<ExportUrlRule>,
    pub accounts: Vec<ExportAccount>,
    pub records: Vec<ExportRecord>,
    pub status: BookmarkStatus,
    #[serde(rename = "createdAt")]
    pub created_at: u64,
    #[serde(rename = "updatedAt")]
    pub updated_at: u64,
    #[serde(rename = "lastUsedAt")]
    pub last_used_at: u64,
}

/// A URL match rule.
#[derive(Clone, Debug, Deserialize)]
pub struct ExportUrlRule {
    pub url: String,
    #[serde(rename = "match")]
    pub match_: MatchRule,
}

/// A login account; `password` is a PLAINTEXT SECRET in the export (may be
/// empty) and is encrypted during migration.
#[derive(Clone, Debug, Deserialize)]
pub struct ExportAccount {
    pub username: String,
    pub password: String,
}

/// An exported record, discriminated by `template` (DESIGN.md §4 field
/// names; only `secret` was observed in real exports).
#[derive(Clone, Debug, Deserialize)]
#[serde(tag = "template", rename_all = "kebab-case")]
pub enum ExportRecord {
    /// Plaintext note.
    Note { name: String, content: String },
    /// Free-form secret; `content` is a PLAINTEXT SECRET here.
    Secret { name: String, content: String },
    /// SSH key; `privateKey` is a PLAINTEXT SECRET here.
    SshKey {
        name: String,
        #[serde(rename = "privateKey")]
        private_key: String,
        #[serde(rename = "publicKey")]
        public_key: String,
        comment: String,
    },
}

/// A global tag definition.
#[derive(Clone, Debug, Deserialize)]
pub struct ExportTag {
    pub id: String,
    pub name: String,
    /// Short named color (vipper heritage), NOT hex.
    pub color: String,
}

/// A global linked-info definition. `value` is free-form and stays
/// plaintext in vault.json (DESIGN.md §5 encrypts only
/// password/secret-content/privateKey).
#[derive(Clone, Debug, Deserialize)]
pub struct ExportLinkedInfo {
    pub id: String,
    pub name: String,
    pub value: String,
}
