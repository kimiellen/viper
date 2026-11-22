//! Plaintext export / import (spec stories 30, 36–39; ADR-0001 恢复合同).
//!
//! The export document is **deliberately unencrypted** JSON: the data
//! belongs to the user, not to viper — they back it up and encrypt it with
//! their own tools (ADR-0001). It is also the recovery contract for a
//! master-password change: clear local data → create the new password →
//! import the plaintext export; every sensitive field is re-encrypted
//! under the current vault key on the way in.
//!
//! Import validates the WHOLE document before a single byte is written
//! (iron rule 3, DESIGN.md §6.3): structure (serde), envelope constants,
//! id uniqueness, tag/linkedInfo referential integrity, global title
//! uniqueness and per-bookmark record-name uniqueness. Unlike the vipper
//! migration (an automatic merge path), a restore REPLACES the vault, so
//! clashing titles/record names are rejected, never deduplicated.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};

use crate::crypto::{decrypt_field, encrypt_field, VaultKey};
use crate::error::{Error, Result};
use crate::model::{
    Account, Bookmark, BookmarkStatus, LinkedInfo, SocketExposure, Tag, UrlRule, Vault,
    VaultHeader, VaultRecord,
};

/// `app` constant of a viper plaintext export (distinguishes it from
/// vipper's `VaultExport v2`, which `vipper2viper` handles).
pub const EXPORT_APP: &str = "viper";

/// `version` of the plaintext export format written by this implementation.
pub const EXPORT_VERSION: u32 = 1;

/// The plaintext export document. Field declaration order is the
/// serialized key order; serialization is pretty-printed JSON with a
/// 2-space indent and a single trailing newline (same conventions as
/// vault.json, DESIGN.md §6.1).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PlaintextExport {
    /// Must be `"viper"`.
    pub app: String,
    /// Must be [`EXPORT_VERSION`].
    pub version: u32,
    /// Epoch milliseconds when the export was produced (envelope metadata;
    /// also what the extension persists for the export-age reminder).
    #[serde(rename = "exportedAt")]
    pub exported_at: u64,
    pub bookmarks: Vec<PlainBookmark>,
    pub tags: Vec<Tag>,
    #[serde(rename = "linkedInfos")]
    pub linked_infos: Vec<LinkedInfo>,
    /// vault.json `settings` map, carried verbatim (contents unspecified,
    /// DESIGN.md §4).
    #[serde(default)]
    pub settings: serde_json::Map<String, serde_json::Value>,
}

/// A bookmark with every `$enc` field decrypted: account passwords,
/// `secret` contents and `ssh-key` private keys are PLAINTEXT here.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PlainBookmark {
    pub id: String,
    pub title: String,
    #[serde(default)]
    pub remarks: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(rename = "linkedInfos", default)]
    pub linked_infos: Vec<String>,
    #[serde(default)]
    pub urls: Vec<UrlRule>,
    #[serde(default)]
    pub accounts: Vec<PlainAccount>,
    #[serde(default)]
    pub records: Vec<PlainRecord>,
    pub status: BookmarkStatus,
    #[serde(rename = "createdAt")]
    pub created_at: u64,
    #[serde(rename = "updatedAt")]
    pub updated_at: u64,
    #[serde(rename = "lastUsedAt")]
    pub last_used_at: u64,
}

/// A login account; `password` is a PLAINTEXT SECRET in the export.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PlainAccount {
    pub username: String,
    pub password: String,
}

/// A record with its sensitive fields decrypted (PLAINTEXT SECRETS).
/// `socketExposure` is metadata and round-trips unchanged.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "template", rename_all = "kebab-case")]
pub enum PlainRecord {
    /// Plaintext note.
    Note { name: String, content: String },
    /// Free-form secret; `content` is plaintext here.
    Secret {
        name: String,
        content: String,
        #[serde(
            rename = "socketExposure",
            default,
            skip_serializing_if = "socket_exposure_is_default"
        )]
        socket_exposure: SocketExposure,
    },
    /// SSH key; `privateKey` is plaintext here.
    SshKey {
        name: String,
        #[serde(rename = "privateKey")]
        private_key: String,
        #[serde(rename = "publicKey")]
        public_key: String,
        #[serde(default)]
        comment: String,
        #[serde(
            rename = "socketExposure",
            default,
            skip_serializing_if = "socket_exposure_is_default"
        )]
        socket_exposure: SocketExposure,
    },
}

fn socket_exposure_is_default(e: &SocketExposure) -> bool {
    e == &SocketExposure::default()
}

impl PlainRecord {
    /// Record name (unique within its bookmark).
    pub fn name(&self) -> &str {
        match self {
            PlainRecord::Note { name, .. }
            | PlainRecord::Secret { name, .. }
            | PlainRecord::SshKey { name, .. } => name,
        }
    }

    /// The record's payload: note content / secret content / ssh private
    /// key (all plaintext in the export document).
    pub fn content(&self) -> &str {
        match self {
            PlainRecord::Note { content, .. } | PlainRecord::Secret { content, .. } => content,
            PlainRecord::SshKey { private_key, .. } => private_key,
        }
    }
}

impl PlaintextExport {
    /// Decrypt every `$enc` field of the vault into a plaintext export
    /// document (requires the unlocked vault key; the core calls this while
    /// unlocked only).
    pub fn from_vault(vault: &Vault, key: &VaultKey, exported_at: u64) -> Result<Self> {
        let mut bookmarks = Vec::with_capacity(vault.bookmarks.len());
        for b in &vault.bookmarks {
            let mut accounts = Vec::with_capacity(b.accounts.len());
            for a in &b.accounts {
                accounts.push(PlainAccount {
                    username: a.username.clone(),
                    password: String::from_utf8(decrypt_field(key, &a.password)?.to_vec())
                        .map_err(|e| Error::Parse(format!("account password is not UTF-8: {e}")))?,
                });
            }
            let mut records = Vec::with_capacity(b.records.len());
            for r in &b.records {
                records.push(match r {
                    VaultRecord::Note { name, content } => PlainRecord::Note {
                        name: name.clone(),
                        content: content.clone(),
                    },
                    VaultRecord::Secret {
                        name,
                        content,
                        socket_exposure,
                    } => PlainRecord::Secret {
                        name: name.clone(),
                        content: String::from_utf8(decrypt_field(key, content)?.to_vec())
                            .map_err(|e| {
                                Error::Parse(format!("secret content is not UTF-8: {e}"))
                            })?,
                        socket_exposure: socket_exposure.clone(),
                    },
                    VaultRecord::SshKey {
                        name,
                        private_key,
                        public_key,
                        comment,
                        socket_exposure,
                    } => PlainRecord::SshKey {
                        name: name.clone(),
                        private_key: String::from_utf8(
                            decrypt_field(key, private_key)?.to_vec(),
                        )
                        .map_err(|e| {
                            Error::Parse(format!("ssh private key is not UTF-8: {e}"))
                        })?,
                        public_key: public_key.clone(),
                        comment: comment.clone(),
                        socket_exposure: socket_exposure.clone(),
                    },
                });
            }
            bookmarks.push(PlainBookmark {
                id: b.id.clone(),
                title: b.title.clone(),
                remarks: b.remarks.clone(),
                tags: b.tags.clone(),
                linked_infos: b.linked_infos.clone(),
                urls: b.urls.clone(),
                accounts,
                records,
                status: b.status,
                created_at: b.created_at,
                updated_at: b.updated_at,
                last_used_at: b.last_used_at,
            });
        }
        Ok(PlaintextExport {
            app: EXPORT_APP.to_string(),
            version: EXPORT_VERSION,
            exported_at,
            bookmarks,
            tags: vault.tags.clone(),
            linked_infos: vault.linked_infos.clone(),
            settings: vault.settings.clone(),
        })
    }

    /// Canonical document bytes: pretty-printed JSON, 2-space indent,
    /// fixed key order, single trailing newline.
    pub fn to_json(&self) -> Result<String> {
        let mut out =
            serde_json::to_string_pretty(self).map_err(|e| Error::Serialize(e.to_string()))?;
        out.push('\n');
        Ok(out)
    }

    /// Parse and FULLY validate an export document (iron rule 3). Any
    /// failure is fatal: the caller must not write a single byte.
    pub fn parse(bytes: &str) -> Result<Self> {
        let export: PlaintextExport =
            serde_json::from_str(bytes).map_err(|e| Error::Parse(e.to_string()))?;
        export.validate()?;
        Ok(export)
    }

    fn validate(&self) -> Result<()> {
        if self.app != EXPORT_APP {
            return Err(Error::Parse(format!(
                "export app must be {EXPORT_APP:?}, got {:?}",
                self.app
            )));
        }
        if self.version != EXPORT_VERSION {
            return Err(Error::Parse(format!(
                "export version must be {EXPORT_VERSION}, got {}",
                self.version
            )));
        }

        let tag_ids = unique_ids(self.tags.iter().map(|t| t.id.as_str()), "tag id")?;
        let linked_ids = unique_ids(
            self.linked_infos.iter().map(|l| l.id.as_str()),
            "linkedInfo id",
        )?;
        let _bookmark_ids = unique_ids(
            self.bookmarks.iter().map(|b| b.id.as_str()),
            "bookmark id",
        )?;

        // Global title uniqueness across active + archived (DESIGN.md §4).
        // A restore REPLACES the vault, so clashes are rejected, never
        // deduplicated (iron rule 3: validate fully before writing).
        let mut titles = HashSet::new();
        for b in &self.bookmarks {
            if b.id.is_empty() {
                return Err(Error::Parse("bookmark id must be non-empty".to_string()));
            }
            if b.title.is_empty() {
                return Err(Error::Parse(format!(
                    "bookmark {:?} has an empty title",
                    b.id
                )));
            }
            if !titles.insert(b.title.as_str()) {
                return Err(Error::Duplicate(format!(
                    "bookmark title {:?} appears more than once",
                    b.title
                )));
            }
            for t in &b.tags {
                if !tag_ids.contains(t.as_str()) {
                    return Err(Error::Parse(format!(
                        "bookmark {:?} references unknown tag id {:?}",
                        b.id, t
                    )));
                }
            }
            for l in &b.linked_infos {
                if !linked_ids.contains(l.as_str()) {
                    return Err(Error::Parse(format!(
                        "bookmark {:?} references unknown linkedInfo id {:?}",
                        b.id, l
                    )));
                }
            }
            let mut names = HashSet::new();
            for r in &b.records {
                if r.name().is_empty() {
                    return Err(Error::Parse(format!(
                        "bookmark {:?} has a record with an empty name",
                        b.id
                    )));
                }
                if !names.insert(r.name()) {
                    return Err(Error::Duplicate(format!(
                        "record name {:?} appears more than once in bookmark {:?}",
                        r.name(),
                        b.id
                    )));
                }
            }
        }
        Ok(())
    }

    /// Re-encrypt every sensitive field under `key` (fresh random nonces)
    /// and assemble the vault over the given `header` (the CURRENT vault's
    /// KDF — the export carries no key material). The result satisfies
    /// every structural invariant [`Vault::validate`] checks; the atomic
    /// write is the caller's job ([`VaultStore::store`](crate::disk::VaultStore)
    /// revalidates before writing — iron rule 3).
    pub fn into_vault(self, header: VaultHeader, key: &VaultKey) -> Result<Vault> {
        let mut vault = Vault {
            header,
            bookmarks: Vec::with_capacity(self.bookmarks.len()),
            tags: self.tags,
            linked_infos: self.linked_infos,
            settings: self.settings,
        };
        for b in self.bookmarks {
            let mut bookmark = Bookmark {
                id: b.id,
                title: b.title,
                remarks: b.remarks,
                tags: b.tags,
                linked_infos: b.linked_infos,
                urls: b.urls,
                accounts: Vec::with_capacity(b.accounts.len()),
                records: Vec::with_capacity(b.records.len()),
                status: b.status,
                created_at: b.created_at,
                updated_at: b.updated_at,
                last_used_at: b.last_used_at,
            };
            for a in b.accounts {
                bookmark.accounts.push(Account {
                    username: a.username,
                    password: encrypt_field(key, a.password.as_bytes())?,
                });
            }
            for r in b.records {
                bookmark.records.push(match r {
                    PlainRecord::Note { name, content } => VaultRecord::Note { name, content },
                    PlainRecord::Secret {
                        name,
                        content,
                        socket_exposure,
                    } => VaultRecord::Secret {
                        name,
                        content: encrypt_field(key, content.as_bytes())?,
                        socket_exposure,
                    },
                    PlainRecord::SshKey {
                        name,
                        private_key,
                        public_key,
                        comment,
                        socket_exposure,
                    } => VaultRecord::SshKey {
                        name,
                        private_key: encrypt_field(key, private_key.as_bytes())?,
                        public_key,
                        comment,
                        socket_exposure,
                    },
                });
            }
            vault.bookmarks.push(bookmark);
        }
        vault.validate()?;
        Ok(vault)
    }
}

fn unique_ids<'a>(ids: impl Iterator<Item = &'a str>, what: &str) -> Result<HashSet<&'a str>> {
    let mut seen = HashSet::new();
    for id in ids {
        if id.is_empty() {
            return Err(Error::Parse(format!("{what} must be non-empty")));
        }
        if !seen.insert(id) {
            return Err(Error::Duplicate(format!("duplicate {what} {id:?}")));
        }
    }
    Ok(seen)
}
