//! Data model (DESIGN.md §4; vocabulary per GLOSSARY.md).
//!
//! A [`Vault`] is the in-memory model; it never holds key material. Key
//! derivation happens at create/unlock time and yields a separate
//! [`crypto::VaultKey`](crate::crypto::VaultKey) owned by the caller
//! (viper-core), which zeroes it on lock.

use serde::{Deserialize, Serialize};

use crate::crypto::{derive_key, EncryptedEnvelope, KdfParams, VaultKey};
use crate::error::{Error, Result};

/// `header.version` written by this implementation (DESIGN.md §6.4).
pub const HEADER_VERSION: u32 = 1;

/// A fresh random UUIDv4 string (bookmark ids, DESIGN.md §4).
pub fn new_uuid() -> String {
    use chacha20poly1305::aead::{rand_core::RngCore, OsRng};
    let mut b = [0u8; 16];
    OsRng.fill_bytes(&mut b);
    b[6] = (b[6] & 0x0f) | 0x40; // version 4
    b[8] = (b[8] & 0x3f) | 0x80; // variant RFC 4122
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13],
        b[14], b[15]
    )
}

/// vault.json top level. Field declaration order is the serialized key order
/// (deterministic serialization, DESIGN.md §6.1).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Vault {
    pub header: VaultHeader,
    /// Serialized sorted by `id` regardless of in-memory order.
    pub bookmarks: Vec<Bookmark>,
    pub tags: Vec<Tag>,
    #[serde(rename = "linkedInfos")]
    pub linked_infos: Vec<LinkedInfo>,
    /// Free-form settings map. `default` keeps vaults written before the
    /// map existed (and third-party writers) loadable instead of tripping
    /// iron rule 1.
    #[serde(default)]
    pub settings: serde_json::Map<String, serde_json::Value>,
}

impl Vault {
    /// An empty vault with the given KDF parameters recorded in the header.
    pub fn new(kdf: KdfParams) -> Self {
        Vault {
            header: VaultHeader {
                version: HEADER_VERSION,
                kdf: kdf.into(),
            },
            bookmarks: Vec::new(),
            tags: Vec::new(),
            linked_infos: Vec::new(),
            settings: serde_json::Map::new(),
        }
    }

    /// First-run vault creation (DESIGN.md §7.1): record the KDF parameters
    /// and derive the key from the master password in one step.
    ///
    /// Callers pass [`KdfParams::production`] (m=64MiB, t=3, p=4) outside tests.
    pub fn create(master_password: &[u8], kdf: KdfParams) -> Result<(Self, VaultKey)> {
        let key = derive_key(master_password, &kdf)?;
        Ok((Self::new(kdf), key))
    }

    /// Derive the key for an existing vault from its `header.kdf`.
    pub fn unlock(&self, master_password: &[u8]) -> Result<VaultKey> {
        derive_key(master_password, &self.header.kdf.params()?)
    }

    /// Add a bookmark, enforcing the global title uniqueness constraint
    /// (DESIGN.md §4, active + archived).
    pub fn add_bookmark(&mut self, bookmark: Bookmark) -> Result<()> {
        if self.bookmarks.iter().any(|b| b.title == bookmark.title) {
            return Err(Error::Duplicate(format!(
                "bookmark title {:?} already exists",
                bookmark.title
            )));
        }
        if self.bookmarks.iter().any(|b| b.id == bookmark.id) {
            return Err(Error::Duplicate(format!(
                "bookmark id {:?} already exists",
                bookmark.id
            )));
        }
        self.bookmarks.push(bookmark);
        Ok(())
    }

    /// Validate the structural invariants that the write path enforces
    /// (iron rule 3, DESIGN.md §6.3): global title uniqueness, bookmark id
    /// uniqueness, per-bookmark record name uniqueness.
    pub fn validate(&self) -> Result<()> {
        let mut titles = std::collections::HashSet::new();
        let mut ids = std::collections::HashSet::new();
        for b in &self.bookmarks {
            if !titles.insert(&b.title) {
                return Err(Error::Duplicate(format!(
                    "bookmark title {:?} appears more than once",
                    b.title
                )));
            }
            if !ids.insert(&b.id) {
                return Err(Error::Duplicate(format!(
                    "bookmark id {:?} appears more than once",
                    b.id
                )));
            }
            let mut names = std::collections::HashSet::new();
            for r in &b.records {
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

    /// A clone with bookmarks sorted by id, ready for deterministic
    /// serialization (DESIGN.md §6.1).
    pub(crate) fn normalized(&self) -> Self {
        let mut v = self.clone();
        v.bookmarks.sort_by(|a, b| a.id.cmp(&b.id));
        v
    }
}

/// `header`: explicit format version + KDF parameters (DESIGN.md §6.4).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct VaultHeader {
    pub version: u32,
    pub kdf: KdfHeader,
}

/// Serialized form of [`KdfParams`] (`{"algo":"argon2id","m":…,"t":…,"p":…,"salt":"<b64>"}`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct KdfHeader {
    pub algo: String,
    pub m: u32,
    pub t: u32,
    pub p: u32,
    pub salt: String,
}

impl KdfHeader {
    /// Reconstruct derivation parameters from the header.
    pub fn params(&self) -> Result<KdfParams> {
        if self.algo != "argon2id" {
            return Err(Error::Parse(format!(
                "unsupported header.kdf.algo {:?}",
                self.algo
            )));
        }
        Ok(KdfParams {
            m: self.m,
            t: self.t,
            p: self.p,
            salt: self.salt.clone(),
        })
    }
}

impl From<KdfParams> for KdfHeader {
    fn from(p: KdfParams) -> Self {
        KdfHeader {
            algo: "argon2id".to_string(),
            m: p.m,
            t: p.t,
            p: p.p,
            salt: p.salt,
        }
    }
}

/// Deduplicate a wanted name against the `used` set by appending
/// `" (2)"`, `" (3)"`, … (spec story 13: automatic paths — import, save
/// interception — dedup with numeric suffixes, never block). The chosen
/// name is inserted into `used`.
///
/// Manual paths (extension CRUD) do NOT use this: they enforce uniqueness
/// strictly and surface `duplicate` errors to the user.
pub fn dedup(want: &str, used: &mut std::collections::HashSet<String>) -> String {
    if !used.contains(want) {
        used.insert(want.to_string());
        return want.to_string();
    }
    for n in 2u32.. {
        let candidate = format!("{want} ({n})");
        if !used.contains(&candidate) {
            used.insert(candidate.clone());
            return candidate;
        }
    }
    unreachable!()
}

/// A Bookmark (GLOSSARY): one aggregate of secrets. `title` is globally
/// unique but mutable; `id` is immutable and anchors every internal
/// reference (条目引用 = `<bookmark-id>/<record-name>`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Bookmark {
    pub id: String,
    pub title: String,
    pub remarks: String,
    /// Tag ids referencing top-level `tags`.
    pub tags: Vec<String>,
    #[serde(rename = "linkedInfos")]
    pub linked_infos: Vec<String>,
    pub urls: Vec<UrlRule>,
    pub accounts: Vec<Account>,
    pub records: Vec<VaultRecord>,
    pub status: BookmarkStatus,
    #[serde(rename = "createdAt")]
    pub created_at: u64,
    #[serde(rename = "updatedAt")]
    pub updated_at: u64,
    #[serde(rename = "lastUsedAt")]
    pub last_used_at: u64,
}

impl Bookmark {
    /// A new active bookmark; all three timestamps start at `now_ms`.
    pub fn new(id: String, title: String, now_ms: u64) -> Self {
        Bookmark {
            id,
            title,
            remarks: String::new(),
            tags: Vec::new(),
            linked_infos: Vec::new(),
            urls: Vec::new(),
            accounts: Vec::new(),
            records: Vec::new(),
            status: BookmarkStatus::Active,
            created_at: now_ms,
            updated_at: now_ms,
            last_used_at: now_ms,
        }
    }

    /// Add a record, enforcing per-bookmark record name uniqueness.
    pub fn add_record(&mut self, record: VaultRecord) -> Result<()> {
        if self.records.iter().any(|r| r.name() == record.name()) {
            return Err(Error::Duplicate(format!(
                "record name {:?} already exists in bookmark {:?}",
                record.name(),
                self.id
            )));
        }
        self.records.push(record);
        Ok(())
    }
}

/// Bookmark lifecycle state. Physical deletion only, no tombstones (ADR-0002).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BookmarkStatus {
    Active,
    Archived,
}

/// URL match rule (vipper heritage, DESIGN.md §4).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UrlRule {
    pub url: String,
    #[serde(rename = "match")]
    pub match_: MatchRule,
}

/// How a URL rule matches.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MatchRule {
    Host,
    Exact,
    Prefix,
}

/// A login account; the password is always an encrypted envelope.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Account {
    pub username: String,
    pub password: EncryptedEnvelope,
}

/// The three record templates (GLOSSARY): `note` (plaintext), `secret`
/// (encrypted), `ssh-key` (encrypted private key + plaintext public key).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "template", rename_all = "kebab-case")]
pub enum VaultRecord {
    Note {
        name: String,
        content: String,
    },
    Secret {
        name: String,
        content: EncryptedEnvelope,
        #[serde(
            rename = "socketExposure",
            default,
            skip_serializing_if = "SocketExposure::is_default"
        )]
        socket_exposure: SocketExposure,
    },
    SshKey {
        name: String,
        #[serde(rename = "privateKey")]
        private_key: EncryptedEnvelope,
        #[serde(rename = "publicKey")]
        public_key: String,
        comment: String,
        #[serde(
            rename = "socketExposure",
            default,
            skip_serializing_if = "SocketExposure::is_default"
        )]
        socket_exposure: SocketExposure,
    },
}

impl VaultRecord {
    /// `note` template: plaintext content.
    pub fn note(name: impl Into<String>, content: impl Into<String>) -> Self {
        VaultRecord::Note {
            name: name.into(),
            content: content.into(),
        }
    }

    /// `secret` template: encrypted content, socketExposure defaults to ⛔.
    pub fn secret(name: impl Into<String>, content: EncryptedEnvelope) -> Self {
        VaultRecord::Secret {
            name: name.into(),
            content,
            socket_exposure: SocketExposure::default(),
        }
    }

    /// `ssh-key` template: encrypted private key, plaintext public key,
    /// socketExposure defaults to ⛔.
    pub fn ssh_key(
        name: impl Into<String>,
        private_key: EncryptedEnvelope,
        public_key: impl Into<String>,
        comment: impl Into<String>,
    ) -> Self {
        VaultRecord::SshKey {
            name: name.into(),
            private_key,
            public_key: public_key.into(),
            comment: comment.into(),
            socket_exposure: SocketExposure::default(),
        }
    }

    /// Record name (unique within its bookmark).
    pub fn name(&self) -> &str {
        match self {
            VaultRecord::Note { name, .. }
            | VaultRecord::Secret { name, .. }
            | VaultRecord::SshKey { name, .. } => name,
        }
    }
}

/// 三态开关 (GLOSSARY): per-record exposure policy for secret/ssh-key
/// records — ⛔ deny (default) / 🔔 ask each time / ✅ allow whitelisted clients.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SocketExposure {
    pub mode: ExposureMode,
    /// Client fingerprints; only meaningful when `mode` is `Allow`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub clients: Vec<String>,
}

impl SocketExposure {
    /// ✅ allow the given client fingerprints.
    pub fn allow(clients: Vec<String>) -> Self {
        SocketExposure {
            mode: ExposureMode::Allow,
            clients,
        }
    }

    fn is_default(&self) -> bool {
        self == &SocketExposure::default()
    }
}

/// The three exposure states.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ExposureMode {
    /// ⛔ unreachable via clients (default).
    #[default]
    Deny,
    /// 🔔 prompt the user on every fetch.
    Ask,
    /// ✅ automatic for whitelisted clients.
    Allow,
}

/// A top-level tag (referenced from bookmarks by id). `color` is a short
/// named color carried over from vipper (DESIGN.md §10 migration source).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tag {
    pub id: String,
    pub name: String,
    pub color: String,
}

/// A top-level linked info (referenced from bookmarks by id). `value` is
/// free-form (a backup email, a note, a URL) and stays plaintext
/// (DESIGN.md §5 encrypts only password/secret-content/privateKey).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkedInfo {
    pub id: String,
    pub name: String,
    pub value: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Spec story 13: automatic paths (import, save interception) dedup
    /// clashing titles/record names with numeric suffixes, never blocking.
    #[test]
    fn dedup_appends_numeric_suffixes() {
        let mut used = std::collections::HashSet::new();
        assert_eq!(dedup("email", &mut used), "email");
        assert_eq!(dedup("email", &mut used), "email (2)");
        assert_eq!(dedup("email", &mut used), "email (3)");
        // A suffix that itself collides is skipped.
        used.insert("email (4)".to_string());
        assert_eq!(dedup("email", &mut used), "email (5)");
        // Independent names are untouched.
        assert_eq!(dedup("bank", &mut used), "bank");
    }
}
