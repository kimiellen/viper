//! Migration engine: VaultExport v2 -> viper vault (DESIGN.md §10).
//!
//! Secrets (account passwords, `secret` contents, `ssh-key` private keys)
//! are re-encrypted under the viper master password's Argon2id key as `$enc`
//! envelopes; all metadata is copied verbatim and stays plaintext
//! (DESIGN.md §5). Title / record-name clashes are deduplicated with
//! numeric suffixes, never blocking (spec story 13). The write goes through
//! [`VaultStore::store`], so validation-then-atomic-replace (iron rule 3)
//! and the `.bak` copy come from the vault disk protocol.
//!
//! Idempotency: a bookmark whose id is already in the vault is skipped; a
//! run that adds nothing writes nothing, leaving vault.json byte-identical.

use std::collections::HashSet;

use viper_vault::crypto::{decrypt_field, derive_key, encrypt_field_with_nonce, KdfParams, VaultKey};
use viper_vault::disk::VaultStore;
use viper_vault::model::{
    Account, Bookmark, LinkedInfo, Tag, UrlRule, Vault, VaultRecord,
};

use crate::error::{Error, Result};
use crate::export::{ExportBookmark, ExportRecord, VaultExport};

/// Supplies nonces for field encryption. Production uses [`RandomNonce`];
/// golden tests use a deterministic counter so output bytes are stable.
pub trait NonceSource {
    /// The next 24-byte nonce. Callers own uniqueness per key.
    fn next_nonce(&mut self) -> [u8; 24];
}

/// Production nonce source: fresh random nonce per encryption.
#[derive(Default)]
pub struct RandomNonce;

impl NonceSource for RandomNonce {
    fn next_nonce(&mut self) -> [u8; 24] {
        viper_vault::crypto::random_nonce()
    }
}

/// Audit summary of a migration run (reported to stderr by the bin).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MigrationReport {
    /// Bookmarks newly migrated into the vault.
    pub bookmarks_migrated: usize,
    /// Bookmarks skipped because their id was already present (re-run).
    pub bookmarks_skipped: usize,
    /// Account passwords encrypted.
    pub accounts_encrypted: usize,
    /// `secret` record contents encrypted.
    pub secrets_encrypted: usize,
    /// `ssh-key` private keys encrypted.
    pub ssh_keys_encrypted: usize,
    /// `note` records copied verbatim.
    pub notes_copied: usize,
    /// `(original, deduplicated)` titles, in order of occurrence.
    pub renamed_titles: Vec<(String, String)>,
    /// `(bookmark id, original, deduplicated)` record names.
    pub renamed_records: Vec<(String, String, String)>,
    /// True when the vault already contained every bookmark: nothing written.
    pub noop: bool,
}

impl std::fmt::Display for MigrationReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.noop {
            return write!(
                f,
                "vault already contains all {} bookmark(s); nothing written",
                self.bookmarks_skipped
            );
        }
        writeln!(
            f,
            "migrated {} bookmark(s) ({} skipped as already present)",
            self.bookmarks_migrated, self.bookmarks_skipped
        )?;
        writeln!(
            f,
            "encrypted {} account password(s), {} secret record(s), {} ssh private key(s); copied {} note(s)",
            self.accounts_encrypted, self.secrets_encrypted, self.ssh_keys_encrypted, self.notes_copied
        )?;
        for (old, new) in &self.renamed_titles {
            writeln!(f, "renamed clashing title {old:?} -> {new:?}")?;
        }
        for (bookmark, old, new) in &self.renamed_records {
            writeln!(
                f,
                "renamed clashing record name {old:?} -> {new:?} in bookmark {bookmark}"
            )?;
        }
        Ok(())
    }
}

/// Run the migration against the vault directory behind `store`.
///
/// - If no vault exists yet, one is created with `fresh_kdf` recorded in the
///   header and the key derived from `master_password`.
/// - If a vault exists, the key is derived from ITS header and verified
///   against an existing envelope (a wrong master password aborts before a
///   single byte is written), then only bookmarks with new ids are added,
///   re-encrypted under the existing key.
/// - If every bookmark is already present, nothing is written (`noop`).
pub fn migrate(
    store: &VaultStore,
    export: &VaultExport,
    master_password: &[u8],
    fresh_kdf: &KdfParams,
    nonces: &mut dyn NonceSource,
) -> Result<MigrationReport> {
    let mut report = MigrationReport::default();

    let (mut vault, key) = if store.exists() {
        // Iron rule 1: an unparseable existing vault is a stall, never an
        // overwrite.
        let vault = store.load()?;
        let key = vault.unlock(master_password)?;
        verify_password(&vault, &key)?;
        (vault, key)
    } else {
        let key = derive_key(master_password, fresh_kdf)?;
        (Vault::new(fresh_kdf.clone()), key)
    };
    let vault_existed = store.exists();

    // Globals merge by id: the export is authoritative for the ids it
    // defines, but data already in the vault is never removed.
    merge_globals(&mut vault, export);

    let existing_ids: HashSet<String> = vault.bookmarks.iter().map(|b| b.id.clone()).collect();
    let mut used_titles: HashSet<String> =
        vault.bookmarks.iter().map(|b| b.title.clone()).collect();

    for eb in &export.bookmarks {
        if existing_ids.contains(&eb.id) {
            report.bookmarks_skipped += 1;
            continue;
        }
        let bookmark = migrate_bookmark(eb, &key, nonces, &mut used_titles, &mut report)?;
        vault.add_bookmark(bookmark)?; // re-checks title/id uniqueness
        report.bookmarks_migrated += 1;
    }

    if report.bookmarks_migrated == 0 && vault_existed {
        report.noop = true;
        return Ok(report);
    }

    // Iron rule 3: validate-then-replace happens inside the store; nothing
    // is written unless the whole model validates.
    store.store(&vault)?;
    Ok(report)
}

/// Deriving the key from the header is not proof of the right password
/// (any password derives SOME key). If the vault already holds ciphertext,
/// decrypt one envelope to prove the password before adding data that would
/// otherwise be undecryptable garbage.
fn verify_password(vault: &Vault, key: &VaultKey) -> Result<()> {
    match first_envelope(vault) {
        Some(env) => {
            decrypt_field(key, env).map_err(|_| wrong_password())?;
            Ok(())
        }
        // No ciphertext to check against (e.g. an empty vault): nothing to
        // verify; proceed.
        None => Ok(()),
    }
}

/// The first encrypted field in the vault, if any.
fn first_envelope(vault: &Vault) -> Option<&viper_vault::crypto::EncryptedEnvelope> {
    vault
        .bookmarks
        .iter()
        .flat_map(|b| {
            b.accounts
                .iter()
                .map(|a| &a.password)
                .chain(b.records.iter().filter_map(|r| match r {
                    VaultRecord::Secret { content, .. } => Some(content),
                    VaultRecord::SshKey { private_key, .. } => Some(private_key),
                    VaultRecord::Note { .. } => None,
                }))
        })
        .next()
}

fn wrong_password() -> Error {
    Error::Export(
        "master password does not match the existing vault (cannot decrypt existing ciphertext)"
            .to_string(),
    )
}

fn migrate_bookmark(
    eb: &ExportBookmark,
    key: &VaultKey,
    nonces: &mut dyn NonceSource,
    used_titles: &mut HashSet<String>,
    report: &mut MigrationReport,
) -> Result<Bookmark> {
    let mut b = Bookmark::new(eb.id.clone(), String::new(), 0);
    b.title = dedup(&eb.title, used_titles);
    if b.title != eb.title {
        report
            .renamed_titles
            .push((eb.title.clone(), b.title.clone()));
    }
    b.remarks = eb.remarks.clone();
    b.tags = eb.tags.clone();
    b.linked_infos = eb.linked_infos.clone();
    b.urls = eb
        .urls
        .iter()
        .map(|u| UrlRule {
            url: u.url.clone(),
            match_: u.match_,
        })
        .collect();
    b.status = eb.status;
    b.created_at = eb.created_at;
    b.updated_at = eb.updated_at;
    b.last_used_at = eb.last_used_at;

    for a in &eb.accounts {
        b.accounts.push(Account {
            username: a.username.clone(),
            password: encrypt_field_with_nonce(
                key,
                a.password.as_bytes(),
                nonces.next_nonce(),
            )?,
        });
        report.accounts_encrypted += 1;
    }

    let mut used_names: HashSet<String> = HashSet::new();
    for r in &eb.records {
        let name = dedup(record_name(r), &mut used_names);
        if name != record_name(r) {
            report.renamed_records.push((
                eb.id.clone(),
                record_name(r).to_string(),
                name.clone(),
            ));
        }
        let record = match r {
            ExportRecord::Note { content, .. } => {
                report.notes_copied += 1;
                VaultRecord::note(name, content.clone())
            }
            ExportRecord::Secret { content, .. } => {
                report.secrets_encrypted += 1;
                VaultRecord::secret(
                    name,
                    encrypt_field_with_nonce(key, content.as_bytes(), nonces.next_nonce())?,
                )
            }
            ExportRecord::SshKey {
                private_key,
                public_key,
                comment,
                ..
            } => {
                report.ssh_keys_encrypted += 1;
                VaultRecord::ssh_key(
                    name,
                    encrypt_field_with_nonce(key, private_key.as_bytes(), nonces.next_nonce())?,
                    public_key.clone(),
                    comment.clone(),
                )
            }
        };
        b.records.push(record);
    }
    Ok(b)
}

fn record_name(r: &ExportRecord) -> &str {
    match r {
        ExportRecord::Note { name, .. }
        | ExportRecord::Secret { name, .. }
        | ExportRecord::SshKey { name, .. } => name,
    }
}

/// Deduplicate against `used` by appending `" (2)"`, `" (3)"`, …
/// (spec story 13: numeric suffixes, never block). The chosen name is
/// inserted into `used`.
fn dedup(want: &str, used: &mut HashSet<String>) -> String {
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

/// Merge the export's global tags / linkedInfos into the vault by id:
/// entries the vault already has (same id) are kept, new ids are added.
/// Nothing is ever removed.
fn merge_globals(vault: &mut Vault, export: &VaultExport) {
    let known_tags: HashSet<String> = vault.tags.iter().map(|t| t.id.clone()).collect();
    for t in &export.tags {
        if !known_tags.contains(&t.id) {
            vault.tags.push(map_tag(t));
        }
    }
    let known_infos: HashSet<String> =
        vault.linked_infos.iter().map(|l| l.id.clone()).collect();
    for l in &export.linked_infos {
        if !known_infos.contains(&l.id) {
            vault.linked_infos.push(map_linked_info(l));
        }
    }
}

fn map_tag(t: &crate::export::ExportTag) -> Tag {    Tag {
        id: t.id.clone(),
        name: t.name.clone(),
        color: t.color.clone(),
    }
}

fn map_linked_info(l: &crate::export::ExportLinkedInfo) -> LinkedInfo {
    LinkedInfo {
        id: l.id.clone(),
        name: l.name.clone(),
        value: l.value.clone(),
    }
}
