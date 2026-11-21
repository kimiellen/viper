//! Core runtime state: the in-memory model is the source of truth
//! (DESIGN.md §6.2); the vault file is a write-through snapshot. Key
//! material lives only in memory (best-effort `mlock`) and is zeroed on
//! lock (DESIGN.md §5, §7).

use viper_vault::crypto::{decrypt_field, encrypt_field, KdfParams, VaultKey};
use viper_vault::disk::VaultStore;
use viper_vault::model::{Bookmark, Vault, VaultRecord};
use viper_vault::wire::{EntryRef, ErrorCode, Request, Response, VaultState};
use zeroize::Zeroizing;

/// Vault lifecycle states (DESIGN.md §6.3 iron rule 1, §7).
enum Runtime {
    /// No vault yet; awaiting creation (first run).
    NoVault,
    /// Vault exists; key material zeroed. Plaintext metadata stays
    /// readable, secret fetches are rejected (queueing is a later ticket).
    Locked(Vault),
    /// Unlocked; the key lives in memory only.
    Unlocked(Unlocked),
    /// vault.json failed to parse at startup: read-only error state. The
    /// bad file is never overwritten (iron rule 1).
    Corrupt(String),
}

struct Unlocked {
    vault: Vault,
    // Drop order is declaration order: the key zeroes itself first
    // (`SecretBox`), then the pages are munlocked.
    key: VaultKey,
    _mlock: Option<MlockGuard>,
}

impl Unlocked {
    fn new(vault: Vault, key: VaultKey) -> Self {
        let mlock = MlockGuard::lock(key.expose_secret());
        Unlocked {
            vault,
            key,
            _mlock: mlock,
        }
    }
}

/// Best-effort `mlock` guard: pins key pages against swap (DESIGN.md §5
/// 内存卫生). Failure is a logged degradation, not an error.
struct MlockGuard {
    ptr: *const u8,
    len: usize,
}

// SAFETY: the guarded memory is owned by the `VaultKey` in the same struct,
// which outlives the guard; the raw pointer is only used for munlock.
unsafe impl Send for MlockGuard {}

impl MlockGuard {
    fn lock(bytes: &[u8]) -> Option<Self> {
        // SAFETY: mlock on a valid, live region; failure is reported by the
        // return code and handled as a degradation.
        let rc = unsafe { libc::mlock(bytes.as_ptr() as *const _, bytes.len()) };
        if rc == 0 {
            Some(MlockGuard {
                ptr: bytes.as_ptr(),
                len: bytes.len(),
            })
        } else {
            eprintln!(
                "viper-core: mlock failed ({}), key material is not pinned against swap",
                std::io::Error::last_os_error()
            );
            None
        }
    }
}

impl Drop for MlockGuard {
    fn drop(&mut self) {
        // SAFETY: mirrors the successful mlock of the same region.
        unsafe {
            libc::munlock(self.ptr as *const _, self.len);
        }
    }
}

/// The core: in-memory model + the single-writer vault store.
pub struct Core {
    store: VaultStore,
    runtime: Runtime,
    /// KDF parameters used when creating a new vault.
    kdf_for_create: KdfParams,
    /// Iron rule 2: a write-through failed; the in-memory model holds
    /// changes the disk does not. Retried by [`Core::flush_if_dirty`] until
    /// the disk recovers — the core never exits over a failed write.
    dirty: bool,
}

impl Core {
    /// Boot the core over an opened store: load the vault if present
    /// (locked — no key yet); a parse failure enters the read-only error
    /// state (iron rule 1).
    pub fn boot(store: VaultStore, kdf_for_create: KdfParams) -> Self {
        let runtime = if store.exists() {
            match store.load() {
                Ok(vault) => Runtime::Locked(vault),
                Err(e) => {
                    eprintln!(
                        "viper-core: vault.json failed to parse ({e}); \
                         entering read-only error state, the file is left untouched"
                    );
                    Runtime::Corrupt(e.to_string())
                }
            }
        } else {
            Runtime::NoVault
        };
        Core {
            store,
            runtime,
            kdf_for_create,
            dirty: false,
        }
    }

    /// Iron rule 2 (DESIGN.md §6.3, spec story 29): retry the write-through
    /// after a disk failure. The in-memory model is the source of truth, so
    /// the retry simply re-snapshots it — from the unlocked OR the locked
    /// state. Returns true when a pending flush succeeded; false when there
    /// was nothing to flush or the disk still rejects writes.
    pub fn flush_if_dirty(&mut self) -> bool {
        if !self.dirty {
            return false;
        }
        let vault = match &self.runtime {
            Runtime::Unlocked(u) => &u.vault,
            Runtime::Locked(vault) => vault,
            // No in-memory vault to flush (never created, or the read-only
            // error state where writing is forbidden anyway).
            Runtime::NoVault | Runtime::Corrupt(_) => {
                self.dirty = false;
                return false;
            }
        };
        match self.store.store(vault) {
            Ok(()) => {
                self.dirty = false;
                eprintln!("viper-core: pending vault flush succeeded after retry");
                true
            }
            Err(e) => {
                eprintln!("viper-core: vault flush retry failed again: {e}");
                false
            }
        }
    }

    /// Current state for [`Response::Status`].
    pub fn state(&self) -> VaultState {
        match &self.runtime {
            Runtime::NoVault => VaultState::NoVault,
            Runtime::Locked(_) => VaultState::Locked,
            Runtime::Unlocked(_) => VaultState::Unlocked,
            Runtime::Corrupt(_) => VaultState::Corrupt,
        }
    }

    /// Handle one request. Never panics; everything is a [`Response`].
    pub fn handle(&mut self, request: &Request) -> Response {
        // Iron rule 2: every request is also a retry opportunity for a
        // previously failed write-through.
        self.flush_if_dirty();
        match request {
            Request::Status => Response::Status {
                state: self.state(),
            },
            Request::Create { master_password } => self.create(master_password),
            Request::Unlock { master_password } => self.unlock(master_password),
            Request::Lock => self.lock(),
            Request::PutSecret {
                bookmark_title,
                record_name,
                content,
            } => self.put_secret(bookmark_title, record_name, content),
            Request::Get { reference } => self.get(reference),
        }
    }

    fn create(&mut self, master_password: &str) -> Response {
        match &self.runtime {
            Runtime::NoVault => {}
            Runtime::Corrupt(m) => {
                return error(
                    ErrorCode::Corrupt,
                    format!("vault is in the read-only error state: {m}"),
                )
            }
            _ => return error(ErrorCode::VaultExists, "vault already exists"),
        }
        let password = Zeroizing::new(master_password.as_bytes().to_vec());
        let (vault, key) = match Vault::create(&password, self.kdf_for_create.clone()) {
            Ok(v) => v,
            Err(e) => return error(ErrorCode::Internal, e.to_string()),
        };
        // Iron rule 2: even a failed INITIAL write must not vaporize the
        // fresh vault — keep it in memory (unlocked), report the error, and
        // let the retry loop persist it.
        if let Err(e) = self.store.store(&vault) {
            self.runtime = Runtime::Unlocked(Unlocked::new(vault, key));
            self.dirty = true;
            return error(
                ErrorCode::DiskWrite,
                format!(
                    "vault created in memory but the initial disk write failed: {e}; \
                     core keeps serving from memory and retries"
                ),
            );
        }
        self.runtime = Runtime::Unlocked(Unlocked::new(vault, key));
        Response::Ok
    }

    fn unlock(&mut self, master_password: &str) -> Response {
        let vault = match &self.runtime {
            Runtime::Locked(vault) => vault,
            Runtime::NoVault => {
                return error(ErrorCode::NoVault, "no vault exists; create one first")
            }
            Runtime::Unlocked(_) => {
                return error(ErrorCode::AlreadyUnlocked, "vault is already unlocked")
            }
            Runtime::Corrupt(m) => {
                return error(
                    ErrorCode::Corrupt,
                    format!("vault is in the read-only error state: {m}"),
                )
            }
        };
        let password = Zeroizing::new(master_password.as_bytes().to_vec());
        let key = match vault.unlock(&password) {
            Ok(k) => k,
            Err(e) => return error(ErrorCode::Internal, e.to_string()),
        };
        // Single-layer KDF has no verifier (ADR-0001): a wrong password
        // derives a wrong key, not an error. Verify by trial-decrypting the
        // first encrypted field; an empty vault cannot be verified.
        if let Some(envelope) = first_encrypted_field(vault) {
            if decrypt_field(&key, envelope).is_err() {
                return error(ErrorCode::WrongPassword, "wrong master password");
            }
        }
        self.runtime = Runtime::Unlocked(Unlocked::new(vault.clone(), key));
        Response::Ok
    }

    fn lock(&mut self) -> Response {
        match std::mem::replace(&mut self.runtime, Runtime::NoVault) {
            Runtime::Unlocked(unlocked) => {
                // Dropping `unlocked` zeroes the key (then munlocks).
                self.runtime = Runtime::Locked(unlocked.vault);
                Response::Ok
            }
            // Locking an already-locked (or never-created, or corrupt)
            // vault is a no-op success.
            other => {
                self.runtime = other;
                Response::Ok
            }
        }
    }

    fn put_secret(&mut self, bookmark_title: &str, record_name: &str, content: &str) -> Response {
        if bookmark_title.is_empty() || record_name.is_empty() {
            return error(
                ErrorCode::InvalidRequest,
                "bookmark title and record name must be non-empty",
            );
        }
        let unlocked = match &mut self.runtime {
            Runtime::Unlocked(u) => u,
            Runtime::Locked(_) => return error(ErrorCode::Locked, "vault is locked; unlock first"),
            Runtime::NoVault => {
                return error(ErrorCode::NoVault, "no vault exists; create one first")
            }
            Runtime::Corrupt(m) => {
                return error(
                    ErrorCode::Corrupt,
                    format!("vault is in the read-only error state: {m}"),
                )
            }
        };
        let now = now_ms();
        let vault = &mut unlocked.vault;
        let bookmark = match vault
            .bookmarks
            .iter_mut()
            .find(|b| b.title == bookmark_title)
        {
            Some(b) => b,
            None => {
                let b = Bookmark::new(
                    viper_vault::model::new_uuid(),
                    bookmark_title.to_string(),
                    now,
                );
                if let Err(e) = vault.add_bookmark(b) {
                    return error(ErrorCode::Duplicate, e.to_string());
                }
                vault
                    .bookmarks
                    .iter_mut()
                    .find(|b| b.title == bookmark_title)
                    .expect("just added")
            }
        };
        let envelope = match encrypt_field(&unlocked.key, content.as_bytes()) {
            Ok(e) => e,
            Err(e) => return error(ErrorCode::Internal, e.to_string()),
        };
        if let Err(e) = bookmark.add_record(VaultRecord::secret(record_name, envelope)) {
            return error(ErrorCode::Duplicate, e.to_string());
        }
        bookmark.updated_at = now;
        let reference = EntryRef {
            bookmark_id: bookmark.id.clone(),
            record_name: record_name.to_string(),
        }
        .to_string();
        // Write-through (DESIGN.md §6.2). Iron rule 2: a failed write keeps
        // the in-memory change; core keeps serving, reports the error, and
        // retries (see flush_if_dirty).
        if let Err(e) = self.store.store(vault) {
            self.dirty = true;
            return error(
                ErrorCode::DiskWrite,
                format!(
                    "change is in memory but the disk write failed: {e}; \
                     core keeps serving from memory and retries"
                ),
            );
        }
        self.dirty = false;
        Response::PutSecret { reference }
    }

    fn get(&self, reference: &str) -> Response {
        let entry = match EntryRef::parse(reference) {
            Ok(e) => e,
            Err(e) => return error(ErrorCode::InvalidRequest, e.to_string()),
        };
        let unlocked = match &self.runtime {
            Runtime::Unlocked(u) => u,
            Runtime::Locked(_) => {
                // §7.4 queueing arrives with a later ticket; for now a
                // locked vault rejects clearly.
                return error(
                    ErrorCode::Locked,
                    format!("vault is locked; cannot fetch {reference}"),
                );
            }
            Runtime::NoVault => {
                return error(ErrorCode::NoVault, "no vault exists; create one first")
            }
            Runtime::Corrupt(m) => {
                return error(
                    ErrorCode::Corrupt,
                    format!("vault is in the read-only error state: {m}"),
                )
            }
        };
        let Some(bookmark) = unlocked
            .vault
            .bookmarks
            .iter()
            .find(|b| b.id == entry.bookmark_id)
        else {
            return error(
                ErrorCode::NotFound,
                format!("no bookmark with id {:?}", entry.bookmark_id),
            );
        };
        let Some(record) = bookmark
            .records
            .iter()
            .find(|r| r.name() == entry.record_name)
        else {
            return error(
                ErrorCode::NotFound,
                format!(
                    "no record {:?} in bookmark {:?}",
                    entry.record_name, entry.bookmark_id
                ),
            );
        };
        let content = match record {
            VaultRecord::Note { content, .. } => content.clone(),
            VaultRecord::Secret { content, .. } => match decrypt_field(&unlocked.key, content) {
                Ok(plain) => String::from_utf8_lossy(&plain).into_owned(),
                Err(e) => return error(ErrorCode::Internal, e.to_string()),
            },
            VaultRecord::SshKey { private_key, .. } => {
                match decrypt_field(&unlocked.key, private_key) {
                    Ok(plain) => String::from_utf8_lossy(&plain).into_owned(),
                    Err(e) => return error(ErrorCode::Internal, e.to_string()),
                }
            }
        };
        Response::Secret {
            reference: entry.to_string(),
            content,
        }
    }
}

fn first_encrypted_field(vault: &Vault) -> Option<&viper_vault::crypto::EncryptedEnvelope> {
    vault.bookmarks.iter().find_map(|b| {
        b.accounts
            .iter()
            .map(|a| &a.password)
            .chain(b.records.iter().filter_map(|r| match r {
                VaultRecord::Secret { content, .. } => Some(content),
                VaultRecord::SshKey { private_key, .. } => Some(private_key),
                VaultRecord::Note { .. } => None,
            }))
            .next()
    })
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn error(code: ErrorCode, message: impl Into<String>) -> Response {
    Response::Error {
        code,
        message: message.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use viper_vault::disk::VaultStore;

    fn core_with_tmp() -> (Core, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let store = VaultStore::open(dir.path()).unwrap();
        (Core::boot(store, KdfParams::for_testing()), dir)
    }

    fn put(core: &mut Core, title: &str, name: &str, content: &str) -> Response {
        core.handle(&Request::PutSecret {
            bookmark_title: title.into(),
            record_name: name.into(),
            content: content.into(),
        })
    }

    fn get(core: &mut Core, reference: &str) -> Response {
        core.handle(&Request::Get {
            reference: reference.into(),
        })
    }

    #[test]
    fn full_lifecycle_create_put_get_lock_unlock() {
        let (mut core, _dir) = core_with_tmp();
        assert_eq!(
            core.handle(&Request::Status),
            Response::Status {
                state: VaultState::NoVault
            }
        );

        // Create sets the master password and starts unlocked.
        assert_eq!(
            core.handle(&Request::Create {
                master_password: "pw".into()
            }),
            Response::Ok
        );
        assert_eq!(core.state(), VaultState::Unlocked);

        let Response::PutSecret { reference } = put(&mut core, "email", "api-key", "s3cr3t") else {
            panic!("put failed")
        };
        // 条目引用: <bookmark-id>/<record-name>.
        assert!(reference.ends_with("/api-key"));
        assert_eq!(
            get(&mut core, &reference),
            Response::Secret {
                reference: reference.clone(),
                content: "s3cr3t".into()
            }
        );

        // Lock rejects the same fetch with a clear code; the vault file is
        // untouched (still parseable).
        assert_eq!(core.handle(&Request::Lock), Response::Ok);
        assert!(matches!(
            get(&mut core, &reference),
            Response::Error {
                code: ErrorCode::Locked,
                ..
            }
        ));

        // Wrong password is a clear rejection; right password restores.
        assert!(matches!(
            core.handle(&Request::Unlock {
                master_password: "nope".into()
            }),
            Response::Error {
                code: ErrorCode::WrongPassword,
                ..
            }
        ));
        assert_eq!(
            core.handle(&Request::Unlock {
                master_password: "pw".into()
            }),
            Response::Ok
        );
        assert!(matches!(
            get(&mut core, &reference),
            Response::Secret { .. }
        ));
    }

    #[test]
    fn create_twice_is_rejected() {
        let (mut core, _dir) = core_with_tmp();
        core.handle(&Request::Create {
            master_password: "pw".into(),
        });
        assert!(matches!(
            core.handle(&Request::Create {
                master_password: "pw".into()
            }),
            Response::Error {
                code: ErrorCode::VaultExists,
                ..
            }
        ));
    }

    #[test]
    fn get_before_create_reports_no_vault() {
        let (mut core, _dir) = core_with_tmp();
        assert!(matches!(
            get(&mut core, "x/y"),
            Response::Error {
                code: ErrorCode::NoVault,
                ..
            }
        ));
    }

    #[test]
    fn duplicate_record_name_is_rejected() {
        let (mut core, _dir) = core_with_tmp();
        core.handle(&Request::Create {
            master_password: "pw".into(),
        });
        assert!(matches!(
            put(&mut core, "b", "n", "v1"),
            Response::PutSecret { .. }
        ));
        assert!(matches!(
            put(&mut core, "b", "n", "v2"),
            Response::Error {
                code: ErrorCode::Duplicate,
                ..
            }
        ));
    }

    #[test]
    fn unknown_reference_is_not_found() {
        let (mut core, _dir) = core_with_tmp();
        core.handle(&Request::Create {
            master_password: "pw".into(),
        });
        assert!(matches!(
            get(&mut core, "00000000-0000-4000-8000-000000000000/nope"),
            Response::Error {
                code: ErrorCode::NotFound,
                ..
            }
        ));
    }

    #[test]
    fn boot_with_corrupt_vault_is_read_only_error_state() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("vault.json"), "<<<<<<< HEAD\ngarbage").unwrap();
        let store = VaultStore::open(dir.path()).unwrap();
        let mut core = Core::boot(store, KdfParams::for_testing());
        assert_eq!(core.state(), VaultState::Corrupt);
        // Iron rule 1: writes are refused and the bad file is untouched.
        assert!(matches!(
            core.handle(&Request::Create {
                master_password: "pw".into()
            }),
            Response::Error {
                code: ErrorCode::Corrupt,
                ..
            }
        ));
        assert!(matches!(
            get(&mut core, "x/y"),
            Response::Error {
                code: ErrorCode::Corrupt,
                ..
            }
        ));
        assert_eq!(
            std::fs::read_to_string(dir.path().join("vault.json")).unwrap(),
            "<<<<<<< HEAD\ngarbage"
        );
    }

    #[test]
    fn reboot_recovers_persisted_vault_locked() {
        let dir = tempfile::tempdir().unwrap();
        let reference;
        {
            let store = VaultStore::open(dir.path()).unwrap();
            let mut core = Core::boot(store, KdfParams::for_testing());
            core.handle(&Request::Create {
                master_password: "pw".into(),
            });
            let Response::PutSecret { reference: r } = put(&mut core, "b", "n", "secret-value")
            else {
                panic!("put failed")
            };
            reference = r;
        }
        // Second boot (same dir): vault loads locked; unlock + get work.
        let store = VaultStore::open(dir.path()).unwrap();
        let mut core = Core::boot(store, KdfParams::for_testing());
        assert_eq!(core.state(), VaultState::Locked);
        assert_eq!(
            core.handle(&Request::Unlock {
                master_password: "pw".into()
            }),
            Response::Ok
        );
        assert!(matches!(
            get(&mut core, &reference),
            Response::Secret { content, .. } if content == "secret-value"
        ));
    }
}
