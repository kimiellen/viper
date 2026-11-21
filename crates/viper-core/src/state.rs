//! Core runtime state: the in-memory model is the source of truth
//! (DESIGN.md §6.2); the vault file is a write-through snapshot. Key
//! material lives only in memory (best-effort `mlock`) and is zeroed on
//! lock (DESIGN.md §5, §7).

use viper_vault::crypto::{decrypt_field, encrypt_field, KdfParams, VaultKey};
use viper_vault::disk::VaultStore;
use viper_vault::model::{Bookmark, Vault, VaultRecord};
use viper_vault::wire::{EntryRef, ErrorCode, ListBookmark, Request, Response, VaultState};
use zeroize::Zeroizing;

use crate::audit::AuditLog;
use crate::clients::{self, Capability, ClientRegistry};
use crate::git;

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
    /// Pairing registry (`clients.json`): who may connect with which
    /// capability (DESIGN.md §3; ADR-0003).
    clients: ClientRegistry,
    /// Set when `clients.json` failed to parse at boot: the core fails
    /// closed (every request refused) until the file is fixed manually —
    /// a corrupt pairing state is never silently reset or overwritten.
    clients_error: Option<String>,
    /// Append-only audit log of every secret read (`audit.log`,
    /// spec stories 25–26).
    audit: AuditLog,
    /// Iron rule 2: a write-through failed; the in-memory model holds
    /// changes the disk does not. Retried by [`Core::flush_if_dirty`] until
    /// the disk recovers — the core never exits over a failed write.
    dirty: bool,
    /// Git binary for the manual sync buttons (ADR-0002): `VIPER_GIT_BIN`
    /// if set, else `git` from PATH. Read once at boot.
    git_bin: std::ffi::OsString,
}

impl Core {
    /// Boot the core over an opened store: load the vault if present
    /// (locked — no key yet); a parse failure enters the read-only error
    /// state (iron rule 1). Also loads the per-device security records
    /// (`clients.json`, `audit.log`) from the data directory.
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
        let (clients, clients_error) = match ClientRegistry::load(store.dir()) {
            Ok(c) => (c, None),
            Err(e) => {
                eprintln!(
                    "viper-core: clients.json failed to load ({e}); \
                     failing closed: no client is served until the file is fixed"
                );
                (
                    ClientRegistry::load(std::path::Path::new("/nonexistent"))
                        .expect("missing file is an empty registry"),
                    Some(e.to_string()),
                )
            }
        };
        let audit = match AuditLog::open(store.dir()) {
            Ok(a) => a,
            Err(e) => {
                eprintln!(
                    "viper-core: audit.log failed to open ({e}); \
                     serving with an in-memory audit log"
                );
                AuditLog::detached(store.dir())
            }
        };
        Core {
            store,
            runtime,
            kdf_for_create,
            clients,
            clients_error,
            audit,
            dirty: false,
            git_bin: git::configured_git_bin(),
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

    /// First-connect pairing registration (DESIGN.md §3): unknown
    /// fingerprints enter `clients.json` as pending and get NOTHING until
    /// out-of-band approval.
    pub fn register_client(&mut self, fingerprint: &str, name: &str) {
        if self.clients_error.is_some() {
            return;
        }
        if let Err(e) = self.clients.register(fingerprint, name) {
            eprintln!("viper-core: failed to persist pairing registration: {e}");
        }
    }

    /// Handle one request from the connection's client (identified by its
    /// identity fingerprint). Never panics; everything is a [`Response`].
    ///
    /// Order: pairing administration (privileged) → pairing gate →
    /// capability matrix → dispatch. Secret reads are audited, denials
    /// included (spec story 25).
    pub fn handle(&mut self, request: &Request, client: &str) -> Response {
        // Iron rule 2: every request is also a retry opportunity for a
        // previously failed write-through.
        self.flush_if_dirty();
        // clients.json failed to parse at boot: fail closed.
        if let Some(e) = &self.clients_error {
            return error(
                ErrorCode::Corrupt,
                format!("clients.json failed to parse ({e}); fix it manually and restart the core"),
            );
        }
        // Out-of-band pairing administration stays reachable for the
        // first-run bootstrap; it carries its own authorization rule.
        match request {
            Request::ApproveClient { fingerprint } => {
                return self.approve_client(client, fingerprint)
            }
            Request::RevokeClient { fingerprint } => return self.revoke_client(client, fingerprint),
            _ => {}
        }
        // Pairing gate: pending (or unknown) clients get NOTHING.
        let Some(capability) = self.clients.capability_of(client) else {
            if let Request::Get { reference } = request {
                self.audit(client, reference, ErrorCode::Pending.as_str());
            }
            return error(
                ErrorCode::Pending,
                format!(
                    "client {client} is pending pairing approval; \
                     run `viper-cli pairing approve {client}`"
                ),
            );
        };
        // Capability matrix (ADR-0003): get-exposed clients may `get` by
        // 条目引用 only — no list/enumeration, no management operations.
        if capability == Capability::GetExposed
            && !matches!(request, Request::Status | Request::Get { .. })
        {
            return error(
                ErrorCode::Forbidden,
                "client capability is get-exposed: only `get` by 条目引用 is allowed \
                 (no list, no management operations)",
            );
        }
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
            Request::Get { reference } => {
                let response = self.get(reference);
                let result = match &response {
                    Response::Secret { .. } => "ok",
                    Response::Error { code, .. } => code.as_str(),
                    _ => "internal",
                };
                self.audit(client, reference, result);
                response
            }
            Request::List => self.list(),
            // Manual git sync (ADR-0002, spec stories 31–35): thin
            // wrappers only. These are management operations — the
            // capability matrix above already restricts them to `full`
            // clients (the shim). They run regardless of the vault
            // state: git is optional and independent of lock/unlock.
            Request::GitInit => self.git_response(git::init(&self.git_bin, self.store.dir())),
            Request::GitSetRemote { remote } => {
                if remote.trim().is_empty() {
                    return error(ErrorCode::InvalidRequest, "remote address must be non-empty");
                }
                self.git_response(git::set_remote(&self.git_bin, self.store.dir(), remote))
            }
            Request::GitCommit { message } => {
                if message.trim().is_empty() {
                    return error(ErrorCode::InvalidRequest, "commit message must be non-empty");
                }
                self.git_response(git::commit(&self.git_bin, self.store.dir(), message))
            }
            Request::GitPull => self.git_response(git::pull(&self.git_bin, self.store.dir())),
            Request::GitPush => self.git_response(git::push(&self.git_bin, self.store.dir())),
            Request::GitStatus => {
                let (initialized, remote) = git::status(self.store.dir());
                Response::GitStatus { initialized, remote }
            }
            Request::ApproveClient { .. } | Request::RevokeClient { .. } => {
                unreachable!("handled above")
            }
        }
    }

    /// Surface a git run: raw output verbatim on success, a clear error
    /// when the binary itself could not be spawned (e.g. git not
    /// installed — the vault keeps working, story 31).
    fn git_response(&self, result: std::io::Result<git::GitOutput>) -> Response {
        match result {
            Ok(output) => Response::GitOutput {
                command: output.command,
                exit_code: output.exit_code,
                stdout: output.stdout,
                stderr: output.stderr,
            },
            Err(e) => error(
                ErrorCode::Internal,
                format!("failed to run git ({e}); is git installed?"),
            ),
        }
    }

    /// Out-of-band approval authorization (documented choice, ticket 03):
    /// approve/revoke are accepted from an approved `full` client, or from
    /// any local client while NO client is approved yet — the first-run
    /// bootstrap, when the user runs `viper-cli pairing approve` before
    /// anything is paired (DESIGN.md §3 首跑序列). This is a management
    /// boundary, not a security boundary (ADR-0003): every caller here is
    /// already a verified same-UID local peer.
    fn pairing_admin_authorized(&self, caller: &str) -> bool {
        self.clients.approved_count() == 0
            || self.clients.capability_of(caller) == Some(Capability::Full)
    }

    fn approve_client(&mut self, caller: &str, target: &str) -> Response {
        if !self.pairing_admin_authorized(caller) {
            return error(
                ErrorCode::Forbidden,
                "client approval requires an approved full client \
                 (or the first-run bootstrap, before any client is approved)",
            );
        }
        // Capability derivation (ADR-0003): only the shim's dedicated
        // identity approves as `full`; everything else is `get-exposed`.
        // Derived by the core from the shim.identity key file — never
        // claimed by the caller.
        let shim = clients::shim_fingerprint(self.store.dir());
        let capability = if shim.as_deref() == Some(target) {
            Capability::Full
        } else {
            Capability::GetExposed
        };
        match self.clients.approve(target, capability) {
            Ok(capability) => {
                eprintln!("viper-core: approved client {target} ({capability:?})");
                Response::Ok
            }
            Err(e) => error(ErrorCode::NotFound, e.to_string()),
        }
    }

    fn revoke_client(&mut self, caller: &str, target: &str) -> Response {
        if !self.pairing_admin_authorized(caller) {
            return error(
                ErrorCode::Forbidden,
                "client revocation requires an approved full client \
                 (or the first-run bootstrap, before any client is approved)",
            );
        }
        match self.clients.revoke(target) {
            Ok(true) => {
                eprintln!("viper-core: revoked client {target}");
                Response::Ok
            }
            // Revoking an unknown fingerprint is a no-op success: the goal
            // state (fingerprint absent) already holds.
            Ok(false) => Response::Ok,
            Err(e) => error(ErrorCode::Internal, e.to_string()),
        }
    }

    fn audit(&mut self, client: &str, reference: &str, result: &str) {
        if let Err(e) = self.audit.log(client, reference, result) {
            // Audit failures never interrupt secret serving (iron rule 2
            // spirit); they are loud in the core's log instead.
            eprintln!("viper-core: audit write failed: {e}");
        }
    }

    /// Enumerate plaintext metadata (`full` capability only). Readable
    /// while locked (DESIGN.md §7.4: metadata stays readable).
    fn list(&self) -> Response {
        let vault = match &self.runtime {
            Runtime::Locked(vault) => vault,
            Runtime::Unlocked(u) => &u.vault,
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
        Response::List {
            bookmarks: vault
                .bookmarks
                .iter()
                .map(|b| ListBookmark {
                    bookmark_id: b.id.clone(),
                    title: b.title.clone(),
                    records: b.records.iter().map(|r| r.name().to_string()).collect(),
                })
                .collect(),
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
    use crate::audit::{AuditEntry, AUDIT_FILE};
    use viper_vault::channel::Identity;
    use viper_vault::disk::VaultStore;

    /// A booted core plus a client approved as `full`: the client holds
    /// the shim's dedicated identity (its key file sits in the data dir),
    /// so the capability derivation binds `full` (ADR-0003). Approval
    /// itself goes through the out-of-band bootstrap (`ApproveClient`
    /// while zero clients are approved).
    fn core_with_full_client() -> (Core, tempfile::TempDir, String) {
        let dir = tempfile::tempdir().unwrap();
        let shim = Identity::generate();
        shim.save(&dir.path().join("shim.identity")).unwrap();
        let fp = shim.fingerprint();
        let store = VaultStore::open(dir.path()).unwrap();
        let mut core = Core::boot(store, KdfParams::for_testing());
        core.register_client(&fp, "test shim");
        assert_eq!(
            core.handle(
                &Request::ApproveClient {
                    fingerprint: fp.clone()
                },
                &fp
            ),
            Response::Ok,
            "bootstrap approval"
        );
        (core, dir, fp)
    }

    fn put(core: &mut Core, fp: &str, title: &str, name: &str, content: &str) -> Response {
        core.handle(
            &Request::PutSecret {
                bookmark_title: title.into(),
                record_name: name.into(),
                content: content.into(),
            },
            fp,
        )
    }

    fn get(core: &mut Core, fp: &str, reference: &str) -> Response {
        core.handle(
            &Request::Get {
                reference: reference.into(),
            },
            fp,
        )
    }

    #[test]
    fn full_lifecycle_create_put_get_lock_unlock() {
        let (mut core, _dir, fp) = core_with_full_client();
        assert_eq!(
            core.handle(&Request::Status, &fp),
            Response::Status {
                state: VaultState::NoVault
            }
        );

        // Create sets the master password and starts unlocked.
        assert_eq!(
            core.handle(
                &Request::Create {
                    master_password: "pw".into()
                },
                &fp
            ),
            Response::Ok
        );
        assert_eq!(core.state(), VaultState::Unlocked);

        let Response::PutSecret { reference } = put(&mut core, &fp, "email", "api-key", "s3cr3t")
        else {
            panic!("put failed")
        };
        // 条目引用: <bookmark-id>/<record-name>.
        assert!(reference.ends_with("/api-key"));
        assert_eq!(
            get(&mut core, &fp, &reference),
            Response::Secret {
                reference: reference.clone(),
                content: "s3cr3t".into()
            }
        );

        // Lock rejects the same fetch with a clear code; the vault file is
        // untouched (still parseable).
        assert_eq!(core.handle(&Request::Lock, &fp), Response::Ok);
        assert!(matches!(
            get(&mut core, &fp, &reference),
            Response::Error {
                code: ErrorCode::Locked,
                ..
            }
        ));

        // Wrong password is a clear rejection; right password restores.
        assert!(matches!(
            core.handle(
                &Request::Unlock {
                    master_password: "nope".into()
                },
                &fp
            ),
            Response::Error {
                code: ErrorCode::WrongPassword,
                ..
            }
        ));
        assert_eq!(
            core.handle(
                &Request::Unlock {
                    master_password: "pw".into()
                },
                &fp
            ),
            Response::Ok
        );
        assert!(matches!(
            get(&mut core, &fp, &reference),
            Response::Secret { .. }
        ));
    }

    #[test]
    fn pending_client_gets_nothing_until_approved() {
        let (mut core, _dir, _fp) = core_with_full_client();
        // A fresh fingerprint is unknown (and, once registered, pending):
        // it gets NOTHING — not even Status.
        for request in [
            Request::Status,
            Request::Create {
                master_password: "pw".into(),
            },
            Request::Lock,
            Request::List,
            Request::Get {
                reference: "x/y".into(),
            },
        ] {
            assert!(
                matches!(
                    core.handle(&request, "unpaired-fp"),
                    Response::Error {
                        code: ErrorCode::Pending,
                        ..
                    }
                ),
                "{request:?} must be refused for a pending client"
            );
        }
    }

    #[test]
    fn non_shim_client_approves_as_get_exposed() {
        let (mut core, _dir, fp) = core_with_full_client();
        core.handle(&Request::Create {
            master_password: "pw".into(),
        }, &fp);
        let Response::PutSecret { reference } = put(&mut core, &fp, "b", "n", "value") else {
            panic!("put failed")
        };

        // Register + approve a plain cli client (via the full client):
        // capability derivation binds get-exposed.
        let cli = "cli-fingerprint";
        core.register_client(cli, "some cli");
        assert_eq!(
            core.handle(
                &Request::ApproveClient {
                    fingerprint: cli.into()
                },
                &fp
            ),
            Response::Ok
        );

        // get by 条目引用 works…
        assert_eq!(
            get(&mut core, cli, &reference),
            Response::Secret {
                reference: reference.clone(),
                content: "value".into()
            }
        );
        // …but nothing else: no list, no management (spec story 21).
        for request in [
            Request::List,
            Request::PutSecret {
                bookmark_title: "x".into(),
                record_name: "y".into(),
                content: "z".into(),
            },
            Request::Create {
                master_password: "pw".into(),
            },
            Request::Lock,
            Request::Unlock {
                master_password: "pw".into(),
            },
        ] {
            assert!(
                matches!(
                    core.handle(&request, cli),
                    Response::Error {
                        code: ErrorCode::Forbidden,
                        ..
                    }
                ),
                "{request:?} must be forbidden for a get-exposed client"
            );
        }
        // Status stays allowed for any approved client.
        assert!(matches!(
            core.handle(&Request::Status, cli),
            Response::Status { .. }
        ));
    }

    #[test]
    fn approve_requires_bootstrap_or_full_caller() {
        let (mut core, _dir, fp) = core_with_full_client();
        // Bootstrap is closed (one approved client exists): a get-exposed
        // or pending caller cannot approve.
        core.register_client("cli-fp", "cli");
        core.handle(
            &Request::ApproveClient {
                fingerprint: "cli-fp".into(),
            },
            &fp,
        );
        assert!(matches!(
            core.handle(
                &Request::ApproveClient {
                    fingerprint: "fp".into()
                },
                "cli-fp"
            ),
            Response::Error {
                code: ErrorCode::Forbidden,
                ..
            }
        ));
        assert!(matches!(
            core.handle(
                &Request::ApproveClient {
                    fingerprint: "fp".into()
                },
                "stranger"
            ),
            Response::Error {
                code: ErrorCode::Forbidden,
                ..
            }
        ));
        // Approving an unknown fingerprint is not-found.
        assert!(matches!(
            core.handle(
                &Request::ApproveClient {
                    fingerprint: "ghost".into()
                },
                &fp
            ),
            Response::Error {
                code: ErrorCode::NotFound,
                ..
            }
        ));
    }

    #[test]
    fn revoke_takes_effect_immediately() {
        let (mut core, _dir, fp) = core_with_full_client();
        core.handle(&Request::Create {
            master_password: "pw".into(),
        }, &fp);
        let Response::PutSecret { reference } = put(&mut core, &fp, "b", "n", "v") else {
            panic!("put failed")
        };
        let cli = "cli-fingerprint";
        core.register_client(cli, "cli");
        core.handle(
            &Request::ApproveClient {
                fingerprint: cli.into(),
            },
            &fp,
        );
        assert!(matches!(get(&mut core, cli, &reference), Response::Secret { .. }));

        assert_eq!(
            core.handle(
                &Request::RevokeClient {
                    fingerprint: cli.into()
                },
                &fp
            ),
            Response::Ok
        );
        // Effective immediately: the next request finds no record.
        assert!(matches!(
            get(&mut core, cli, &reference),
            Response::Error {
                code: ErrorCode::Pending,
                ..
            }
        ));
    }

    #[test]
    fn every_secret_read_is_audited_including_denials() {
        let (mut core, dir, fp) = core_with_full_client();
        core.handle(&Request::Create {
            master_password: "pw".into(),
        }, &fp);
        let Response::PutSecret { reference } = put(&mut core, &fp, "b", "n", "v") else {
            panic!("put failed")
        };
        // One successful read, one not-found, one pending denial.
        get(&mut core, &fp, &reference);
        get(&mut core, &fp, "00000000-0000-4000-8000-000000000000/nope");
        get(&mut core, "unpaired-fp", &reference);

        let text = std::fs::read_to_string(dir.path().join(AUDIT_FILE)).unwrap();
        let entries: Vec<AuditEntry> = text
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].client, fp);
        assert_eq!(entries[0].reference, reference);
        assert_eq!(entries[0].result, "ok");
        assert!(entries[0].time > 0);
        assert_eq!(entries[1].result, "not-found");
        assert_eq!(entries[2].client, "unpaired-fp");
        assert_eq!(entries[2].result, "pending");
    }

    #[test]
    fn corrupt_clients_json_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("clients.json"), "{ not json").unwrap();
        let store = VaultStore::open(dir.path()).unwrap();
        let mut core = Core::boot(store, KdfParams::for_testing());
        // Fail closed: nothing is served, nothing is silently reset.
        for request in [
            Request::Status,
            Request::ApproveClient {
                fingerprint: "x".into(),
            },
        ] {
            assert!(matches!(
                core.handle(&request, "anyone"),
                Response::Error {
                    code: ErrorCode::Corrupt,
                    ..
                }
            ));
        }
        // The corrupt file is left untouched.
        assert_eq!(
            std::fs::read_to_string(dir.path().join("clients.json")).unwrap(),
            "{ not json"
        );
    }

    #[test]
    fn git_status_reflects_the_data_directory() {
        let (mut core, dir, fp) = core_with_full_client();
        // No repo: the grey logic sees "not initialized, no remote".
        assert_eq!(
            core.handle(&Request::GitStatus, &fp),
            Response::GitStatus {
                initialized: false,
                remote: None
            }
        );
        // Simulate what `git init` + `git remote add origin` leave behind.
        let dotgit = dir.path().join(".git");
        std::fs::create_dir(&dotgit).unwrap();
        std::fs::write(
            dotgit.join("config"),
            "[remote \"origin\"]\n\turl = git@gitea.local:me/vault.git\n",
        )
        .unwrap();
        assert_eq!(
            core.handle(&Request::GitStatus, &fp),
            Response::GitStatus {
                initialized: true,
                remote: Some("git@gitea.local:me/vault.git".into())
            }
        );
    }

    #[test]
    fn git_ops_are_management_ops_full_capability_only() {
        let (mut core, _dir, fp) = core_with_full_client();
        // A get-exposed client is refused every git op (ADR-0003
        // capability matrix: management ops are `full`-only).
        core.register_client("cli-fp", "cli");
        core.handle(
            &Request::ApproveClient {
                fingerprint: "cli-fp".into(),
            },
            &fp,
        );
        for request in [
            Request::GitInit,
            Request::GitSetRemote {
                remote: "r".into(),
            },
            Request::GitCommit {
                message: "m".into(),
            },
            Request::GitPull,
            Request::GitPush,
            Request::GitStatus,
        ] {
            assert!(
                matches!(
                    core.handle(&request, "cli-fp"),
                    Response::Error {
                        code: ErrorCode::Forbidden,
                        ..
                    }
                ),
                "{request:?} must be forbidden for a get-exposed client"
            );
            // …and for a pending client (pairing gate).
            assert!(
                matches!(
                    core.handle(&request, "stranger"),
                    Response::Error {
                        code: ErrorCode::Pending,
                        ..
                    }
                ),
                "{request:?} must be refused for a pending client"
            );
        }
    }

    #[test]
    fn git_ops_validate_arguments() {
        let (mut core, _dir, fp) = core_with_full_client();
        for request in [
            Request::GitSetRemote {
                remote: "  ".into(),
            },
            Request::GitCommit {
                message: String::new(),
            },
        ] {
            assert!(matches!(
                core.handle(&request, &fp),
                Response::Error {
                    code: ErrorCode::InvalidRequest,
                    ..
                }
            ));
        }
    }

    /// Real-git happy path through the dispatch (spec stories 31–33):
    /// init works before any vault exists (git is optional), commit
    /// captures the written vault, vault operations are unaffected.
    #[test]
    fn git_init_and_commit_through_dispatch_with_real_git() {
        if std::process::Command::new("git")
            .arg("--version")
            .output()
            .is_err()
        {
            eprintln!("git not installed; skipping real-git dispatch test");
            return;
        }
        let (mut core, dir, fp) = core_with_full_client();
        // Git first, vault later: init must not depend on a vault.
        let Response::GitOutput { exit_code, .. } = core.handle(&Request::GitInit, &fp) else {
            panic!("git-init must return GitOutput")
        };
        assert_eq!(exit_code, 0);
        assert_eq!(
            core.handle(&Request::GitStatus, &fp),
            Response::GitStatus {
                initialized: true,
                remote: None
            }
        );

        // Normal vault usage is entirely unaffected by the repo.
        assert_eq!(
            core.handle(
                &Request::Create {
                    master_password: "pw".into()
                },
                &fp
            ),
            Response::Ok
        );
        assert!(matches!(
            put(&mut core, &fp, "email", "api-key", "s3cr3t"),
            Response::PutSecret { .. }
        ));

        // Local commit identity for this repo only.
        for args in [
            &["config", "user.name", "viper test"][..],
            &["config", "user.email", "viper@test"][..],
        ] {
            assert!(std::process::Command::new("git")
                .args(args)
                .current_dir(dir.path())
                .output()
                .unwrap()
                .status
                .success());
        }
        let Response::GitOutput { exit_code, command, .. } = core.handle(
            &Request::GitCommit {
                message: "add email api-key".into(),
            },
            &fp,
        ) else {
            panic!("git-commit must return GitOutput")
        };
        assert_eq!(exit_code, 0);
        assert_eq!(command, "git add -A && git commit -m add email api-key");
        let log = std::process::Command::new("git")
            .args(["log", "--format=%s", "-1"])
            .current_dir(dir.path())
            .output()
            .unwrap();
        assert_eq!(String::from_utf8_lossy(&log.stdout).trim(), "add email api-key");
        // The vault file is what got committed.
        let show = std::process::Command::new("git")
            .args(["show", "--stat", "--format=", "HEAD"])
            .current_dir(dir.path())
            .output()
            .unwrap();
        assert!(String::from_utf8_lossy(&show.stdout).contains("vault.json"));
    }

    #[test]
    fn git_pull_failure_is_reported_verbatim_not_interpreted() {
        if std::process::Command::new("git")
            .arg("--version")
            .output()
            .is_err()
        {
            eprintln!("git not installed; skipping");
            return;
        }
        let (mut core, _dir, fp) = core_with_full_client();
        core.handle(&Request::GitInit, &fp);
        // Pull with no remote: git fails, the raw output reaches the
        // user (ADR-0002: viper does not detect or interpret this).
        let Response::GitOutput {
            exit_code, stderr, ..
        } = core.handle(&Request::GitPull, &fp)
        else {
            panic!("git-pull must return GitOutput")
        };
        assert_ne!(exit_code, 0);
        assert!(!stderr.is_empty());
    }

    #[test]
    fn create_twice_is_rejected() {
        let (mut core, _dir, fp) = core_with_full_client();
        core.handle(&Request::Create {
            master_password: "pw".into(),
        }, &fp);
        assert!(matches!(
            core.handle(&Request::Create {
                master_password: "pw".into()
            }, &fp),
            Response::Error {
                code: ErrorCode::VaultExists,
                ..
            }
        ));
    }

    #[test]
    fn get_before_create_reports_no_vault() {
        let (mut core, _dir, fp) = core_with_full_client();
        assert!(matches!(
            get(&mut core, &fp, "x/y"),
            Response::Error {
                code: ErrorCode::NoVault,
                ..
            }
        ));
    }

    #[test]
    fn duplicate_record_name_is_rejected() {
        let (mut core, _dir, fp) = core_with_full_client();
        core.handle(&Request::Create {
            master_password: "pw".into(),
        }, &fp);
        assert!(matches!(
            put(&mut core, &fp, "b", "n", "v1"),
            Response::PutSecret { .. }
        ));
        assert!(matches!(
            put(&mut core, &fp, "b", "n", "v2"),
            Response::Error {
                code: ErrorCode::Duplicate,
                ..
            }
        ));
    }

    #[test]
    fn unknown_reference_is_not_found() {
        let (mut core, _dir, fp) = core_with_full_client();
        core.handle(&Request::Create {
            master_password: "pw".into(),
        }, &fp);
        assert!(matches!(
            get(&mut core, &fp, "00000000-0000-4000-8000-000000000000/nope"),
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
        let shim = Identity::generate();
        shim.save(&dir.path().join("shim.identity")).unwrap();
        let fp = shim.fingerprint();
        let store = VaultStore::open(dir.path()).unwrap();
        let mut core = Core::boot(store, KdfParams::for_testing());
        core.register_client(&fp, "shim");
        core.handle(&Request::ApproveClient {
            fingerprint: fp.clone(),
        }, &fp);
        assert_eq!(core.state(), VaultState::Corrupt);
        // Iron rule 1: writes are refused and the bad file is untouched.
        assert!(matches!(
            core.handle(&Request::Create {
                master_password: "pw".into()
            }, &fp),
            Response::Error {
                code: ErrorCode::Corrupt,
                ..
            }
        ));
        assert!(matches!(
            get(&mut core, &fp, "x/y"),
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
        let shim = Identity::generate();
        shim.save(&dir.path().join("shim.identity")).unwrap();
        let fp = shim.fingerprint();
        let reference;
        {
            let store = VaultStore::open(dir.path()).unwrap();
            let mut core = Core::boot(store, KdfParams::for_testing());
            core.register_client(&fp, "shim");
            core.handle(&Request::ApproveClient {
                fingerprint: fp.clone(),
            }, &fp);
            core.handle(&Request::Create {
                master_password: "pw".into(),
            }, &fp);
            let Response::PutSecret { reference: r } = put(&mut core, &fp, "b", "n", "secret-value")
            else {
                panic!("put failed")
            };
            reference = r;
        }
        // Second boot (same dir): vault loads locked; pairing survived the
        // restart (clients.json); unlock + get work.
        let store = VaultStore::open(dir.path()).unwrap();
        let mut core = Core::boot(store, KdfParams::for_testing());
        assert_eq!(core.state(), VaultState::Locked);
        assert_eq!(
            core.handle(&Request::Unlock {
                master_password: "pw".into()
            }, &fp),
            Response::Ok
        );
        assert!(matches!(
            get(&mut core, &fp, &reference),
            Response::Secret { content, .. } if content == "secret-value"
        ));
    }
}
