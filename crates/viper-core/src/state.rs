//! Core runtime state: the in-memory model is the source of truth
//! (DESIGN.md §6.2); the vault file is a write-through snapshot. Key
//! material lives only in memory (best-effort `mlock`) and is zeroed on
//! lock (DESIGN.md §5, §7).

use viper_vault::crypto::{decrypt_field, encrypt_field, KdfParams, VaultKey};
use viper_vault::disk::VaultStore;
use viper_vault::model::{
    Account, Bookmark, BookmarkStatus, ExposureMode, LinkedInfo, MatchRule, SocketExposure, Tag,
    UrlRule, Vault, VaultRecord,
};
use viper_vault::plaintext::PlaintextExport;
use viper_vault::wire::{
    AccountCredentials, EntryRef, ErrorCode, ListBookmark, ListRecord, LinkedInfoInput,
    PromptInfo, RecordInput, RecordTemplate, Request, Response, TagInput, UnlockMode, VaultState,
};
use zeroize::Zeroizing;

use crate::audit::AuditLog;
use crate::clients::{self, Capability, ClientRegistry};
use crate::git;

/// Default token TTL: 8h (DESIGN.md §8, spec story 23).
pub const DEFAULT_TOKEN_TTL_MS: u64 = 8 * 3600 * 1000;

/// One non-blocking `get` attempt (DESIGN.md §7.4 queueing): either a
/// terminal wire response, or "queued" — the fetch waits for unlock or a
/// 🔔 decision. The daemon turns [`GetAttempt::Queued`] into a
/// connection-holding wait (bounded by `get --wait N`); single-attempt
/// callers (tests, embedded dispatch) get an immediate
/// `locked`/`approval-pending` error instead.
pub enum GetAttempt {
    Done(Response),
    Queued(QueueReason),
}

/// Why a fetch is queued.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QueueReason {
    /// Vault locked; the fetch resumes on unlock (§7.4).
    Locked,
    /// 🔔 record: a prompt awaits the user's decision in the extension.
    Prompt,
}

/// A 🔔 prompt raised by a `get-exposed` fetch (spec story 22). Coalesced
/// per (client, 条目引用): concurrent fetches of the same record by the
/// same client share one prompt — each authorization still issues exactly
/// one TTL-bound token.
struct PendingPrompt {
    info: PromptInfo,
    /// None while awaiting the user; Some(allow) once resolved. The
    /// waiting fetch consumes the decision (removing the entry).
    decision: Option<bool>,
}

/// Vault lifecycle states (DESIGN.md §6.3 iron rule 1, §7).
enum Runtime {
    /// No vault yet; awaiting creation (first run).
    NoVault,
    /// Vault exists; key material zeroed. Plaintext metadata stays
    /// readable; secret fetches QUEUE until unlock (§7.4).
    Locked(Vault),
    /// 待恢复态 (DESIGN.md §7.2): a PAM pass-through unlock in `login`
    /// mode derived a wrong key (the login password changed). Pure
    /// in-memory state — a core restart falls back to `Locked`. Behaves
    /// like `Locked` (metadata readable, fetches queue); a manual unlock
    /// with the current master password recovers it, the recovery
    /// contract (ADR-0001) is the last resort. Never a retry storm,
    /// never a new vault.
    RecoveryPending(Vault),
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
    /// Issued tokens (spec story 23): (client fingerprint, 条目引用) →
    /// expiry (epoch ms). In-memory ONLY (never persisted, never synced —
    /// stricter than the letter of DESIGN.md §8's "local files": memory is
    /// maximally local), wiped on lock and on boot.
    tokens: std::collections::HashMap<(String, String), u64>,
    /// 🔔 prompts awaiting (or holding) a user decision; wiped on lock.
    prompts: Vec<PendingPrompt>,
    /// Token TTL in milliseconds ([`DEFAULT_TOKEN_TTL_MS`] = 8h). The
    /// daemon overrides it from `VIPER_TOKEN_TTL_MS` (test-only knob, same
    /// accepted boundary as `VIPER_KDF_PROFILE`).
    token_ttl_ms: u64,
    /// The configured unlock mode (DESIGN.md §7, GLOSSARY 解锁模式),
    /// loaded once at boot from `unlock.mode`, updated by
    /// `set-unlock-mode`, reported in `status`.
    unlock_mode: UnlockMode,
    /// The config file `set-unlock-mode` writes (DESIGN.md §7/§11.3).
    unlock_mode_path: std::path::PathBuf,
}

impl Core {
    /// Boot the core over an opened store: load the vault if present
    /// (locked — no key yet); a parse failure enters the read-only error
    /// state (iron rule 1). Also loads the per-device security records
    /// (`clients.json`, `audit.log`) from the data directory. The unlock
    /// mode defaults to `manual` (the only pre-v1.1 mode); the daemon
    /// boots with [`Self::boot_with_mode`] using the configured value.
    pub fn boot(store: VaultStore, kdf_for_create: KdfParams) -> Self {
        Self::boot_with_mode(
            store,
            kdf_for_create,
            UnlockMode::Manual,
            viper_vault::paths::unlock_mode_path(),
        )
    }

    /// As [`Self::boot`], with an explicit unlock mode (DESIGN.md §7) and
    /// the config file `set-unlock-mode` writes (tests use temp paths).
    pub fn boot_with_mode(
        store: VaultStore,
        kdf_for_create: KdfParams,
        unlock_mode: UnlockMode,
        unlock_mode_path: std::path::PathBuf,
    ) -> Self {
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
                (ClientRegistry::empty(store.dir()), Some(e.to_string()))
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
            tokens: std::collections::HashMap::new(),
            prompts: Vec::new(),
            token_ttl_ms: DEFAULT_TOKEN_TTL_MS,
            unlock_mode,
            unlock_mode_path,
        }
    }

    /// Override the token TTL (test-only knob behind
    /// `VIPER_TOKEN_TTL_MS`; production keeps the 8h default).
    pub fn set_token_ttl_ms(&mut self, ms: u64) {
        self.token_ttl_ms = ms;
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
            Runtime::Locked(vault) | Runtime::RecoveryPending(vault) => vault,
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

    /// The current unlock mode (DESIGN.md §7) — read by the logind
    /// watcher on every poll so a mode switch takes effect immediately.
    pub fn unlock_mode(&self) -> UnlockMode {
        self.unlock_mode
    }

    /// Current state for [`Response::Status`].
    pub fn state(&self) -> VaultState {
        match &self.runtime {
            Runtime::NoVault => VaultState::NoVault,
            Runtime::Locked(_) => VaultState::Locked,
            Runtime::RecoveryPending(_) => VaultState::RecoveryPending,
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
        // Out-of-band pairing administration (list/approve/revoke) is
        // reachable from ANY same-UID local client, regardless of pairing
        // state or capability — before the pairing gate. Justification
        // (review fix 2, ticket 03): the capability matrix is a
        // MANAGEMENT boundary, not a security boundary (ADR-0003); every
        // caller reaching this dispatch is already a verified same-UID
        // local peer (the daemon checks peercred, DESIGN.md §3; same-UID
        // malware is outside the threat model, §13). Requiring an
        // approved `full` caller here added no security but made
        // `viper-cli pairing approve/revoke` unusable after the
        // bootstrap, because cli identities can only ever approve as
        // `get-exposed`. The vault itself stays gated: everything below
        // still requires an approved client.
        match request {
            Request::ApproveClient { fingerprint } => {
                return self.approve_client(client, fingerprint)
            }
            Request::RevokeClient { fingerprint } => return self.revoke_client(client, fingerprint),
            Request::ListClients => return self.list_clients(),
            // `set-unlock-mode` (DESIGN.md §7): reachable from ANY same-UID
            // local client, same justification as the pairing-admin ops
            // above — and for `login` the key verification inside
            // [`Self::set_unlock_mode`] is itself the authorization proof
            // (only the master-password holder can pass it). `manual` is
            // always a safe fallback.
            Request::SetUnlockMode { mode, master_password } => {
                return self.set_unlock_mode(*mode, master_password)
            }
            _ => {}
        }
        // Pairing gate: pending (or unknown) clients get NOTHING.
        let Some(capability) = self.clients.capability_of(client) else {
            if let Request::Get { reference, .. } = request {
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
        // Capability matrix (ADR-0003): `get-exposed` clients may `get`
        // by 条目引用 only — no list/enumeration, no management;
        // `session-unlock` clients (the PAM channel, DESIGN.md §7.2) may
        // only `status` and `unlock` — no secret reads at all.
        let allowed = match capability {
            Capability::Full => true,
            Capability::GetExposed => matches!(request, Request::Status | Request::Get { .. }),
            Capability::SessionUnlock => {
                matches!(request, Request::Status | Request::Unlock { .. })
            }
        };
        if !allowed {
            let message = match capability {
                Capability::Full => unreachable!("full clients are never refused"),
                Capability::GetExposed => {
                    "client capability is get-exposed: only `get` by 条目引用 is allowed \
                     (no list, no management operations)"
                        .to_string()
                }
                Capability::SessionUnlock => {
                    "client capability is session-unlock: only `status` and `unlock` are \
                     allowed (the PAM channel never reads secrets)"
                        .to_string()
                }
            };
            return error(ErrorCode::Forbidden, message);
        }
        match request {
            Request::Status => Response::Status {
                state: self.state(),
                unlock_mode: self.unlock_mode,
            },
            Request::Create { master_password } => self.create(master_password),
            Request::Unlock { master_password } => self.unlock(master_password, capability),
            Request::Lock => self.lock(),
            Request::PutSecret {
                bookmark_title,
                record_name,
                content,
            } => self.put_secret(bookmark_title, record_name, content),
            Request::Get { reference, .. } => {
                // Single-attempt path (embedded dispatch, unit tests):
                // the policy engine never blocks; a queued fetch is
                // reported with its queue reason. The daemon intercepts
                // `get` BEFORE this dispatch and holds the connection
                // instead (§7.4 queueing via `handle_get`).
                match self.get_attempt(reference, client, capability) {
                    GetAttempt::Done(response) => response,
                    GetAttempt::Queued(QueueReason::Locked) => {
                        if matches!(&self.runtime, Runtime::RecoveryPending(_)) {
                            error(
                                ErrorCode::RecoveryPending,
                                format!(
                                    "vault is in the 待恢复 state (the login password changed); \
                                     the fetch of {reference} queues until a manual unlock"
                                ),
                            )
                        } else {
                            error(
                                ErrorCode::Locked,
                                format!(
                                    "vault is locked; the fetch of {reference} queues until unlock \
                                     (`viper-cli get` blocks; `--wait N` bounds the wait)"
                                ),
                            )
                        }
                    }
                    GetAttempt::Queued(QueueReason::Prompt) => error(
                        ErrorCode::ApprovalPending,
                        format!("fetch of {reference} awaits a 🔔 decision in the extension"),
                    ),
                }
            }
            Request::PendingPrompts => self.pending_prompts(),
            Request::ResolvePrompt { id, allow } => self.resolve_prompt(id, *allow),
            Request::List => self.list(),
            Request::CreateBookmark {
                title,
                remarks,
                tags,
                linked_infos,
                urls,
            } => self.create_bookmark(title, remarks, tags, linked_infos, urls),
            Request::UpdateBookmark {
                bookmark_id,
                title,
                remarks,
                tags,
                linked_infos,
                urls,
            } => self.update_bookmark(bookmark_id, title, remarks, tags, linked_infos, urls),
            Request::SetBookmarkStatus {
                bookmark_id,
                status,
            } => self.set_bookmark_status(bookmark_id, *status),
            Request::DeleteBookmark { bookmark_id } => self.delete_bookmark(bookmark_id),
            Request::CreateRecord { bookmark_id, record } => {
                self.create_record(bookmark_id, record)
            }
            Request::UpdateRecord {
                bookmark_id,
                name,
                record,
            } => self.update_record(bookmark_id, name, record),
            Request::DeleteRecord { bookmark_id, name } => self.delete_record(bookmark_id, name),
            Request::SetSocketExposure {
                bookmark_id,
                name,
                exposure,
            } => self.set_socket_exposure(bookmark_id, name, exposure),
            Request::Touch { bookmark_id } => self.touch(bookmark_id),
            Request::GetSettings => self.get_settings(),
            Request::SetSettings { auto_archive_days } => self.set_settings(*auto_archive_days),
            Request::ReadAudit { limit } => self.read_audit(*limit),
            Request::CreateTag { name, color } => self.create_tag(name, color),
            Request::UpdateTag { id, name, color } => self.update_tag(id, name, color),
            Request::DeleteTag { id } => self.delete_tag(id),
            Request::CreateLinkedInfo { name, value } => self.create_linked_info(name, value),
            Request::UpdateLinkedInfo { id, name, value } => {
                self.update_linked_info(id, name, value)
            }
            Request::DeleteLinkedInfo { id } => self.delete_linked_info(id),
            // Account writes are NOT audited (secret READS only —
            // consistent with save-login).
            Request::CreateAccount {
                bookmark_id,
                username,
                password,
            } => self.create_account(bookmark_id, username, password),
            Request::UpdateAccount {
                bookmark_id,
                username,
                password,
            } => self.update_account(bookmark_id, username, password),
            Request::DeleteAccount {
                bookmark_id,
                username,
            } => self.delete_account(bookmark_id, username),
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
            // Full local sync state for the wui three-button UI (dirty +
            // ahead/behind, computed locally — no network).
            Request::GitSyncStatus => {
                match git::sync_status(&self.git_bin, self.store.dir()) {
                    Ok(s) => Response::GitSyncStatus {
                        initialized: s.initialized,
                        remote_configured: s.remote_configured,
                        dirty: s.dirty,
                        ahead: s.ahead,
                        behind: s.behind,
                    },
                    Err(e) => error(
                        ErrorCode::Internal,
                        format!("failed to run git ({e}); is git installed?"),
                    ),
                }
            }
            // Read-only fetch (ADR-0002 修正: the ONLY automatic network
            // git op; fired once by the manage UI on open).
            Request::GitFetch => self.git_response(git::fetch(&self.git_bin, self.store.dir())),
            // Autofill (ticket 08): a secret read — audited per account,
            // like `get`.
            Request::GetAccounts { bookmark_id } => {
                let response = self.get_accounts(bookmark_id);
                match &response {
                    Response::Accounts { accounts, .. } => {
                        // Autofill is a use: refresh 使用 时间 (lastUsedAt,
                        // GLOSSARY) — it drives 自动归档.
                        self.touch_internal(bookmark_id);
                        for account in accounts {
                            // Audit reference shape (spec story 25 wants
                            // 条目引用-shaped references for secret reads):
                            // accounts are not records and carry no record
                            // name — within a bookmark the USERNAME is the
                            // account's unique handle (SaveLogin updates a
                            // repeated username in place), so the reference
                            // is `<bookmark-id>/<username>`.
                            let reference = format!("{bookmark_id}/{}", account.username);
                            self.audit(client, &reference, "ok");
                        }
                    }
                    Response::Error { code, .. } => {
                        let reference = format!("{bookmark_id}/accounts");
                        self.audit(client, &reference, code.as_str());
                    }
                    _ => {}
                }
                response
            }
            // Save interception (spec stories 13, 17): the automatic path —
            // clashing titles are deduped, capture never blocks on naming.
            Request::SaveLogin {
                bookmark_id,
                title,
                url,
                match_,
                username,
                password,
            } => self.save_login(
                bookmark_id.as_deref(),
                title.as_deref(),
                url,
                *match_,
                username,
                password,
            ),
            // Plaintext export / import + 恢复合同 (spec stories 30,
            // 36–39; ADR-0001; ticket 11). Management ops — the
            // capability matrix above already restricts them to `full`
            // clients. All three are audited.
            Request::ExportPlaintext => self.export_plaintext(client),
            Request::ImportPlaintext { json } => self.import_plaintext(client, json),
            Request::DestroyVault => self.destroy_vault(client),
            Request::ApproveClient { .. }
            | Request::RevokeClient { .. }
            | Request::ListClients
            | Request::SetUnlockMode { .. } => {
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

    /// List the pairing registry (`viper-cli pairing list`): fingerprints,
    /// self-reported names, pairing states and bound capabilities, so the
    /// user can discover pending fingerprints to approve.
    fn list_clients(&self) -> Response {
        Response::Clients {
            clients: self
                .clients
                .list()
                .map(|(fingerprint, record)| {
                    viper_vault::wire::ClientInfo {
                        fingerprint: fingerprint.to_string(),
                        name: record.name.clone(),
                        state: match record.state {
                            clients::ClientState::Pending => "pending".to_string(),
                            clients::ClientState::Approved => "approved".to_string(),
                        },
                        capability: record.capability.map(|c| match c {
                            Capability::Full => "full".to_string(),
                            Capability::GetExposed => "get-exposed".to_string(),
                            Capability::SessionUnlock => "session-unlock".to_string(),
                        }),
                    }
                })
                .collect(),
        }
    }

    /// Approve a registered client. The capability is derived by the
    /// core from the shim.identity key file (ADR-0003) — never claimed
    /// by the caller: only the shim's dedicated identity approves as
    /// `full`; everything else is `get-exposed`.
    fn approve_client(&mut self, _caller: &str, target: &str) -> Response {
        let shim = clients::shim_fingerprint(self.store.dir());
        let pam = clients::pam_fingerprint(self.store.dir());
        let capability = if shim.as_deref() == Some(target) {
            Capability::Full
        } else if pam.as_deref() == Some(target) {
            Capability::SessionUnlock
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

    fn revoke_client(&mut self, _caller: &str, target: &str) -> Response {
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
    /// while locked (DESIGN.md §7.4: titles/URLs/tags/remarks stay
    /// listable/searchable; ciphertext fields never appear here).
    fn list(&self) -> Response {
        let vault = match &self.runtime {
            Runtime::Locked(vault) | Runtime::RecoveryPending(vault) => vault,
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
                .map(|b| list_bookmark(vault, b))
                .collect(),
        }
    }

    /// The mutable runtime or a refusal response: every write requires an
    /// unlocked vault (locked vaults serve plaintext metadata only, §7.4).
    fn unlocked_mut(&mut self) -> Result<&mut Unlocked, Response> {
        match &mut self.runtime {
            Runtime::Unlocked(u) => Ok(u),
            Runtime::Locked(_) => Err(error(ErrorCode::Locked, "vault is locked; unlock first")),
            Runtime::RecoveryPending(_) => Err(error(
                ErrorCode::RecoveryPending,
                "vault is in the 待恢复 state: the login password no longer derives the key;                  unlock manually with the current master password                  (or follow the recovery contract, ADR-0001)",
            )),
            Runtime::NoVault => {
                Err(error(ErrorCode::NoVault, "no vault exists; create one first"))
            }
            Runtime::Corrupt(m) => Err(error(
                ErrorCode::Corrupt,
                format!("vault is in the read-only error state: {m}"),
            )),
        }
    }

    /// Write-through (DESIGN.md §6.2): flush the in-memory model to disk.
    /// Iron rule 2: a failed write keeps the in-memory change; the core
    /// keeps serving, reports the error, and retries (see flush_if_dirty).
    /// Returns the error response to surface, or None on success.
    fn write_through(&mut self) -> Option<Response> {
        let vault = match &self.runtime {
            Runtime::Unlocked(u) => &u.vault,
            Runtime::Locked(vault) | Runtime::RecoveryPending(vault) => vault,
            Runtime::NoVault | Runtime::Corrupt(_) => return None,
        };
        match self.store.store(vault) {
            Ok(()) => {
                self.dirty = false;
                None
            }
            Err(e) => {
                self.dirty = true;
                Some(error(
                    ErrorCode::DiskWrite,
                    format!(
                        "change is in memory but the disk write failed: {e}; \
                         core keeps serving from memory and retries"
                    ),
                ))
            }
        }
    }

    /// Resolve tag inputs into global `tags` entries (creating missing ids)
    /// and return the ids to reference from the bookmark.
    fn resolve_tags(vault: &mut Vault, inputs: &[TagInput]) -> Vec<String> {
        let mut ids = Vec::with_capacity(inputs.len());
        for input in inputs {
            let id = input.id.clone().unwrap_or_else(viper_vault::model::new_uuid);
            match vault.tags.iter_mut().find(|t| t.id == id) {
                Some(t) => {
                    t.name = input.name.clone();
                    t.color = input.color.clone();
                }
                None => vault.tags.push(Tag {
                    id: id.clone(),
                    name: input.name.clone(),
                    color: input.color.clone(),
                }),
            }
            ids.push(id);
        }
        ids
    }

    /// As [`Self::resolve_tags`] for linked infos.
    fn resolve_linked_infos(vault: &mut Vault, inputs: &[LinkedInfoInput]) -> Vec<String> {
        let mut ids = Vec::with_capacity(inputs.len());
        for input in inputs {
            let id = input.id.clone().unwrap_or_else(viper_vault::model::new_uuid);
            match vault.linked_infos.iter_mut().find(|l| l.id == id) {
                Some(l) => {
                    l.name = input.name.clone();
                    l.value = input.value.clone();
                }
                None => vault.linked_infos.push(LinkedInfo {
                    id: id.clone(),
                    name: input.name.clone(),
                    value: input.value.clone(),
                }),
            }
            ids.push(id);
        }
        ids
    }

    fn create_bookmark(
        &mut self,
        title: &str,
        remarks: &str,
        tags: &[TagInput],
        linked_infos: &[LinkedInfoInput],
        urls: &[UrlRule],
    ) -> Response {
        if title.is_empty() {
            return error(ErrorCode::InvalidRequest, "bookmark title must be non-empty");
        }
        let unlocked = match self.unlocked_mut() {
            Ok(u) => u,
            Err(response) => return response,
        };
        let now = now_ms();
        let vault = &mut unlocked.vault;
        let mut bookmark = Bookmark::new(viper_vault::model::new_uuid(), title.to_string(), now);
        bookmark.remarks = remarks.to_string();
        bookmark.tags = Self::resolve_tags(vault, tags);
        bookmark.linked_infos = Self::resolve_linked_infos(vault, linked_infos);
        bookmark.urls = urls.to_vec();
        let bookmark_id = bookmark.id.clone();
        // Global title uniqueness (active + archived, DESIGN.md §4).
        if let Err(e) = vault.add_bookmark(bookmark) {
            return error(ErrorCode::Duplicate, e.to_string());
        }
        match self.write_through() {
            Some(response) => response,
            None => Response::BookmarkCreated { bookmark_id },
        }
    }

    fn update_bookmark(
        &mut self,
        bookmark_id: &str,
        title: &str,
        remarks: &str,
        tags: &[TagInput],
        linked_infos: &[LinkedInfoInput],
        urls: &[UrlRule],
    ) -> Response {
        if title.is_empty() {
            return error(ErrorCode::InvalidRequest, "bookmark title must be non-empty");
        }
        let unlocked = match self.unlocked_mut() {
            Ok(u) => u,
            Err(response) => return response,
        };
        let vault = &mut unlocked.vault;
        // Global title uniqueness, excluding the bookmark being renamed.
        if vault
            .bookmarks
            .iter()
            .any(|b| b.title == title && b.id != bookmark_id)
        {
            return error(
                ErrorCode::Duplicate,
                format!("bookmark title {title:?} already exists"),
            );
        }
        let tag_ids = Self::resolve_tags(vault, tags);
        let info_ids = Self::resolve_linked_infos(vault, linked_infos);
        let Some(bookmark) = vault.bookmarks.iter_mut().find(|b| b.id == bookmark_id) else {
            return error(
                ErrorCode::NotFound,
                format!("no bookmark with id {bookmark_id:?}"),
            );
        };
        bookmark.title = title.to_string();
        bookmark.remarks = remarks.to_string();
        bookmark.tags = tag_ids;
        bookmark.linked_infos = info_ids;
        bookmark.urls = urls.to_vec();
        let now = now_ms();
        bookmark.updated_at = now;
        // Editing is also a use (GLOSSARY lastUsedAt): wui lists and
        // 自动归档 must observe the same write-through timestamp.
        bookmark.last_used_at = now;
        match self.write_through() {
            Some(response) => response,
            None => Response::Ok,
        }
    }

    fn set_bookmark_status(&mut self, bookmark_id: &str, status: BookmarkStatus) -> Response {
        let unlocked = match self.unlocked_mut() {
            Ok(u) => u,
            Err(response) => return response,
        };
        let Some(bookmark) = unlocked
            .vault
            .bookmarks
            .iter_mut()
            .find(|b| b.id == bookmark_id)
        else {
            return error(
                ErrorCode::NotFound,
                format!("no bookmark with id {bookmark_id:?}"),
            );
        };
        bookmark.status = status;
        bookmark.updated_at = now_ms();
        match self.write_through() {
            Some(response) => response,
            None => Response::Ok,
        }
    }

    fn delete_bookmark(&mut self, bookmark_id: &str) -> Response {
        let unlocked = match self.unlocked_mut() {
            Ok(u) => u,
            Err(response) => return response,
        };
        let before = unlocked.vault.bookmarks.len();
        unlocked.vault.bookmarks.retain(|b| b.id != bookmark_id);
        if unlocked.vault.bookmarks.len() == before {
            return error(
                ErrorCode::NotFound,
                format!("no bookmark with id {bookmark_id:?}"),
            );
        }
        match self.write_through() {
            Some(response) => response,
            None => Response::Ok,
        }
    }

    fn create_record(&mut self, bookmark_id: &str, input: &RecordInput) -> Response {
        if input.name().is_empty() {
            return error(ErrorCode::InvalidRequest, "record name must be non-empty");
        }
        let unlocked = match self.unlocked_mut() {
            Ok(u) => u,
            Err(response) => return response,
        };
        let record = match build_record(&unlocked.key, input) {
            Ok(r) => r,
            Err(response) => return response,
        };
        let Some(bookmark) = unlocked
            .vault
            .bookmarks
            .iter_mut()
            .find(|b| b.id == bookmark_id)
        else {
            return error(
                ErrorCode::NotFound,
                format!("no bookmark with id {bookmark_id:?}"),
            );
        };
        // Per-bookmark record name uniqueness (DESIGN.md §4).
        if let Err(e) = bookmark.add_record(record) {
            return error(ErrorCode::Duplicate, e.to_string());
        }
        bookmark.updated_at = now_ms();
        let reference = EntryRef {
            bookmark_id: bookmark_id.to_string(),
            record_name: input.name().to_string(),
        }
        .to_string();
        match self.write_through() {
            Some(response) => response,
            None => Response::RecordCreated { reference },
        }
    }

    fn update_record(&mut self, bookmark_id: &str, name: &str, input: &RecordInput) -> Response {
        if input.name().is_empty() {
            return error(ErrorCode::InvalidRequest, "record name must be non-empty");
        }
        let unlocked = match self.unlocked_mut() {
            Ok(u) => u,
            Err(response) => return response,
        };
        let record = match build_record(&unlocked.key, input) {
            Ok(r) => r,
            Err(response) => return response,
        };
        let Some(bookmark) = unlocked
            .vault
            .bookmarks
            .iter_mut()
            .find(|b| b.id == bookmark_id)
        else {
            return error(
                ErrorCode::NotFound,
                format!("no bookmark with id {bookmark_id:?}"),
            );
        };
        // A rename must not collide with a sibling record.
        if input.name() != name
            && bookmark.records.iter().any(|r| r.name() == input.name())
        {
            return error(
                ErrorCode::Duplicate,
                format!(
                    "record name {:?} already exists in bookmark {bookmark_id:?}",
                    input.name()
                ),
            );
        }
        let Some(slot) = bookmark.records.iter_mut().find(|r| r.name() == name) else {
            return error(
                ErrorCode::NotFound,
                format!("no record {name:?} in bookmark {bookmark_id:?}"),
            );
        };
        *slot = record;
        bookmark.updated_at = now_ms();
        match self.write_through() {
            Some(response) => response,
            None => Response::Ok,
        }
    }

    fn delete_record(&mut self, bookmark_id: &str, name: &str) -> Response {
        let unlocked = match self.unlocked_mut() {
            Ok(u) => u,
            Err(response) => return response,
        };
        let Some(bookmark) = unlocked
            .vault
            .bookmarks
            .iter_mut()
            .find(|b| b.id == bookmark_id)
        else {
            return error(
                ErrorCode::NotFound,
                format!("no bookmark with id {bookmark_id:?}"),
            );
        };
        let before = bookmark.records.len();
        bookmark.records.retain(|r| r.name() != name);
        if bookmark.records.len() == before {
            return error(
                ErrorCode::NotFound,
                format!("no record {name:?} in bookmark {bookmark_id:?}"),
            );
        }
        bookmark.updated_at = now_ms();
        match self.write_through() {
            Some(response) => response,
            None => Response::Ok,
        }
    }

    /// 三态开关 (spec story 15): ⛔ deny / 🔔 ask / ✅ allow whitelisted
    /// client fingerprints. Only meaningful on secret/ssh-key records.
    fn set_socket_exposure(
        &mut self,
        bookmark_id: &str,
        name: &str,
        exposure: &SocketExposure,
    ) -> Response {
        if exposure.mode == ExposureMode::Allow && exposure.clients.is_empty() {
            return error(
                ErrorCode::InvalidRequest,
                "socketExposure mode allow requires a non-empty client whitelist",
            );
        }
        let unlocked = match self.unlocked_mut() {
            Ok(u) => u,
            Err(response) => return response,
        };
        let Some(bookmark) = unlocked
            .vault
            .bookmarks
            .iter_mut()
            .find(|b| b.id == bookmark_id)
        else {
            return error(
                ErrorCode::NotFound,
                format!("no bookmark with id {bookmark_id:?}"),
            );
        };
        let Some(record) = bookmark.records.iter_mut().find(|r| r.name() == name) else {
            return error(
                ErrorCode::NotFound,
                format!("no record {name:?} in bookmark {bookmark_id:?}"),
            );
        };
        match record {
            VaultRecord::Secret {
                socket_exposure, ..
            }
            | VaultRecord::SshKey {
                socket_exposure, ..
            } => *socket_exposure = exposure.clone(),
            VaultRecord::Note { .. } => {
                return error(
                    ErrorCode::InvalidRequest,
                    "socketExposure applies to secret/ssh-key records only, not notes",
                )
            }
        }
        bookmark.updated_at = now_ms();
        match self.write_through() {
            Some(response) => response,
            None => Response::Ok,
        }
    }

    /// The explicit `touch` op: refresh 使用 时间 (`lastUsedAt`, GLOSSARY)
    /// — the extension fires it when a bookmark is opened in the browser
    /// or added to a tab group. A usage signal, not a content edit:
    /// `updatedAt` is deliberately NOT bumped (vipper's saveBookmark bumps
    /// both; viper reserves `updatedAt` for edits so 自动归档 bookkeeping
    /// stays out of the modification timestamp). Write-through.
    fn touch(&mut self, bookmark_id: &str) -> Response {
        {
            let unlocked = match self.unlocked_mut() {
                Ok(u) => u,
                Err(response) => return response,
            };
            let Some(bookmark) = unlocked
                .vault
                .bookmarks
                .iter_mut()
                .find(|b| b.id == bookmark_id)
            else {
                return error(
                    ErrorCode::NotFound,
                    format!("no bookmark with id {bookmark_id:?}"),
                );
            };
            bookmark.last_used_at = now_ms();
        }
        match self.write_through() {
            Some(response) => response,
            None => Response::Ok,
        }
    }

    /// Auto-touch on implicit use paths (`get`, `get-accounts`): same
    /// refresh as [`Self::touch`], but a failed write is swallowed (it
    /// marks the core dirty and the iron-rule-2 flush loop retries) —
    /// bookkeeping must never turn a successful serve into an error.
    fn touch_internal(&mut self, bookmark_id: &str) {
        let touched = match &mut self.runtime {
            Runtime::Unlocked(unlocked) => match unlocked
                .vault
                .bookmarks
                .iter_mut()
                .find(|b| b.id == bookmark_id)
            {
                Some(bookmark) => {
                    bookmark.last_used_at = now_ms();
                    true
                }
                None => false,
            },
            // get/get-accounts only serve from the unlocked state.
            _ => false,
        };
        if touched {
            let _ = self.write_through();
        }
    }

    /// The vault.json settings key for the 自动归档 threshold (days, 0 =
    /// off). Settings live in the vault and sync with it (confirmed
    /// design).
    const SETTINGS_AUTO_ARCHIVE_DAYS: &'static str = "autoArchiveDays";

    /// The configured 自动归档 threshold in days (0 = off) in the current
    /// vault state, if any vault exists.
    fn auto_archive_days(&self) -> Option<u64> {
        let vault = match &self.runtime {
            Runtime::Locked(vault) | Runtime::RecoveryPending(vault) => vault,
            Runtime::Unlocked(u) => &u.vault,
            Runtime::NoVault | Runtime::Corrupt(_) => return None,
        };
        Some(
            vault
                .settings
                .get(Self::SETTINGS_AUTO_ARCHIVE_DAYS)
                .and_then(|v| v.as_u64())
                .unwrap_or(0),
        )
    }

    /// `get-settings`: plaintext metadata, readable while locked (§7.4).
    fn get_settings(&self) -> Response {
        match self.auto_archive_days() {
            Some(auto_archive_days) => Response::Settings { auto_archive_days },
            None => match &self.runtime {
                Runtime::NoVault => error(ErrorCode::NoVault, "no vault exists; create one first"),
                Runtime::Corrupt(m) => error(
                    ErrorCode::Corrupt,
                    format!("vault is in the read-only error state: {m}"),
                ),
                // auto_archive_days() is Some in the vault states.
                _ => unreachable!(),
            },
        }
    }

    /// `set-settings`: a vault write (unlocked only), write-through.
    fn set_settings(&mut self, auto_archive_days: u64) -> Response {
        {
            let unlocked = match self.unlocked_mut() {
                Ok(u) => u,
                Err(response) => return response,
            };
            unlocked.vault.settings.insert(
                Self::SETTINGS_AUTO_ARCHIVE_DAYS.to_string(),
                auto_archive_days.into(),
            );
        }
        match self.write_through() {
            Some(response) => response,
            None => Response::Ok,
        }
    }

    /// One 自动归档 pass (GLOSSARY; vipper `autoArchive()` port): archive
    /// (active → archived) every bookmark whose `lastUsedAt` is older
    /// than `autoArchiveDays`. `0` = off and MUST short-circuit (with the
    /// cutoff at `now`, the pass would archive everything).
    ///
    /// Runs in the locked state too — archiving flips a plaintext status
    /// flag and needs no key — which is what allows the scheduler's
    /// startup run (the vault boots locked). Write-through when anything
    /// changed; every non-off run is audit-logged with the count as
    /// `$auto-archive` (client `$core`). Returns the archived count.
    pub fn run_auto_archive(&mut self) -> usize {
        let Some(days) = self.auto_archive_days() else {
            return 0;
        };
        if days == 0 {
            return 0; // off: short-circuit BEFORE computing any cutoff
        }
        let cutoff = now_ms().saturating_sub(days.saturating_mul(86_400_000));
        let vault = match &mut self.runtime {
            Runtime::Locked(vault) | Runtime::RecoveryPending(vault) => vault,
            Runtime::Unlocked(u) => &mut u.vault,
            Runtime::NoVault | Runtime::Corrupt(_) => return 0,
        };
        let mut archived = 0usize;
        for bookmark in &mut vault.bookmarks {
            if bookmark.status == BookmarkStatus::Active && bookmark.last_used_at < cutoff {
                bookmark.status = BookmarkStatus::Archived;
                archived += 1;
            }
        }
        if archived > 0 {
            // Iron rule 2: a failed write marks the core dirty and the
            // flush loop retries; the scheduler must not fail over it.
            let _ = self.write_through();
        }
        self.audit("$core", "$auto-archive", &format!("archived:{archived}"));
        archived
    }

    /// `read-audit` (spec story 26): the rolling log's last `limit`
    /// entries, newest first. A per-device security record — served in
    /// any vault state; `full` capability only (the capability matrix
    /// keeps get-exposed clients out).
    fn read_audit(&self, limit: u32) -> Response {
        Response::Audit {
            entries: self
                .audit
                .latest(limit as usize)
                .into_iter()
                .map(|e| viper_vault::wire::AuditEntryInfo {
                    time: e.time,
                    client: e.client,
                    reference: e.reference,
                    result: e.result,
                })
                .collect(),
        }
    }

    /// Create a global tag (management table). Tag names are globally
    /// unique — `duplicate` on a clash (manual paths never dedup
    /// silently, spec story 12 analog).
    fn create_tag(&mut self, name: &str, color: &str) -> Response {
        if name.is_empty() {
            return error(ErrorCode::InvalidRequest, "tag name must be non-empty");
        }
        let id = viper_vault::model::new_uuid();
        {
            let unlocked = match self.unlocked_mut() {
                Ok(u) => u,
                Err(response) => return response,
            };
            if unlocked.vault.tags.iter().any(|t| t.name == name) {
                return error(ErrorCode::Duplicate, format!("tag {name:?} already exists"));
            }
            unlocked.vault.tags.push(Tag {
                id: id.clone(),
                name: name.to_string(),
                color: color.to_string(),
            });
        }
        match self.write_through() {
            Some(response) => response,
            None => Response::TagCreated { id },
        }
    }

    /// Replace a tag's name/color (rename: global uniqueness re-checked
    /// excluding the tag itself).
    fn update_tag(&mut self, id: &str, name: &str, color: &str) -> Response {
        if name.is_empty() {
            return error(ErrorCode::InvalidRequest, "tag name must be non-empty");
        }
        {
            let unlocked = match self.unlocked_mut() {
                Ok(u) => u,
                Err(response) => return response,
            };
            if unlocked
                .vault
                .tags
                .iter()
                .any(|t| t.name == name && t.id != id)
            {
                return error(ErrorCode::Duplicate, format!("tag {name:?} already exists"));
            }
            let Some(tag) = unlocked.vault.tags.iter_mut().find(|t| t.id == id) else {
                return error(ErrorCode::NotFound, format!("no tag with id {id:?}"));
            };
            tag.name = name.to_string();
            tag.color = color.to_string();
        }
        match self.write_through() {
            Some(response) => response,
            None => Response::Ok,
        }
    }

    /// Delete a tag. REJECTED while any bookmark still references it
    /// (vipper's `assertNotReferenced` semantics): silently stripping the
    /// id from bookmarks would destroy classification the user never asked
    /// to lose. The manage UI disables the affordance and shows the
    /// referencing count, so this error is a defensive backstop.
    fn delete_tag(&mut self, id: &str) -> Response {
        {
            let unlocked = match self.unlocked_mut() {
                Ok(u) => u,
                Err(response) => return response,
            };
            let referenced = unlocked
                .vault
                .bookmarks
                .iter()
                .filter(|b| b.tags.iter().any(|t| t == id))
                .count();
            if referenced > 0 {
                return error(
                    ErrorCode::InvalidRequest,
                    format!("tag is referenced by {referenced} bookmark(s); remove it from those bookmarks first"),
                );
            }
            let before = unlocked.vault.tags.len();
            unlocked.vault.tags.retain(|t| t.id != id);
            if unlocked.vault.tags.len() == before {
                return error(ErrorCode::NotFound, format!("no tag with id {id:?}"));
            }
        }
        match self.write_through() {
            Some(response) => response,
            None => Response::Ok,
        }
    }

    /// Create a global linked info (management table); names are globally
    /// unique. `value` stays plaintext (DESIGN.md §5).
    fn create_linked_info(&mut self, name: &str, value: &str) -> Response {
        if name.is_empty() {
            return error(ErrorCode::InvalidRequest, "linkedInfo name must be non-empty");
        }
        let id = viper_vault::model::new_uuid();
        {
            let unlocked = match self.unlocked_mut() {
                Ok(u) => u,
                Err(response) => return response,
            };
            if unlocked
                .vault
                .linked_infos
                .iter()
                .any(|l| l.name == name || l.value == value)
            {
                return error(
                    ErrorCode::Duplicate,
                    format!("linkedInfo name or value already exists ({name:?}, {value:?})"),
                );
            }
            unlocked.vault.linked_infos.push(LinkedInfo {
                id: id.clone(),
                name: name.to_string(),
                value: value.to_string(),
            });
        }
        match self.write_through() {
            Some(response) => response,
            None => Response::LinkedInfoCreated { id },
        }
    }

    /// Replace a linked info's name/value (rename: global uniqueness
    /// re-checked excluding the entry itself).
    fn update_linked_info(&mut self, id: &str, name: &str, value: &str) -> Response {
        if name.is_empty() {
            return error(ErrorCode::InvalidRequest, "linkedInfo name must be non-empty");
        }
        {
            let unlocked = match self.unlocked_mut() {
                Ok(u) => u,
                Err(response) => return response,
            };
            if unlocked
                .vault
                .linked_infos
                .iter()
                .any(|l| l.id != id && (l.name == name || l.value == value))
            {
                return error(
                    ErrorCode::Duplicate,
                    format!("linkedInfo name or value already exists ({name:?}, {value:?})"),
                );
            }
            let Some(info) = unlocked.vault.linked_infos.iter_mut().find(|l| l.id == id) else {
                return error(ErrorCode::NotFound, format!("no linkedInfo with id {id:?}"));
            };
            info.name = name.to_string();
            info.value = value.to_string();
        }
        match self.write_through() {
            Some(response) => response,
            None => Response::Ok,
        }
    }

    /// Delete a linked info. REJECTED while any bookmark still references
    /// it (same semantics as [`Self::delete_tag`]).
    fn delete_linked_info(&mut self, id: &str) -> Response {
        {
            let unlocked = match self.unlocked_mut() {
                Ok(u) => u,
                Err(response) => return response,
            };
            let referenced = unlocked
                .vault
                .bookmarks
                .iter()
                .filter(|b| b.linked_infos.iter().any(|l| l == id))
                .count();
            if referenced > 0 {
                return error(
                    ErrorCode::InvalidRequest,
                    format!("linkedInfo is referenced by {referenced} bookmark(s); remove it from those bookmarks first"),
                );
            }
            let before = unlocked.vault.linked_infos.len();
            unlocked.vault.linked_infos.retain(|l| l.id != id);
            if unlocked.vault.linked_infos.len() == before {
                return error(ErrorCode::NotFound, format!("no linkedInfo with id {id:?}"));
            }
        }
        match self.write_through() {
            Some(response) => response,
            None => Response::Ok,
        }
    }

    /// Add a login account to a bookmark; the password is encrypted into
    /// an `$enc` envelope here (the core is the only place plaintext
    /// secrets become ciphertext). The username is the per-bookmark
    /// handle: a clash is `duplicate` (unlike the automatic save-login
    /// path, which updates in place — the manage UI wants to know).
    fn create_account(&mut self, bookmark_id: &str, username: &str, password: &str) -> Response {
        if username.is_empty() || password.is_empty() {
            return error(
                ErrorCode::InvalidRequest,
                "username and password must be non-empty",
            );
        }
        let unlocked = match self.unlocked_mut() {
            Ok(u) => u,
            Err(response) => return response,
        };
        let envelope = match encrypt_field(&unlocked.key, password.as_bytes()) {
            Ok(e) => e,
            Err(e) => return error(ErrorCode::Internal, e.to_string()),
        };
        let Some(bookmark) = unlocked
            .vault
            .bookmarks
            .iter_mut()
            .find(|b| b.id == bookmark_id)
        else {
            return error(
                ErrorCode::NotFound,
                format!("no bookmark with id {bookmark_id:?}"),
            );
        };
        if bookmark.accounts.iter().any(|a| a.username == username) {
            return error(
                ErrorCode::Duplicate,
                format!("account {username:?} already exists in bookmark {bookmark_id:?}"),
            );
        }
        bookmark.accounts.push(Account {
            username: username.to_string(),
            password: envelope,
        });
        bookmark.updated_at = now_ms();
        match self.write_through() {
            Some(response) => response,
            None => Response::Ok,
        }
    }

    /// Replace an account's password (addressed by username): re-encrypted
    /// with a fresh nonce, even when the plaintext is unchanged
    /// (ciphertext-stability carve-out: account writes are deliberate
    /// rotations, DESIGN.md §5).
    fn update_account(&mut self, bookmark_id: &str, username: &str, password: &str) -> Response {
        if username.is_empty() || password.is_empty() {
            return error(
                ErrorCode::InvalidRequest,
                "username and password must be non-empty",
            );
        }
        let unlocked = match self.unlocked_mut() {
            Ok(u) => u,
            Err(response) => return response,
        };
        let envelope = match encrypt_field(&unlocked.key, password.as_bytes()) {
            Ok(e) => e,
            Err(e) => return error(ErrorCode::Internal, e.to_string()),
        };
        let Some(bookmark) = unlocked
            .vault
            .bookmarks
            .iter_mut()
            .find(|b| b.id == bookmark_id)
        else {
            return error(
                ErrorCode::NotFound,
                format!("no bookmark with id {bookmark_id:?}"),
            );
        };
        let Some(account) = bookmark
            .accounts
            .iter_mut()
            .find(|a| a.username == username)
        else {
            return error(
                ErrorCode::NotFound,
                format!("no account {username:?} in bookmark {bookmark_id:?}"),
            );
        };
        account.password = envelope;
        bookmark.updated_at = now_ms();
        match self.write_through() {
            Some(response) => response,
            None => Response::Ok,
        }
    }

    /// Remove an account, addressed by username (physical deletion, no
    /// tombstones, ADR-0002).
    fn delete_account(&mut self, bookmark_id: &str, username: &str) -> Response {
        let unlocked = match self.unlocked_mut() {
            Ok(u) => u,
            Err(response) => return response,
        };
        let Some(bookmark) = unlocked
            .vault
            .bookmarks
            .iter_mut()
            .find(|b| b.id == bookmark_id)
        else {
            return error(
                ErrorCode::NotFound,
                format!("no bookmark with id {bookmark_id:?}"),
            );
        };
        let before = bookmark.accounts.len();
        bookmark.accounts.retain(|a| a.username != username);
        if bookmark.accounts.len() == before {
            return error(
                ErrorCode::NotFound,
                format!("no account {username:?} in bookmark {bookmark_id:?}"),
            );
        }
        bookmark.updated_at = now_ms();
        match self.write_through() {
            Some(response) => response,
            None => Response::Ok,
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
        // A fresh vault starts with no grants.
        self.tokens.clear();
        self.prompts.clear();
        let password = Zeroizing::new(master_password.as_bytes().to_vec());
        // Per-vault salt (DESIGN.md §5): recreate-after-destroy gets a
        // fresh salt, not the boot-time one.
        let (vault, key) = match Vault::create(&password, self.kdf_for_create.with_fresh_salt()) {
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

    fn unlock(&mut self, master_password: &str, capability: Capability) -> Response {
        let vault = match &self.runtime {
            Runtime::Locked(vault) | Runtime::RecoveryPending(vault) => vault,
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
                // 待恢复态 (DESIGN.md §7.2): ONLY the PAM pass-through
                // path (session-unlock capability) in `login` mode enters
                // it — the captured login password no longer derives the
                // key (the password changed). A manual attempt stays an
                // ordinary wrong-password error.
                if capability == Capability::SessionUnlock && self.unlock_mode == UnlockMode::Login
                {
                    self.runtime = Runtime::RecoveryPending(vault.clone());
                    return error(
                        ErrorCode::RecoveryPending,
                        "the login password no longer derives the vault key (it changed since \
                         the vault was created): entering 待恢复 state — unlock manually with \
                         the current master password or follow the recovery contract (ADR-0001)",
                    );
                }
                return error(ErrorCode::WrongPassword, "wrong master password");
            }
        }
        self.runtime = Runtime::Unlocked(Unlocked::new(vault.clone(), key));
        Response::Ok
    }

    /// `set-unlock-mode` (DESIGN.md §7; `viper-cli unlock-mode`): switch
    /// the unlock mode. Switching TO `login` proves the caller holds the
    /// master password: the vault must be unlocked and the submitted
    /// password must derive the CURRENT key (the cli additionally
    /// verifies it against the login PAM stack — both halves of the
    /// double check in §7). Switching to `manual` is always a safe
    /// fallback and needs no proof.
    fn set_unlock_mode(&mut self, mode: UnlockMode, master_password: &str) -> Response {
        if mode == UnlockMode::Login {
            let password = Zeroizing::new(master_password.as_bytes().to_vec());
            let verified = {
                let unlocked = match self.unlocked_mut() {
                    Ok(u) => u,
                    Err(response) => return response,
                };
                match unlocked.vault.unlock(&password) {
                    Ok(key) => key.expose_secret() == unlocked.key.expose_secret(),
                    Err(_) => false,
                }
            };
            if !verified {
                return error(
                    ErrorCode::WrongPassword,
                    "the submitted password is not the current master password",
                );
            }
        }
        let path = self.unlock_mode_path.clone();
        match crate::mode::write_unlock_mode(&path, mode) {
            Ok(()) => {
                eprintln!("viper-core: unlock mode switched to {mode:?} (set-unlock-mode)");
                self.unlock_mode = mode;
                Response::Ok
            }
            Err(e) => error(
                ErrorCode::Internal,
                format!("failed to write {}: {e}", path.display()),
            ),
        }
    }

    fn lock(&mut self) -> Response {
        // Tokens and 🔔 prompts are wiped on lock (spec story 23;
        // DESIGN.md §8): queued fetches re-evaluate after unlock — 🔔
        // records raise FRESH prompts, nothing is auto-granted.
        self.tokens.clear();
        self.prompts.clear();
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

    /// System-driven lock entry (DESIGN.md §7.2 logind `LockedHint`
    /// watcher): identical semantics to the `lock` request — tokens and
    /// 🔔 prompts are wiped, the key is zeroed.
    pub fn lock_now(&mut self) {
        let _ = self.lock();
    }

    /// Export the whole vault as deliberately-unencrypted JSON (spec
    /// story 36, ADR-0001). Unlocked only: the core is the sole key
    /// holder, so only it can decrypt the `$enc` fields. Audited as
    /// `$export`.
    fn export_plaintext(&mut self, client: &str) -> Response {
        let response = match &self.runtime {
            Runtime::Unlocked(u) => {
                let exported_at = now_ms();
                match PlaintextExport::from_vault(&u.vault, &u.key, exported_at)
                    .and_then(|doc| doc.to_json())
                {
                    Ok(json) => Response::Exported { json, exported_at },
                    Err(e) => error(ErrorCode::Internal, e.to_string()),
                }
            }
            Runtime::Locked(_) => error(ErrorCode::Locked, "vault is locked; unlock first"),
            Runtime::RecoveryPending(_) => error(
                ErrorCode::RecoveryPending,
                "vault is in the 待恢复 state; unlock manually first",
            ),
            Runtime::NoVault => {
                error(ErrorCode::NoVault, "no vault exists; create one first")
            }
            Runtime::Corrupt(m) => error(
                ErrorCode::Corrupt,
                format!("vault is in the read-only error state: {m}"),
            ),
        };
        let result = match &response {
            Response::Exported { .. } => "ok",
            Response::Error { code, .. } => code.as_str(),
            _ => "internal",
        };
        self.audit(client, "$export", result);
        response
    }

    /// Import a plaintext export document (spec stories 30, 38–39; iron
    /// rule 3): the WHOLE document is validated first — structure,
    /// envelope constants, global title uniqueness, per-bookmark
    /// record-name uniqueness — and a single validation failure writes
    /// ZERO bytes and leaves the in-memory model untouched. On success
    /// every sensitive field is re-encrypted under the CURRENT key and
    /// the vault is atomically replaced (write-through). The current
    /// header (KDF) is kept: an import never changes the master password.
    /// Audited as `$import`.
    fn import_plaintext(&mut self, client: &str, json: &str) -> Response {
        // Iron rule 3, first half: parse + full validation BEFORE any
        // state is touched.
        let doc = match PlaintextExport::parse(json) {
            Ok(doc) => doc,
            Err(e) => {
                let code = match e {
                    viper_vault::Error::Duplicate(_) => ErrorCode::Duplicate,
                    _ => ErrorCode::InvalidRequest,
                };
                let response = error(code, format!("invalid export document: {e}"));
                self.audit(client, "$import", code.as_str());
                return response;
            }
        };
        let response = self.import_validated(doc);
        let result = match &response {
            Response::Ok => "ok",
            Response::Error { code, .. } => code.as_str(),
            _ => "internal",
        };
        self.audit(client, "$import", result);
        response
    }

    fn import_validated(&mut self, doc: PlaintextExport) -> Response {
        let unlocked = match self.unlocked_mut() {
            Ok(u) => u,
            Err(response) => return response,
        };
        let header = unlocked.vault.header.clone();
        let vault = match doc.into_vault(header, &unlocked.key) {
            Ok(v) => v,
            Err(e) => return error(ErrorCode::InvalidRequest, e.to_string()),
        };
        unlocked.vault = vault;
        // Atomic replace: store.store revalidates (iron rule 3, second
        // half) before writing. Iron rule 2: a failed write keeps the
        // in-memory restore and retries.
        self.write_through().unwrap_or(Response::Ok)
    }

    /// Clear local vault data — step 1 of the password-change recovery
    /// contract (ADR-0001: clear → create → import). Explicit and manual,
    /// so it works from EVERY state, including locked and the read-only
    /// error state (it is the way out of an iron-rule-1 stall when the
    /// user holds a plaintext export). Only vault.json / vault.json.bak
    /// go; pairing, audit and the shim identity stay. Audited as
    /// `$destroy-vault`.
    fn destroy_vault(&mut self, client: &str) -> Response {
        let response = match self.store.destroy() {
            Ok(()) => {
                self.runtime = Runtime::NoVault;
                self.dirty = false;
                Response::Ok
            }
            Err(e) => error(
                ErrorCode::Internal,
                format!("failed to remove the vault files: {e}"),
            ),
        };
        let result = match &response {
            Response::Ok => "ok",
            Response::Error { code, .. } => code.as_str(),
            _ => "internal",
        };
        self.audit(client, "$destroy-vault", result);
        response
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
            Runtime::RecoveryPending(_) => {
                return error(
                    ErrorCode::RecoveryPending,
                    "vault is in the 待恢复 state; unlock manually first",
                )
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

    /// The daemon's blocking-`get` entry point (§7.4 queueing): one
    /// non-blocking policy attempt with the full gate pipeline
    /// (iron-rule-2 retry → fail-closed pairing state → pairing gate).
    /// The daemon loops on [`GetAttempt::Queued`] until the state changes
    /// or the client's `--wait` deadline expires.
    pub fn handle_get(&mut self, reference: &str, client: &str) -> GetAttempt {
        self.flush_if_dirty();
        if let Some(e) = &self.clients_error {
            return GetAttempt::Done(error(
                ErrorCode::Corrupt,
                format!("clients.json failed to parse ({e}); fix it manually and restart the core"),
            ));
        }
        let Some(capability) = self.clients.capability_of(client) else {
            self.audit(client, reference, ErrorCode::Pending.as_str());
            return GetAttempt::Done(error(
                ErrorCode::Pending,
                format!(
                    "client {client} is pending pairing approval; \
                     run `viper-cli pairing approve {client}`"
                ),
            ));
        };
        self.get_attempt(reference, client, capability)
    }

    /// The terminal response for a `get --wait N` whose deadline expired
    /// while queued (spec story 10): a clear error, audited.
    pub fn get_wait_timeout(&mut self, client: &str, reference: &str, wait_seconds: u64) -> Response {
        self.audit(client, reference, ErrorCode::WaitTimeout.as_str());
        error(
            ErrorCode::WaitTimeout,
            format!(
                "timed out after {wait_seconds}s waiting for {reference} \
                 (vault locked or 🔔 prompt unanswered)"
            ),
        )
    }

    /// One policy attempt at fetching `reference` for `client` (the
    /// client's pairing capability is supplied by the caller). Never
    /// blocks; every terminal outcome is audited (spec story 25), prompt
    /// raises and token issuance included.
    ///
    /// 三态放行 (spec story 22), applied to `get-exposed` clients:
    /// - ⛔ deny (the default) → refused (`denied`);
    /// - 🔔 ask → a prompt is raised for the extension (coalesced per
    ///   client+条目引用) and the fetch queues; an approved prompt issues
    ///   a token, a denied one refuses the waiting fetch;
    /// - ✅ allow → whitelisted client fingerprints get a token
    ///   automatically;
    /// - a live token (fingerprint + 条目引用 + TTL) serves without
    ///   re-checking the policy (spec story 23);
    /// - `note` records carry no socketExposure and are never exposed to
    ///   get-exposed clients (management reads stay with `full`).
    ///
    /// `full` clients (the extension) bypass the 三态 policy entirely —
    /// they ARE the management surface.
    fn get_attempt(&mut self, reference: &str, client: &str, capability: Capability) -> GetAttempt {
        let entry = match EntryRef::parse(reference) {
            Ok(e) => e,
            Err(e) => {
                self.audit(client, reference, ErrorCode::InvalidRequest.as_str());
                return GetAttempt::Done(error(ErrorCode::InvalidRequest, e.to_string()));
            }
        };
        // Phase 1 (immutable borrow): state gate + record lookup + decrypt.
        // Locked fetches QUEUE (§7.4) — the only non-terminal vault state.
        enum Fetch {
            Note(String),
            Exposed { content: String, exposure: SocketExposure },
        }
        enum Phase1 {
            Fetched(Fetch),
            Fail(ErrorCode, String),
        }
        let phase1 = {
            let unlocked = match &self.runtime {
                Runtime::Unlocked(u) => u,
                // §7.4: locked (and 待恢复) fetches QUEUE, not error.
                Runtime::Locked(_) | Runtime::RecoveryPending(_) => {
                    return GetAttempt::Queued(QueueReason::Locked)
                }
                Runtime::NoVault => {
                    self.audit(client, reference, ErrorCode::NoVault.as_str());
                    return GetAttempt::Done(error(
                        ErrorCode::NoVault,
                        "no vault exists; create one first",
                    ));
                }
                Runtime::Corrupt(m) => {
                    let m = m.clone();
                    self.audit(client, reference, ErrorCode::Corrupt.as_str());
                    return GetAttempt::Done(error(
                        ErrorCode::Corrupt,
                        format!("vault is in the read-only error state: {m}"),
                    ));
                }
            };
            let Some(bookmark) = unlocked
                .vault
                .bookmarks
                .iter()
                .find(|b| b.id == entry.bookmark_id)
            else {
                // Borrow of `unlocked` ends here: auditing is fine.
                self.audit(client, reference, ErrorCode::NotFound.as_str());
                return GetAttempt::Done(error(
                    ErrorCode::NotFound,
                    format!("no bookmark with id {:?}", entry.bookmark_id),
                ));
            };
            let Some(record) = bookmark
                .records
                .iter()
                .find(|r| r.name() == entry.record_name)
            else {
                self.audit(client, reference, ErrorCode::NotFound.as_str());
                return GetAttempt::Done(error(
                    ErrorCode::NotFound,
                    format!(
                        "no record {:?} in bookmark {:?}",
                        entry.record_name, entry.bookmark_id
                    ),
                ));
            };
            let decrypt = |envelope| match decrypt_field(&unlocked.key, envelope) {
                Ok(plain) => Ok(String::from_utf8_lossy(&plain).into_owned()),
                Err(e) => Err(e),
            };
            match record {
                VaultRecord::Note { content, .. } => Phase1::Fetched(Fetch::Note(content.clone())),
                VaultRecord::Secret {
                    content,
                    socket_exposure,
                    ..
                } => match decrypt(content) {
                    Ok(content) => Phase1::Fetched(Fetch::Exposed {
                        content,
                        exposure: socket_exposure.clone(),
                    }),
                    Err(e) => Phase1::Fail(ErrorCode::Internal, e.to_string()),
                },
                VaultRecord::SshKey {
                    private_key,
                    socket_exposure,
                    ..
                } => match decrypt(private_key) {
                    Ok(content) => Phase1::Fetched(Fetch::Exposed {
                        content,
                        exposure: socket_exposure.clone(),
                    }),
                    Err(e) => Phase1::Fail(ErrorCode::Internal, e.to_string()),
                },
            }
        };
        let fetch = match phase1 {
            Phase1::Fetched(fetch) => fetch,
            Phase1::Fail(code, message) => {
                self.audit(client, reference, code.as_str());
                return GetAttempt::Done(error(code, message));
            }
        };
        let reference = entry.to_string();
        let bookmark_id = entry.bookmark_id.clone();
        // A served fetch is a 使用 (GLOSSARY): refresh lastUsedAt — it
        // feeds 自动归档. Bookkeeping failures are swallowed (see
        // touch_internal); denials and queued fetches never touch.
        let serve = |this: &mut Self, content: String| {
            this.touch_internal(&bookmark_id);
            GetAttempt::Done(Response::Secret {
                reference: reference.clone(),
                content,
            })
        };
        // Phase 2 (mutable self): the policy engine.
        if capability == Capability::Full {
            self.audit(client, &reference, "ok");
            let content = match fetch {
                Fetch::Note(content) | Fetch::Exposed { content, .. } => content,
            };
            return serve(self, content);
        }
        let (content, exposure) = match fetch {
            Fetch::Exposed { content, exposure } => (content, exposure),
            Fetch::Note(_) => {
                self.audit(client, &reference, "denied");
                return GetAttempt::Done(error(
                    ErrorCode::Denied,
                    format!(
                        "record {reference} is a note: notes carry no socketExposure and are \
                         readable by management (full) clients only"
                    ),
                ));
            }
        };
        // A live token short-circuits the policy (spec story 23); an
        // expired one is dropped and the policy re-applies.
        let token_key = (client.to_string(), reference.clone());
        if let Some(&expires_at) = self.tokens.get(&token_key) {
            if expires_at > now_ms() {
                self.audit(client, &reference, "ok-token");
                return serve(self, content);
            }
            self.tokens.remove(&token_key);
        }
        match exposure.mode {
            ExposureMode::Deny => {
                self.audit(client, &reference, "denied");
                GetAttempt::Done(error(
                    ErrorCode::Denied,
                    format!(
                        "record {reference} is ⛔ (socketExposure deny): unreachable via cli; \
                         change its exposure in the extension to allow this fetch"
                    ),
                ))
            }
            ExposureMode::Allow if exposure.clients.iter().any(|c| c == client) => {
                self.issue_token(client, &reference);
                self.audit(client, &reference, "ok");
                serve(self, content)
            }
            ExposureMode::Allow => {
                self.audit(client, &reference, "denied");
                GetAttempt::Done(error(
                    ErrorCode::Denied,
                    format!(
                        "record {reference} is ✅-restricted and client {client} is not in its \
                         whitelist"
                    ),
                ))
            }
            ExposureMode::Ask => {
                match self
                    .prompts
                    .iter()
                    .position(|p| p.info.client == client && p.info.reference == reference)
                {
                    None => {
                        // Raise the 🔔 prompt for the extension (audited);
                        // the fetch queues until the user decides.
                        self.prompts.push(PendingPrompt {
                            info: PromptInfo {
                                id: viper_vault::model::new_uuid(),
                                client: client.to_string(),
                                reference: reference.clone(),
                                asked_at: now_ms(),
                            },
                            decision: None,
                        });
                        self.audit(client, &reference, "prompt-asked");
                        GetAttempt::Queued(QueueReason::Prompt)
                    }
                    Some(pos) => match self.prompts[pos].decision {
                        None => GetAttempt::Queued(QueueReason::Prompt),
                        Some(decision) => {
                            self.prompts.remove(pos);
                            if decision {
                                // The token was already issued at resolve
                                // time; serve under it.
                                self.audit(client, &reference, "ok");
                                serve(self, content)
                            } else {
                                self.audit(client, &reference, "denied");
                                GetAttempt::Done(error(
                                    ErrorCode::Denied,
                                    format!("the user denied the 🔔 prompt for {reference}"),
                                ))
                            }
                        }
                    },
                }
            }
        }
    }

    /// Issue a token bound to (client fingerprint, 条目引用) with the
    /// configured TTL (default 8h); audited (spec stories 22–23).
    fn issue_token(&mut self, client: &str, reference: &str) {
        let expires_at = now_ms().saturating_add(self.token_ttl_ms);
        self.tokens
            .insert((client.to_string(), reference.to_string()), expires_at);
        self.audit(client, reference, "token-issued");
    }

    /// The 🔔 prompts awaiting a user decision (`full` capability only —
    /// the extension is the prompting surface). Undecided prompts only.
    fn pending_prompts(&self) -> Response {
        Response::Prompts {
            prompts: self
                .prompts
                .iter()
                .filter(|p| p.decision.is_none())
                .map(|p| p.info.clone())
                .collect(),
        }
    }

    /// The user's per-request decision on a 🔔 prompt (spec story 22).
    /// Approval issues the token immediately (bound to the REQUESTING
    /// client + 条目引用 + TTL), so the queued fetch — and repeats within
    /// the TTL — proceed without re-prompting; the decision itself is
    /// audited. The waiting fetch consumes the decision (the prompt entry
    /// is removed then, or on lock).
    fn resolve_prompt(&mut self, id: &str, allow: bool) -> Response {
        let Some(pos) = self.prompts.iter().position(|p| p.info.id == id) else {
            return error(
                ErrorCode::NotFound,
                format!("no pending prompt with id {id:?}"),
            );
        };
        self.prompts[pos].decision = Some(allow);
        let client = self.prompts[pos].info.client.clone();
        let reference = self.prompts[pos].info.reference.clone();
        if allow {
            self.audit(&client, &reference, "prompt-approved");
            self.issue_token(&client, &reference);
        } else {
            self.audit(&client, &reference, "prompt-denied");
        }
        Response::Ok
    }

    /// Autofill fetch (spec story 17; ticket 08): decrypt a bookmark's
    /// login accounts. A secret read — unlocked vault only; the dispatch
    /// site audits every served account (spec story 25).
    fn get_accounts(&self, bookmark_id: &str) -> Response {
        let unlocked = match &self.runtime {
            Runtime::Unlocked(u) => u,
            Runtime::Locked(_) => {
                // The extension turns this code into unlock guidance.
                return error(
                    ErrorCode::Locked,
                    format!("vault is locked; cannot fetch accounts for {bookmark_id}"),
                );
            }
            Runtime::RecoveryPending(_) => {
                return error(
                    ErrorCode::RecoveryPending,
                    format!(
                        "vault is in the 待恢复 state; cannot fetch accounts for {bookmark_id}"
                    ),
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
            .find(|b| b.id == bookmark_id)
        else {
            return error(
                ErrorCode::NotFound,
                format!("no bookmark with id {bookmark_id:?}"),
            );
        };
        let mut accounts = Vec::with_capacity(bookmark.accounts.len());
        for account in &bookmark.accounts {
            let password = match decrypt_field(&unlocked.key, &account.password) {
                Ok(plain) => String::from_utf8_lossy(&plain).into_owned(),
                Err(e) => return error(ErrorCode::Internal, e.to_string()),
            };
            accounts.push(AccountCredentials {
                username: account.username.clone(),
                password,
            });
        }
        Response::Accounts {
            bookmark_id: bookmark_id.to_string(),
            accounts,
        }
    }

    /// Save interception (spec stories 13, 17; ticket 08): the automatic
    /// write path. With `bookmark_id`, attach the submitted login to that
    /// bookmark — a repeated username updates its password in place
    /// (`updated`); a new username appends an account. Without it, create
    /// a new bookmark titled `title`, deduping a clashing title with a
    /// numeric suffix (story 13: capture never blocks on naming), carrying
    /// the submitted URL rule so the next visit autofills. Writes require
    /// an unlocked vault.
    fn save_login(
        &mut self,
        bookmark_id: Option<&str>,
        title: Option<&str>,
        url: &str,
        match_: MatchRule,
        username: &str,
        password: &str,
    ) -> Response {
        if username.is_empty() || password.is_empty() {
            return error(
                ErrorCode::InvalidRequest,
                "username and password must be non-empty",
            );
        }
        let unlocked = match self.unlocked_mut() {
            Ok(u) => u,
            Err(response) => return response,
        };
        let now = now_ms();
        let envelope = match encrypt_field(&unlocked.key, password.as_bytes()) {
            Ok(e) => e,
            Err(e) => return error(ErrorCode::Internal, e.to_string()),
        };
        let vault = &mut unlocked.vault;
        match bookmark_id {
            Some(id) => {
                let Some(bookmark) = vault.bookmarks.iter_mut().find(|b| b.id == id) else {
                    return error(
                        ErrorCode::NotFound,
                        format!("no bookmark with id {id:?}"),
                    );
                };
                let updated = match bookmark
                    .accounts
                    .iter_mut()
                    .find(|a| a.username == username)
                {
                    Some(account) => {
                        account.password = envelope;
                        true
                    }
                    None => {
                        bookmark.accounts.push(Account {
                            username: username.to_string(),
                            password: envelope,
                        });
                        false
                    }
                };
                bookmark.updated_at = now;
                let title = bookmark.title.clone();
                match self.write_through() {
                    Some(response) => response,
                    None => Response::LoginSaved {
                        bookmark_id: id.to_string(),
                        title,
                        username: username.to_string(),
                        updated,
                    },
                }
            }
            None => {
                let Some(title) = title else {
                    return error(
                        ErrorCode::InvalidRequest,
                        "title is required when save-login creates a bookmark",
                    );
                };
                if title.is_empty() {
                    return error(ErrorCode::InvalidRequest, "bookmark title must be non-empty");
                }
                // Story 13: the automatic path dedups, never blocks.
                let mut used: std::collections::HashSet<String> =
                    vault.bookmarks.iter().map(|b| b.title.clone()).collect();
                let title = viper_vault::model::dedup(title, &mut used);
                let mut bookmark =
                    Bookmark::new(viper_vault::model::new_uuid(), title.clone(), now);
                bookmark.urls.push(UrlRule {
                    url: url.to_string(),
                    match_,
                });
                bookmark.accounts.push(Account {
                    username: username.to_string(),
                    password: envelope,
                });
                let bookmark_id = bookmark.id.clone();
                if let Err(e) = vault.add_bookmark(bookmark) {
                    return error(ErrorCode::Duplicate, e.to_string());
                }
                match self.write_through() {
                    Some(response) => response,
                    None => Response::LoginSaved {
                        bookmark_id,
                        title,
                        username: username.to_string(),
                        updated: false,
                    },
                }
            }
        }
    }
}

/// Build a [`VaultRecord`] from a management-UI [`RecordInput`]:
/// ciphertext fields are encrypted into `$enc` envelopes here — the core
/// is the only place plaintext secrets are ever turned into ciphertext.
fn build_record(key: &VaultKey, input: &RecordInput) -> Result<VaultRecord, Response> {
    let encrypt = |plaintext: &str| match encrypt_field(key, plaintext.as_bytes()) {
        Ok(e) => Ok(e),
        Err(e) => Err(error(ErrorCode::Internal, e.to_string())),
    };
    match input {
        RecordInput::Note { name, content } => Ok(VaultRecord::note(name.clone(), content.clone())),
        RecordInput::Secret {
            name,
            content,
            socket_exposure,
        } => {
            let mut record = VaultRecord::secret(name.clone(), encrypt(content)?);
            if let VaultRecord::Secret {
                socket_exposure: slot,
                ..
            } = &mut record
            {
                *slot = socket_exposure.clone().unwrap_or_default();
            }
            Ok(record)
        }
        RecordInput::SshKey {
            name,
            private_key,
            public_key,
            comment,
            socket_exposure,
        } => {
            let mut record = VaultRecord::ssh_key(
                name.clone(),
                encrypt(private_key)?,
                public_key.clone(),
                comment.clone(),
            );
            if let VaultRecord::SshKey {
                socket_exposure: slot,
                ..
            } = &mut record
            {
                *slot = socket_exposure.clone().unwrap_or_default();
            }
            Ok(record)
        }
    }
}

/// Project a model bookmark into its plaintext-metadata list view
/// (§7.4): ciphertext fields are never included.
fn list_bookmark(vault: &Vault, b: &Bookmark) -> ListBookmark {
    let resolve = |ids: &[String], all: &[Tag]| -> Vec<Tag> {
        ids.iter()
            .filter_map(|id| all.iter().find(|t| &t.id == id).cloned())
            .collect()
    };
    ListBookmark {
        bookmark_id: b.id.clone(),
        title: b.title.clone(),
        remarks: b.remarks.clone(),
        status: b.status,
        tags: resolve(&b.tags, &vault.tags),
        linked_infos: b
            .linked_infos
            .iter()
            .filter_map(|id| vault.linked_infos.iter().find(|l| &l.id == id).cloned())
            .collect(),
        urls: b.urls.clone(),
        accounts: b.accounts.iter().map(|a| a.username.clone()).collect(),
        records: b
            .records
            .iter()
            .map(|r| match r {
                VaultRecord::Note { name, .. } => ListRecord {
                    name: name.clone(),
                    template: RecordTemplate::Note,
                    socket_exposure: None,
                    public_key: None,
                    comment: None,
                },
                VaultRecord::Secret {
                    name,
                    socket_exposure,
                    ..
                } => ListRecord {
                    name: name.clone(),
                    template: RecordTemplate::Secret,
                    socket_exposure: Some(socket_exposure.clone()),
                    public_key: None,
                    comment: None,
                },
                VaultRecord::SshKey {
                    name,
                    public_key,
                    comment,
                    socket_exposure,
                    ..
                } => ListRecord {
                    name: name.clone(),
                    template: RecordTemplate::SshKey,
                    socket_exposure: Some(socket_exposure.clone()),
                    public_key: Some(public_key.clone()),
                    comment: Some(comment.clone()),
                },
            })
            .collect(),
        created_at: b.created_at,
        updated_at: b.updated_at,
        last_used_at: b.last_used_at,
    }
}

fn first_encrypted_field(vault: &Vault) -> Option<&viper_vault::crypto::EncryptedEnvelope> {    vault.bookmarks.iter().find_map(|b| {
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
                wait_seconds: None,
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
                state: VaultState::NoVault,
                unlock_mode: UnlockMode::Manual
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
    fn status_reports_the_configured_unlock_mode() {
        let dir = tempfile::tempdir().unwrap();
        let shim = Identity::generate();
        shim.save(&dir.path().join("shim.identity")).unwrap();
        let fp = shim.fingerprint();
        let store = VaultStore::open(dir.path()).unwrap();
        let mut core = Core::boot_with_mode(
            store,
            KdfParams::for_testing(),
            UnlockMode::Login,
            dir.path().join("config/unlock.mode"),
        );
        core.register_client(&fp, "test shim");
        core.handle(
            &Request::ApproveClient {
                fingerprint: fp.clone(),
            },
            &fp,
        );
        assert_eq!(
            core.handle(&Request::Status, &fp),
            Response::Status {
                state: VaultState::NoVault,
                unlock_mode: UnlockMode::Login
            }
        );
    }

    /// A login-mode core with an approved `full` shim client and an
    /// approved `session-unlock` PAM-identity client, plus an unlocked
    /// vault holding one secret.
    fn core_with_pam_client() -> (Core, tempfile::TempDir, String, String, String) {
        let dir = tempfile::tempdir().unwrap();
        let shim = Identity::generate();
        shim.save(&dir.path().join("shim.identity")).unwrap();
        let shim_fp = shim.fingerprint();
        let pam = Identity::generate();
        pam.save(&dir.path().join("pam.identity")).unwrap();
        let pam_fp = pam.fingerprint();
        let store = VaultStore::open(dir.path()).unwrap();
        let mut core = Core::boot_with_mode(
            store,
            KdfParams::for_testing(),
            UnlockMode::Login,
            dir.path().join("config/unlock.mode"),
        );
        core.register_client(&shim_fp, "test shim");
        assert_eq!(
            core.handle(
                &Request::ApproveClient {
                    fingerprint: shim_fp.clone()
                },
                &shim_fp
            ),
            Response::Ok,
            "bootstrap approval"
        );
        core.register_client(&pam_fp, "pam_viper");
        assert_eq!(
            core.handle(
                &Request::ApproveClient {
                    fingerprint: pam_fp.clone()
                },
                &shim_fp
            ),
            Response::Ok,
            "PAM identity approval"
        );
        assert_eq!(
            core.handle(
                &Request::Create {
                    master_password: "pw".into()
                },
                &shim_fp
            ),
            Response::Ok
        );
        let Response::PutSecret { reference } = put(&mut core, &shim_fp, "email", "api-key", "s3cr3t") else {
            panic!("put failed")
        };
        (core, dir, shim_fp, pam_fp, reference)
    }

    /// 待恢复态 lifecycle (DESIGN.md §7.2): entered ONLY by a failed PAM
    /// pass-through unlock in login mode; metadata stays readable, writes
    /// are refused loudly, manual unlock with the right password recovers.
    #[test]
    fn pam_unlock_failure_enters_recovery_pending_and_manual_recovers() {
        let (mut core, _dir, shim_fp, pam_fp, reference) = core_with_pam_client();
        assert_eq!(core.handle(&Request::Lock, &shim_fp), Response::Ok);

        // PAM path, wrong (changed) login password → 待恢复态.
        let response = core.handle(
            &Request::Unlock {
                master_password: "changed-login-pw".into(),
            },
            &pam_fp,
        );
        assert!(
            matches!(
                response,
                Response::Error {
                    code: ErrorCode::RecoveryPending,
                    ..
                }
            ),
            "PAM unlock failure must enter 待恢复态, got {response:?}"
        );
        assert_eq!(core.state(), VaultState::RecoveryPending);
        assert_eq!(
            core.handle(&Request::Status, &shim_fp),
            Response::Status {
                state: VaultState::RecoveryPending,
                unlock_mode: UnlockMode::Login
            }
        );

        // §7.4 unchanged: plaintext metadata stays readable…
        let Response::List { bookmarks } = core.handle(&Request::List, &shim_fp) else {
            panic!("list failed in 待恢复态")
        };
        assert_eq!(bookmarks.len(), 1);
        // …fetches queue (single-attempt view reports the state loudly)…
        assert!(
            matches!(
                get(&mut core, &shim_fp, &reference),
                Response::Error {
                    code: ErrorCode::RecoveryPending,
                    ..
                }
            ),
            "single-attempt get must surface the recovery-pending code"
        );
        // …and writes are refused with the same loud code.
        assert!(
            matches!(
                put(&mut core, &shim_fp, "other", "n", "v"),
                Response::Error {
                    code: ErrorCode::RecoveryPending,
                    ..
                }
            ),
            "writes must be refused in 待恢复态"
        );

        // A manual WRONG password is an ordinary error, not a state change.
        assert!(
            matches!(
                core.handle(
                    &Request::Unlock {
                        master_password: "nope".into()
                    },
                    &shim_fp
                ),
                Response::Error {
                    code: ErrorCode::WrongPassword,
                    ..
                }
            )
        );
        assert_eq!(core.state(), VaultState::RecoveryPending);

        // Manual unlock with the current master password recovers.
        assert_eq!(
            core.handle(
                &Request::Unlock {
                    master_password: "pw".into()
                },
                &shim_fp
            ),
            Response::Ok
        );
        assert_eq!(core.state(), VaultState::Unlocked);
        assert!(matches!(
            get(&mut core, &shim_fp, &reference),
            Response::Secret { .. }
        ));
    }

    /// In `manual` mode a failed PAM-path unlock is an ordinary
    /// wrong-password error — 待恢复态 only exists in `login` mode.
    #[test]
    fn pam_unlock_failure_in_manual_mode_is_plain_wrong_password() {
        let dir = tempfile::tempdir().unwrap();
        let shim = Identity::generate();
        shim.save(&dir.path().join("shim.identity")).unwrap();
        let shim_fp = shim.fingerprint();
        let pam = Identity::generate();
        pam.save(&dir.path().join("pam.identity")).unwrap();
        let pam_fp = pam.fingerprint();
        let store = VaultStore::open(dir.path()).unwrap();
        let mut core = Core::boot(store, KdfParams::for_testing());
        core.register_client(&shim_fp, "test shim");
        core.handle(
            &Request::ApproveClient {
                fingerprint: shim_fp.clone(),
            },
            &shim_fp,
        );
        core.register_client(&pam_fp, "pam_viper");
        core.handle(
            &Request::ApproveClient {
                fingerprint: pam_fp.clone(),
            },
            &shim_fp,
        );
        core.handle(
            &Request::Create {
                master_password: "pw".into(),
            },
            &shim_fp,
        );
        put(&mut core, &shim_fp, "email", "api-key", "s3cr3t");
        assert_eq!(core.handle(&Request::Lock, &shim_fp), Response::Ok);
        assert!(
            matches!(
                core.handle(
                    &Request::Unlock {
                        master_password: "nope".into()
                    },
                    &pam_fp
                ),
                Response::Error {
                    code: ErrorCode::WrongPassword,
                    ..
                }
            )
        );
        assert_eq!(core.state(), VaultState::Locked);
    }

    /// The `session-unlock` capability (DESIGN.md §8): the PAM identity
    /// derives it at approval; it covers `status` + `unlock` only — no
    /// secret reads, no management.
    #[test]
    fn session_unlock_capability_covers_only_status_and_unlock() {
        let (mut core, _dir, shim_fp, pam_fp, _reference) = core_with_pam_client();
        // The pairing registry projection reports the derived capability.
        let Response::Clients { clients } = core.handle(&Request::ListClients, &shim_fp) else {
            panic!("list-clients failed")
        };
        let pam_record = clients
            .iter()
            .find(|c| c.fingerprint == pam_fp)
            .expect("pam client registered");
        assert_eq!(pam_record.capability.as_deref(), Some("session-unlock"));

        // status + unlock are allowed…
        assert!(matches!(
            core.handle(&Request::Status, &pam_fp),
            Response::Status { .. }
        ));
        assert_eq!(core.handle(&Request::Lock, &shim_fp), Response::Ok);
        assert_eq!(
            core.handle(
                &Request::Unlock {
                    master_password: "pw".into()
                },
                &pam_fp
            ),
            Response::Ok
        );
        // …everything else is forbidden.
        for request in [
            Request::List,
            Request::Get {
                reference: "x/y".into(),
                wait_seconds: None,
            },
            Request::Create {
                master_password: "pw".into(),
            },
            Request::Lock,
        ] {
            assert!(
                matches!(
                    core.handle(&request, &pam_fp),
                    Response::Error {
                        code: ErrorCode::Forbidden,
                        ..
                    }
                ),
                "{request:?} must be forbidden for a session-unlock client"
            );
        }
    }

    /// A booted core (explicit mode + temp config path) with an approved
    /// `full` shim client.
    fn core_with_config(unlock_mode: UnlockMode) -> (Core, tempfile::TempDir, String) {
        let dir = tempfile::tempdir().unwrap();
        let shim = Identity::generate();
        shim.save(&dir.path().join("shim.identity")).unwrap();
        let fp = shim.fingerprint();
        let store = VaultStore::open(dir.path()).unwrap();
        let mut core = Core::boot_with_mode(
            store,
            KdfParams::for_testing(),
            unlock_mode,
            dir.path().join("config/unlock.mode"),
        );
        core.register_client(&fp, "test shim");
        core.handle(
            &Request::ApproveClient {
                fingerprint: fp.clone(),
            },
            &fp,
        );
        (core, dir, fp)
    }

    /// `set-unlock-mode` (DESIGN.md §7): the login switch proves holding
    /// the master password (unlocked vault + derived-key match); manual
    /// needs no proof. Both persist the config file.
    #[test]
    fn set_unlock_mode_verifies_and_persists() {
        let (mut core, dir, fp) = core_with_config(UnlockMode::Manual);
        let config_path = dir.path().join("config/unlock.mode");
        assert_eq!(
            core.handle(
                &Request::Create {
                    master_password: "pw".into()
                },
                &fp
            ),
            Response::Ok
        );

        // The login switch rejects a wrong password: nothing is written,
        // the mode stays manual.
        let set_login = |core: &mut Core, password: &str| {
            core.handle(
                &Request::SetUnlockMode {
                    mode: UnlockMode::Login,
                    master_password: password.into(),
                },
                &fp,
            )
        };
        assert!(matches!(
            set_login(&mut core, "not-the-master-password"),
            Response::Error {
                code: ErrorCode::WrongPassword,
                ..
            }
        ));
        assert!(!config_path.exists());
        assert!(matches!(
            core.handle(&Request::Status, &fp),
            Response::Status {
                unlock_mode: UnlockMode::Manual,
                ..
            }
        ));

        // …and refuses outright from the locked state.
        assert_eq!(core.handle(&Request::Lock, &fp), Response::Ok);
        assert!(matches!(
            set_login(&mut core, "pw"),
            Response::Error {
                code: ErrorCode::Locked,
                ..
            }
        ));
        assert!(!config_path.exists());

        // The right password (proven == the master key) switches and
        // persists; status reports the new mode immediately.
        assert_eq!(
            core.handle(
                &Request::Unlock {
                    master_password: "pw".into()
                },
                &fp
            ),
            Response::Ok
        );
        assert_eq!(set_login(&mut core, "pw"), Response::Ok);
        assert_eq!(std::fs::read_to_string(&config_path).unwrap(), "login\n");
        assert_eq!(
            core.handle(&Request::Status, &fp),
            Response::Status {
                state: VaultState::Unlocked,
                unlock_mode: UnlockMode::Login
            }
        );

        // The manual fallback works even from the locked state (no proof
        // required — manual is always safe).
        assert_eq!(core.handle(&Request::Lock, &fp), Response::Ok);
        assert_eq!(
            core.handle(
                &Request::SetUnlockMode {
                    mode: UnlockMode::Manual,
                    master_password: String::new(),
                },
                &fp
            ),
            Response::Ok
        );
        assert_eq!(std::fs::read_to_string(&config_path).unwrap(), "manual\n");
        assert!(matches!(
            core.handle(&Request::Status, &fp),
            Response::Status {
                unlock_mode: UnlockMode::Manual,
                ..
            }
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
                wait_seconds: None,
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

        // The record is ⛔ by default (socketExposure deny): even an
        // approved get-exposed client is refused (spec story 22, ticket 07).
        assert!(matches!(
            get(&mut core, cli, &reference),
            Response::Error {
                code: ErrorCode::Denied,
                ..
            }
        ));
        // ✅ the client onto the record's whitelist: get by 条目引用 works…
        let (bookmark_id, _) = reference.split_once('/').unwrap();
        assert_eq!(
            core.handle(
                &Request::SetSocketExposure {
                    bookmark_id: bookmark_id.into(),
                    name: "n".into(),
                    exposure: viper_vault::model::SocketExposure::allow(vec![cli.into()]),
                },
                &fp
            ),
            Response::Ok
        );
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

    /// Review fix 2 (spec stories 20/24, ticket 03): pairing admin
    /// operations (approve/revoke/list) are accepted from ANY same-UID
    /// local client — the capability matrix is a management boundary
    /// (ADR-0003), and peercred already proved the caller is the local
    /// user. Post-bootstrap, a plain unapproved/pending cli identity can
    /// run `viper-cli pairing approve/revoke`; the vault itself stays
    /// gated.
    #[test]
    fn pairing_admin_ops_accept_any_same_uid_local_client() {
        let (mut core, _dir, fp) = core_with_full_client();
        // Register a pending cli client.
        core.register_client("cli-fp", "cli");

        // A PENDING caller approves the pending cli client (post-bootstrap:
        // the shim is already approved as full). The approved capability
        // is still derived by the core: cli → get-exposed.
        assert_eq!(
            core.handle(
                &Request::ApproveClient {
                    fingerprint: "cli-fp".into(),
                },
                "stranger"
            ),
            Response::Ok
        );
        assert!(
            matches!(
                get(&mut core, "cli-fp", "x/y"),
                Response::Error {
                    code: ErrorCode::NoVault | ErrorCode::Denied | ErrorCode::NotFound,
                    ..
                }
            ),
            "approved get-exposed, past the pairing gate"
        );

        // The now-get-exposed cli client can itself approve/revoke…
        core.register_client("cli2-fp", "second cli");
        assert_eq!(
            core.handle(
                &Request::ApproveClient {
                    fingerprint: "cli2-fp".into(),
                },
                "cli-fp"
            ),
            Response::Ok
        );
        assert_eq!(
            core.handle(
                &Request::RevokeClient {
                    fingerprint: "cli2-fp".into(),
                },
                "cli-fp"
            ),
            Response::Ok
        );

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

        // The pairing gate is untouched: a pending client still gets
        // NOTHING outside pairing admin.
        assert!(matches!(
            core.handle(&Request::Status, "stranger"),
            Response::Error {
                code: ErrorCode::Pending,
                ..
            }
        ));
    }

    /// `pairing list` projects the registry: fingerprints, names, states,
    /// capabilities — and works from a pending caller (that is how the
    /// user discovers pending fingerprints).
    #[test]
    fn pairing_list_shows_fingerprints_names_states_capabilities() {
        let (mut core, _dir, fp) = core_with_full_client();
        core.register_client("pending-fp", "alice's cli");
        let Response::Clients { mut clients } = core.handle(&Request::ListClients, "stranger")
        else {
            panic!("list-clients must succeed for any local client")
        };
        clients.sort_by(|a, b| a.fingerprint.cmp(&b.fingerprint));
        let mut expected = vec![
            viper_vault::wire::ClientInfo {
                fingerprint: "pending-fp".into(),
                name: "alice's cli".into(),
                state: "pending".into(),
                capability: None,
            },
            viper_vault::wire::ClientInfo {
                fingerprint: fp,
                name: "test shim".into(),
                state: "approved".into(),
                capability: Some("full".into()),
            },
        ];
        expected.sort_by(|a, b| a.fingerprint.cmp(&b.fingerprint));
        assert_eq!(clients, expected);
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
        // Whitelist the cli client on the record (default is ⛔) so the
        // pre-revoke fetch exercises a real grant.
        let (bookmark_id, _) = reference.split_once('/').unwrap();
        assert_eq!(
            core.handle(
                &Request::SetSocketExposure {
                    bookmark_id: bookmark_id.into(),
                    name: "n".into(),
                    exposure: viper_vault::model::SocketExposure::allow(vec![cli.into()]),
                },
                &fp
            ),
            Response::Ok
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
    fn git_sync_status_through_dispatch_uninitialized() {
        let (mut core, _dir, fp) = core_with_full_client();
        // No repo in the data dir: everything false/zero, and the git
        // binary is never spawned (works with git uninstalled).
        assert_eq!(
            core.handle(&Request::GitSyncStatus, &fp),
            Response::GitSyncStatus {
                initialized: false,
                remote_configured: false,
                dirty: false,
                ahead: 0,
                behind: 0,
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
            Request::GitSyncStatus,
            Request::GitFetch,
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

    // ── Bookmark CRUD (spec stories 11–13, ticket 06) ────────────────────

    use viper_vault::wire::{LinkedInfoInput, RecordTemplate, TagInput};

    fn create_bookmark(core: &mut Core, fp: &str, title: &str) -> Response {
        core.handle(
            &Request::CreateBookmark {
                title: title.into(),
                remarks: String::new(),
                tags: vec![],
                linked_infos: vec![],
                urls: vec![],
            },
            fp,
        )
    }

    fn list_bookmarks(core: &mut Core, fp: &str) -> Vec<viper_vault::wire::ListBookmark> {
        let Response::List { bookmarks } = core.handle(&Request::List, fp) else {
            panic!("list failed")
        };
        bookmarks
    }

    #[test]
    fn create_bookmark_then_list_shows_full_metadata() {
        let (mut core, _dir, fp) = core_with_full_client();
        core.handle(&Request::Create {
            master_password: "pw".into(),
        }, &fp);

        let Response::BookmarkCreated { bookmark_id } = core.handle(
            &Request::CreateBookmark {
                title: "work email".into(),
                remarks: "the corp one".into(),
                tags: vec![
                    TagInput {
                        id: None,
                        name: "work".into(),
                        color: "blue".into(),
                    },
                    TagInput {
                        id: None,
                        name: "mail".into(),
                        color: String::new(),
                    },
                ],
                linked_infos: vec![LinkedInfoInput {
                    id: None,
                    name: "backup".into(),
                    value: "backup@example.com".into(),
                }],
                urls: vec![
                    viper_vault::model::UrlRule {
                        url: "https://mail.example.com".into(),
                        match_: viper_vault::model::MatchRule::Host,
                    },
                    viper_vault::model::UrlRule {
                        url: "https://mail.example.com/login".into(),
                        match_: viper_vault::model::MatchRule::Exact,
                    },
                ],
            },
            &fp,
        ) else {
            panic!("create-bookmark failed")
        };

        let bookmarks = list_bookmarks(&mut core, &fp);
        assert_eq!(bookmarks.len(), 1);
        let b = &bookmarks[0];
        assert_eq!(b.bookmark_id, bookmark_id);
        assert_eq!(b.title, "work email");
        assert_eq!(b.remarks, "the corp one");
        assert_eq!(b.status, viper_vault::model::BookmarkStatus::Active);
        assert_eq!(b.tags.len(), 2);
        assert_eq!(b.tags[0].name, "work");
        assert_eq!(b.tags[0].color, "blue");
        assert_eq!(b.linked_infos.len(), 1);
        assert_eq!(b.linked_infos[0].value, "backup@example.com");
        assert_eq!(b.urls.len(), 2);
        assert_eq!(b.urls[1].match_, viper_vault::model::MatchRule::Exact);
        assert!(b.records.is_empty());
        assert!(b.created_at > 0 && b.updated_at > 0);
    }

    #[test]
    fn duplicate_title_is_rejected_even_when_archived() {
        let (mut core, _dir, fp) = core_with_full_client();
        core.handle(&Request::Create {
            master_password: "pw".into(),
        }, &fp);
        let Response::BookmarkCreated { bookmark_id } = create_bookmark(&mut core, &fp, "email")
        else {
            panic!("create failed")
        };
        // Active clash.
        assert!(matches!(
            create_bookmark(&mut core, &fp, "email"),
            Response::Error {
                code: ErrorCode::Duplicate,
                ..
            }
        ));
        // Archive it; the title stays reserved (active + archived, §4).
        assert_eq!(
            core.handle(
                &Request::SetBookmarkStatus {
                    bookmark_id: bookmark_id.clone(),
                    status: viper_vault::model::BookmarkStatus::Archived,
                },
                &fp
            ),
            Response::Ok
        );
        assert!(matches!(
            create_bookmark(&mut core, &fp, "email"),
            Response::Error {
                code: ErrorCode::Duplicate,
                ..
            }
        ));
        // Renaming the archived one onto a taken title is rejected too.
        assert!(matches!(
            create_bookmark(&mut core, &fp, "bank"),
            Response::BookmarkCreated { .. }
        ));
        assert!(matches!(
            core.handle(
                &Request::UpdateBookmark {
                    bookmark_id: bookmark_id.clone(),
                    title: "bank".into(),
                    remarks: String::new(),
                    tags: vec![],
                    linked_infos: vec![],
                    urls: vec![],
                },
                &fp
            ),
            Response::Error {
                code: ErrorCode::Duplicate,
                ..
            }
        ));
    }

    #[test]
    fn update_bookmark_replaces_metadata_and_refreshes_usage() {
        let (mut core, _dir, fp) = core_with_full_client();
        core.handle(&Request::Create {
            master_password: "pw".into(),
        }, &fp);
        let Response::BookmarkCreated { bookmark_id } = create_bookmark(&mut core, &fp, "email")
        else {
            panic!("create failed")
        };
        let before = list_bookmarks(&mut core, &fp);
        let used_before = before[0].last_used_at;
        let updated_before = before[0].updated_at;
        std::thread::sleep(std::time::Duration::from_millis(5));
        // Renaming onto its own current title is fine (excluded from the
        // uniqueness check).
        assert_eq!(
            core.handle(
                &Request::UpdateBookmark {
                    bookmark_id: bookmark_id.clone(),
                    title: "email".into(),
                    remarks: "updated".into(),
                    tags: vec![],
                    linked_infos: vec![],
                    urls: vec![viper_vault::model::UrlRule {
                        url: "https://example.com/".into(),
                        match_: viper_vault::model::MatchRule::Prefix,
                    }],
                },
                &fp
            ),
            Response::Ok
        );
        let bookmarks = list_bookmarks(&mut core, &fp);
        assert_eq!(bookmarks[0].title, "email");
        assert_eq!(bookmarks[0].remarks, "updated");
        assert_eq!(bookmarks[0].urls.len(), 1);
        assert_eq!(bookmarks[0].urls[0].match_, viper_vault::model::MatchRule::Prefix);
        assert!(
            bookmarks[0].last_used_at > used_before,
            "editing a bookmark is a use and must advance last_used_at"
        );
        assert!(
            bookmarks[0].updated_at > updated_before,
            "editing a bookmark must advance updated_at"
        );

        // Updating a nonexistent bookmark is not-found.
        assert!(matches!(
            core.handle(
                &Request::UpdateBookmark {
                    bookmark_id: "00000000-0000-4000-8000-000000000000".into(),
                    title: "x".into(),
                    remarks: String::new(),
                    tags: vec![],
                    linked_infos: vec![],
                    urls: vec![],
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
    fn archive_unarchive_and_delete_bookmark() {
        let (mut core, _dir, fp) = core_with_full_client();
        core.handle(&Request::Create {
            master_password: "pw".into(),
        }, &fp);
        let Response::BookmarkCreated { bookmark_id } = create_bookmark(&mut core, &fp, "email")
        else {
            panic!("create failed")
        };
        assert_eq!(
            core.handle(
                &Request::SetBookmarkStatus {
                    bookmark_id: bookmark_id.clone(),
                    status: viper_vault::model::BookmarkStatus::Archived,
                },
                &fp
            ),
            Response::Ok
        );
        assert_eq!(
            list_bookmarks(&mut core, &fp)[0].status,
            viper_vault::model::BookmarkStatus::Archived
        );
        assert_eq!(
            core.handle(
                &Request::SetBookmarkStatus {
                    bookmark_id: bookmark_id.clone(),
                    status: viper_vault::model::BookmarkStatus::Active,
                },
                &fp
            ),
            Response::Ok
        );
        // Physical deletion (ADR-0002): gone from the list entirely.
        assert_eq!(
            core.handle(
                &Request::DeleteBookmark {
                    bookmark_id: bookmark_id.clone(),
                },
                &fp
            ),
            Response::Ok
        );
        assert!(list_bookmarks(&mut core, &fp).is_empty());
        assert!(matches!(
            core.handle(
                &Request::DeleteBookmark { bookmark_id },
                &fp
            ),
            Response::Error {
                code: ErrorCode::NotFound,
                ..
            }
        ));
    }

    #[test]
    fn bookmark_crud_writes_through_to_disk() {
        let (mut core, dir, fp) = core_with_full_client();
        core.handle(&Request::Create {
            master_password: "pw".into(),
        }, &fp);
        create_bookmark(&mut core, &fp, "email");
        // The core is the sole writer: every change is flushed immediately.
        let text = std::fs::read_to_string(dir.path().join("vault.json")).unwrap();
        let vault = viper_vault::ser::parse(&text).unwrap();
        assert_eq!(vault.bookmarks.len(), 1);
        assert_eq!(vault.bookmarks[0].title, "email");
    }

    #[test]
    fn empty_title_is_rejected() {
        let (mut core, _dir, fp) = core_with_full_client();
        core.handle(&Request::Create {
            master_password: "pw".into(),
        }, &fp);
        assert!(matches!(
            create_bookmark(&mut core, &fp, ""),
            Response::Error {
                code: ErrorCode::InvalidRequest,
                ..
            }
        ));
    }

    #[test]
    fn locked_vault_lists_metadata_but_rejects_writes() {
        let (mut core, _dir, fp) = core_with_full_client();
        core.handle(&Request::Create {
            master_password: "pw".into(),
        }, &fp);
        let Response::BookmarkCreated { bookmark_id } = core.handle(
            &Request::CreateBookmark {
                title: "email".into(),
                remarks: "meta".into(),
                tags: vec![TagInput {
                    id: None,
                    name: "work".into(),
                    color: "blue".into(),
                }],
                linked_infos: vec![],
                urls: vec![viper_vault::model::UrlRule {
                    url: "https://example.com".into(),
                    match_: viper_vault::model::MatchRule::Host,
                }],
            },
            &fp,
        ) else {
            panic!("create failed")
        };
        assert_eq!(core.handle(&Request::Lock, &fp), Response::Ok);

        // §7.4: plaintext metadata stays listable while locked…
        let bookmarks = list_bookmarks(&mut core, &fp);
        assert_eq!(bookmarks.len(), 1);
        assert_eq!(bookmarks[0].title, "email");
        assert_eq!(bookmarks[0].remarks, "meta");
        assert_eq!(bookmarks[0].tags[0].name, "work");

        // …but every write is rejected with a clear code.
        for request in [
            Request::CreateBookmark {
                title: "other".into(),
                remarks: String::new(),
                tags: vec![],
                linked_infos: vec![],
                urls: vec![],
            },
            Request::UpdateBookmark {
                bookmark_id: bookmark_id.clone(),
                title: "email2".into(),
                remarks: String::new(),
                tags: vec![],
                linked_infos: vec![],
                urls: vec![],
            },
            Request::SetBookmarkStatus {
                bookmark_id: bookmark_id.clone(),
                status: viper_vault::model::BookmarkStatus::Archived,
            },
            Request::DeleteBookmark { bookmark_id },
        ] {
            assert!(
                matches!(
                    core.handle(&request, &fp),
                    Response::Error {
                        code: ErrorCode::Locked,
                        ..
                    }
                ),
                "{request:?} must be rejected while locked"
            );
        }
    }

    use viper_vault::wire::RecordInput;

    fn create_record(core: &mut Core, fp: &str, bookmark_id: &str, record: RecordInput) -> Response {
        core.handle(
            &Request::CreateRecord {
                bookmark_id: bookmark_id.into(),
                record,
            },
            fp,
        )
    }

    /// A core with an unlocked vault and one bookmark; returns its id.
    fn core_with_bookmark() -> (Core, tempfile::TempDir, String, String) {
        let (mut core, dir, fp) = core_with_full_client();
        core.handle(&Request::Create {
            master_password: "pw".into(),
        }, &fp);
        let Response::BookmarkCreated { bookmark_id } = create_bookmark(&mut core, &fp, "email")
        else {
            panic!("create failed")
        };
        (core, dir, fp, bookmark_id)
    }

    #[test]
    fn record_templates_create_and_get_roundtrip() {
        let (mut core, _dir, fp, bid) = core_with_bookmark();
        // note: plaintext content.
        let Response::RecordCreated { reference } = create_record(
            &mut core,
            &fp,
            &bid,
            RecordInput::Note {
                name: "recovery-codes".into(),
                content: "1111 2222".into(),
            },
        ) else {
            panic!("create note failed")
        };
        assert_eq!(
            get(&mut core, &fp, &reference),
            Response::Secret {
                reference: reference.clone(),
                content: "1111 2222".into()
            }
        );
        // secret: encrypted content.
        let Response::RecordCreated { reference } = create_record(
            &mut core,
            &fp,
            &bid,
            RecordInput::Secret {
                name: "api-key".into(),
                content: "s3cr3t".into(),
                socket_exposure: None,
            },
        ) else {
            panic!("create secret failed")
        };
        assert!(matches!(
            get(&mut core, &fp, &reference),
            Response::Secret { content, .. } if content == "s3cr3t"
        ));
        // ssh-key: encrypted private key + plaintext public key/comment.
        let Response::RecordCreated { reference } = create_record(
            &mut core,
            &fp,
            &bid,
            RecordInput::SshKey {
                name: "deploy".into(),
                private_key: "OPENSSH-PRIVATE".into(),
                public_key: "ssh-ed25519 AAAA".into(),
                comment: "deploy key".into(),
                socket_exposure: None,
            },
        ) else {
            panic!("create ssh-key failed")
        };
        assert!(matches!(
            get(&mut core, &fp, &reference),
            Response::Secret { content, .. } if content == "OPENSSH-PRIVATE"
        ));

        // The list shows per-template metadata: the ssh-key's public key
        // and comment are plaintext; contents never appear.
        let bookmarks = list_bookmarks(&mut core, &fp);
        let records = &bookmarks[0].records;
        assert_eq!(records.len(), 3);
        assert_eq!(records[0].template, RecordTemplate::Note);
        assert_eq!(records[1].template, RecordTemplate::Secret);
        assert_eq!(records[2].template, RecordTemplate::SshKey);
        assert_eq!(records[2].public_key.as_deref(), Some("ssh-ed25519 AAAA"));
        assert_eq!(records[2].comment.as_deref(), Some("deploy key"));
        // socketExposure defaults to ⛔ (deny, serialized as mode deny).
        assert_eq!(
            records[1].socket_exposure.as_ref().map(|e| e.mode),
            Some(viper_vault::model::ExposureMode::Deny)
        );
    }

    #[test]
    fn duplicate_record_name_is_rejected_across_templates() {
        let (mut core, _dir, fp, bid) = core_with_bookmark();
        assert!(matches!(
            create_record(
                &mut core,
                &fp,
                &bid,
                RecordInput::Note {
                    name: "n".into(),
                    content: "v1".into(),
                },
            ),
            Response::RecordCreated { .. }
        ));
        // Same name, different template: still a clash (per-bookmark
        // uniqueness, DESIGN.md §4).
        assert!(matches!(
            create_record(
                &mut core,
                &fp,
                &bid,
                RecordInput::Secret {
                    name: "n".into(),
                    content: "v2".into(),
                    socket_exposure: None,
                },
            ),
            Response::Error {
                code: ErrorCode::Duplicate,
                ..
            }
        ));
        // Records in a DIFFERENT bookmark may reuse the name.
        let Response::BookmarkCreated { bookmark_id: bid2 } =
            create_bookmark(&mut core, &fp, "bank")
        else {
            panic!("create failed")
        };
        assert!(matches!(
            create_record(
                &mut core,
                &fp,
                &bid2,
                RecordInput::Note {
                    name: "n".into(),
                    content: "v".into(),
                },
            ),
            Response::RecordCreated { .. }
        ));
        // Empty name and unknown bookmark are clear rejections.
        assert!(matches!(
            create_record(
                &mut core,
                &fp,
                &bid,
                RecordInput::Note {
                    name: String::new(),
                    content: "v".into(),
                },
            ),
            Response::Error {
                code: ErrorCode::InvalidRequest,
                ..
            }
        ));
        assert!(matches!(
            create_record(
                &mut core,
                &fp,
                "00000000-0000-4000-8000-000000000000",
                RecordInput::Note {
                    name: "n".into(),
                    content: "v".into(),
                },
            ),
            Response::Error {
                code: ErrorCode::NotFound,
                ..
            }
        ));
    }

    #[test]
    fn update_record_renames_and_replaces_content() {
        let (mut core, _dir, fp, bid) = core_with_bookmark();
        let Response::RecordCreated { reference } = create_record(
            &mut core,
            &fp,
            &bid,
            RecordInput::Secret {
                name: "api-key".into(),
                content: "old".into(),
                socket_exposure: None,
            },
        ) else {
            panic!("create failed")
        };
        // Rename + rotate the secret.
        assert_eq!(
            core.handle(
                &Request::UpdateRecord {
                    bookmark_id: bid.clone(),
                    name: "api-key".into(),
                    record: RecordInput::Secret {
                        name: "api-key-2026".into(),
                        content: "new".into(),
                        socket_exposure: None,
                    },
                },
                &fp
            ),
            Response::Ok
        );
        // The old 条目引用 is gone; the new one serves the new content.
        assert!(matches!(
            get(&mut core, &fp, &reference),
            Response::Error {
                code: ErrorCode::NotFound,
                ..
            }
        ));
        assert!(matches!(
            get(&mut core, &fp, &format!("{bid}/api-key-2026")),
            Response::Secret { content, .. } if content == "new"
        ));
        // Renaming onto a sibling's name is rejected.
        create_record(
            &mut core,
            &fp,
            &bid,
            RecordInput::Note {
                name: "note".into(),
                content: "x".into(),
            },
        );
        assert!(matches!(
            core.handle(
                &Request::UpdateRecord {
                    bookmark_id: bid.clone(),
                    name: "api-key-2026".into(),
                    record: RecordInput::Secret {
                        name: "note".into(),
                        content: "new".into(),
                        socket_exposure: None,
                    },
                },
                &fp
            ),
            Response::Error {
                code: ErrorCode::Duplicate,
                ..
            }
        ));
        // Updating a nonexistent record is not-found.
        assert!(matches!(
            core.handle(
                &Request::UpdateRecord {
                    bookmark_id: bid.clone(),
                    name: "ghost".into(),
                    record: RecordInput::Note {
                        name: "ghost".into(),
                        content: "x".into(),
                    },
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
    fn delete_record_removes_it() {
        let (mut core, _dir, fp, bid) = core_with_bookmark();
        let Response::RecordCreated { reference } = create_record(
            &mut core,
            &fp,
            &bid,
            RecordInput::Note {
                name: "n".into(),
                content: "v".into(),
            },
        ) else {
            panic!("create failed")
        };
        assert_eq!(
            core.handle(
                &Request::DeleteRecord {
                    bookmark_id: bid.clone(),
                    name: "n".into(),
                },
                &fp
            ),
            Response::Ok
        );
        assert!(matches!(
            get(&mut core, &fp, &reference),
            Response::Error {
                code: ErrorCode::NotFound,
                ..
            }
        ));
        assert!(matches!(
            core.handle(
                &Request::DeleteRecord {
                    bookmark_id: bid,
                    name: "n".into(),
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
    fn socket_exposure_three_states_on_secret_and_ssh_key() {
        let (mut core, _dir, fp, bid) = core_with_bookmark();
        create_record(
            &mut core,
            &fp,
            &bid,
            RecordInput::Secret {
                name: "api-key".into(),
                content: "s3cr3t".into(),
                socket_exposure: None,
            },
        );
        create_record(
            &mut core,
            &fp,
            &bid,
            RecordInput::Note {
                name: "note".into(),
                content: "x".into(),
            },
        );

        // 🔔 ask every time.
        assert_eq!(
            core.handle(
                &Request::SetSocketExposure {
                    bookmark_id: bid.clone(),
                    name: "api-key".into(),
                    exposure: viper_vault::model::SocketExposure {
                        mode: viper_vault::model::ExposureMode::Ask,
                        clients: vec![],
                    },
                },
                &fp
            ),
            Response::Ok
        );
        // ✅ allow whitelisted client fingerprints.
        assert_eq!(
            core.handle(
                &Request::SetSocketExposure {
                    bookmark_id: bid.clone(),
                    name: "api-key".into(),
                    exposure: viper_vault::model::SocketExposure::allow(vec!["fp-a".into()]),
                },
                &fp
            ),
            Response::Ok
        );
        let bookmarks = list_bookmarks(&mut core, &fp);
        let exposure = bookmarks[0].records[0].socket_exposure.as_ref().unwrap();
        assert_eq!(exposure.mode, viper_vault::model::ExposureMode::Allow);
        assert_eq!(exposure.clients, vec!["fp-a".to_string()]);

        // ✅ with an empty whitelist is meaningless and rejected.
        assert!(matches!(
            core.handle(
                &Request::SetSocketExposure {
                    bookmark_id: bid.clone(),
                    name: "api-key".into(),
                    exposure: viper_vault::model::SocketExposure {
                        mode: viper_vault::model::ExposureMode::Allow,
                        clients: vec![],
                    },
                },
                &fp
            ),
            Response::Error {
                code: ErrorCode::InvalidRequest,
                ..
            }
        ));
        // Notes have no socketExposure.
        assert!(matches!(
            core.handle(
                &Request::SetSocketExposure {
                    bookmark_id: bid.clone(),
                    name: "note".into(),
                    exposure: viper_vault::model::SocketExposure::default(),
                },
                &fp
            ),
            Response::Error {
                code: ErrorCode::InvalidRequest,
                ..
            }
        ));
        // Unknown record.
        assert!(matches!(
            core.handle(
                &Request::SetSocketExposure {
                    bookmark_id: bid,
                    name: "ghost".into(),
                    exposure: viper_vault::model::SocketExposure::default(),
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
    fn encrypted_fields_land_on_disk_as_envelopes() {
        let (mut core, dir, fp, bid) = core_with_bookmark();
        create_record(
            &mut core,
            &fp,
            &bid,
            RecordInput::Secret {
                name: "api-key".into(),
                content: "s3cr3t".into(),
                socket_exposure: None,
            },
        );
        create_record(
            &mut core,
            &fp,
            &bid,
            RecordInput::SshKey {
                name: "deploy".into(),
                private_key: "OPENSSH-PRIVATE".into(),
                public_key: "ssh-ed25519 AAAA".into(),
                comment: String::new(),
                socket_exposure: None,
            },
        );
        // Write-through: the file on disk holds $enc envelopes for the
        // ciphertext fields; plaintext never appears (DESIGN.md §5).
        let text = std::fs::read_to_string(dir.path().join("vault.json")).unwrap();
        assert!(!text.contains("s3cr3t"));
        assert!(!text.contains("OPENSSH-PRIVATE"));
        // Plaintext metadata and the ssh PUBLIC key stay readable.
        assert!(text.contains("api-key"));
        assert!(text.contains("ssh-ed25519 AAAA"));
        let vault = viper_vault::ser::parse(&text).unwrap();
        let records = &vault.bookmarks[0].records;
        assert!(matches!(
            &records[0],
            VaultRecord::Secret { content, .. } if !content.data_b64().is_empty()
        ));
        assert!(matches!(&records[1], VaultRecord::SshKey { .. }));
    }

    #[test]
    fn locked_vault_rejects_record_and_exposure_writes() {
        let (mut core, _dir, fp, bid) = core_with_bookmark();
        assert_eq!(core.handle(&Request::Lock, &fp), Response::Ok);
        for request in [
            Request::CreateRecord {
                bookmark_id: bid.clone(),
                record: RecordInput::Note {
                    name: "n".into(),
                    content: "v".into(),
                },
            },
            Request::UpdateRecord {
                bookmark_id: bid.clone(),
                name: "n".into(),
                record: RecordInput::Note {
                    name: "n".into(),
                    content: "v".into(),
                },
            },
            Request::DeleteRecord {
                bookmark_id: bid.clone(),
                name: "n".into(),
            },
            Request::SetSocketExposure {
                bookmark_id: bid,
                name: "n".into(),
                exposure: viper_vault::model::SocketExposure::default(),
            },
        ] {
            assert!(
                matches!(
                    core.handle(&request, &fp),
                    Response::Error {
                        code: ErrorCode::Locked,
                        ..
                    }
                ),
                "{request:?} must be rejected while locked"
            );
        }
    }

    #[test]
    fn record_crud_survives_restart() {
        let (mut core, dir, fp, bid) = core_with_bookmark();
        let Response::RecordCreated { reference } = create_record(
            &mut core,
            &fp,
            &bid,
            RecordInput::Secret {
                name: "api-key".into(),
                content: "s3cr3t".into(),
                socket_exposure: Some(viper_vault::model::SocketExposure::allow(vec![
                    "fp-a".into()
                ])),
            },
        ) else {
            panic!("create failed")
        };
        drop(core);
        // Reboot over the same directory: the record and its exposure
        // policy are persisted; unlock restores access.
        let store = VaultStore::open(dir.path()).unwrap();
        let mut core = Core::boot(store, KdfParams::for_testing());
        assert_eq!(
            core.handle(&Request::Unlock {
                master_password: "pw".into()
            }, &fp),
            Response::Ok
        );
        assert!(matches!(
            get(&mut core, &fp, &reference),
            Response::Secret { content, .. } if content == "s3cr3t"
        ));
        let bookmarks = list_bookmarks(&mut core, &fp);
        let exposure = bookmarks[0].records[0].socket_exposure.as_ref().unwrap();
        assert_eq!(exposure.mode, viper_vault::model::ExposureMode::Allow);
        assert_eq!(exposure.clients, vec!["fp-a".to_string()]);
    }

    #[test]
    fn boot_with_corrupt_vault_is_read_only_error_state() {        let dir = tempfile::tempdir().unwrap();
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

    /// Review fix 3 (spec §Testing Decisions "no panic", iron rule 1): a
    /// SYNTACTICALLY valid vault.json whose `$enc` envelope is corrupt
    /// (bad base64 / wrong nonce length) must stall at LOAD — boot enters
    /// the read-only error state and no operation (unlock attempt, get,
    /// export) can panic. Before the fix the envelope's `.expect(...)`
    /// panicked the daemon at first decrypt.
    #[test]
    fn corrupt_envelope_boots_read_only_and_nothing_panics() {
        let (mut core, dir, fp) = core_with_full_client();
        core.handle(&Request::Create {
            master_password: "pw".into(),
        }, &fp);
        assert!(matches!(
            put(&mut core, &fp, "b", "n", "v"),
            Response::PutSecret { .. }
        ));
        drop(core);

        // Corrupt the secret record's envelope: valid JSON, garbage base64.
        let path = dir.path().join("vault.json");
        let mut doc: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        *doc.pointer_mut("/bookmarks/0/records/0/content/nonce").unwrap() =
            serde_json::Value::String("!!!not-base64!!!".into());
        let corrupted = serde_json::to_string_pretty(&doc).unwrap();
        std::fs::write(&path, &corrupted).unwrap();

        let store = VaultStore::open(dir.path()).unwrap();
        let mut core = Core::boot(store, KdfParams::for_testing());
        assert_eq!(core.state(), VaultState::Corrupt);
        for request in [
            Request::Unlock {
                master_password: "pw".into(),
            },
            Request::Get {
                reference: "x/y".into(),
                wait_seconds: None,
            },
            Request::ExportPlaintext,
            Request::Create {
                master_password: "pw".into(),
            },
        ] {
            assert!(
                matches!(
                    core.handle(&request, &fp),
                    Response::Error {
                        code: ErrorCode::Corrupt,
                        ..
                    }
                ),
                "{request:?} must hit the read-only error state"
            );
        }
        // Iron rule 1: the bad file is never overwritten.
        assert_eq!(std::fs::read_to_string(&path).unwrap(), corrupted);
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

    // ── Autofill & save interception (spec stories 13, 17; ticket 08) ────

    /// Shorthand for a save-login request through the automatic path.
    fn save_login(
        core: &mut Core,
        fp: &str,
        bookmark_id: Option<&str>,
        title: Option<&str>,
        username: &str,
        password: &str,
    ) -> Response {
        core.handle(
            &Request::SaveLogin {
                bookmark_id: bookmark_id.map(str::to_string),
                title: title.map(str::to_string),
                url: "https://mail.example.com/login".into(),
                match_: MatchRule::Host,
                username: username.into(),
                password: password.into(),
            },
            fp,
        )
    }

    fn get_accounts(core: &mut Core, fp: &str, bookmark_id: &str) -> Response {
        core.handle(
            &Request::GetAccounts {
                bookmark_id: bookmark_id.into(),
            },
            fp,
        )
    }

    #[test]
    fn save_login_creates_a_bookmark_and_dedups_clashing_titles() {
        let (mut core, _dir, fp) = core_with_full_client();
        core.handle(&Request::Create {
            master_password: "pw".into(),
        }, &fp);

        // First capture: a new bookmark with the submitted URL rule.
        let Response::LoginSaved {
            bookmark_id,
            title,
            username,
            updated,
        } = save_login(&mut core, &fp, None, Some("mail.example.com"), "alice", "p@ss1")
        else {
            panic!("save-login failed")
        };
        assert_eq!(title, "mail.example.com");
        assert_eq!(username, "alice");
        assert!(!updated, "first capture appends a new account");

        // Spec story 13: a clashing title on the automatic path is deduped
        // with a numeric suffix — capture never blocks on naming.
        let Response::LoginSaved {
            bookmark_id: second_id,
            title: second_title,
            updated: second_updated,
            ..
        } = save_login(&mut core, &fp, None, Some("mail.example.com"), "bob", "p@ss2")
        else {
            panic!("save-login failed")
        };
        assert_eq!(second_title, "mail.example.com (2)");
        assert_ne!(bookmark_id, second_id);
        assert!(!second_updated);

        // The deduped bookmark carries the URL rule for future autofills.
        let Response::List { bookmarks } = core.handle(&Request::List, &fp) else {
            panic!("list failed")
        };
        let second = bookmarks
            .iter()
            .find(|b| b.bookmark_id == second_id)
            .expect("second bookmark listed");
        assert_eq!(second.urls.len(), 1);
        assert_eq!(second.urls[0].match_, MatchRule::Host);
        assert_eq!(second.accounts, vec!["bob".to_string()]);

        // Autofill fetch: decrypted credentials come back over the channel.
        assert_eq!(
            get_accounts(&mut core, &fp, &bookmark_id),
            Response::Accounts {
                bookmark_id: bookmark_id.clone(),
                accounts: vec![AccountCredentials {
                    username: "alice".into(),
                    password: "p@ss1".into(),
                }],
            }
        );
    }

    #[test]
    fn save_login_attaches_to_a_bookmark_and_updates_a_known_username() {
        let (mut core, _dir, fp) = core_with_full_client();
        core.handle(&Request::Create {
            master_password: "pw".into(),
        }, &fp);
        let Response::LoginSaved { bookmark_id, .. } =
            save_login(&mut core, &fp, None, Some("mail.example.com"), "alice", "old")
        else {
            panic!("save-login failed")
        };

        // Same username again (a password change on the site): the account
        // is updated in place, not duplicated.
        let Response::LoginSaved { updated, .. } =
            save_login(&mut core, &fp, Some(&bookmark_id), None, "alice", "new")
        else {
            panic!("save-login failed")
        };
        assert!(updated);
        // A second username on the same site appends a second account.
        let Response::LoginSaved { updated, .. } =
            save_login(&mut core, &fp, Some(&bookmark_id), None, "bob", "bob-pw")
        else {
            panic!("save-login failed")
        };
        assert!(!updated);

        assert_eq!(
            get_accounts(&mut core, &fp, &bookmark_id),
            Response::Accounts {
                bookmark_id: bookmark_id.clone(),
                accounts: vec![
                    AccountCredentials {
                        username: "alice".into(),
                        password: "new".into(),
                    },
                    AccountCredentials {
                        username: "bob".into(),
                        password: "bob-pw".into(),
                    },
                ],
            }
        );

        // An unknown bookmark id is a clear rejection, never a silent create.
        assert!(matches!(
            save_login(&mut core, &fp, Some("00000000-0000-4000-8000-000000000000"), None, "x", "y"),
            Response::Error {
                code: ErrorCode::NotFound,
                ..
            }
        ));
    }

    #[test]
    fn save_login_and_get_accounts_require_an_unlocked_vault() {
        let (mut core, _dir, fp) = core_with_full_client();
        core.handle(&Request::Create {
            master_password: "pw".into(),
        }, &fp);
        let Response::LoginSaved { bookmark_id, .. } =
            save_login(&mut core, &fp, None, Some("mail.example.com"), "alice", "pw1")
        else {
            panic!("save-login failed")
        };
        core.handle(&Request::Lock, &fp);

        // Save interception only writes while unlocked (ticket 08).
        assert!(matches!(
            save_login(&mut core, &fp, None, Some("other.example.com"), "bob", "pw2"),
            Response::Error {
                code: ErrorCode::Locked,
                ..
            }
        ));
        // Autofill cannot fetch credentials while locked either; the
        // extension turns this code into unlock guidance.
        assert!(matches!(
            get_accounts(&mut core, &fp, &bookmark_id),
            Response::Error {
                code: ErrorCode::Locked,
                ..
            }
        ));
        // …but the plaintext metadata driving the URL match stays readable.
        assert!(matches!(
            core.handle(&Request::List, &fp),
            Response::List { .. }
        ));
    }

    #[test]
    fn autofill_reads_are_audited_per_account() {
        let (mut core, dir, fp) = core_with_full_client();
        core.handle(&Request::Create {
            master_password: "pw".into(),
        }, &fp);
        let Response::LoginSaved { bookmark_id, .. } =
            save_login(&mut core, &fp, None, Some("mail.example.com"), "alice", "pw1")
        else {
            panic!("save-login failed")
        };
        save_login(&mut core, &fp, Some(&bookmark_id), None, "bob", "pw2");
        get_accounts(&mut core, &fp, &bookmark_id);
        get_accounts(&mut core, &fp, "00000000-0000-4000-8000-000000000000");

        let text = std::fs::read_to_string(dir.path().join(AUDIT_FILE)).unwrap();
        let entries: Vec<AuditEntry> = text
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        // One entry per served account, then one for the not-found fetch.
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].reference, format!("{bookmark_id}/alice"));
        assert_eq!(entries[0].result, "ok");
        assert_eq!(entries[1].reference, format!("{bookmark_id}/bob"));
        assert_eq!(entries[1].result, "ok");
        assert_eq!(entries[2].result, "not-found");
    }

    #[test]
    fn save_login_validates_non_empty_fields() {
        let (mut core, _dir, fp) = core_with_full_client();
        core.handle(&Request::Create {
            master_password: "pw".into(),
        }, &fp);
        // Empty credentials are rejected.
        assert!(matches!(
            save_login(&mut core, &fp, None, Some("t"), "", "pw"),
            Response::Error {
                code: ErrorCode::InvalidRequest,
                ..
            }
        ));
        assert!(matches!(
            save_login(&mut core, &fp, None, Some("t"), "alice", ""),
            Response::Error {
                code: ErrorCode::InvalidRequest,
                ..
            }
        ));
        // Creating a bookmark without a title is rejected.
        assert!(matches!(
            save_login(&mut core, &fp, None, None, "alice", "pw"),
            Response::Error {
                code: ErrorCode::InvalidRequest,
                ..
            }
        ));
    }

    #[test]
    fn get_exposed_clients_cannot_use_the_autofill_ops() {
        let (mut core, _dir, fp) = core_with_full_client();
        core.handle(&Request::Create {
            master_password: "pw".into(),
        }, &fp);
        // Register + approve a plain cli client: capability `get-exposed`
        // (ADR-0003 — anything but the shim's dedicated identity).
        let cli = Identity::generate();
        let cli_fp = cli.fingerprint();
        core.register_client(&cli_fp, "some cli");
        assert_eq!(
            core.handle(&Request::ApproveClient {
                fingerprint: cli_fp.clone(),
            }, &fp),
            Response::Ok
        );
        for request in [
            Request::GetAccounts {
                bookmark_id: "x".into(),
            },
            Request::SaveLogin {
                bookmark_id: None,
                title: Some("t".into()),
                url: "https://t".into(),
                match_: MatchRule::Host,
                username: "u".into(),
                password: "p".into(),
            },
        ] {
            assert!(matches!(
                core.handle(&request, &cli_fp),
                Response::Error {
                    code: ErrorCode::Forbidden,
                    ..
                }
            ));
        }
    }

    // ── 三态放行 + 令牌 + prompts (spec stories 22–23; ticket 07) ───────

    use viper_vault::model::SocketExposure as Exposure;

    /// A core with an unlocked vault, a full (shim) client and an
    /// approved get-exposed cli client; returns (core, dir, full fp, cli
    /// fp, 条目引用 of one secret record).
    fn core_with_cli_and_secret() -> (Core, tempfile::TempDir, String, String, String) {
        let (mut core, dir, fp) = core_with_full_client();
        core.handle(&Request::Create {
            master_password: "pw".into(),
        }, &fp);
        let Response::PutSecret { reference } = put(&mut core, &fp, "b", "n", "value") else {
            panic!("put failed")
        };
        let cli = "cli-fp".to_string();
        core.register_client(&cli, "some cli");
        assert_eq!(
            core.handle(
                &Request::ApproveClient {
                    fingerprint: cli.clone()
                },
                &fp
            ),
            Response::Ok
        );
        (core, dir, fp, cli, reference)
    }

    /// Point the cli client's record at the given exposure (full client).
    fn set_exposure(core: &mut Core, fp: &str, reference: &str, exposure: Exposure) {
        let (bookmark_id, name) = reference.split_once('/').unwrap();
        assert_eq!(
            core.handle(
                &Request::SetSocketExposure {
                    bookmark_id: bookmark_id.into(),
                    name: name.into(),
                    exposure,
                },
                fp
            ),
            Response::Ok
        );
    }

    fn audit_results(core: &Core) -> Vec<String> {
        core.audit.entries().iter().map(|e| e.result.clone()).collect()
    }

    fn pending_prompts(core: &mut Core, fp: &str) -> Vec<viper_vault::wire::PromptInfo> {
        let Response::Prompts { prompts } = core.handle(&Request::PendingPrompts, fp) else {
            panic!("pending-prompts failed")
        };
        prompts
    }

    #[test]
    fn deny_state_refuses_get_exposed_and_is_audited() {
        let (mut core, _dir, fp, cli, reference) = core_with_cli_and_secret();
        // Default ⛔: refused with a clear code; the full client is the
        // management surface and is NOT subject to the policy.
        assert!(matches!(
            get(&mut core, &cli, &reference),
            Response::Error {
                code: ErrorCode::Denied,
                ..
            }
        ));
        assert_eq!(
            get(&mut core, &fp, &reference),
            Response::Secret {
                reference: reference.clone(),
                content: "value".into()
            }
        );
        assert_eq!(audit_results(&core), ["denied", "ok"]);

        // ✅ with a DIFFERENT whitelist: still refused.
        set_exposure(&mut core, &fp, &reference, Exposure::allow(vec!["someone-else".into()]));
        assert!(matches!(
            get(&mut core, &cli, &reference),
            Response::Error {
                code: ErrorCode::Denied,
                ..
            }
        ));
    }

    #[test]
    fn allow_state_auto_issues_a_token_reused_until_expiry() {
        let (mut core, _dir, fp, cli, reference) = core_with_cli_and_secret();
        set_exposure(&mut core, &fp, &reference, Exposure::allow(vec![cli.clone()]));
        // First fetch: policy grant + token issuance (both audited).
        assert!(matches!(
            get(&mut core, &cli, &reference),
            Response::Secret { content, .. } if content == "value"
        ));
        assert_eq!(audit_results(&core), ["token-issued", "ok"]);
        // Second fetch within the TTL: served under the token, no
        // re-issuance.
        assert!(matches!(
            get(&mut core, &cli, &reference),
            Response::Secret { .. }
        ));
        assert_eq!(audit_results(&core), ["token-issued", "ok", "ok-token"]);

        // TTL expiry (test knob: 0ms TTL — applies at ISSUANCE): after
        // wiping the 8h token via lock, the next fetch issues a token
        // that is already expired, so the fetch after it re-applies the
        // policy and issues a FRESH token.
        assert_eq!(core.handle(&Request::Lock, &fp), Response::Ok);
        assert_eq!(
            core.handle(
                &Request::Unlock {
                    master_password: "pw".into()
                },
                &fp
            ),
            Response::Ok
        );
        core.set_token_ttl_ms(0);
        assert!(matches!(
            get(&mut core, &cli, &reference),
            Response::Secret { .. }
        ));
        assert!(matches!(
            get(&mut core, &cli, &reference),
            Response::Secret { .. }
        ));
        assert_eq!(
            audit_results(&core),
            [
                "token-issued",
                "ok",
                "ok-token",
                "token-issued",
                "ok",
                "token-issued",
                "ok"
            ]
        );
    }

    #[test]
    fn ask_state_raises_a_prompt_and_approval_issues_a_token() {
        let (mut core, _dir, fp, cli, reference) = core_with_cli_and_secret();
        set_exposure(
            &mut core,
            &fp,
            &reference,
            Exposure {
                mode: viper_vault::model::ExposureMode::Ask,
                clients: vec![],
            },
        );
        // The fetch queues behind a prompt (single-attempt view).
        assert!(matches!(
            get(&mut core, &cli, &reference),
            Response::Error {
                code: ErrorCode::ApprovalPending,
                ..
            }
        ));
        // The extension polls pending-prompts and sees who wants what.
        let prompts = pending_prompts(&mut core, &fp);
        assert_eq!(prompts.len(), 1);
        assert_eq!(prompts[0].client, cli);
        assert_eq!(prompts[0].reference, reference);
        // A second fetch of the same record coalesces onto the same prompt.
        get(&mut core, &cli, &reference);
        assert_eq!(pending_prompts(&mut core, &fp).len(), 1);

        // Approve: token issued (audited), the queued fetch's next attempt
        // serves — and repeats within the TTL skip the prompt entirely.
        assert_eq!(
            core.handle(
                &Request::ResolvePrompt {
                    id: prompts[0].id.clone(),
                    allow: true,
                },
                &fp
            ),
            Response::Ok
        );
        assert!(matches!(
            get(&mut core, &cli, &reference),
            Response::Secret { content, .. } if content == "value"
        ));
        assert!(pending_prompts(&mut core, &fp).is_empty());
        assert!(matches!(get(&mut core, &cli, &reference), Response::Secret { .. }));
        assert!(pending_prompts(&mut core, &fp).is_empty());
        assert_eq!(
            audit_results(&core),
            [
                "prompt-asked",
                "prompt-approved",
                "token-issued",
                "ok-token",
                "ok-token"
            ]
        );
    }

    #[test]
    fn ask_state_denial_refuses_the_fetch_and_re_prompts_next_time() {
        let (mut core, _dir, fp, cli, reference) = core_with_cli_and_secret();
        set_exposure(
            &mut core,
            &fp,
            &reference,
            Exposure {
                mode: viper_vault::model::ExposureMode::Ask,
                clients: vec![],
            },
        );
        get(&mut core, &cli, &reference); // raises the prompt
        let prompts = pending_prompts(&mut core, &fp);
        assert_eq!(
            core.handle(
                &Request::ResolvePrompt {
                    id: prompts[0].id.clone(),
                    allow: false,
                },
                &fp
            ),
            Response::Ok
        );
        // The queued fetch consumes the denial: terminal refusal, audited.
        assert!(matches!(
            get(&mut core, &cli, &reference),
            Response::Error {
                code: ErrorCode::Denied,
                ..
            }
        ));
        assert_eq!(pending_prompts(&mut core, &fp).len(), 0);
        // 逐次批准: no token was issued, so the NEXT fetch prompts again.
        get(&mut core, &cli, &reference);
        assert_eq!(pending_prompts(&mut core, &fp).len(), 1);
        assert_eq!(
            audit_results(&core),
            ["prompt-asked", "prompt-denied", "denied", "prompt-asked"]
        );
    }

    #[test]
    fn lock_wipes_tokens_and_prompts() {
        let (mut core, _dir, fp, cli, reference) = core_with_cli_and_secret();
        set_exposure(&mut core, &fp, &reference, Exposure::allow(vec![cli.clone()]));
        get(&mut core, &cli, &reference); // token issued
        assert_eq!(audit_results(&core), ["token-issued", "ok"]);

        assert_eq!(core.handle(&Request::Lock, &fp), Response::Ok);
        // Unlock: the token is GONE — the ✅ policy re-applies and issues
        // a fresh token.
        assert_eq!(
            core.handle(
                &Request::Unlock {
                    master_password: "pw".into()
                },
                &fp
            ),
            Response::Ok
        );
        assert!(matches!(get(&mut core, &cli, &reference), Response::Secret { .. }));
        assert_eq!(
            audit_results(&core),
            ["token-issued", "ok", "token-issued", "ok"]
        );

        // Same for a pending 🔔 prompt: wiped on lock, re-raised after.
        // (Lock first: the live ✅ token above would otherwise short-
        // circuit the new Ask policy.)
        assert_eq!(core.handle(&Request::Lock, &fp), Response::Ok);
        assert_eq!(
            core.handle(
                &Request::Unlock {
                    master_password: "pw".into()
                },
                &fp
            ),
            Response::Ok
        );
        set_exposure(
            &mut core,
            &fp,
            &reference,
            Exposure {
                mode: viper_vault::model::ExposureMode::Ask,
                clients: vec![],
            },
        );
        get(&mut core, &cli, &reference); // raises a prompt
        assert_eq!(pending_prompts(&mut core, &fp).len(), 1);
        assert_eq!(core.handle(&Request::Lock, &fp), Response::Ok);
        assert_eq!(pending_prompts(&mut core, &fp).len(), 0);
        assert_eq!(
            core.handle(
                &Request::Unlock {
                    master_password: "pw".into()
                },
                &fp
            ),
            Response::Ok
        );
        get(&mut core, &cli, &reference); // fresh prompt
        assert_eq!(pending_prompts(&mut core, &fp).len(), 1);
    }

    #[test]
    fn notes_are_not_exposed_to_get_exposed_clients() {
        let (mut core, _dir, fp, cli, _reference) = core_with_cli_and_secret();
        let (bookmark_id, _) = _reference.split_once('/').unwrap();
        let Response::RecordCreated { reference } = create_record(
            &mut core,
            &fp,
            bookmark_id,
            RecordInput::Note {
                name: "readme".into(),
                content: "plain".into(),
            },
        ) else {
            panic!("create note failed")
        };
        // get-exposed may only fetch socketExposure-permitted records
        // (ADR-0003); notes have no socketExposure.
        assert!(matches!(
            get(&mut core, &cli, &reference),
            Response::Error {
                code: ErrorCode::Denied,
                ..
            }
        ));
        // The full client reads it fine.
        assert_eq!(
            get(&mut core, &fp, &reference),
            Response::Secret {
                reference: reference.clone(),
                content: "plain".into()
            }
        );
    }

    #[test]
    fn prompt_ops_are_full_capability_only() {
        let (mut core, _dir, _fp, cli, _reference) = core_with_cli_and_secret();
        for request in [
            Request::PendingPrompts,
            Request::ResolvePrompt {
                id: "x".into(),
                allow: true,
            },
        ] {
            assert!(
                matches!(
                    core.handle(&request, &cli),
                    Response::Error {
                        code: ErrorCode::Forbidden,
                        ..
                    }
                ),
                "{request:?} must be forbidden for a get-exposed client"
            );
        }
        // …and resolving an unknown prompt id is a clear not-found.
        assert!(matches!(
            core.handle(
                &Request::ResolvePrompt {
                    id: "ghost".into(),
                    allow: true,
                },
                &_fp
            ),
            Response::Error {
                code: ErrorCode::NotFound,
                ..
            }
        ));
    }

    #[test]
    fn handle_get_reports_queue_reasons_without_blocking() {
        let (mut core, _dir, fp, cli, reference) = core_with_cli_and_secret();
        // Locked: queued, not an error (the daemon would hold the line).
        assert_eq!(core.handle(&Request::Lock, &fp), Response::Ok);
        assert!(matches!(
            core.handle_get(&reference, &cli),
            GetAttempt::Queued(QueueReason::Locked)
        ));
        // Unlocked + 🔔: queued behind a prompt.
        assert_eq!(
            core.handle(
                &Request::Unlock {
                    master_password: "pw".into()
                },
                &fp
            ),
            Response::Ok
        );
        set_exposure(
            &mut core,
            &fp,
            &reference,
            Exposure {
                mode: viper_vault::model::ExposureMode::Ask,
                clients: vec![],
            },
        );
        assert!(matches!(
            core.handle_get(&reference, &cli),
            GetAttempt::Queued(QueueReason::Prompt)
        ));
        // The pairing gate still applies on the daemon path.
        assert!(matches!(
            core.handle_get(&reference, "unpaired"),
            GetAttempt::Done(Response::Error {
                code: ErrorCode::Pending,
                ..
            })
        ));
        // The wait-timeout path is a clear, audited terminal error.
        assert!(matches!(
            core.get_wait_timeout(&cli, &reference, 3),
            Response::Error {
                code: ErrorCode::WaitTimeout,
                ..
            }
        ));
        assert_eq!(audit_results(&core).last().unwrap(), "wait-timeout");
    }

    // ── lastUsedAt 使用 时间 (touch op + auto-touch, wave-1) ─────────────

    /// The explicit `touch` op (the extension fires it when a bookmark is
    /// opened in the browser / added to a tab group) refreshes
    /// `last_used_at` — and nothing else (`updated_at` stays reserved for
    /// content edits, unlike vipper's saveBookmark which bumps both).
    #[test]
    fn touch_refreshes_last_used_at_only() {
        let (mut core, _dir, fp) = core_with_full_client();
        core.handle(&Request::Create {
            master_password: "pw".into(),
        }, &fp);
        let Response::BookmarkCreated { bookmark_id } = create_bookmark(&mut core, &fp, "site")
        else {
            panic!("create failed")
        };
        let before = list_bookmarks(&mut core, &fp);
        let used_before = before[0].last_used_at;
        let updated_before = before[0].updated_at;
        std::thread::sleep(std::time::Duration::from_millis(5));
        assert_eq!(
            core.handle(
                &Request::Touch {
                    bookmark_id: bookmark_id.clone()
                },
                &fp
            ),
            Response::Ok
        );
        let after = list_bookmarks(&mut core, &fp);
        assert!(
            after[0].last_used_at > used_before,
            "touch must advance last_used_at"
        );
        assert_eq!(
            after[0].updated_at, updated_before,
            "touch is a usage signal, not a content edit"
        );

        // Unknown bookmark: not-found.
        assert!(matches!(
            core.handle(
                &Request::Touch {
                    bookmark_id: "00000000-0000-4000-8000-000000000000".into()
                },
                &fp
            ),
            Response::Error {
                code: ErrorCode::NotFound,
                ..
            }
        ));
        // A write: rejected while locked.
        assert_eq!(core.handle(&Request::Lock, &fp), Response::Ok);
        assert!(matches!(
            core.handle(&Request::Touch { bookmark_id }, &fp),
            Response::Error {
                code: ErrorCode::Locked,
                ..
            }
        ));
    }

    /// `get` (both the full-capability path and the get-exposed cli path)
    /// auto-touches the fetched bookmark's `last_used_at` on a successful
    /// serve; refused/queued fetches do not.
    #[test]
    fn successful_get_auto_touches_last_used_at() {
        let (mut core, _dir, fp, cli, reference) = core_with_cli_and_secret();
        let used_before = list_bookmarks(&mut core, &fp)[0].last_used_at;
        std::thread::sleep(std::time::Duration::from_millis(5));

        // The get-exposed cli path (✅ whitelisted by core_with_cli_and_secret? no —
        // it starts ⛔): a REFUSED fetch must not touch.
        assert!(matches!(
            get(&mut core, &cli, &reference),
            Response::Error {
                code: ErrorCode::Denied,
                ..
            }
        ));
        assert_eq!(
            list_bookmarks(&mut core, &fp)[0].last_used_at,
            used_before,
            "a denied fetch is not a use"
        );

        // The full path serves and touches.
        assert!(matches!(
            get(&mut core, &fp, &reference),
            Response::Secret { .. }
        ));
        let used_after_full = list_bookmarks(&mut core, &fp)[0].last_used_at;
        assert!(used_after_full > used_before, "a served get is a use");

        // The get-exposed path serves and touches too.
        std::thread::sleep(std::time::Duration::from_millis(5));
        set_exposure(
            &mut core,
            &fp,
            &reference,
            Exposure {
                mode: viper_vault::model::ExposureMode::Allow,
                clients: vec![cli.clone()],
            },
        );
        assert!(matches!(
            get(&mut core, &cli, &reference),
            Response::Secret { .. }
        ));
        assert!(
            list_bookmarks(&mut core, &fp)[0].last_used_at > used_after_full,
            "a served cli get is a use"
        );
    }

    /// `get-accounts` (autofill) auto-touches the bookmark's
    /// `last_used_at` on success.
    #[test]
    fn get_accounts_auto_touches_last_used_at() {
        let (mut core, _dir, fp) = core_with_full_client();
        core.handle(&Request::Create {
            master_password: "pw".into(),
        }, &fp);
        let Response::LoginSaved { bookmark_id, .. } = save_login(
            &mut core,
            &fp,
            None,
            Some("mail.example.com"),
            "alice",
            "p@ss",
        ) else {
            panic!("save-login failed")
        };
        let used_before = list_bookmarks(&mut core, &fp)[0].last_used_at;
        std::thread::sleep(std::time::Duration::from_millis(5));
        assert!(matches!(
            get_accounts(&mut core, &fp, &bookmark_id),
            Response::Accounts { .. }
        ));
        assert!(
            list_bookmarks(&mut core, &fp)[0].last_used_at > used_before,
            "autofill is a use"
        );
    }

    // ── Settings + 自动归档 (wave-1) ─────────────────────────────────────

    /// get-settings / set-settings roundtrip: the threshold lives in
    /// vault.json `settings.autoArchiveDays` (it syncs with the vault),
    /// defaults to 0 (off), is readable while locked (plaintext metadata),
    /// and writable only while unlocked.
    #[test]
    fn settings_roundtrip_and_lock_semantics() {
        let (mut core, dir, fp) = core_with_full_client();
        core.handle(&Request::Create {
            master_password: "pw".into(),
        }, &fp);
        // Default: off.
        assert_eq!(
            core.handle(&Request::GetSettings, &fp),
            Response::Settings {
                auto_archive_days: 0
            }
        );
        assert_eq!(
            core.handle(
                &Request::SetSettings {
                    auto_archive_days: 30
                },
                &fp
            ),
            Response::Ok
        );
        assert_eq!(
            core.handle(&Request::GetSettings, &fp),
            Response::Settings {
                auto_archive_days: 30
            }
        );
        // Write-through: the setting is in the vault file (it syncs).
        let text = std::fs::read_to_string(dir.path().join("vault.json")).unwrap();
        let doc: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(doc["settings"]["autoArchiveDays"], 30);

        // Readable while locked (plaintext metadata)…
        assert_eq!(core.handle(&Request::Lock, &fp), Response::Ok);
        assert_eq!(
            core.handle(&Request::GetSettings, &fp),
            Response::Settings {
                auto_archive_days: 30
            }
        );
        // …but a write is rejected.
        assert!(matches!(
            core.handle(
                &Request::SetSettings {
                    auto_archive_days: 7
                },
                &fp
            ),
            Response::Error {
                code: ErrorCode::Locked,
                ..
            }
        ));
    }

    /// Boot a core over a vault file with the given settings + bookmarks
    /// (last_used_at offsets in milliseconds from now) and run one
    /// auto-archive pass.
    fn boot_and_auto_archive(days: u64, bookmarks: &[(&str, i64, BookmarkStatus)]) -> (Core, tempfile::TempDir, usize) {
        let dir = tempfile::tempdir().unwrap();
        let (mut vault, _key) = Vault::create(b"pw", KdfParams::for_testing()).unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        for (title, offset_ms, status) in bookmarks {
            let mut b = Bookmark::new(viper_vault::model::new_uuid(), title.to_string(), now);
            b.last_used_at = (now as i64 + offset_ms) as u64;
            b.status = *status;
            vault.add_bookmark(b).unwrap();
        }
        if days > 0 {
            vault
                .settings
                .insert("autoArchiveDays".into(), days.into());
        }
        let store = VaultStore::open(dir.path()).unwrap();
        store.store(&vault).unwrap();
        let mut core = Core::boot(store, KdfParams::for_testing());
        let archived = core.run_auto_archive();
        (core, dir, archived)
    }

    fn statuses(core: &mut Core, fp: &str) -> Vec<(String, BookmarkStatus)> {
        list_bookmarks(core, fp)
            .into_iter()
            .map(|b| (b.title, b.status))
            .collect()
    }

    /// 自动归档 threshold semantics (vipper `autoArchive()` port): active
    /// bookmarks with `lastUsedAt < now - days` are archived, fresh and
    /// already-archived ones are untouched, the run is write-through and
    /// audit-logged with the count.
    #[test]
    fn auto_archive_archives_stale_keeps_fresh() {
        let day = 86_400_000i64;
        let (mut core, dir, archived) = boot_and_auto_archive(
            1,
            &[
                ("stale", -2 * day, BookmarkStatus::Active),
                ("fresh", -60_000, BookmarkStatus::Active),
                ("old-archive", -30 * day, BookmarkStatus::Archived),
            ],
        );
        assert_eq!(archived, 1);

        // Visible through the metadata seam…
        let shim = viper_vault::channel::Identity::generate();
        shim.save(&dir.path().join("shim.identity")).unwrap();
        let fp = shim.fingerprint();
        core.register_client(&fp, "shim");
        core.handle(
            &Request::ApproveClient {
                fingerprint: fp.clone(),
            },
            &fp,
        );
        let mut got = statuses(&mut core, &fp);
        got.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(
            got,
            vec![
                ("fresh".to_string(), BookmarkStatus::Active),
                ("old-archive".to_string(), BookmarkStatus::Archived),
                ("stale".to_string(), BookmarkStatus::Archived),
            ]
        );
        // …write-through to the vault file…
        let text = std::fs::read_to_string(dir.path().join("vault.json")).unwrap();
        let doc: serde_json::Value = serde_json::from_str(&text).unwrap();
        let stale = doc["bookmarks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|b| b["title"] == "stale")
            .unwrap();
        assert_eq!(stale["status"], "archived");
        // …and audit-logged with the count.
        let entries: Vec<_> = core
            .audit
            .entries()
            .iter()
            .filter(|e| e.reference == "$auto-archive")
            .collect();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].result, "archived:1");
        assert_eq!(entries[0].client, "$core");
    }

    /// autoArchiveDays = 0 MUST short-circuit (vipper semantics: with the
    /// cutoff at `now`, running the pass would archive everything).
    #[test]
    fn auto_archive_zero_days_is_off() {
        let day = 86_400_000i64;
        let (mut core, dir, archived) = boot_and_auto_archive(
            0,
            &[("ancient", -3650 * day, BookmarkStatus::Active)],
        );
        assert_eq!(archived, 0);
        // Nothing archived…
        let shim = viper_vault::channel::Identity::generate();
        shim.save(&dir.path().join("shim.identity")).unwrap();
        let fp = shim.fingerprint();
        core.register_client(&fp, "shim");
        core.handle(
            &Request::ApproveClient {
                fingerprint: fp.clone(),
            },
            &fp,
        );
        assert_eq!(
            statuses(&mut core, &fp),
            vec![("ancient".to_string(), BookmarkStatus::Active)]
        );
        // …and the short-circuit writes no audit entry.
        assert!(
            core.audit
                .entries()
                .iter()
                .all(|e| e.reference != "$auto-archive"),
            "an off scheduler must not even log a run"
        );
    }

    // ── read-audit (wave-1) ──────────────────────────────────────────────

    /// `read-audit` serves the rolling log's last N entries newest-first
    /// (spec story 26), in any vault state; a get-exposed client is
    /// forbidden (capability matrix).
    #[test]
    fn read_audit_returns_last_n_newest_first() {
        let (mut core, _dir, fp, cli, reference) = core_with_cli_and_secret();
        // Three audited outcomes in order: ok, not-found, denied.
        get(&mut core, &fp, &reference);
        get(&mut core, &fp, "00000000-0000-4000-8000-000000000000/nope");
        get(&mut core, &cli, &reference); // ⛔ default → denied

        let Response::Audit { entries } = core.handle(&Request::ReadAudit { limit: 2 }, &fp)
        else {
            panic!("read-audit failed")
        };
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].result, "denied", "newest first");
        assert_eq!(entries[0].client, cli);
        assert_eq!(entries[0].reference, reference);
        assert_eq!(entries[1].result, "not-found");
        assert!(entries[0].time >= entries[1].time);

        // A generous limit returns everything retained.
        let Response::Audit { entries } = core.handle(&Request::ReadAudit { limit: 100 }, &fp)
        else {
            panic!("read-audit failed")
        };
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[2].result, "ok");

        // The audit log is a per-device record: readable while locked.
        assert_eq!(core.handle(&Request::Lock, &fp), Response::Ok);
        let Response::Audit { entries } = core.handle(&Request::ReadAudit { limit: 100 }, &fp)
        else {
            panic!("read-audit failed")
        };
        assert_eq!(entries.len(), 3);

        // get-exposed: forbidden (no enumeration of any kind).
        assert!(matches!(
            core.handle(&Request::ReadAudit { limit: 10 }, &cli),
            Response::Error {
                code: ErrorCode::Forbidden,
                ..
            }
        ));
    }

    // ── Tag / linkedInfo CRUD (wave-1) ───────────────────────────────────

    /// Tag CRUD: global name uniqueness on create and rename (excluding
    /// self); deleting a tag that bookmarks still reference is REJECTED
    /// (vipper `assertNotReferenced` semantics — user decision).
    #[test]
    fn tag_crud_rejects_referenced_delete() {
        let (mut core, _dir, fp) = core_with_full_client();
        core.handle(&Request::Create {
            master_password: "pw".into(),
        }, &fp);

        let Response::TagCreated { id: tag_id } = core.handle(
            &Request::CreateTag {
                name: "work".into(),
                color: "blue".into(),
            },
            &fp,
        ) else {
            panic!("create-tag failed")
        };
        // Global name uniqueness.
        assert!(matches!(
            core.handle(
                &Request::CreateTag {
                    name: "work".into(),
                    color: "red".into(),
                },
                &fp
            ),
            Response::Error {
                code: ErrorCode::Duplicate,
                ..
            }
        ));
        // Empty name rejected.
        assert!(matches!(
            core.handle(
                &Request::CreateTag {
                    name: String::new(),
                    color: "red".into(),
                },
                &fp
            ),
            Response::Error {
                code: ErrorCode::InvalidRequest,
                ..
            }
        ));

        // Reference it from a bookmark.
        let Response::BookmarkCreated { bookmark_id } = create_bookmark(&mut core, &fp, "mail")
        else {
            panic!("create failed")
        };
        assert_eq!(
            core.handle(
                &Request::UpdateBookmark {
                    bookmark_id: bookmark_id.clone(),
                    title: "mail".into(),
                    remarks: String::new(),
                    tags: vec![TagInput {
                        id: Some(tag_id.clone()),
                        name: "work".into(),
                        color: "blue".into(),
                    }],
                    linked_infos: vec![],
                    urls: vec![],
                },
                &fp
            ),
            Response::Ok
        );
        assert_eq!(list_bookmarks(&mut core, &fp)[0].tags.len(), 1);

        // Delete is rejected while referenced; the global entry and the
        // bookmark reference both survive.
        assert!(matches!(
            core.handle(&Request::DeleteTag { id: tag_id.clone() }, &fp),
            Response::Error {
                code: ErrorCode::InvalidRequest,
                ..
            }
        ));
        assert_eq!(list_bookmarks(&mut core, &fp)[0].tags.len(), 1);

        // Unbind the reference, then delete succeeds and the tag is gone.
        assert_eq!(
            core.handle(
                &Request::UpdateBookmark {
                    bookmark_id: bookmark_id.clone(),
                    title: "mail".into(),
                    remarks: String::new(),
                    tags: vec![],
                    linked_infos: vec![],
                    urls: vec![],
                },
                &fp
            ),
            Response::Ok
        );
        assert_eq!(
            core.handle(&Request::DeleteTag { id: tag_id.clone() }, &fp),
            Response::Ok
        );
        assert!(list_bookmarks(&mut core, &fp)[0].tags.is_empty());

        // Rename keeps uniqueness excluding itself; unknown id not-found.
        let Response::TagCreated { id: t2 } = core.handle(
            &Request::CreateTag {
                name: "home".into(),
                color: "green".into(),
            },
            &fp,
        ) else {
            panic!("create-tag failed")
        };
        let Response::TagCreated { id: t3 } = core.handle(
            &Request::CreateTag {
                name: "finance".into(),
                color: "red".into(),
            },
            &fp,
        ) else {
            panic!("create-tag failed")
        };
        assert!(matches!(
            core.handle(
                &Request::UpdateTag {
                    id: t2.clone(),
                    name: "finance".into(),
                    color: "green".into(),
                },
                &fp
            ),
            Response::Error {
                code: ErrorCode::Duplicate,
                ..
            }
        ));
        assert_eq!(
            core.handle(
                &Request::UpdateTag {
                    id: t2,
                    name: "home-2026".into(),
                    color: "teal".into(),
                },
                &fp
            ),
            Response::Ok
        );
        assert!(matches!(
            core.handle(
                &Request::UpdateTag {
                    id: "00000000-0000-4000-8000-000000000000".into(),
                    name: "x".into(),
                    color: "red".into(),
                },
                &fp
            ),
            Response::Error {
                code: ErrorCode::NotFound,
                ..
            }
        ));
        assert!(matches!(
            core.handle(&Request::DeleteTag { id: t3 }, &fp),
            Response::Ok
        ));

        // Writes are rejected while locked.
        assert_eq!(core.handle(&Request::Lock, &fp), Response::Ok);
        assert!(matches!(
            core.handle(
                &Request::CreateTag {
                    name: "n".into(),
                    color: "c".into(),
                },
                &fp
            ),
            Response::Error {
                code: ErrorCode::Locked,
                ..
            }
        ));
    }

    /// linkedInfo CRUD mirrors tag CRUD (name AND value globally unique;
    /// deleting a referenced linkedInfo is rejected).
    #[test]
    fn linked_info_crud_rejects_referenced_delete() {
        let (mut core, _dir, fp) = core_with_full_client();
        core.handle(&Request::Create {
            master_password: "pw".into(),
        }, &fp);

        let Response::LinkedInfoCreated { id: li_id } = core.handle(
            &Request::CreateLinkedInfo {
                name: "backup".into(),
                value: "backup@example.com".into(),
            },
            &fp,
        ) else {
            panic!("create-linked-info failed")
        };
        assert!(matches!(
            core.handle(
                &Request::CreateLinkedInfo {
                    name: "backup".into(),
                    value: "other".into(),
                },
                &fp
            ),
            Response::Error {
                code: ErrorCode::Duplicate,
                ..
            }
        ));
        // Values are globally unique too (vipper checks both fields).
        assert!(matches!(
            core.handle(
                &Request::CreateLinkedInfo {
                    name: "other".into(),
                    value: "backup@example.com".into(),
                },
                &fp
            ),
            Response::Error {
                code: ErrorCode::Duplicate,
                ..
            }
        ));

        let Response::BookmarkCreated { bookmark_id } = create_bookmark(&mut core, &fp, "mail")
        else {
            panic!("create failed")
        };
        assert_eq!(
            core.handle(
                &Request::UpdateBookmark {
                    bookmark_id: bookmark_id.clone(),
                    title: "mail".into(),
                    remarks: String::new(),
                    tags: vec![],
                    linked_infos: vec![LinkedInfoInput {
                        id: Some(li_id.clone()),
                        name: "backup".into(),
                        value: "backup@example.com".into(),
                    }],
                    urls: vec![],
                },
                &fp
            ),
            Response::Ok
        );
        assert_eq!(list_bookmarks(&mut core, &fp)[0].linked_infos.len(), 1);

        // Update (rename + revalue), then delete strips the reference.
        assert_eq!(
            core.handle(
                &Request::UpdateLinkedInfo {
                    id: li_id.clone(),
                    name: "backup-mail".into(),
                    value: "backup@example.org".into(),
                },
                &fp
            ),
            Response::Ok
        );
        let b = &list_bookmarks(&mut core, &fp)[0];
        assert_eq!(b.linked_infos[0].name, "backup-mail");
        assert_eq!(b.linked_infos[0].value, "backup@example.org");
        // Referenced delete rejected; unbind then delete succeeds.
        assert!(matches!(
            core.handle(&Request::DeleteLinkedInfo { id: li_id.clone() }, &fp),
            Response::Error {
                code: ErrorCode::InvalidRequest,
                ..
            }
        ));
        assert_eq!(list_bookmarks(&mut core, &fp)[0].linked_infos.len(), 1);
        assert_eq!(
            core.handle(
                &Request::UpdateBookmark {
                    bookmark_id: bookmark_id.clone(),
                    title: "mail".into(),
                    remarks: String::new(),
                    tags: vec![],
                    linked_infos: vec![],
                    urls: vec![],
                },
                &fp
            ),
            Response::Ok
        );
        assert_eq!(
            core.handle(&Request::DeleteLinkedInfo { id: li_id }, &fp),
            Response::Ok
        );
        assert!(list_bookmarks(&mut core, &fp)[0].linked_infos.is_empty());
        assert!(matches!(
            core.handle(
                &Request::DeleteLinkedInfo {
                    id: "00000000-0000-4000-8000-000000000000".into()
                },
                &fp
            ),
            Response::Error {
                code: ErrorCode::NotFound,
                ..
            }
        ));
    }

    // ── Account CRUD (wave-1) ────────────────────────────────────────────

    /// Account CRUD on a bookmark: create rejects a duplicate username
    /// (the per-bookmark handle), update re-encrypts the password (a
    /// fresh envelope even for the same plaintext), delete removes by
    /// username. Writes are NOT audited (secret READS only — consistent
    /// with save-login).
    #[test]
    fn account_crud_reencrypts_and_stays_unaudited() {
        let (mut core, dir, fp) = core_with_full_client();
        core.handle(&Request::Create {
            master_password: "pw".into(),
        }, &fp);
        let Response::BookmarkCreated { bookmark_id } = create_bookmark(&mut core, &fp, "mail")
        else {
            panic!("create failed")
        };

        assert_eq!(
            core.handle(
                &Request::CreateAccount {
                    bookmark_id: bookmark_id.clone(),
                    username: "alice".into(),
                    password: "p@ss-1".into(),
                },
                &fp
            ),
            Response::Ok
        );
        // Username is the per-bookmark handle: duplicate rejected.
        assert!(matches!(
            core.handle(
                &Request::CreateAccount {
                    bookmark_id: bookmark_id.clone(),
                    username: "alice".into(),
                    password: "other".into(),
                },
                &fp
            ),
            Response::Error {
                code: ErrorCode::Duplicate,
                ..
            }
        ));
        // Empty fields rejected.
        assert!(matches!(
            core.handle(
                &Request::CreateAccount {
                    bookmark_id: bookmark_id.clone(),
                    username: String::new(),
                    password: "x".into(),
                },
                &fp
            ),
            Response::Error {
                code: ErrorCode::InvalidRequest,
                ..
            }
        ));

        // Update by username: fresh envelope even for the same plaintext
        // (random nonce per encryption, DESIGN.md §5), served decrypted.
        let envelope_before = std::fs::read_to_string(dir.path().join("vault.json")).unwrap();
        assert_eq!(
            core.handle(
                &Request::UpdateAccount {
                    bookmark_id: bookmark_id.clone(),
                    username: "alice".into(),
                    password: "p@ss-1".into(),
                },
                &fp
            ),
            Response::Ok
        );
        let envelope_after = std::fs::read_to_string(dir.path().join("vault.json")).unwrap();
        assert_ne!(
            envelope_before, envelope_after,
            "re-encrypted with a fresh nonce"
        );
        assert!(!envelope_after.contains("p@ss-1"), "never plaintext");
        let Response::Accounts { accounts, .. } =
            get_accounts(&mut core, &fp, &bookmark_id)
        else {
            panic!("get-accounts failed")
        };
        assert_eq!(accounts.len(), 1);
        assert_eq!(accounts[0].password, "p@ss-1");

        // Unknown username / bookmark: not-found.
        assert!(matches!(
            core.handle(
                &Request::UpdateAccount {
                    bookmark_id: bookmark_id.clone(),
                    username: "bob".into(),
                    password: "x".into(),
                },
                &fp
            ),
            Response::Error {
                code: ErrorCode::NotFound,
                ..
            }
        ));
        assert!(matches!(
            core.handle(
                &Request::CreateAccount {
                    bookmark_id: "00000000-0000-4000-8000-000000000000".into(),
                    username: "bob".into(),
                    password: "x".into(),
                },
                &fp
            ),
            Response::Error {
                code: ErrorCode::NotFound,
                ..
            }
        ));

        // Delete by username.
        assert_eq!(
            core.handle(
                &Request::DeleteAccount {
                    bookmark_id: bookmark_id.clone(),
                    username: "alice".into(),
                },
                &fp
            ),
            Response::Ok
        );
        assert!(matches!(
            core.handle(
                &Request::DeleteAccount {
                    bookmark_id: bookmark_id.clone(),
                    username: "alice".into(),
                },
                &fp
            ),
            Response::Error {
                code: ErrorCode::NotFound,
                ..
            }
        ));

        // Account writes are NOT audited (only reads are): the only audit
        // entry so far is the get-accounts READ above.
        let read_results: Vec<_> = core
            .audit
            .entries()
            .iter()
            .map(|e| e.result.clone())
            .collect();
        assert_eq!(read_results, ["ok"], "writes stay unaudited");
    }
}
