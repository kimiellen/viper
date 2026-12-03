//! Wire protocol message types (DESIGN.md §3, §11.2; spec §Implementation
//! Decisions).
//!
//! Protocol messages are serde types shared by `viper-core` and all clients
//! (hand-mirrored in TS on the extension side). Two layers:
//!
//! - **Handshake frames** (plaintext, before the session key exists): the
//!   first frame on every connection is `$peer.hello`, where the client
//!   self-reports its pid and sends its long-term X25519 identity pubkey +
//!   an ephemeral X25519 session pubkey. The core replies `$peer.welcome`.
//! - **Requests / responses** (AES-GCM-256 encrypted inside [`channel`]
//!   packets once the session is established).
//!
//! 条目引用 (GLOSSARY): `<bookmark-id>/<record-name>` — [`EntryRef`]. It
//! anchors on the immutable bookmark id, never the mutable title.
//!
//! [`channel`]: crate::channel

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::model::{BookmarkStatus, LinkedInfo, MatchRule, SocketExposure, Tag, UrlRule};

/// Self-describing ciphertext packet carried on the wire after the
/// handshake: `{"v":1,"iv":"<b64>","data":"<b64>"}` (DESIGN.md §3).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Packet {
    pub v: u32,
    pub iv: String,
    pub data: String,
}

/// Handshake frames (plaintext). The client speaks first with
/// `$peer.hello`; the core answers `$peer.welcome` or closes the connection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum HandshakeFrame {
    /// First frame on every connection: client self-reports its pid (core
    /// verifies it against the kernel-peercred pid), its long-term X25519
    /// identity pubkey (base64; fingerprint basis for pairing), a
    /// user-given display name (stored in `clients.json` at pairing
    /// registration), and an ephemeral X25519 session pubkey (base64).
    #[serde(rename = "$peer.hello")]
    PeerHello {
        pid: u32,
        identity: String,
        ephemeral: String,
        #[serde(default)]
        name: String,
    },
    /// Core reply: its own ephemeral X25519 session pubkey (base64).
    #[serde(rename = "$peer.welcome")]
    PeerWelcome { ephemeral: String },
}

/// Client → core requests (encrypted). `op` tags are kebab-case.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "kebab-case")]
pub enum Request {
    /// Liveness + state probe (locked metadata stays readable; always allowed).
    Status,
    /// First-run vault creation: set the master password (DESIGN.md §7.1).
    /// The vault starts unlocked.
    Create { master_password: String },
    /// Manual unlock with the master password (DESIGN.md §7.1).
    Unlock { master_password: String },
    /// Manual lock: key material is zeroed immediately.
    Lock,
    /// Store a `secret` record. The bookmark is selected by title and
    /// created on first use; the response carries the record's 条目引用.
    /// (Full bookmark CRUD is a later ticket.)
    PutSecret {
        bookmark_title: String,
        record_name: String,
        content: String,
    },
    /// Fetch a record by 条目引用 (`<bookmark-id>/<record-name>`).
    ///
    /// Locked-state queueing (DESIGN.md §7.4, spec stories 9–10): while
    /// the vault is locked — or a 🔔 prompt awaits the user's decision —
    /// the request QUEUES on the core instead of erroring.
    /// `wait_seconds` bounds that wait (`viper-cli get --wait N`); absent
    /// = wait indefinitely. On expiry the core answers `wait-timeout`.
    Get {
        reference: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        wait_seconds: Option<u64>,
    },
    /// Enumerate the vault's plaintext metadata (bookmark ids, titles,
    /// record names). `full` capability only — the capability matrix
    /// (ADR-0003) exists precisely to keep `get-exposed` clients from
    /// enumerating (spec story 21).
    List,
    /// Out-of-band pairing approval (DESIGN.md §3): approve a registered
    /// fingerprint. Pairing administration is accepted from ANY same-UID
    /// local client, regardless of its pairing state or capability —
    /// peercred already proves the caller is the local user, and the
    /// capability matrix is a management boundary, not a security
    /// boundary (ADR-0003; the vault itself stays gated). The bound
    /// capability is derived by the core (shim identity → `full`,
    /// anything else → `get-exposed`), never claimed by the caller.
    ApproveClient { fingerprint: String },
    /// Revoke a client: delete its fingerprint from `clients.json`,
    /// effective immediately. Same privilege rule as [`Request::ApproveClient`].
    RevokeClient { fingerprint: String },
    /// List the pairing registry (fingerprints, names, states,
    /// capabilities) so the user can discover pending fingerprints to
    /// approve (`viper-cli pairing list`). Same privilege rule as
    /// [`Request::ApproveClient`].
    ListClients,

    // ── Bookmark CRUD (spec stories 11–13; ticket 06) ────────────────────
    // All management writes require an unlocked vault and the `full`
    // capability; the core is the sole writer (write-through to disk).
    /// Create a bookmark (active). `title` must be globally unique
    /// (active + archived, DESIGN.md §4) or the request is rejected with
    /// `duplicate` — manual paths never dedup silently.
    CreateBookmark {
        title: String,
        #[serde(default)]
        remarks: String,
        #[serde(default)]
        tags: Vec<TagInput>,
        #[serde(default)]
        linked_infos: Vec<LinkedInfoInput>,
        #[serde(default)]
        urls: Vec<UrlRule>,
    },
    /// Replace a bookmark's metadata (title/remarks/tags/linkedInfos/urls)
    /// in full. Title uniqueness is re-checked excluding the bookmark
    /// itself. Records, accounts and status are untouched. A successful
    /// edit advances both `updatedAt` and `lastUsedAt` (GLOSSARY).
    UpdateBookmark {
        bookmark_id: String,
        title: String,
        #[serde(default)]
        remarks: String,
        #[serde(default)]
        tags: Vec<TagInput>,
        #[serde(default)]
        linked_infos: Vec<LinkedInfoInput>,
        #[serde(default)]
        urls: Vec<UrlRule>,
    },
    /// Archive / unarchive a bookmark (spec story 11). The title stays
    /// reserved while archived (uniqueness covers active + archived).
    SetBookmarkStatus {
        bookmark_id: String,
        status: BookmarkStatus,
    },
    /// Physically delete a bookmark with all its records (no tombstones,
    /// ADR-0002).
    DeleteBookmark { bookmark_id: String },
    /// Create a record in a bookmark. `name` must be unique within the
    /// bookmark (`duplicate` otherwise). Secret contents / ssh private
    /// keys arrive as plaintext over the encrypted channel; the core
    /// encrypts them into `$enc` envelopes before persisting.
    CreateRecord {
        bookmark_id: String,
        record: RecordInput,
    },
    /// Replace a record identified by `name` (rename = a `record` whose
    /// name differs; uniqueness re-checked excluding the record itself).
    /// Encrypted fields are re-encrypted with a fresh nonce.
    UpdateRecord {
        bookmark_id: String,
        name: String,
        record: RecordInput,
    },
    /// Physically delete a record (no tombstones, ADR-0002).
    DeleteRecord { bookmark_id: String, name: String },
    /// Set a secret/ssh-key record's socketExposure 三态开关 (spec story
    /// 15): ⛔ deny (default) / 🔔 ask / ✅ allow whitelisted client
    /// fingerprints. Rejected with `invalid-request` on `note` records.
    SetSocketExposure {
        bookmark_id: String,
        name: String,
        exposure: SocketExposure,
    },
    /// Refresh a bookmark's `lastUsedAt` (使用 时间, GLOSSARY): the
    /// extension calls this when a bookmark is opened in the browser or
    /// added to a tab group. (`get` and `get-accounts` refresh it
    /// implicitly on a successful serve.) A usage signal, not a content
    /// edit: `updatedAt` is NOT bumped. Management op: `full` capability,
    /// unlocked vault, write-through (it feeds 自动归档).
    Touch { bookmark_id: String },
    /// Read the vault settings (currently just `autoArchiveDays`, the
    /// 自动归档 threshold in days, 0 = off). Settings live in vault.json
    /// and sync with the vault (confirmed design). Plaintext metadata:
    /// readable while locked. `full` capability only.
    GetSettings,
    /// Replace the vault settings. A vault write: unlocked only,
    /// write-through.
    SetSettings { auto_archive_days: u64 },
    /// Read the rolling audit log (spec stories 25–26): the last `limit`
    /// entries, NEWEST FIRST. The audit log is a per-device security
    /// record (never inside vault.json, never synced), so this works in
    /// any vault state. `full` capability only.
    ReadAudit { limit: u32 },

    // ── Tag / linkedInfo CRUD (management tables; wave-1) ───────────────
    // Tags and linkedInfos are global arrays in the vault; bookmarks
    // reference them by id. All are management ops: `full` capability,
    // unlocked vault, write-through. Tag/linkedInfo NAMES are globally
    // unique (`duplicate` otherwise; renames exclude the entry itself).
    /// Create a global tag; the core assigns the id.
    CreateTag { name: String, color: String },
    /// Replace a tag's name/color in full (rename: uniqueness re-checked
    /// excluding the tag itself).
    UpdateTag {
        id: String,
        name: String,
        color: String,
    },
    /// Delete a tag, STRIPPING its references from every bookmark (the
    /// documented wave-1 choice; vipper instead rejects deleting a
    /// referenced tag — see the manage-UI semantics note in the core).
    DeleteTag { id: String },
    /// Create a global linked info; the core assigns the id. `value`
    /// stays plaintext (DESIGN.md §5).
    CreateLinkedInfo { name: String, value: String },
    /// Replace a linked info's name/value in full (rename: uniqueness
    /// re-checked excluding the entry itself).
    UpdateLinkedInfo {
        id: String,
        name: String,
        value: String,
    },
    /// Delete a linked info, stripping its references from every
    /// bookmark (same choice as [`Request::DeleteTag`]).
    DeleteLinkedInfo { id: String },

    // ── Account CRUD (wave-1) ───────────────────────────────────────────
    // Accounts live on bookmarks; the USERNAME is the per-bookmark
    // handle (SaveLogin already updates a repeated username in place).
    // Passwords arrive as plaintext over the encrypted channel and are
    // re-encrypted on every write (fresh nonce). Management ops: `full`
    // capability, unlocked vault, write-through. Account WRITES are not
    // audited — only secret READS are (consistent with save-login).
    /// Add a login account to a bookmark. `duplicate` when the username
    /// already exists on that bookmark.
    CreateAccount {
        bookmark_id: String,
        username: String,
        password: String,
    },
    /// Replace an account's password, addressed by username (re-encrypted
    /// with a fresh nonce).
    UpdateAccount {
        bookmark_id: String,
        username: String,
        password: String,
    },
    /// Remove an account, addressed by username.
    DeleteAccount {
        bookmark_id: String,
        username: String,
    },
    /// Initialize a git repo in the data directory (`git init -b main`;
    /// spec story 32, ADR-0002). Management op: `full` capability only.
    GitInit,
    /// Configure the sync remote (`git remote add origin <remote>`).
    /// Management op: `full` capability only.
    GitSetRemote { remote: String },
    /// Commit the working tree with the user's message (`git add -A` +
    /// `git commit -m <message>`). Thin wrapper, no automation
    /// (ADR-0002). Management op: `full` capability only.
    GitCommit { message: String },
    /// `git pull` pass-through: raw output returned verbatim; divergence
    /// and conflicts are the user's to resolve (ADR-0002). Management
    /// op: `full` capability only.
    GitPull,
    /// `git push` pass-through (same semantics as [`Request::GitPull`]).
    GitPush,
    /// 🔔 prompt channel (spec story 22; ticket 07): list the exposure
    /// prompts currently awaiting the user's decision. `full` capability
    /// only (the extension is the prompting surface). The extension POLLS
    /// this op over the shim connection — a documented choice over
    /// core-pushed frames: the shim is a verbatim pipe and the protocol is
    /// strictly request/response, so polling needs no channel changes and
    /// survives the extension being closed (prompts stay pending in core).
    PendingPrompts,
    /// 🔔 prompt channel: the user's per-request decision. `allow` issues
    /// a token (client fingerprint + 条目引用 + TTL, DESIGN.md §8) so the
    /// queued fetch — and any repeat within the TTL — proceeds without
    /// re-prompting. `full` capability only.
    ResolvePrompt { id: String, allow: bool },
    /// Git state driving the settings UI grey logic (spec story 33):
    /// repo initialized? remote configured?
    GitStatus,
    /// Full git state for the wui three-button UI: initialized, remote
    /// configured, dirty (porcelain), ahead/behind vs `origin/main` —
    /// all computed LOCALLY (no network). Management op: `full`
    /// capability only.
    GitSyncStatus,
    /// `git fetch` pass-through — read-only network op; the ONLY
    /// automatic network git operation permitted (ADR-0002 修正: the
    /// manage UI fires one silent fetch on open). Management op: `full`
    /// capability only.
    GitFetch,

    // ── Autofill & save interception (spec stories 13, 17; ticket 08) ───
    /// Fetch a bookmark's decrypted login accounts for autofill. A secret
    /// read: unlocked vault only, every fetch audited per account. The
    /// capability matrix restricts it to `full` clients (the extension
    /// channel) automatically.
    GetAccounts { bookmark_id: String },
    /// The automatic save-interception path: attach the submitted login to
    /// the bookmark `bookmark_id` (a repeated username updates its
    /// password in place), or — with `bookmark_id` absent — create a new
    /// bookmark titled `title`, deduping a clashing title with a numeric
    /// suffix (spec story 13: automatic paths never block on naming).
    /// Writes require an unlocked vault (ticket 08).
    SaveLogin {
        /// Attach to this bookmark; absent = create a new one.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        bookmark_id: Option<String>,
        /// Title for the new bookmark (required when `bookmark_id` is
        /// absent); clashing titles are deduped (`" (2)"`, `" (3)"`, …).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        title: Option<String>,
        /// URL rule stored on a newly created bookmark so the next visit
        /// autofills.
        url: String,
        #[serde(rename = "match")]
        match_: MatchRule,
        username: String,
        password: String,
    },

    // ── Plaintext export / import + 恢复合同 (spec stories 30, 36–39;
    // ADR-0001; ticket 11). Management ops: unlocked vault + `full`
    // capability. ─────────────────────────────────────────────────────
    /// Export the whole vault as deliberately-unencrypted JSON
    /// (ADR-0001): the core decrypts every `$enc` field and returns the
    /// document; the extension offers it as a download. Audited.
    ExportPlaintext,
    /// Import a plaintext export document: the WHOLE document is
    /// validated first (structure + global title uniqueness +
    /// per-bookmark record-name uniqueness — iron rule 3, zero bytes on
    /// any error), then sensitive fields are re-encrypted under the
    /// CURRENT key and the vault is atomically replaced. Audited.
    ImportPlaintext { json: String },
    /// Clear local vault data (password-change / recovery-contract step
    /// 1, ADR-0001): delete vault.json + vault.json.bak and return to the
    /// no-vault state. Works from any state — including locked and the
    /// read-only error state (explicit manual recovery). Per-device
    /// security records (clients.json, audit.log, shim.identity) are NOT
    /// touched. Audited.
    DestroyVault,
    /// Switch the unlock mode (DESIGN.md §7; `viper-cli unlock-mode`).
    /// Like the pairing-admin ops, accepted from ANY same-UID local
    /// client — for `login`, the verification of `master_password`
    /// against the current key (in the unlocked vault) is itself the
    /// authorization proof; switching to `manual` is always a safe
    /// fallback. `master_password` is required and verified only when
    /// switching TO `login`.
    SetUnlockMode {
        mode: UnlockMode,
        master_password: String,
    },
}

/// A tag as the management UI submits it: `id` absent = create a new
/// global tag (the core assigns the id); `id` present = reuse/upsert the
/// global `tags` entry and reference it from the bookmark.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TagInput {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub name: String,
    #[serde(default)]
    pub color: String,
}

/// A linked info as the management UI submits it; same id semantics as
/// [`TagInput`]. `value` stays plaintext (DESIGN.md §5).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkedInfoInput {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub name: String,
    #[serde(default)]
    pub value: String,
}

/// A record as submitted by the management UI (plaintext over the
/// encrypted channel; the core encrypts the ciphertext fields). The
/// `template` tag matches the vault.json model tags.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "template", rename_all = "kebab-case")]
pub enum RecordInput {
    /// `note`: content stored plaintext.
    Note { name: String, content: String },
    /// `secret`: content stored as an `$enc` envelope.
    Secret {
        name: String,
        content: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        socket_exposure: Option<SocketExposure>,
    },
    /// `ssh-key`: private key encrypted, public key + comment plaintext.
    SshKey {
        name: String,
        private_key: String,
        public_key: String,
        #[serde(default)]
        comment: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        socket_exposure: Option<SocketExposure>,
    },
}

impl RecordInput {
    /// The record name (unique within its bookmark).
    pub fn name(&self) -> &str {
        match self {
            RecordInput::Note { name, .. }
            | RecordInput::Secret { name, .. }
            | RecordInput::SshKey { name, .. } => name,
        }
    }
}

/// Core → client responses (encrypted).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "kebab-case")]
pub enum Response {
    /// Request succeeded with no payload (create/unlock/lock).
    Ok,
    /// Current daemon state.
    Status {
        state: VaultState,
        /// The configured unlock mode (DESIGN.md §7, GLOSSARY 解锁模式).
        /// Additive v1.1 field: absent from an older core's response, the
        /// client defaults to `manual` (the only pre-v1.1 mode).
        #[serde(default)]
        unlock_mode: UnlockMode,
    },
    /// `put-secret` succeeded; the record's 条目引用.
    PutSecret { reference: String },
    /// `get` succeeded; the decrypted content.
    Secret { reference: String, content: String },
    /// `list` succeeded; the vault's plaintext metadata (`full` only).
    List { bookmarks: Vec<ListBookmark> },
    /// `list-clients` succeeded: the pairing registry (fingerprints,
    /// names, states, capabilities) for `viper-cli pairing list`.
    Clients { clients: Vec<ClientInfo> },
    /// `create-bookmark` succeeded; the new bookmark's immutable id.
    BookmarkCreated { bookmark_id: String },
    /// `create-record` succeeded; the record's 条目引用.
    RecordCreated { reference: String },
    /// Git state for the settings UI (spec story 33): whether the data
    /// directory is a git repo and which remote (if any) is configured.
    GitStatus {
        initialized: bool,
        remote: Option<String>,
    },
    /// `git-sync-status` response: the full local git state for the wui
    /// three-button color logic (dirty from porcelain, ahead/behind vs
    /// `origin/main`; both `(0, 0)` when the ref does not exist yet).
    GitSyncStatus {
        initialized: bool,
        remote_configured: bool,
        dirty: bool,
        ahead: u32,
        behind: u32,
    },
    /// A git operation ran; raw exit code + stdout/stderr, verbatim
    /// (ADR-0002: viper interprets nothing, the user resolves everything).
    GitOutput {
        command: String,
        exit_code: i32,
        stdout: String,
        stderr: String,
    },
    /// `get-accounts` succeeded: the bookmark's decrypted login
    /// credentials (autofill, ticket 08).
    Accounts {
        bookmark_id: String,
        accounts: Vec<AccountCredentials>,
    },
    /// `save-login` succeeded: the target bookmark (id + effective —
    /// possibly deduped — title) and whether an existing account's
    /// password was updated (`updated`) vs a new account appended.
    LoginSaved {
        bookmark_id: String,
        title: String,
        username: String,
        updated: bool,
    },
    /// `pending-prompts` response: the 🔔 prompts awaiting a user
    /// decision (undecided only).
    Prompts { prompts: Vec<PromptInfo> },
    /// `export-plaintext` succeeded: the whole vault as one
    /// deliberately-unencrypted JSON document (ADR-0001). `exported_at`
    /// (epoch ms) is what the extension persists for the export-age
    /// reminder (spec story 37).
    Exported { json: String, exported_at: u64 },
    /// `get-settings` response: the vault settings (自动归档 threshold in
    /// days, 0 = off).
    Settings { auto_archive_days: u64 },
    /// `read-audit` response: the last `limit` audit entries, newest
    /// first.
    Audit { entries: Vec<AuditEntryInfo> },
    /// `create-tag` succeeded; the new global tag's id.
    TagCreated { id: String },
    /// `create-linked-info` succeeded; the new global linked info's id.
    LinkedInfoCreated { id: String },
    /// The request was rejected or failed.
    Error { code: ErrorCode, message: String },
}

/// One audit-log entry as served by [`Response::Audit`] (a wire mirror
/// of the core's JSONL record): who read what, when, and how it ended —
/// denials included (spec story 25).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntryInfo {
    /// Epoch milliseconds.
    pub time: u64,
    /// Client fingerprint (pairing handle); `$core` for the daemon's own
    /// entries (e.g. 自动归档 runs).
    pub client: String,
    /// 条目引用 (`<bookmark-id>/<record-name>`), or a `$`-prefixed core
    /// action (`$export`, `$import`, `$auto-archive`, …).
    pub reference: String,
    /// Outcome: `ok` or a kebab-case error code / action result.
    pub result: String,
}

/// One registered client in a [`Response::Clients`] listing (pairing
/// registry mirror). `state` is `pending` or `approved`; `capability` is
/// `full` or `get-exposed` and is present only once approved. Strings,
/// not enums: the registry's types live in viper-core and this listing
/// is a read-only projection for display/discovery.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientInfo {
    pub fingerprint: String,
    pub name: String,
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capability: Option<String>,
}

/// A decrypted login credential as served by [`Response::Accounts`]
/// (plaintext over the encrypted channel only).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountCredentials {
    pub username: String,
    pub password: String,
}

/// One bookmark in a [`Response::List`]: plaintext metadata only
/// (DESIGN.md §5 — titles/URLs/tags/remarks are deliberately plaintext
/// and stay listable/searchable while locked, §7.4). Ciphertext fields
/// (account passwords, secret contents, ssh private keys) never appear
/// here; fetch them with `get` on an unlocked vault.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ListBookmark {
    pub bookmark_id: String,
    pub title: String,
    #[serde(default)]
    pub remarks: String,
    pub status: BookmarkStatus,
    /// Resolved global tags referenced by this bookmark.
    #[serde(default)]
    pub tags: Vec<Tag>,
    /// Resolved global linked infos referenced by this bookmark.
    #[serde(default)]
    pub linked_infos: Vec<LinkedInfo>,
    #[serde(default)]
    pub urls: Vec<UrlRule>,
    /// Account usernames (passwords are ciphertext and never listed).
    #[serde(default)]
    pub accounts: Vec<String>,
    /// Record metadata (names, templates, socketExposure).
    pub records: Vec<ListRecord>,
    #[serde(default)]
    pub created_at: u64,
    #[serde(default)]
    pub updated_at: u64,
    #[serde(default)]
    pub last_used_at: u64,
}

/// One record in a [`ListBookmark`]: metadata only, never content.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ListRecord {
    pub name: String,
    pub template: RecordTemplate,
    /// Present on `secret`/`ssh-key` records (absent = default ⛔).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub socket_exposure: Option<SocketExposure>,
    /// `ssh-key` only: the plaintext public key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,
    /// `ssh-key` only: the plaintext comment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
}

/// One pending 🔔 exposure prompt (spec story 22): a `get-exposed`
/// client's fetch is queued until the user approves or denies it in the
/// extension. `id` is the handle for [`Request::ResolvePrompt`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromptInfo {
    pub id: String,
    /// Requesting client's fingerprint (pairing handle).
    pub client: String,
    /// The 条目引用 being fetched.
    pub reference: String,
    /// Epoch milliseconds when the prompt was raised.
    pub asked_at: u64,
}

/// The record template tag, mirrored from the model's `template` values.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RecordTemplate {
    Note,
    Secret,
    SshKey,
}

/// Runtime vault state, as reported by [`Response::Status`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum VaultState {
    /// No vault exists yet; awaiting creation (first run).
    NoVault,
    /// Vault exists, key material zeroed; secret fetches are rejected
    /// (queueing semantics arrive with a later ticket).
    Locked,
    /// Vault unlocked; key material lives in core memory only.
    Unlocked,
    /// vault.json failed to parse at startup (iron rule 1, DESIGN.md §6.3):
    /// read-only error state, nothing is ever written over the bad file.
    Corrupt,
    /// 待恢复态 (DESIGN.md §7.2, GLOSSARY): a PAM pass-through unlock in
    /// `login` mode failed to derive the key (the login password changed).
    /// Pure in-memory state (a core restart falls back to `Locked`);
    /// behaves like `Locked` (metadata readable, fetches queue) until a
    /// manual unlock with the current master password recovers it.
    RecoveryPending,
}

/// The configured unlock mode (DESIGN.md §7, GLOSSARY 解锁模式), carried
/// by [`Response::Status`] so clients can adapt — e.g. the extension only
/// wires the `chrome.idle` interim lock in `manual` mode (v1.1).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum UnlockMode {
    /// The extension prompts for the master password (default; the only
    /// way a vault is created).
    #[default]
    Manual,
    /// Follow the desktop session: PAM pass-through unlock, system
    /// screen-lock signals lock (v1.1: Linux §7.2, macOS §7.3).
    Login,
}

/// Stable machine-readable rejection codes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ErrorCode {
    /// Vault is locked. Writes are rejected with this code; secret
    /// fetches QUEUE at the daemon instead (§7.4) — this code surfaces
    /// only on non-blocking/single-attempt paths.
    Locked,
    /// No vault exists yet.
    NoVault,
    /// Vault already exists (create refused).
    VaultExists,
    /// Vault already unlocked.
    AlreadyUnlocked,
    /// Master password did not verify.
    WrongPassword,
    /// 条目引用 not found.
    NotFound,
    /// Uniqueness constraint violated (DESIGN.md §4).
    Duplicate,
    /// Malformed request (bad 条目引用, empty fields, …).
    InvalidRequest,
    /// vault.json failed to parse at startup; core is in the read-only
    /// error state (iron rule 1).
    Corrupt,
    /// The in-memory change succeeded but the disk write failed (iron
    /// rule 2: core keeps serving from memory).
    DiskWrite,
    /// Anything else.
    Internal,
    /// The client's fingerprint is registered but not yet approved
    /// (pairing pending, DESIGN.md §3): it gets NOTHING until the
    /// out-of-band `pairing approve`.
    Pending,
    /// The client is approved but its capability does not cover this
    /// request (capability matrix, ADR-0003: e.g. a `get-exposed` client
    /// attempting `list` or a management operation).
    Forbidden,
    /// The record's socketExposure policy refuses this client (⛔ deny,
    /// ✅ whitelist miss, 🔔 prompt denied, or a `note` — notes carry no
    /// socketExposure and are management-only reads). Audited (story 25).
    Denied,
    /// `get --wait N` expired while the fetch was still queued (vault
    /// locked or 🔔 prompt undecided). Audited (spec story 10).
    WaitTimeout,
    /// Non-blocking view of a queued 🔔 fetch: a prompt is pending the
    /// user's decision. Only surfaced by single-attempt paths; the daemon
    /// holds the connection instead (§7.4 queueing).
    ApprovalPending,
    /// 待恢复态 (DESIGN.md §7.2): surfaced by PAM-path unlock failures
    /// (login mode, the password no longer derives the key) and by
    /// single-attempt paths that would otherwise report `locked` while in
    /// this state. Recovery: manual unlock with the current master
    /// password, or the recovery contract (ADR-0001).
    RecoveryPending,
}

impl ErrorCode {
    /// Stable kebab-case token (also used as the audit-log result for
    /// denials).
    pub fn as_str(&self) -> &'static str {
        match self {
            ErrorCode::Locked => "locked",
            ErrorCode::NoVault => "no-vault",
            ErrorCode::VaultExists => "vault-exists",
            ErrorCode::AlreadyUnlocked => "already-unlocked",
            ErrorCode::WrongPassword => "wrong-password",
            ErrorCode::NotFound => "not-found",
            ErrorCode::Duplicate => "duplicate",
            ErrorCode::InvalidRequest => "invalid-request",
            ErrorCode::Corrupt => "corrupt",
            ErrorCode::DiskWrite => "disk-write",
            ErrorCode::Internal => "internal",
            ErrorCode::Pending => "pending",
            ErrorCode::Forbidden => "forbidden",
            ErrorCode::Denied => "denied",
            ErrorCode::WaitTimeout => "wait-timeout",
            ErrorCode::ApprovalPending => "approval-pending",
            ErrorCode::RecoveryPending => "recovery-pending",
        }
    }
}

/// 条目引用 (GLOSSARY): `<bookmark-id>/<record-name>`. The bookmark id is a
/// UUID (never contains `/`); the record name is everything after the first
/// `/`. Never built from the mutable title.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EntryRef {
    pub bookmark_id: String,
    pub record_name: String,
}

impl EntryRef {
    /// Parse `<bookmark-id>/<record-name>`.
    pub fn parse(s: &str) -> Result<Self> {
        let (bookmark_id, record_name) = s.split_once('/').ok_or_else(|| {
            Error::InvalidRequest(format!(
                "条目引用 must be <bookmark-id>/<record-name>, got {s:?}"
            ))
        })?;
        if bookmark_id.is_empty() || record_name.is_empty() {
            return Err(Error::InvalidRequest(format!(
                "条目引用 has an empty part: {s:?}"
            )));
        }
        Ok(EntryRef {
            bookmark_id: bookmark_id.to_string(),
            record_name: record_name.to_string(),
        })
    }
}

impl std::fmt::Display for EntryRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.bookmark_id, self.record_name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entry_ref_roundtrip() {
        let r = EntryRef::parse("4b6f8d2a-1111-4222-8333-444455556666/api-key").unwrap();
        assert_eq!(r.bookmark_id, "4b6f8d2a-1111-4222-8333-444455556666");
        assert_eq!(r.record_name, "api-key");
        assert_eq!(
            r.to_string(),
            "4b6f8d2a-1111-4222-8333-444455556666/api-key"
        );
    }

    #[test]
    fn entry_ref_record_name_may_contain_slashes() {
        let r = EntryRef::parse("id/nested/name").unwrap();
        assert_eq!(r.bookmark_id, "id");
        assert_eq!(r.record_name, "nested/name");
    }

    #[test]
    fn entry_ref_rejects_malformed() {
        assert!(EntryRef::parse("no-slash").is_err());
        assert!(EntryRef::parse("/name").is_err());
        assert!(EntryRef::parse("id/").is_err());
        assert!(EntryRef::parse("").is_err());
    }

    #[test]
    fn request_tags_are_kebab_case() {
        let json = serde_json::to_value(Request::Get {
            reference: "id/name".into(),
            wait_seconds: None,
        })
        .unwrap();
        assert_eq!(json["op"], "get");
        // No --wait: the field is absent on the wire (additive change,
        // older peers deserialize fine).
        assert!(json.get("wait_seconds").is_none());
        let json = serde_json::to_value(Request::Get {
            reference: "id/name".into(),
            wait_seconds: Some(30),
        })
        .unwrap();
        assert_eq!(json["wait_seconds"], 30);
        // …and an old peer's `get` (no wait_seconds) still parses.
        let request: Request = serde_json::from_value(serde_json::json!({
            "op": "get",
            "reference": "id/name"
        }))
        .unwrap();
        assert_eq!(
            request,
            Request::Get {
                reference: "id/name".into(),
                wait_seconds: None
            }
        );
        let json = serde_json::to_value(Request::PutSecret {
            bookmark_title: "t".into(),
            record_name: "n".into(),
            content: "c".into(),
        })
        .unwrap();
        assert_eq!(json["op"], "put-secret");
    }

    #[test]
    fn crud_request_tags_are_kebab_case() {
        let json = serde_json::to_value(Request::CreateBookmark {
            title: "email".into(),
            remarks: String::new(),
            tags: vec![TagInput {
                id: None,
                name: "work".into(),
                color: "blue".into(),
            }],
            linked_infos: vec![],
            urls: vec![UrlRule {
                url: "https://mail.example.com".into(),
                match_: crate::model::MatchRule::Host,
            }],
        })
        .unwrap();
        assert_eq!(json["op"], "create-bookmark");
        assert_eq!(json["tags"][0]["name"], "work");
        // New tag: no id on the wire.
        assert!(json["tags"][0].get("id").is_none());
        assert_eq!(json["urls"][0]["match"], "host");

        let json = serde_json::to_value(Request::SetSocketExposure {
            bookmark_id: "id".into(),
            name: "api-key".into(),
            exposure: SocketExposure::allow(vec!["fp1".into(), "fp2".into()]),
        })
        .unwrap();
        assert_eq!(json["op"], "set-socket-exposure");
        assert_eq!(json["exposure"]["mode"], "allow");
        assert_eq!(json["exposure"]["clients"][1], "fp2");
    }

    #[test]
    fn record_input_template_tags_match_the_model() {
        let json = serde_json::to_value(RecordInput::SshKey {
            name: "deploy".into(),
            private_key: "PRIVATE".into(),
            public_key: "ssh-ed25519 AAAA".into(),
            comment: String::new(),
            socket_exposure: None,
        })
        .unwrap();
        assert_eq!(json["template"], "ssh-key");
        // No exposure on the wire means the model default (⛔).
        assert!(json.get("socket_exposure").is_none());
        let json = serde_json::to_value(RecordInput::Note {
            name: "n".into(),
            content: "c".into(),
        })
        .unwrap();
        assert_eq!(json["template"], "note");
    }

    #[test]
    fn list_record_omits_absent_optional_fields() {
        let r = ListRecord {
            name: "api-key".into(),
            template: RecordTemplate::Secret,
            socket_exposure: None,
            public_key: None,
            comment: None,
        };
        let json = serde_json::to_value(&r).unwrap();
        assert_eq!(json["template"], "secret");
        assert!(json.get("socket_exposure").is_none());
        assert!(json.get("public_key").is_none());
        assert!(json.get("comment").is_none());
    }

    #[test]
    fn prompt_ops_are_kebab_case() {
        let json = serde_json::to_value(Request::PendingPrompts).unwrap();
        assert_eq!(json["op"], "pending-prompts");
        let json = serde_json::to_value(Request::ResolvePrompt {
            id: "p1".into(),
            allow: true,
        })
        .unwrap();
        assert_eq!(json["op"], "resolve-prompt");
        assert_eq!(json["allow"], true);
        let json = serde_json::to_value(Response::Prompts {
            prompts: vec![PromptInfo {
                id: "p1".into(),
                client: "fp-alice".into(),
                reference: "id/api-key".into(),
                asked_at: 1_700_000_000_000,
            }],
        })
        .unwrap();
        assert_eq!(json["result"], "prompts");
        assert_eq!(json["prompts"][0]["client"], "fp-alice");
        assert_eq!(json["prompts"][0]["reference"], "id/api-key");
    }

    #[test]
    fn new_error_codes_have_stable_tokens() {
        assert_eq!(ErrorCode::Denied.as_str(), "denied");
        assert_eq!(ErrorCode::WaitTimeout.as_str(), "wait-timeout");
        assert_eq!(ErrorCode::ApprovalPending.as_str(), "approval-pending");
        // …and survive the wire.
        for code in [ErrorCode::Denied, ErrorCode::WaitTimeout, ErrorCode::ApprovalPending] {
            let json = serde_json::to_value(Response::Error {
                code,
                message: "m".into(),
            })
            .unwrap();
            assert_eq!(json["code"], code.as_str());
        }
    }

    #[test]
    fn git_ops_are_kebab_case() {
        for (request, tag) in [
            (Request::GitInit, "git-init"),
            (
                Request::GitSetRemote {
                    remote: "git@gitea.local:me/vault.git".into(),
                },
                "git-set-remote",
            ),
            (
                Request::GitCommit {
                    message: "sync".into(),
                },
                "git-commit",
            ),
            (Request::GitPull, "git-pull"),
            (Request::GitPush, "git-push"),
            (Request::GitStatus, "git-status"),
            (Request::GitSyncStatus, "git-sync-status"),
            (Request::GitFetch, "git-fetch"),
        ] {
            let json = serde_json::to_value(&request).unwrap();
            assert_eq!(json["op"], tag);
        }
        let status = serde_json::to_value(Response::GitStatus {
            initialized: true,
            remote: Some("git@gitea.local:me/vault.git".into()),
        })
        .unwrap();
        assert_eq!(status["result"], "git-status");
        assert_eq!(status["initialized"], true);
        let sync = serde_json::to_value(Response::GitSyncStatus {
            initialized: true,
            remote_configured: true,
            dirty: true,
            ahead: 2,
            behind: 1,
        })
        .unwrap();
        assert_eq!(sync["result"], "git-sync-status");
        assert_eq!(sync["dirty"], true);
        assert_eq!(sync["ahead"], 2);
        assert_eq!(sync["behind"], 1);
        let output = serde_json::to_value(Response::GitOutput {
            command: "git push".into(),
            exit_code: 1,
            stdout: String::new(),
            stderr: "rejected".into(),
        })
        .unwrap();
        assert_eq!(output["result"], "git-output");
        assert_eq!(output["exit_code"], 1);
    }

    #[test]
    fn autofill_ops_are_kebab_case() {
        let json = serde_json::to_value(Request::GetAccounts {
            bookmark_id: "id".into(),
        })
        .unwrap();
        assert_eq!(json["op"], "get-accounts");

        // save-login: the rule kind serializes as `match` (the model's
        // wire name); absent optionals stay off the wire.
        let json = serde_json::to_value(Request::SaveLogin {
            bookmark_id: None,
            title: Some("mail.example.com".into()),
            url: "https://mail.example.com/login".into(),
            match_: MatchRule::Host,
            username: "alice".into(),
            password: "p@ss".into(),
        })
        .unwrap();
        assert_eq!(json["op"], "save-login");
        assert_eq!(json["match"], "host");
        assert!(json.get("bookmark_id").is_none());
        assert_eq!(json["title"], "mail.example.com");

        let json = serde_json::to_value(Response::Accounts {
            bookmark_id: "id".into(),
            accounts: vec![AccountCredentials {
                username: "alice".into(),
                password: "p@ss".into(),
            }],
        })
        .unwrap();
        assert_eq!(json["result"], "accounts");
        assert_eq!(json["accounts"][0]["username"], "alice");

        let json = serde_json::to_value(Response::LoginSaved {
            bookmark_id: "id".into(),
            title: "t".into(),
            username: "alice".into(),
            updated: false,
        })
        .unwrap();
        assert_eq!(json["result"], "login-saved");
        assert_eq!(json["updated"], false);
    }

    #[test]
    fn export_import_ops_are_kebab_case() {
        for (request, tag) in [
            (Request::ExportPlaintext, "export-plaintext"),
            (
                Request::ImportPlaintext { json: "{}".into() },
                "import-plaintext",
            ),
            (Request::DestroyVault, "destroy-vault"),
        ] {
            let json = serde_json::to_value(&request).unwrap();
            assert_eq!(json["op"], tag);
        }
        let json = serde_json::to_value(Response::Exported {
            json: "{}".into(),
            exported_at: 42,
        })
        .unwrap();
        assert_eq!(json["result"], "exported");
        assert_eq!(json["exported_at"], 42);
    }

    #[test]
    fn touch_op_is_kebab_case() {
        let json = serde_json::to_value(Request::Touch {
            bookmark_id: "id".into(),
        })
        .unwrap();
        assert_eq!(json["op"], "touch");
        assert_eq!(json["bookmark_id"], "id");
    }

    #[test]
    fn settings_ops_are_kebab_case() {
        let json = serde_json::to_value(Request::GetSettings).unwrap();
        assert_eq!(json["op"], "get-settings");
        let json = serde_json::to_value(Request::SetSettings {
            auto_archive_days: 30,
        })
        .unwrap();
        assert_eq!(json["op"], "set-settings");
        assert_eq!(json["auto_archive_days"], 30);
        let json = serde_json::to_value(Response::Settings {
            auto_archive_days: 0,
        })
        .unwrap();
        assert_eq!(json["result"], "settings");
        assert_eq!(json["auto_archive_days"], 0);
    }

    #[test]
    fn read_audit_op_is_kebab_case() {
        let json = serde_json::to_value(Request::ReadAudit { limit: 50 }).unwrap();
        assert_eq!(json["op"], "read-audit");
        assert_eq!(json["limit"], 50);
        let json = serde_json::to_value(Response::Audit {
            entries: vec![AuditEntryInfo {
                time: 1_700_000_000_000,
                client: "fp".into(),
                reference: "id/name".into(),
                result: "ok".into(),
            }],
        })
        .unwrap();
        assert_eq!(json["result"], "audit");
        assert_eq!(json["entries"][0]["reference"], "id/name");
    }

    #[test]
    fn management_table_and_account_ops_are_kebab_case() {
        for (request, tag) in [
            (
                Request::CreateTag {
                    name: "work".into(),
                    color: "blue".into(),
                },
                "create-tag",
            ),
            (
                Request::UpdateTag {
                    id: "t".into(),
                    name: "work".into(),
                    color: "blue".into(),
                },
                "update-tag",
            ),
            (Request::DeleteTag { id: "t".into() }, "delete-tag"),
            (
                Request::CreateLinkedInfo {
                    name: "backup".into(),
                    value: "v".into(),
                },
                "create-linked-info",
            ),
            (
                Request::UpdateLinkedInfo {
                    id: "l".into(),
                    name: "backup".into(),
                    value: "v".into(),
                },
                "update-linked-info",
            ),
            (
                Request::DeleteLinkedInfo { id: "l".into() },
                "delete-linked-info",
            ),
            (
                Request::CreateAccount {
                    bookmark_id: "b".into(),
                    username: "alice".into(),
                    password: "p".into(),
                },
                "create-account",
            ),
            (
                Request::UpdateAccount {
                    bookmark_id: "b".into(),
                    username: "alice".into(),
                    password: "p".into(),
                },
                "update-account",
            ),
            (
                Request::DeleteAccount {
                    bookmark_id: "b".into(),
                    username: "alice".into(),
                },
                "delete-account",
            ),
        ] {
            let json = serde_json::to_value(&request).unwrap();
            assert_eq!(json["op"], tag);
        }
        let json = serde_json::to_value(Response::TagCreated { id: "t".into() }).unwrap();
        assert_eq!(json["result"], "tag-created");
        let json = serde_json::to_value(Response::LinkedInfoCreated { id: "l".into() }).unwrap();
        assert_eq!(json["result"], "linked-info-created");
    }

    #[test]
    fn set_unlock_mode_op_is_kebab_case() {
        let json = serde_json::to_value(Request::SetUnlockMode {
            mode: UnlockMode::Login,
            master_password: "pw".into(),
        })
        .unwrap();
        assert_eq!(json["op"], "set-unlock-mode");
        assert_eq!(json["mode"], "login");
    }

    #[test]
    fn status_carries_the_unlock_mode() {
        let json = serde_json::to_value(Response::Status {
            state: VaultState::Locked,
            unlock_mode: UnlockMode::Login,
        })
        .unwrap();
        assert_eq!(json["result"], "status");
        assert_eq!(json["state"], "locked");
        assert_eq!(json["unlock_mode"], "login");
        // Additive field: an older core's status (no unlock_mode) still
        // parses, defaulting to the pre-v1.1 `manual`.
        let response: Response = serde_json::from_value(serde_json::json!({
            "result": "status",
            "state": "unlocked"
        }))
        .unwrap();
        assert_eq!(
            response,
            Response::Status {
                state: VaultState::Unlocked,
                unlock_mode: UnlockMode::Manual
            }
        );
    }

    #[test]
    fn recovery_pending_has_stable_wire_tokens() {
        let json = serde_json::to_value(Response::Status {
            state: VaultState::RecoveryPending,
            unlock_mode: UnlockMode::Login,
        })
        .unwrap();
        assert_eq!(json["state"], "recovery-pending");
        assert_eq!(ErrorCode::RecoveryPending.as_str(), "recovery-pending");
        let json = serde_json::to_value(Response::Error {
            code: ErrorCode::RecoveryPending,
            message: "m".into(),
        })
        .unwrap();
        assert_eq!(json["code"], "recovery-pending");
    }

    #[test]
    fn hello_frame_is_dollar_peer_hello() {
        let json = serde_json::to_value(HandshakeFrame::PeerHello {
            pid: 42,
            identity: "aWQ=".into(),
            ephemeral: "ZXBo".into(),
            name: "alice's cli".into(),
        })
        .unwrap();
        assert_eq!(json["type"], "$peer.hello");
        assert_eq!(json["pid"], 42);
        assert_eq!(json["name"], "alice's cli");
    }
}
