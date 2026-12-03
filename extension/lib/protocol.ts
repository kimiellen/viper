/**
 * Wire protocol message types (DESIGN.md §3; spec §Implementation
 * Decisions) — hand-mirrored from `crates/viper-vault/src/wire.rs`. Keep
 * the two in sync by hand; message volume is deliberately small (no
 * codegen). serde tag/rename conventions there are the wire format here:
 * `Request` is `{"op": <kebab-case>, ...}`, `Response` is
 * `{"result": <kebab-case>, ...}`.
 *
 * 条目引用 (GLOSSARY): `<bookmark-id>/<record-name>` — anchors on the
 * immutable bookmark id, never the mutable title.
 */

/** Runtime vault state, as reported by `status` (VaultState in wire.rs). */
export type VaultState =
  /** No vault exists yet; awaiting creation (first run). */
  | 'no-vault'
  /** Vault exists, key material zeroed; metadata stays readable. */
  | 'locked'
  /** Vault unlocked; key material lives in core memory only. */
  | 'unlocked'
  /** vault.json failed to parse; read-only error state (iron rule 1). */
  | 'corrupt'
  /** 待恢复态 (DESIGN.md §7.2): a PAM unlock in login mode failed to
   *  derive the key (the login password changed). In-memory only;
   *  behaves like locked until a manual unlock recovers it. */
  | 'recovery-pending';

/** The configured unlock mode (DESIGN.md §7, GLOSSARY 解锁模式; UnlockMode
 *  in wire.rs), carried by `status`. Additive v1.1 field. */
export type UnlockMode =
  /** The extension prompts for the master password (default). */
  | 'manual'
  /** Follow the desktop session: PAM unlock, screen-lock signals lock. */
  | 'login';

/** Stable machine-readable rejection codes (ErrorCode in wire.rs). */
export type ErrorCode =
  | 'locked'
  | 'no-vault'
  | 'vault-exists'
  | 'already-unlocked'
  | 'wrong-password'
  | 'not-found'
  | 'duplicate'
  | 'invalid-request'
  | 'corrupt'
  | 'disk-write'
  | 'internal'
  | 'pending'
  | 'forbidden'
  /** socketExposure policy refusal: ⛔ / whitelist miss / prompt denied. */
  | 'denied'
  /** `get --wait N` expired while still queued (locked / prompt pending). */
  | 'wait-timeout'
  /** Non-blocking view of a queued 🔔 fetch (the daemon holds the line). */
  | 'approval-pending'
  /** 待恢复态 (DESIGN.md §7.2): the login password no longer derives the
   *  key; recover via manual unlock or the recovery contract (ADR-0001). */
  | 'recovery-pending';

/** Client → core requests (encrypted inside channel packets). */
export type Request =
  | { op: 'status' }
  /** First-run vault creation; the vault starts unlocked. */
  | { op: 'create'; master_password: string }
  | { op: 'unlock'; master_password: string }
  | { op: 'lock' }
  | { op: 'put-secret'; bookmark_title: string; record_name: string; content: string }
  /**
   * Fetch a record by 条目引用. Queues while locked or awaiting a 🔔
   * decision (§7.4); `wait_seconds` bounds the wait (`get --wait N`,
   * spec story 10), absent = wait indefinitely.
   */
  | { op: 'get'; reference: string; wait_seconds?: number }
  /** Enumerate plaintext metadata (`full` capability only). */
  | { op: 'list' }
  | { op: 'approve-client'; fingerprint: string }
  | { op: 'revoke-client'; fingerprint: string }
  /**
   * List the pairing registry (fingerprints, names, states,
   * capabilities) so the user can discover pending fingerprints to
   * approve (`viper-cli pairing list`). Like the other pairing
   * administration ops, accepted from ANY same-UID local client.
   */
  | { op: 'list-clients' }
  /**
   * 🔔 prompt channel (spec story 22; ticket 07): the extension POLLS the
   * prompts awaiting a user decision, then answers each with
   * `resolve-prompt`. (`full` capability only.)
   */
  | { op: 'pending-prompts' }
  /** The user's per-request decision; `allow` issues a TTL-bound token. */
  | { op: 'resolve-prompt'; id: string; allow: boolean }
  // ── Bookmark CRUD (spec stories 11–13; ticket 06) ──────────────────────
  // All management writes require an unlocked vault and the `full`
  // capability; the core is the sole writer (write-through to disk).
  | {
      op: 'create-bookmark';
      title: string;
      remarks?: string;
      tags?: TagInput[];
      linked_infos?: LinkedInfoInput[];
      urls?: UrlRule[];
    }
  /** Successful edits advance both `updatedAt` and `lastUsedAt` (GLOSSARY). */
  | {
      op: 'update-bookmark';
      bookmark_id: string;
      title: string;
      remarks?: string;
      tags?: TagInput[];
      linked_infos?: LinkedInfoInput[];
      urls?: UrlRule[];
    }
  /** Archive / unarchive; the title stays reserved while archived. */
  | { op: 'set-bookmark-status'; bookmark_id: string; status: BookmarkStatus }
  /** Physical deletion (no tombstones, ADR-0002). */
  | { op: 'delete-bookmark'; bookmark_id: string }
  | { op: 'create-record'; bookmark_id: string; record: RecordInput }
  | { op: 'update-record'; bookmark_id: string; name: string; record: RecordInput }
  | { op: 'delete-record'; bookmark_id: string; name: string }
  /** 三态开关 (story 15): ⛔ / 🔔 / ✅ per client-fingerprint whitelist. */
  | { op: 'set-socket-exposure'; bookmark_id: string; name: string; exposure: SocketExposure }
  /**
   * Refresh 使用 时间 (`lastUsedAt`): fired when a bookmark is opened in
   * the browser or added to a tab group. A usage signal, not an edit —
   * `updatedAt` is deliberately NOT bumped. Unlocked vault + `full` only.
   */
  | { op: 'touch'; bookmark_id: string }
  // ── Vault settings + audit (wave-1 core ops; mirrors wire.rs) ────────
  /** Read the vault settings (自动归档 threshold in days, 0 = off).
   *  Plaintext metadata: readable while locked; `full` capability only. */
  | { op: 'get-settings' }
  /** Replace the vault settings. A vault write: unlocked only. */
  | { op: 'set-settings'; auto_archive_days: number }
  /** Read the rolling audit log: the last `limit` entries, NEWEST FIRST.
   *  A per-device security record — readable in any vault state. */
  | { op: 'read-audit'; limit: number }
  // ── Tag / linkedInfo CRUD (management tables; wave-1). Global tables;
  // bookmarks reference them by id. All are management ops: `full`
  // capability, unlocked vault. NAMES are globally unique (`duplicate`;
  // renames exclude the entry itself). ──────────────────────────────────
  /** Create a global tag; the core assigns the id. */
  | { op: 'create-tag'; name: string; color: string }
  /** Replace a tag's name/color in full. */
  | { op: 'update-tag'; id: string; name: string; color: string }
  /** Delete a tag, STRIPPING its references from every bookmark. */
  | { op: 'delete-tag'; id: string }
  /** Create a global linked info; the core assigns the id. */
  | { op: 'create-linked-info'; name: string; value: string }
  /** Replace a linked info's name/value in full. */
  | { op: 'update-linked-info'; id: string; name: string; value: string }
  /** Delete a linked info, stripping its references from every bookmark. */
  | { op: 'delete-linked-info'; id: string }
  // ── Account CRUD (wave-1). The USERNAME is the per-bookmark handle.
  // Passwords arrive as plaintext over the encrypted channel; the core
  // re-encrypts on every write (fresh nonce). Unlocked vault only. ──────
  /** Add a login account; `duplicate` when the username exists. */
  | { op: 'create-account'; bookmark_id: string; username: string; password: string }
  /** Replace an account's password, addressed by username. */
  | { op: 'update-account'; bookmark_id: string; username: string; password: string }
  /** Remove an account, addressed by username. */
  | { op: 'delete-account'; bookmark_id: string; username: string }
  /** `git init -b main` in the data dir (spec story 32; `full` only). */
  | { op: 'git-init' }
  /** `git remote add origin <remote>` (settings-page remote address). */
  | { op: 'git-set-remote'; remote: string }
  /** Commit the working tree with the user's message (`git add -A` + `git commit -m`). */
  | { op: 'git-commit'; message: string }
  /** `git pull` / `git push` pass-throughs (ADR-0002: no git logic in viper). */
  | { op: 'git-pull' }
  | { op: 'git-push' }
  /** Git state for the settings UI grey logic (story 33). */
  | { op: 'git-status' }
  /** Full local git state for the wui three-button UI: initialized,
   *  remote configured, dirty (porcelain), ahead/behind vs origin/main.
   *  Computed locally — no network. */
  | { op: 'git-sync-status' }
  /** Read-only `git fetch` — the ONLY automatic network git op
   *  (ADR-0002 修正): fired once silently on wui open. */
  | { op: 'git-fetch' }
  // ── Autofill & save interception (spec stories 13, 17; ticket 08) ────
  /** Fetch a bookmark's decrypted login accounts for autofill. A secret
   *  read: unlocked vault only, every fetch audited per account in core. */
  | { op: 'get-accounts'; bookmark_id: string }
  /** The automatic save-interception path: attach to `bookmark_id` (a
   *  repeated username updates its password in place) or — without it —
   *  create a new bookmark titled `title`, deduping clashes with numeric
   *  suffixes (story 13: capture never blocks on naming). Writes only
   *  while unlocked. */
  | {
      op: 'save-login';
      bookmark_id?: string;
      title?: string;
      url: string;
      match: MatchRule;
      username: string;
      password: string;
    }
  // ── Plaintext export / import + 恢复合同 (spec stories 30, 36–39;
  // ADR-0001; ticket 11). Management ops: unlocked vault + `full`
  // capability; all three are audited by the core. ─────────────────────
  /** Export the whole vault as deliberately-unencrypted JSON (ADR-0001). */
  | { op: 'export-plaintext' }
  /** Import a plaintext export document: fully validated first (iron
   *  rule 3 — zero bytes on any error), then re-encrypted under the
   *  current key and atomically written. */
  | { op: 'import-plaintext'; json: string }
  /** Clear local vault data (password-change step 1: clear → create →
   *  import). Works from any state; pairing/audit are NOT touched. */
  | { op: 'destroy-vault' };

/** Bookmark lifecycle state (mirrors model::BookmarkStatus). */
export type BookmarkStatus = 'active' | 'archived';

/** URL match rule kinds (mirrors model::MatchRule). */
export type MatchRule = 'host' | 'exact' | 'prefix';

/** URL match rule (mirrors model::UrlRule). */
export interface UrlRule {
  url: string;
  match: MatchRule;
}

/** 三态开关 states (mirrors model::ExposureMode). */
export type ExposureMode = 'deny' | 'ask' | 'allow';

/** socketExposure (mirrors model::SocketExposure): ⛔ deny (default) /
 *  🔔 ask each time / ✅ allow whitelisted client fingerprints. */
export interface SocketExposure {
  mode: ExposureMode;
  /** Client fingerprints; only meaningful when `mode` is `allow`. */
  clients?: string[];
}

/** A global tag, referenced from bookmarks by id (mirrors model::Tag). */
export interface Tag {
  id: string;
  name: string;
  color: string;
}

/** A global linked info (mirrors model::LinkedInfo); value stays plaintext. */
export interface LinkedInfo {
  id: string;
  name: string;
  value: string;
}

/** A tag as the management UI submits it: `id` absent = the core creates
 *  a new global tag and assigns the id. */
export interface TagInput {
  id?: string;
  name: string;
  color?: string;
}

/** A linked info as the management UI submits it; same id semantics. */
export interface LinkedInfoInput {
  id?: string;
  name: string;
  value?: string;
}

/** The record template tag (mirrors the model's `template` values). */
export type RecordTemplate = 'note' | 'secret' | 'ssh-key';

/** A record as submitted by the management UI (plaintext over the
 *  encrypted channel; the core encrypts the ciphertext fields). */
export type RecordInput =
  | { template: 'note'; name: string; content: string }
  | { template: 'secret'; name: string; content: string; socket_exposure?: SocketExposure }
  | {
      template: 'ssh-key';
      name: string;
      private_key: string;
      public_key: string;
      comment?: string;
      socket_exposure?: SocketExposure;
    };

/** One record in a `list` response: metadata only, never content. */
export interface ListRecord {
  name: string;
  template: RecordTemplate;
  /** Present on secret/ssh-key records (absent = default ⛔). */
  socket_exposure?: SocketExposure;
  /** ssh-key only: the plaintext public key. */
  public_key?: string;
  /** ssh-key only: the plaintext comment. */
  comment?: string;
}

/** One bookmark in a `list` response: plaintext metadata only — readable
 *  (and searchable) while locked (DESIGN.md §7.4). Ciphertext fields
 *  never appear here. */
export interface ListBookmark {
  bookmark_id: string;
  title: string;
  remarks: string;
  status: BookmarkStatus;
  /** Resolved global tags referenced by this bookmark. */
  tags: Tag[];
  /** Resolved global linked infos referenced by this bookmark. */
  linked_infos: LinkedInfo[];
  urls: UrlRule[];
  /** Account usernames (passwords are ciphertext and never listed). */
  accounts: string[];
  records: ListRecord[];
  created_at: number;
  updated_at: number;
  last_used_at: number;
}

/**
 * One registered client in a `clients` response (mirrors wire.rs
 * `ClientInfo`): a read-only projection of the pairing registry.
 * `state` is `pending` or `approved`; `capability` (`full` /
 * `get-exposed`) is present only once approved.
 */
export interface ClientInfo {
  fingerprint: string;
  name: string;
  state: string;
  capability?: string;
}

/** One pending 🔔 exposure prompt (mirrors wire.rs `PromptInfo`). */export interface PromptInfo {
  /** Handle for `resolve-prompt`. */
  id: string;
  /** Requesting client's fingerprint. */
  client: string;
  /** The 条目引用 being fetched. */
  reference: string;
  /** Epoch milliseconds when the prompt was raised. */
  asked_at: number;
}

/** Core → client responses (encrypted). */
export type Response =
  | { result: 'ok' }
  | { result: 'status'; state: VaultState; unlock_mode: UnlockMode }
  | { result: 'put-secret'; reference: string }
  | { result: 'secret'; reference: string; content: string }
  | { result: 'list'; bookmarks: ListBookmark[] }
  /** `list-clients` succeeded: the pairing registry (wire.rs ClientInfo). */
  | { result: 'clients'; clients: ClientInfo[] }
  | { result: 'bookmark-created'; bookmark_id: string }
  | { result: 'record-created'; reference: string }
  /** Git state: repo initialized? remote configured (its URL)? */
  | { result: 'git-status'; initialized: boolean; remote: string | null }
  /** Full local git state for the wui three-button color logic. */
  | {
      result: 'git-sync-status';
      initialized: boolean;
      remote_configured: boolean;
      dirty: boolean;
      ahead: number;
      behind: number;
    }
  /** A git operation ran; raw exit code + stdout/stderr, verbatim (ADR-0002). */
  | { result: 'git-output'; command: string; exit_code: number; stdout: string; stderr: string }
  /** `get-accounts` succeeded: decrypted login credentials (ticket 08). */
  | { result: 'accounts'; bookmark_id: string; accounts: AccountCredentials[] }
  /** `save-login` succeeded: the target bookmark + effective (possibly
   *  deduped) title; `updated` = an existing account's password changed. */
  | { result: 'login-saved'; bookmark_id: string; title: string; username: string; updated: boolean }
  /** `export-plaintext` succeeded: the whole vault as one
   *  deliberately-unencrypted JSON document; `exported_at` (epoch ms)
   *  feeds the export-age reminder (story 37). */
  | { result: 'exported'; json: string; exported_at: number }
  /** `pending-prompts` response: undecided 🔔 prompts. */
  | { result: 'prompts'; prompts: PromptInfo[] }
  /** `get-settings` response: the vault settings (自动归档 threshold in
   *  days, 0 = off). */
  | { result: 'settings'; auto_archive_days: number }
  /** `read-audit` response: the last `limit` audit entries, newest first. */
  | { result: 'audit'; entries: AuditEntryInfo[] }
  /** `create-tag` succeeded; the new global tag's id. */
  | { result: 'tag-created'; id: string }
  /** `create-linked-info` succeeded; the new global linked info's id. */
  | { result: 'linked-info-created'; id: string }
  | { result: 'error'; code: ErrorCode; message: string };

/** A decrypted login credential as served by `accounts` (plaintext over
 *  the encrypted channel only). */
export interface AccountCredentials {
  username: string;
  password: string;
}

/**
 * One audit-log entry as served by `audit` (mirrors wire.rs
 * `AuditEntryInfo`): who read what, when, and how it ended — denials
 * included (spec story 25).
 */
export interface AuditEntryInfo {
  /** Epoch milliseconds. */
  time: number;
  /** Client fingerprint (pairing handle); `$core` for the daemon's own
   *  entries (e.g. 自动归档 runs). */
  client: string;
  /** 条目引用 (`<bookmark-id>/<record-name>`), or a `$`-prefixed core
   *  action (`$export`, `$import`, `$auto-archive`, …). */
  reference: string;
  /** Outcome: `ok` or a kebab-case error code / action result. */
  result: string;
}

/** Handshake frames (plaintext, before the session key exists). */
export type HandshakeFrame =
  /**
   * First frame on every connection: pid (verified by the core against
   * peercred — over the shim it is the shim's pid, announced in
   * `$shim.hello`), long-term X25519 identity pubkey (base64 — over the
   * shim it is the shim's dedicated identity, ADR-0003), display name,
   * and ephemeral X25519 session pubkey (base64).
   */
  | { type: '$peer.hello'; pid: number; identity: string; ephemeral: string; name: string }
  /** Core reply: its own ephemeral X25519 session pubkey (base64). */
  | { type: '$peer.welcome'; ephemeral: string };

/**
 * The shim's startup announcement (the one shim-local frame; everything
 * else is forwarded verbatim). The extension must claim `identity` in
 * `$peer.hello` and use `pid` as the self-reported pid.
 */
export interface ShimHello {
  type: '$shim.hello';
  /** Base64 raw X25519 pubkey of the shim's dedicated identity. */
  identity: string;
  /** The shim's process id (what the core's peercred check observes). */
  pid: number;
}

/** Self-describing ciphertext packet: `{"v":1,"iv":"<b64>","data":"<b64>"}`. */
export interface Packet {
  v: number;
  iv: string;
  data: string;
}

export const PACKET_VERSION = 1;

/** Narrow an unknown frame to a typed response; throws on garbage. */
export function parseResponse(frame: unknown): Response {
  if (typeof frame !== 'object' || frame === null) {
    throw new Error(`bad response frame: ${String(frame)}`);
  }
  const result = (frame as { result?: unknown }).result;
  if (typeof result !== 'string') {
    throw new Error(`response frame without result tag: ${JSON.stringify(frame)}`);
  }
  return frame as Response;
}
