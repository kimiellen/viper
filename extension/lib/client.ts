import type {
  BookmarkStatus,
  ListBookmark,
  MatchRule,
  RecordInput,
  Request,
  Response,
  SocketExposure,
} from './protocol';

/** A bookmark draft as the management page edits it. */
export interface BookmarkDraft {
  title: string;
  remarks: string;
  tags: Array<{ id?: string; name: string; color?: string }>;
  linkedInfos: Array<{ id?: string; name: string; value?: string }>;
  urls: Array<{ url: string; match: 'host' | 'exact' | 'prefix' }>;
}

/**
 * The message-level seam between the extension and the core (spec
 * §Testing Decisions — Extension): one request in, one response out. The
 * real implementation runs over the native messaging shim (see
 * `native.ts`); contract tests substitute a protocol mock
 * (`mock-core.ts`).
 */
export interface MessageChannel {
  call(request: Request): Promise<Response>;
}

/**
 * The extension's core client: thin typed wrappers over the wire
 * `Request`/`Response` types. No policy here — all decisions (pairing
 * gate, capability matrix, unlock model) live in the core; the client
 * surfaces the core's responses verbatim.
 */
export class ViperClient {
  constructor(private readonly channel: MessageChannel) {}

  status(): Promise<Response> {
    return this.channel.call({ op: 'status' });
  }

  /** Generic passthrough for ops with no dedicated wrapper yet. */
  call(request: Request): Promise<Response> {
    return this.channel.call(request);
  }

  /** First-run: create the vault with a new master password. */
  create(masterPassword: string): Promise<Response> {
    return this.channel.call({ op: 'create', master_password: masterPassword });
  }

  unlock(masterPassword: string): Promise<Response> {
    return this.channel.call({ op: 'unlock', master_password: masterPassword });
  }

  /** Manual lock (button or chrome.idle 'locked'): keys zeroed in core. */
  lock(): Promise<Response> {
    return this.channel.call({ op: 'lock' });
  }

  putSecret(bookmarkTitle: string, recordName: string, content: string): Promise<Response> {
    return this.channel.call({
      op: 'put-secret',
      bookmark_title: bookmarkTitle,
      record_name: recordName,
      content,
    });
  }

  /** Fetch a record by 条目引用 (`<bookmark-id>/<record-name>`).
   *  Queues while locked / 🔔-pending (§7.4); `waitSeconds` bounds it. */
  get(reference: string, waitSeconds?: number): Promise<Response> {
    return this.channel.call(
      waitSeconds === undefined
        ? { op: 'get', reference }
        : { op: 'get', reference, wait_seconds: waitSeconds },
    );
  }

  /** 🔔 prompt channel (ticket 07): the prompts awaiting a user decision. */
  pendingPrompts(): Promise<Response> {
    return this.channel.call({ op: 'pending-prompts' });
  }

  /** The user's decision on a 🔔 prompt; `allow` issues a TTL-bound token. */
  resolvePrompt(id: string, allow: boolean): Promise<Response> {
    return this.channel.call({ op: 'resolve-prompt', id, allow });
  }

  /** Plaintext metadata; readable while locked (DESIGN.md §7.4). */
  list(): Promise<Response> {
    return this.channel.call({ op: 'list' });
  }

  // ── Pairing administration (DESIGN.md §3): out-of-band approval from
  // any local client; the core derives the bound capability. ───────────

  /** Approve a registered fingerprint (`viper-cli pairing approve`). */
  approveClient(fingerprint: string): Promise<Response> {
    return this.channel.call({ op: 'approve-client', fingerprint });
  }

  /** Revoke a client, effective immediately. */
  revokeClient(fingerprint: string): Promise<Response> {
    return this.channel.call({ op: 'revoke-client', fingerprint });
  }

  /** The pairing registry (pending fingerprints to approve, approved
   *  clients with their derived capabilities). */
  listClients(): Promise<Response> {
    return this.channel.call({ op: 'list-clients' });
  }

  // ── Bookmark CRUD (spec stories 11–13; ticket 06). All writes require
  // an unlocked vault; the core enforces uniqueness and persists. ────────

  createBookmark(draft: BookmarkDraft): Promise<Response> {
    return this.channel.call({
      op: 'create-bookmark',
      title: draft.title,
      remarks: draft.remarks,
      tags: draft.tags,
      linked_infos: draft.linkedInfos,
      urls: draft.urls,
    });
  }

  updateBookmark(bookmarkId: string, draft: BookmarkDraft): Promise<Response> {
    return this.channel.call({
      op: 'update-bookmark',
      bookmark_id: bookmarkId,
      title: draft.title,
      remarks: draft.remarks,
      tags: draft.tags,
      linked_infos: draft.linkedInfos,
      urls: draft.urls,
    });
  }

  /** Archive / unarchive; the title stays reserved while archived. */
  setBookmarkStatus(bookmarkId: string, status: BookmarkStatus): Promise<Response> {
    return this.channel.call({ op: 'set-bookmark-status', bookmark_id: bookmarkId, status });
  }

  /** Physical deletion (no tombstones, ADR-0002). */
  deleteBookmark(bookmarkId: string): Promise<Response> {
    return this.channel.call({ op: 'delete-bookmark', bookmark_id: bookmarkId });
  }

  createRecord(bookmarkId: string, record: RecordInput): Promise<Response> {
    return this.channel.call({ op: 'create-record', bookmark_id: bookmarkId, record });
  }

  updateRecord(bookmarkId: string, name: string, record: RecordInput): Promise<Response> {
    return this.channel.call({ op: 'update-record', bookmark_id: bookmarkId, name, record });
  }

  deleteRecord(bookmarkId: string, name: string): Promise<Response> {
    return this.channel.call({ op: 'delete-record', bookmark_id: bookmarkId, name });
  }

  /** 三态开关 (spec story 15): ⛔ / 🔔 / ✅ per client whitelist. */
  setSocketExposure(
    bookmarkId: string,
    name: string,
    exposure: SocketExposure,
  ): Promise<Response> {
    return this.channel.call({
      op: 'set-socket-exposure',
      bookmark_id: bookmarkId,
      name,
      exposure,
    });
  }

  /** Refresh 使用 时间 (`lastUsedAt`) — bookmark opened in the browser or
   *  added to a tab group. Usage signal only; `updatedAt` untouched. */
  touch(bookmarkId: string): Promise<Response> {
    return this.channel.call({ op: 'touch', bookmark_id: bookmarkId });
  }

  // ── Vault settings + audit (wave-1 core ops). get-settings/read-audit
  // are readable in any vault state; set-settings is a vault write. ────

  /** The vault settings (自动归档 threshold in days, 0 = off). */
  getSettings(): Promise<Response> {
    return this.channel.call({ op: 'get-settings' });
  }

  /** Replace the vault settings (unlocked only). */
  setSettings(autoArchiveDays: number): Promise<Response> {
    return this.channel.call({ op: 'set-settings', auto_archive_days: autoArchiveDays });
  }

  /** The rolling audit log: last `limit` entries, newest first (spec
   *  stories 25–26; readable in any vault state). */
  readAudit(limit: number): Promise<Response> {
    return this.channel.call({ op: 'read-audit', limit });
  }

  // ── Tag / linkedInfo CRUD (management tables; wave-1). Deleting
  // STRIPS the references from every bookmark (documented wave-1 choice;
  // vipper instead rejects deleting a referenced tag). ─────────────────

  /** Create a global tag; the core assigns the id (tag-created). */
  createTag(name: string, color: string): Promise<Response> {
    return this.channel.call({ op: 'create-tag', name, color });
  }

  /** Replace a tag's name/color (rename re-checks global uniqueness). */
  updateTag(id: string, name: string, color: string): Promise<Response> {
    return this.channel.call({ op: 'update-tag', id, name, color });
  }

  /** Delete a tag, stripping its references from every bookmark. */
  deleteTag(id: string): Promise<Response> {
    return this.channel.call({ op: 'delete-tag', id });
  }

  /** Create a global linked info; the core assigns the id. */
  createLinkedInfo(name: string, value: string): Promise<Response> {
    return this.channel.call({ op: 'create-linked-info', name, value });
  }

  /** Replace a linked info's name/value (rename re-checks uniqueness). */
  updateLinkedInfo(id: string, name: string, value: string): Promise<Response> {
    return this.channel.call({ op: 'update-linked-info', id, name, value });
  }

  /** Delete a linked info, stripping its references from every bookmark. */
  deleteLinkedInfo(id: string): Promise<Response> {
    return this.channel.call({ op: 'delete-linked-info', id });
  }

  // ── Account CRUD (wave-1). The username is the per-bookmark handle;
  // passwords travel as plaintext over the encrypted channel. ──────────

  /** Add a login account (`duplicate` when the username exists). */
  createAccount(bookmarkId: string, username: string, password: string): Promise<Response> {
    return this.channel.call({ op: 'create-account', bookmark_id: bookmarkId, username, password });
  }

  /** Replace an account's password (re-encrypted with a fresh nonce). */
  updateAccount(bookmarkId: string, username: string, password: string): Promise<Response> {
    return this.channel.call({ op: 'update-account', bookmark_id: bookmarkId, username, password });
  }

  /** Remove an account, addressed by username. */
  deleteAccount(bookmarkId: string, username: string): Promise<Response> {
    return this.channel.call({ op: 'delete-account', bookmark_id: bookmarkId, username });
  }

  /** Manual git sync (ADR-0002): thin wrappers, no policy. */

  gitInit(): Promise<Response> {
    return this.channel.call({ op: 'git-init' });
  }

  gitSetRemote(remote: string): Promise<Response> {
    return this.channel.call({ op: 'git-set-remote', remote });
  }

  gitCommit(message: string): Promise<Response> {
    return this.channel.call({ op: 'git-commit', message });
  }

  gitPull(): Promise<Response> {
    return this.channel.call({ op: 'git-pull' });
  }

  gitPush(): Promise<Response> {
    return this.channel.call({ op: 'git-push' });
  }

  /** Git state driving the settings UI grey logic (spec story 33). */
  gitStatus(): Promise<Response> {
    return this.channel.call({ op: 'git-status' });
  }

  /** Full local git state for the wui three-button UI (no network). */
  gitSyncStatus(): Promise<Response> {
    return this.channel.call({ op: 'git-sync-status' });
  }

  /** Read-only `git fetch` (ADR-0002 修正): one silent call on wui open. */
  gitFetch(): Promise<Response> {
    return this.channel.call({ op: 'git-fetch' });
  }

  // ── Autofill & save interception (spec stories 13, 17; ticket 08) ────

  /** Decrypted login accounts for autofill (unlocked vault only). */
  getAccounts(bookmarkId: string): Promise<Response> {
    return this.channel.call({ op: 'get-accounts', bookmark_id: bookmarkId });
  }

  /** The automatic save-interception write path. `bookmarkId` absent =
   *  create a new bookmark (title deduped by the core on clash). */
  saveLogin(input: {
    bookmarkId?: string;
    title?: string;
    url: string;
    match: MatchRule;
    username: string;
    password: string;
  }): Promise<Response> {
    return this.channel.call({
      op: 'save-login',
      ...(input.bookmarkId !== undefined ? { bookmark_id: input.bookmarkId } : {}),
      ...(input.title !== undefined ? { title: input.title } : {}),
      url: input.url,
      match: input.match,
      username: input.username,
      password: input.password,
    });
  }

  // ── Plaintext export / import + 恢复合同 (spec stories 30, 36–39;
  // ADR-0001; ticket 11). Thin wrappers; all policy lives in the core. ──

  /** Export the whole vault as deliberately-unencrypted JSON (unlocked
   *  only; the core decrypts every `$enc` field). */
  exportPlaintext(): Promise<Response> {
    return this.channel.call({ op: 'export-plaintext' });
  }

  /** Import a plaintext export document (validated in full before a
   *  single byte is written — iron rule 3). */
  importPlaintext(json: string): Promise<Response> {
    return this.channel.call({ op: 'import-plaintext', json });
  }

  /** Clear local vault data — password-change step 1 (clear → create →
   *  import). Works from any state, including locked/corrupt. */
  destroyVault(): Promise<Response> {
    return this.channel.call({ op: 'destroy-vault' });
  }
}

/** Type guard for `error` responses (the UI branches on `code`). */
export function isError(
  response: Response,
): response is Extract<Response, { result: 'error' }> {
  return response.result === 'error';
}

export type { ListBookmark };
