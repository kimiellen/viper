import type {
  BookmarkStatus,
  ListBookmark,
  PromptInfo,
  RecordInput,
  Request,
  Response,
  SocketExposure,
  UnlockMode,
  VaultState,
} from './protocol';
import type { MessageChannel } from './client';

interface MockPrompt {
  info: PromptInfo;
  decision: boolean | null;
  /** Waiting simulated fetches (their resolve callbacks). */
  waiters: Array<(response: Response) => void>;
}

/** A simulated get-exposed fetch parked while locked (§7.4 queueing). */
interface QueuedGet {
  client: string;
  reference: string;
  resolve: (response: Response) => void;
}

/** One entry in the mock pairing registry (wire.rs ClientInfo). */
interface MockClient {
  fingerprint: string;
  name: string;
  state: 'pending' | 'approved';
  /** Derived by the core on approval: shim identity → `full`,
   *  anything else → `get-exposed` (ADR-0003). */
  capability?: 'full' | 'get-exposed';
}

/** The shim's dedicated identity fingerprint in the mock registry. */
const SHIM_FINGERPRINT = 'shim';

interface MockRecord {  name: string;
  template: 'note' | 'secret' | 'ssh-key';
  /** The served payload: note content / secret content / ssh private key. */
  content: string;
  socketExposure?: SocketExposure;
  publicKey?: string;
  comment?: string;
}

interface MockBookmark {
  bookmark_id: string;
  title: string;
  remarks: string;
  status: BookmarkStatus;
  tags: Array<{ id: string; name: string; color: string }>;
  linked_infos: Array<{ id: string; name: string; value: string }>;
  urls: Array<{ url: string; match: 'host' | 'exact' | 'prefix' }>;
  accounts: string[];
  /** Account passwords by username (what `get-accounts` decrypts to);
   *  `accounts` stays the username-only list projection. */
  passwords: Record<string, string>;
  records: MockRecord[];
  created_at: number;
  updated_at: number;
  last_used_at: number;
}

/**
 * Protocol mock of the core for contract tests (spec §Testing Decisions —
 * Extension). Implements the same message types and the core's documented
 * semantics:
 *
 * - pairing gate: an unpaired channel gets NOTHING until the out-of-band
 *   approval (here `approveShimOutOfBand`, playing `viper-cli pairing
 *   approve`);
 * - unlock model (manual): create on first run, unlock verifies the
 *   password, lock zeroes keys;
 * - locked state: plaintext metadata stays listable/searchable (list),
 *   secret fetches and every write are rejected with a clear `locked`
 *   code (§7.4);
 * - uniqueness (DESIGN.md §4): bookmark titles are globally unique
 *   (active + archived), record names unique per bookmark; manual paths
 *   reject with `duplicate`, never dedup silently;
 * - socketExposure 三态开关: secret/ssh-key only, ⛔ default.
 *
 * This is a test double, not a second implementation of the core: it
 * exists so contract tests can assert externally observable behavior at
 * the message seam.
 */
export class MockCore {
  private state: VaultState;
  private password: string | null = null;
  private bookmarks: MockBookmark[] = [];
  private paired: boolean;
  /** Pairing registry (`list-clients`); the shim entry mirrors `paired`. */
  private clients: MockClient[];
  private nextId = 1;
  private nextTagId = 1;
  private now = 1_700_000_000_000;
  /** Manual git sync state (ADR-0002): mirrors what `.git` + remote config mean. */
  private gitInitialized = false;
  private gitRemote: string | null = null;
  /** Working-tree + sync state behind `git-sync-status` (test hook:
   *  `setGitState`). Maintained by the mock ops: commit clears dirty and
   *  adds one ahead commit; push resets ahead; pull resets behind. */
  private gitDirty = false;
  private gitAhead = 0;
  private gitBehind = 0;
  /** 🔔 prompts raised by simulated get-exposed fetches (ticket 07);
   *  wiped on lock, as in the real core. */
  private prompts: MockPrompt[] = [];
  /** Simulated fetches parked while locked (§7.4 queueing). */
  private queuedGets: QueuedGet[] = [];
  /** Issued tokens: `${client}\n${reference}` → expiry on the mock clock. */
  private tokens = new Map<string, number>();
  /** Token TTL (default 8h; overridable in tests). */
  tokenTtlMs = 8 * 3600 * 1000;
  // ── Wave-1 B-class state (mirrors the core's management tables) ─────
  /** Global tag table; bookmarks reference tags by id. */
  private globalTagTable: Array<{ id: string; name: string; color: string }> = [];
  /** Global linked-info table; same id-reference semantics. */
  private globalLinkTable: Array<{ id: string; name: string; value: string }> = [];
  /** Vault settings (自动归档 threshold in days, 0 = off). */
  private autoArchiveDays = 0;
  /** Rolling audit log, oldest first (read-audit serves newest first). */
  private auditLog: Array<{ time: number; client: string; reference: string; result: string }> = [];
  /** The configured unlock mode (DESIGN.md §7); test hook `setUnlockMode`. */
  private unlockMode: UnlockMode = 'manual';
  /** Every request received, in order (tests assert button → message). */
  readonly requests: Request[] = [];

  constructor(opts: { paired?: boolean; vault?: { password: string } } = {}) {
    this.paired = opts.paired ?? false;
    this.clients = [
      {
        fingerprint: SHIM_FINGERPRINT,
        name: 'viper extension shim',
        state: this.paired ? 'approved' : 'pending',
        ...(this.paired ? { capability: 'full' as const } : {}),
      },
    ];
    if (opts.vault) {
      this.state = 'locked';
      this.password = opts.vault.password;
    } else {
      this.state = 'no-vault';
    }
  }

  /** A channel as the shim's approved-`full` identity would see it. */
  channel(): MessageChannel {
    return { call: (request) => Promise.resolve(this.handle(request)) };
  }

  /** The out-of-band deploy step (`viper-cli pairing approve <fp>`). */
  approveShimOutOfBand(): void {
    this.paired = true;
    const shim = this.clients.find((c) => c.fingerprint === SHIM_FINGERPRINT);
    if (shim) {
      shim.state = 'approved';
      shim.capability = 'full';
    }
  }

  /** Test hook: a local cli client registered, awaiting approval. */
  registerPendingClient(fingerprint: string, name: string): void {
    this.clients.push({ fingerprint, name, state: 'pending' });
  }

  /** Test hook: advance the mock clock (token TTL expiry, spec story 23). */
  advanceTime(ms: number): void {
    this.now += ms;
  }

  /** Test hook: the unlock mode `status` reports (DESIGN.md §7). */
  setUnlockMode(mode: UnlockMode): void {
    this.unlockMode = mode;
  }

  /**
   * Test hook: a PAM pass-through unlock attempt (DESIGN.md §7.2). A
   * wrong (changed) login password enters 待恢复态 — mirroring the real
   * core, where this happens ONLY for the session-unlock (PAM) path in
   * login mode; the right password unlocks and resumes queued fetches.
   */
  simulateSessionUnlock(password: string): Response {
    if (password !== this.password) {
      this.state = 'recovery-pending';
      return {
        result: 'error',
        code: 'recovery-pending',
        message: 'the login password no longer derives the vault key: entering 待恢复 state',
      };
    }
    this.state = 'unlocked';
    const queued = this.queuedGets;
    this.queuedGets = [];
    for (const g of queued) this.trySimulatedGet(g.client, g.reference, g.resolve);
    return { result: 'ok' };
  }

  /** Test hook: set the git state the mock reports (repo, remote, dirty
   *  tree, ahead/behind counts) as `git init`/commits/fetches by hand
   *  would leave it. */
  setGitState(state: {
    initialized?: boolean;
    remote?: string | null;
    dirty?: boolean;
    ahead?: number;
    behind?: number;
  }): void {
    if (state.initialized !== undefined) this.gitInitialized = state.initialized;
    if (state.remote !== undefined) this.gitRemote = state.remote;
    if (state.dirty !== undefined) this.gitDirty = state.dirty;
    if (state.ahead !== undefined) this.gitAhead = state.ahead;
    if (state.behind !== undefined) this.gitBehind = state.behind;
  }

  /**
   * Test hook: simulate a `get-exposed` cli fetch (ticket 07). Mirrors
   * the real core's semantics: ⛔ refuses, ✅ serves whitelisted clients
   * (issuing a TTL-bound token), 🔔 raises a prompt and the returned
   * promise stays pending until the extension resolves it; while locked
   * the fetch QUEUES and resumes on unlock (§7.4). The extension's own
   * channel is `full` and bypasses this policy entirely.
   */
  simulateGet(client: string, reference: string): Promise<Response> {
    return new Promise((resolve) => this.trySimulatedGet(client, reference, resolve));
  }

  private trySimulatedGet(
    client: string,
    reference: string,
    resolve: (response: Response) => void,
  ): void {
    if (this.state === 'locked' || this.state === 'recovery-pending') {
      // §7.4: queue, do not error; resumes on unlock (待恢复态 included).
      this.queuedGets.push({ client, reference, resolve });
      return;
    }
    const slash = reference.indexOf('/');
    const bookmark = this.bookmarks.find((b) => b.bookmark_id === reference.slice(0, slash));
    const record = bookmark?.records.find((r) => r.name === reference.slice(slash + 1));
    if (!bookmark || !record) {
      this.audit(client, reference, 'not-found');
      resolve({ result: 'error', code: 'not-found', message: 'no such 条目引用' });
      return;
    }
    if (record.template === 'note') {
      this.audit(client, reference, 'denied');
      resolve({
        result: 'error',
        code: 'denied',
        message: 'notes carry no socketExposure; management clients only',
      });
      return;
    }
    const tokenKey = `${client}\n${reference}`;
    const expiry = this.tokens.get(tokenKey);
    if (expiry !== undefined && expiry > this.now) {
      this.audit(client, reference, 'ok');
      resolve({ result: 'secret', reference, content: record.content });
      return;
    }
    this.tokens.delete(tokenKey);
    const exposure = record.socketExposure ?? { mode: 'deny' as const, clients: [] };
    switch (exposure.mode) {
      case 'deny':
        this.audit(client, reference, 'denied');
        resolve({
          result: 'error',
          code: 'denied',
          message: `record ${reference} is ⛔ (socketExposure deny)`,
        });
        return;
      case 'allow':
        if (!(exposure.clients ?? []).includes(client)) {
          this.audit(client, reference, 'denied');
          resolve({
            result: 'error',
            code: 'denied',
            message: `client ${client} is not in the whitelist of ${reference}`,
          });
          return;
        }
        this.tokens.set(tokenKey, this.now + this.tokenTtlMs);
        this.audit(client, reference, 'ok');
        resolve({ result: 'secret', reference, content: record.content });
        return;
      case 'ask': {
        let prompt = this.prompts.find(
          (p) => p.info.client === client && p.info.reference === reference,
        );
        if (!prompt) {
          prompt = {
            info: {
              id: `prompt-${this.prompts.length + 1}`,
              client,
              reference,
              asked_at: this.now,
            },
            decision: null,
            waiters: [],
          };
          this.prompts.push(prompt);
        }
        if (prompt.decision === null) {
          prompt.waiters.push(resolve);
          return;
        }
        return;
      }
    }
  }

  private newId(): string {
    return `00000000-0000-4000-8000-${String(this.nextId++).padStart(12, '0')}`;
  }

  /** Append an audit entry (who read what, when, outcome — denials too). */
  private audit(client: string, reference: string, result: string): void {
    this.auditLog.push({ time: ++this.now, client, reference, result });
  }

  private lockedOrNoVault(): Response | null {
    if (this.state === 'locked') {
      return { result: 'error', code: 'locked', message: 'vault is locked; unlock first' };
    }
    if (this.state === 'recovery-pending') {
      // 待恢复态 (DESIGN.md §7.2): loud guidance, never silent.
      return {
        result: 'error',
        code: 'recovery-pending',
        message:
          'vault is in the 待恢复 state: the login password no longer derives the key; ' +
          'unlock manually with the current master password (or follow the recovery contract)',
      };
    }
    if (this.state !== 'unlocked') {
      return { result: 'error', code: 'no-vault', message: 'no vault exists; create one first' };
    }
    return null;
  }

  private listBookmarks(): ListBookmark[] {
    return this.bookmarks.map((b) => ({
      bookmark_id: b.bookmark_id,
      title: b.title,
      remarks: b.remarks,
      status: b.status,
      tags: b.tags.map((t) => ({ ...t })),
      linked_infos: b.linked_infos.map((l) => ({ ...l })),
      urls: b.urls.map((u) => ({ ...u })),
      accounts: [...b.accounts],
      records: b.records.map((r) => ({
        name: r.name,
        template: r.template,
        ...(r.template === 'note'
          ? {}
          : {
              socket_exposure: r.socketExposure ?? { mode: 'deny' as const },
            }),
        ...(r.template === 'ssh-key'
          ? { public_key: r.publicKey, comment: r.comment }
          : {}),
      })),
      created_at: b.created_at,
      updated_at: b.updated_at,
      last_used_at: b.last_used_at,
    }));
  }

  private resolveTags(
    inputs: Array<{ id?: string; name: string; color?: string }>,
  ): MockBookmark['tags'] {
    return inputs.map((t) => ({ id: t.id ?? `tag-${this.nextTagId++}`, name: t.name, color: t.color ?? '' }));
  }

  private resolveLinkedInfos(
    inputs: Array<{ id?: string; name: string; value?: string }>,
  ): MockBookmark['linked_infos'] {
    return inputs.map((l) => ({ id: l.id ?? `li-${this.nextTagId++}`, name: l.name, value: l.value ?? '' }));
  }

  private handle(request: Request): Response {
    this.requests.push(request);
    // Pairing administration is accepted from ANY same-UID local client,
    // regardless of pairing state (wire.rs Request::ListClients docs).
    if (request.op === 'list-clients') {
      return {
        result: 'clients',
        clients: this.clients.map((c) => ({ ...c })),
      };
    }
    if (!this.paired) {
      if (request.op === 'approve-client') {
        // First-run bootstrap: approval while zero clients are approved.
        this.approveShimOutOfBand();
        return { result: 'ok' };
      }
      return {
        result: 'error',
        code: 'pending',
        message: 'client is pending pairing approval; run `viper-cli pairing approve`',
      };
    }
    switch (request.op) {
      case 'approve-client': {
        const client = this.clients.find((c) => c.fingerprint === request.fingerprint);
        if (!client) {
          return {
            result: 'error',
            code: 'not-found',
            message: `no registered client ${request.fingerprint}`,
          };
        }
        client.state = 'approved';
        // The capability is derived, never claimed (ADR-0003).
        client.capability = client.fingerprint === SHIM_FINGERPRINT ? 'full' : 'get-exposed';
        if (client.fingerprint === SHIM_FINGERPRINT) this.paired = true;
        return { result: 'ok' };
      }
      case 'revoke-client': {
        const before = this.clients.length;
        this.clients = this.clients.filter((c) => c.fingerprint !== request.fingerprint);
        if (this.clients.length === before) {
          return {
            result: 'error',
            code: 'not-found',
            message: `no registered client ${request.fingerprint}`,
          };
        }
        if (request.fingerprint === SHIM_FINGERPRINT) this.paired = false;
        return { result: 'ok' };
      }
      case 'status':
        return { result: 'status', state: this.state, unlock_mode: this.unlockMode };
      case 'create':
        if (this.state !== 'no-vault') {
          return { result: 'error', code: 'vault-exists', message: 'vault already exists' };
        }
        this.password = request.master_password;
        this.state = 'unlocked';
        return { result: 'ok' };
      case 'unlock':
        if (this.state === 'no-vault') {
          return { result: 'error', code: 'no-vault', message: 'no vault exists; create one first' };
        }
        if (this.state === 'unlocked') {
          return { result: 'error', code: 'already-unlocked', message: 'vault is already unlocked' };
        }
        if (request.master_password !== this.password) {
          return { result: 'error', code: 'wrong-password', message: 'wrong master password' };
        }
        this.state = 'unlocked';
        // §7.4: fetches queued while locked resume, each per its policy.
        const queued = this.queuedGets;
        this.queuedGets = [];
        for (const g of queued) this.trySimulatedGet(g.client, g.reference, g.resolve);
        return { result: 'ok' };
      case 'lock':
        if (this.state === 'unlocked') {
          this.state = 'locked';
          // Tokens and prompts are wiped on lock (spec story 23); fetches
          // waiting on a prompt re-queue behind the lock (they re-raise a
          // fresh prompt after unlock).
          this.tokens.clear();
          for (const p of this.prompts) {
            for (const resolve of p.waiters) {
              this.queuedGets.push({ client: p.info.client, reference: p.info.reference, resolve });
            }
          }
          this.prompts = [];
        }
        return { result: 'ok' };
      case 'pending-prompts':
        return {
          result: 'prompts',
          prompts: this.prompts.filter((p) => p.decision === null).map((p) => ({ ...p.info })),
        };
      case 'resolve-prompt': {
        const prompt = this.prompts.find((p) => p.info.id === request.id);
        if (!prompt) {
          return { result: 'error', code: 'not-found', message: `no pending prompt ${request.id}` };
        }
        prompt.decision = request.allow;
        if (request.allow) {
          // Approval issues the token (fingerprint + 条目引用 + TTL)…
          this.tokens.set(
            `${prompt.info.client}\n${prompt.info.reference}`,
            this.now + this.tokenTtlMs,
          );
        }
        // …and releases the queued fetches waiting on the decision.
        const waiters = prompt.waiters;
        prompt.waiters = [];
        const bookmark = this.bookmarks.find(
          (b) => b.bookmark_id === prompt.info.reference.slice(0, prompt.info.reference.indexOf('/')),
        );
        const record = bookmark?.records.find(
          (r) => r.name === prompt.info.reference.slice(prompt.info.reference.indexOf('/') + 1),
        );
        for (const resolve of waiters) {
          if (request.allow && record) {
            this.audit(prompt.info.client, prompt.info.reference, 'ok');
            resolve({ result: 'secret', reference: prompt.info.reference, content: record.content });
          } else {
            this.audit(prompt.info.client, prompt.info.reference, 'denied');
            resolve({
              result: 'error',
              code: 'denied',
              message: `the user denied the 🔔 prompt for ${prompt.info.reference}`,
            });
          }
        }
        // The decision is consumed (approvals live on as tokens; a denial
        // means the next fetch raises a FRESH prompt — 逐次批准).
        this.prompts = this.prompts.filter((p) => p !== prompt);
        return { result: 'ok' };
      }
      case 'touch': {
        const blocked = this.lockedOrNoVault();
        if (blocked) return blocked;
        const bookmark = this.bookmarks.find((b) => b.bookmark_id === request.bookmark_id);
        if (!bookmark) {
          return {
            result: 'error',
            code: 'not-found',
            message: `no bookmark with id ${request.bookmark_id}`,
          };
        }
        // Usage signal, not a content edit: updatedAt deliberately untouched.
        bookmark.last_used_at = this.now;
        return { result: 'ok' };
      }
      case 'list':
        if (this.state === 'no-vault') {
          return { result: 'error', code: 'no-vault', message: 'no vault exists; create one first' };
        }
        // §7.4: plaintext metadata is readable while locked.
        return { result: 'list', bookmarks: this.listBookmarks() };
      case 'put-secret': {
        const blocked = this.lockedOrNoVault();
        if (blocked) return blocked;
        let bookmark = this.bookmarks.find((b) => b.title === request.bookmark_title);
        if (!bookmark) {
          bookmark = {
            bookmark_id: this.newId(),
            title: request.bookmark_title,
            remarks: '',
            status: 'active',
            tags: [],
            linked_infos: [],
            urls: [],
            accounts: [],
            passwords: {},
            records: [],
            created_at: this.now,
            updated_at: this.now,
            last_used_at: this.now,
          };
          this.bookmarks.push(bookmark);
        }
        if (bookmark.records.some((r) => r.name === request.record_name)) {
          return { result: 'error', code: 'duplicate', message: 'duplicate record name' };
        }
        bookmark.records.push({
          name: request.record_name,
          template: 'secret',
          content: request.content,
        });
        return {
          result: 'put-secret',
          reference: `${bookmark.bookmark_id}/${request.record_name}`,
        };
      }
      case 'get': {
        const blocked = this.lockedOrNoVault();
        if (blocked) {
          return this.state === 'locked'
            ? {
                result: 'error',
                code: 'locked',
                message: `vault is locked; cannot fetch ${request.reference}`,
              }
            : blocked;
        }
        const slash = request.reference.indexOf('/');
        const bookmark = this.bookmarks.find(
          (b) => b.bookmark_id === request.reference.slice(0, slash),
        );
        const record = bookmark?.records.find(
          (r) => r.name === request.reference.slice(slash + 1),
        );
        if (!bookmark || !record) {
          this.audit(SHIM_FINGERPRINT, request.reference, 'not-found');
          return { result: 'error', code: 'not-found', message: 'no such 条目引用' };
        }
        // Secret reads are audited (spec story 25).
        this.audit(SHIM_FINGERPRINT, request.reference, 'ok');
        return { result: 'secret', reference: request.reference, content: record.content };
      }
      case 'create-bookmark': {
        const blocked = this.lockedOrNoVault();
        if (blocked) return blocked;
        const title = request.title;
        if (!title) {
          return { result: 'error', code: 'invalid-request', message: 'title must be non-empty' };
        }
        // Global title uniqueness (active + archived, DESIGN.md §4).
        if (this.bookmarks.some((b) => b.title === title)) {
          return { result: 'error', code: 'duplicate', message: `title ${title} already exists` };
        }
        const bookmark: MockBookmark = {
          bookmark_id: this.newId(),
          title,
          remarks: request.remarks ?? '',
          status: 'active',
          tags: this.resolveTags(request.tags ?? []),
          linked_infos: this.resolveLinkedInfos(request.linked_infos ?? []),
          urls: (request.urls ?? []).map((u) => ({ ...u })),
          accounts: [],
          passwords: {},
          records: [],
          created_at: this.now,
          updated_at: this.now,
          last_used_at: this.now,
        };
        this.bookmarks.push(bookmark);
        return { result: 'bookmark-created', bookmark_id: bookmark.bookmark_id };
      }
      case 'update-bookmark': {
        const blocked = this.lockedOrNoVault();
        if (blocked) return blocked;
        const bookmark = this.bookmarks.find((b) => b.bookmark_id === request.bookmark_id);
        if (!bookmark) {
          return { result: 'error', code: 'not-found', message: 'no such bookmark' };
        }
        if (!request.title) {
          return { result: 'error', code: 'invalid-request', message: 'title must be non-empty' };
        }
        // Uniqueness excluding the bookmark itself.
        if (
          this.bookmarks.some(
            (b) => b.title === request.title && b.bookmark_id !== request.bookmark_id,
          )
        ) {
          return {
            result: 'error',
            code: 'duplicate',
            message: `title ${request.title} already exists`,
          };
        }
        bookmark.title = request.title;
        bookmark.remarks = request.remarks ?? '';
        bookmark.tags = this.resolveTags(request.tags ?? []);
        bookmark.linked_infos = this.resolveLinkedInfos(request.linked_infos ?? []);
        bookmark.urls = (request.urls ?? []).map((u) => ({ ...u }));
        bookmark.updated_at = ++this.now;
        bookmark.last_used_at = this.now;
        return { result: 'ok' };
      }
      case 'set-bookmark-status': {
        const blocked = this.lockedOrNoVault();
        if (blocked) return blocked;
        const bookmark = this.bookmarks.find((b) => b.bookmark_id === request.bookmark_id);
        if (!bookmark) {
          return { result: 'error', code: 'not-found', message: 'no such bookmark' };
        }
        bookmark.status = request.status;
        bookmark.updated_at = ++this.now;
        return { result: 'ok' };
      }
      case 'delete-bookmark': {
        const blocked = this.lockedOrNoVault();
        if (blocked) return blocked;
        const before = this.bookmarks.length;
        this.bookmarks = this.bookmarks.filter((b) => b.bookmark_id !== request.bookmark_id);
        if (this.bookmarks.length === before) {
          return { result: 'error', code: 'not-found', message: 'no such bookmark' };
        }
        return { result: 'ok' };
      }
      case 'create-record': {
        const blocked = this.lockedOrNoVault();
        if (blocked) return blocked;
        const bookmark = this.bookmarks.find((b) => b.bookmark_id === request.bookmark_id);
        if (!bookmark) {
          return { result: 'error', code: 'not-found', message: 'no such bookmark' };
        }
        if (!request.record.name) {
          return {
            result: 'error',
            code: 'invalid-request',
            message: 'record name must be non-empty',
          };
        }
        if (bookmark.records.some((r) => r.name === request.record.name)) {
          return { result: 'error', code: 'duplicate', message: 'duplicate record name' };
        }
        bookmark.records.push(this.buildRecord(request.record));
        bookmark.updated_at = ++this.now;
        return {
          result: 'record-created',
          reference: `${bookmark.bookmark_id}/${request.record.name}`,
        };
      }
      case 'update-record': {
        const blocked = this.lockedOrNoVault();
        if (blocked) return blocked;
        const bookmark = this.bookmarks.find((b) => b.bookmark_id === request.bookmark_id);
        if (!bookmark) {
          return { result: 'error', code: 'not-found', message: 'no such bookmark' };
        }
        const index = bookmark.records.findIndex((r) => r.name === request.name);
        if (index < 0) {
          return { result: 'error', code: 'not-found', message: 'no such record' };
        }
        if (
          request.record.name !== request.name &&
          bookmark.records.some((r) => r.name === request.record.name)
        ) {
          return { result: 'error', code: 'duplicate', message: 'duplicate record name' };
        }
        bookmark.records[index] = this.buildRecord(request.record);
        bookmark.updated_at = ++this.now;
        return { result: 'ok' };
      }
      case 'delete-record': {
        const blocked = this.lockedOrNoVault();
        if (blocked) return blocked;
        const bookmark = this.bookmarks.find((b) => b.bookmark_id === request.bookmark_id);
        if (!bookmark) {
          return { result: 'error', code: 'not-found', message: 'no such bookmark' };
        }
        const before = bookmark.records.length;
        bookmark.records = bookmark.records.filter((r) => r.name !== request.name);
        if (bookmark.records.length === before) {
          return { result: 'error', code: 'not-found', message: 'no such record' };
        }
        bookmark.updated_at = ++this.now;
        return { result: 'ok' };
      }
      case 'set-socket-exposure': {
        const blocked = this.lockedOrNoVault();
        if (blocked) return blocked;
        const bookmark = this.bookmarks.find((b) => b.bookmark_id === request.bookmark_id);
        const record = bookmark?.records.find((r) => r.name === request.name);
        if (!bookmark || !record) {
          return { result: 'error', code: 'not-found', message: 'no such record' };
        }
        if (record.template === 'note') {
          return {
            result: 'error',
            code: 'invalid-request',
            message: 'socketExposure applies to secret/ssh-key records only, not notes',
          };
        }
        if (request.exposure.mode === 'allow' && (request.exposure.clients ?? []).length === 0) {
          return {
            result: 'error',
            code: 'invalid-request',
            message: 'allow requires a non-empty client whitelist',
          };
        }
        record.socketExposure = {
          mode: request.exposure.mode,
          clients: request.exposure.clients ?? [],
        };
        bookmark.updated_at = ++this.now;
        return { result: 'ok' };
      }
      // ── Vault settings + audit (wave-1). get-settings/read-audit are
      // readable in ANY vault state (plaintext metadata / per-device
      // security record); set-settings is a write (unlocked only). ─────
      case 'get-settings':
        if (this.state === 'no-vault') {
          return { result: 'error', code: 'no-vault', message: 'no vault exists; create one first' };
        }
        return { result: 'settings', auto_archive_days: this.autoArchiveDays };
      case 'set-settings': {
        const blocked = this.lockedOrNoVault();
        if (blocked) return blocked;
        this.autoArchiveDays = request.auto_archive_days;
        return { result: 'ok' };
      }
      case 'read-audit':
        return {
          result: 'audit',
          entries: [...this.auditLog]
            .reverse()
            .slice(0, request.limit)
            .map((e) => ({ ...e })),
        };
      // ── Tag / linkedInfo CRUD (management tables; wave-1). Names are
      // globally unique; delete STRIPS the id from every bookmark. ──────
      case 'create-tag': {
        const blocked = this.lockedOrNoVault();
        if (blocked) return blocked;
        if (!request.name) {
          return { result: 'error', code: 'invalid-request', message: 'tag name must be non-empty' };
        }
        if (this.globalTagTable.some((t) => t.name === request.name)) {
          return { result: 'error', code: 'duplicate', message: `tag "${request.name}" already exists` };
        }
        const id = `tag-${this.nextTagId++}`;
        this.globalTagTable.push({ id, name: request.name, color: request.color });
        return { result: 'tag-created', id };
      }
      case 'update-tag': {
        const blocked = this.lockedOrNoVault();
        if (blocked) return blocked;
        if (!request.name) {
          return { result: 'error', code: 'invalid-request', message: 'tag name must be non-empty' };
        }
        if (this.globalTagTable.some((t) => t.name === request.name && t.id !== request.id)) {
          return { result: 'error', code: 'duplicate', message: `tag "${request.name}" already exists` };
        }
        const tag = this.globalTagTable.find((t) => t.id === request.id);
        if (!tag) {
          return { result: 'error', code: 'not-found', message: `no tag with id ${request.id}` };
        }
        tag.name = request.name;
        tag.color = request.color;
        // Bookmarks embed resolved copies in the mock: propagate the edit.
        for (const b of this.bookmarks) {
          for (const t of b.tags) {
            if (t.id === request.id) {
              t.name = request.name;
              t.color = request.color;
            }
          }
        }
        return { result: 'ok' };
      }
      case 'delete-tag': {
        const blocked = this.lockedOrNoVault();
        if (blocked) return blocked;
        const referenced = this.bookmarks.filter((b) => b.tags.some((t) => t.id === request.id)).length;
        if (referenced > 0) {
          return {
            result: 'error',
            code: 'invalid-request',
            message: `tag is referenced by ${referenced} bookmark(s); remove it from those bookmarks first`,
          };
        }
        const before = this.globalTagTable.length;
        this.globalTagTable = this.globalTagTable.filter((t) => t.id !== request.id);
        if (this.globalTagTable.length === before) {
          return { result: 'error', code: 'not-found', message: `no tag with id ${request.id}` };
        }
        return { result: 'ok' };
      }
      case 'create-linked-info': {
        const blocked = this.lockedOrNoVault();
        if (blocked) return blocked;
        if (!request.name) {
          return { result: 'error', code: 'invalid-request', message: 'linkedInfo name must be non-empty' };
        }
        if (this.globalLinkTable.some((l) => l.name === request.name || l.value === request.value)) {
          return { result: 'error', code: 'duplicate', message: 'linkedInfo name or value already exists' };
        }
        const id = `li-${this.nextTagId++}`;
        this.globalLinkTable.push({ id, name: request.name, value: request.value });
        return { result: 'linked-info-created', id };
      }
      case 'update-linked-info': {
        const blocked = this.lockedOrNoVault();
        if (blocked) return blocked;
        if (!request.name) {
          return { result: 'error', code: 'invalid-request', message: 'linkedInfo name must be non-empty' };
        }
        if (
          this.globalLinkTable.some(
            (l) => l.id !== request.id && (l.name === request.name || l.value === request.value),
          )
        ) {
          return { result: 'error', code: 'duplicate', message: 'linkedInfo name or value already exists' };
        }
        const info = this.globalLinkTable.find((l) => l.id === request.id);
        if (!info) {
          return { result: 'error', code: 'not-found', message: `no linkedInfo with id ${request.id}` };
        }
        info.name = request.name;
        info.value = request.value;
        for (const b of this.bookmarks) {
          for (const l of b.linked_infos) {
            if (l.id === request.id) {
              l.name = request.name;
              l.value = request.value;
            }
          }
        }
        return { result: 'ok' };
      }
      case 'delete-linked-info': {
        const blocked = this.lockedOrNoVault();
        if (blocked) return blocked;
        const referenced = this.bookmarks.filter((b) =>
          b.linked_infos.some((l) => l.id === request.id),
        ).length;
        if (referenced > 0) {
          return {
            result: 'error',
            code: 'invalid-request',
            message: `linkedInfo is referenced by ${referenced} bookmark(s); remove it from those bookmarks first`,
          };
        }
        const before = this.globalLinkTable.length;
        this.globalLinkTable = this.globalLinkTable.filter((l) => l.id !== request.id);
        if (this.globalLinkTable.length === before) {
          return { result: 'error', code: 'not-found', message: `no linkedInfo with id ${request.id}` };
        }
        return { result: 'ok' };
      }
      // ── Account CRUD (wave-1): username is the per-bookmark handle. ──
      case 'create-account': {
        const blocked = this.lockedOrNoVault();
        if (blocked) return blocked;
        if (!request.username || !request.password) {
          return { result: 'error', code: 'invalid-request', message: 'username and password must be non-empty' };
        }
        const bookmark = this.bookmarks.find((b) => b.bookmark_id === request.bookmark_id);
        if (!bookmark) {
          return { result: 'error', code: 'not-found', message: 'no such bookmark' };
        }
        if (bookmark.accounts.includes(request.username)) {
          return { result: 'error', code: 'duplicate', message: `account "${request.username}" already exists` };
        }
        bookmark.accounts.push(request.username);
        bookmark.passwords[request.username] = request.password;
        bookmark.updated_at = ++this.now;
        return { result: 'ok' };
      }
      case 'update-account': {
        const blocked = this.lockedOrNoVault();
        if (blocked) return blocked;
        if (!request.username || !request.password) {
          return { result: 'error', code: 'invalid-request', message: 'username and password must be non-empty' };
        }
        const bookmark = this.bookmarks.find((b) => b.bookmark_id === request.bookmark_id);
        if (!bookmark) {
          return { result: 'error', code: 'not-found', message: 'no such bookmark' };
        }
        if (!bookmark.accounts.includes(request.username)) {
          return { result: 'error', code: 'not-found', message: `no account "${request.username}"` };
        }
        bookmark.passwords[request.username] = request.password;
        bookmark.updated_at = ++this.now;
        return { result: 'ok' };
      }
      case 'delete-account': {
        const blocked = this.lockedOrNoVault();
        if (blocked) return blocked;
        const bookmark = this.bookmarks.find((b) => b.bookmark_id === request.bookmark_id);
        if (!bookmark) {
          return { result: 'error', code: 'not-found', message: 'no such bookmark' };
        }
        if (!bookmark.accounts.includes(request.username)) {
          return { result: 'error', code: 'not-found', message: `no account "${request.username}"` };
        }
        bookmark.accounts = bookmark.accounts.filter((u) => u !== request.username);
        delete bookmark.passwords[request.username];
        bookmark.updated_at = ++this.now;
        return { result: 'ok' };
      }
      case 'git-status':
        return { result: 'git-status', initialized: this.gitInitialized, remote: this.gitRemote };
      case 'git-sync-status':
        // Local-only state (porcelain + rev-list in the real core).
        return {
          result: 'git-sync-status',
          initialized: this.gitInitialized,
          remote_configured: this.gitRemote !== null,
          dirty: this.gitDirty,
          ahead: this.gitAhead,
          behind: this.gitBehind,
        };
      case 'git-fetch':
        // Read-only network op (ADR-0002 修正): succeeds silently when a
        // remote is configured, raw failure otherwise.
        if (!this.gitRemote) {
          return {
            result: 'git-output',
            command: 'git fetch',
            exit_code: 128,
            stdout: '',
            stderr: 'fatal: no remote configured\n',
          };
        }
        return { result: 'git-output', command: 'git fetch', exit_code: 0, stdout: '', stderr: '' };
      case 'git-init':
        this.gitInitialized = true;
        return {
          result: 'git-output',
          command: 'git init -b main',
          exit_code: 0,
          stdout: 'Initialized empty Git repository\n',
          stderr: '',
        };
      case 'git-set-remote': {
        if (!request.remote.trim()) {
          return { result: 'error', code: 'invalid-request', message: 'remote address must be non-empty' };
        }
        if (!this.gitInitialized) {
          return {
            result: 'git-output',
            command: `git remote add origin ${request.remote}`,
            exit_code: 128,
            stdout: '',
            stderr: 'fatal: not in a git directory\n',
          };
        }
        this.gitRemote = request.remote;
        return {
          result: 'git-output',
          command: `git remote add origin ${request.remote}`,
          exit_code: 0,
          stdout: '',
          stderr: '',
        };
      }
      case 'git-commit': {
        if (!request.message.trim()) {
          return { result: 'error', code: 'invalid-request', message: 'commit message must be non-empty' };
        }
        if (!this.gitInitialized) {
          return {
            result: 'git-output',
            command: 'git add -A',
            exit_code: 128,
            stdout: '',
            stderr: 'fatal: not a git repository\n',
          };
        }
        this.gitDirty = false;
        if (this.gitRemote) this.gitAhead += 1;
        return {
          result: 'git-output',
          command: `git add -A && git commit -m ${request.message}`,
          exit_code: 0,
          stdout: `[main abc1234] ${request.message}\n`,
          stderr: '',
        };
      }
      case 'git-pull': {
        const res = this.mockSync('git pull');
        if (res.result === 'git-output' && res.exit_code === 0) this.gitBehind = 0;
        return res;
      }
      case 'git-push': {
        const res = this.mockSync('git push');
        if (res.result === 'git-output' && res.exit_code === 0) this.gitAhead = 0;
        return res;
      }
      // ── Autofill & save interception (spec stories 13, 17; ticket 08) ──
      case 'get-accounts': {
        if (this.state === 'locked') {
          return {
            result: 'error',
            code: 'locked',
            message: `vault is locked; cannot fetch accounts for ${request.bookmark_id}`,
          };
        }
        const blocked = this.lockedOrNoVault();
        if (blocked) return blocked;
        const bookmark = this.bookmarks.find((b) => b.bookmark_id === request.bookmark_id);
        if (!bookmark) {
          this.audit(SHIM_FINGERPRINT, `${request.bookmark_id}/accounts`, 'not-found');
          return { result: 'error', code: 'not-found', message: 'no such bookmark' };
        }
        // Audited per account, like `get` (spec story 25); the reference
        // is `<bookmark-id>/<username>` — the username is the handle.
        for (const username of bookmark.accounts) {
          this.audit(SHIM_FINGERPRINT, `${bookmark.bookmark_id}/${username}`, 'ok');
        }
        return {
          result: 'accounts',
          bookmark_id: bookmark.bookmark_id,
          accounts: bookmark.accounts.map((username) => ({
            username,
            password: bookmark.passwords[username] ?? '',
          })),
        };
      }
      case 'save-login': {
        if (!request.username || !request.password) {
          return {
            result: 'error',
            code: 'invalid-request',
            message: 'username and password must be non-empty',
          };
        }
        const blocked = this.lockedOrNoVault();
        if (blocked) return blocked;
        if (request.bookmark_id !== undefined) {
          const bookmark = this.bookmarks.find((b) => b.bookmark_id === request.bookmark_id);
          if (!bookmark) {
            return { result: 'error', code: 'not-found', message: 'no such bookmark' };
          }
          const updated = bookmark.accounts.includes(request.username);
          if (updated) {
            bookmark.passwords[request.username] = request.password;
          } else {
            bookmark.accounts.push(request.username);
            bookmark.passwords[request.username] = request.password;
          }
          bookmark.updated_at = ++this.now;
          return {
            result: 'login-saved',
            bookmark_id: bookmark.bookmark_id,
            title: bookmark.title,
            username: request.username,
            updated,
          };
        }
        if (!request.title) {
          return {
            result: 'error',
            code: 'invalid-request',
            message: 'title is required when save-login creates a bookmark',
          };
        }
        // Story 13: the automatic path dedups clashing titles, never blocks.
        const title = this.dedupTitle(request.title);
        const bookmark: MockBookmark = {
          bookmark_id: this.newId(),
          title,
          remarks: '',
          status: 'active',
          tags: [],
          linked_infos: [],
          urls: [{ url: request.url, match: request.match }],
          accounts: [request.username],
          passwords: { [request.username]: request.password },
          records: [],
          created_at: this.now,
          updated_at: this.now,
          last_used_at: this.now,
        };
        this.bookmarks.push(bookmark);
        return {
          result: 'login-saved',
          bookmark_id: bookmark.bookmark_id,
          title,
          username: request.username,
          updated: false,
        };
      }
      // ── Plaintext export / import + 恢复合同 (spec stories 30, 36–39;
      // ADR-0001; ticket 11). The mock mirrors the documented semantics:
      // export is unlocked-only and fully decrypted; import validates the
      // whole document first (iron rule 3 — a rejection changes NOTHING);
      // destroy clears vault data from any state. ───────────────────────
      case 'export-plaintext': {
        const blocked = this.lockedOrNoVault();
        if (blocked) return blocked;
        const exportedAt = Date.now();
        const doc = {
          app: 'viper',
          version: 1,
          exportedAt,
          bookmarks: this.bookmarks.map((b) => ({
            id: b.bookmark_id,
            title: b.title,
            remarks: b.remarks,
            tags: b.tags.map((t) => t.id),
            linkedInfos: b.linked_infos.map((l) => l.id),
            urls: b.urls.map((u) => ({ ...u })),
            accounts: b.accounts.map((username) => ({
              username,
              password: b.passwords[username] ?? '',
            })),
            records: b.records.map((r) => {
              switch (r.template) {
                case 'note':
                  return { template: 'note', name: r.name, content: r.content };
                case 'secret':
                  return {
                    template: 'secret',
                    name: r.name,
                    content: r.content,
                    socketExposure: r.socketExposure,
                  };
                case 'ssh-key':
                  return {
                    template: 'ssh-key',
                    name: r.name,
                    privateKey: r.content,
                    publicKey: r.publicKey ?? '',
                    comment: r.comment ?? '',
                    socketExposure: r.socketExposure,
                  };
              }
            }),
            status: b.status,
            createdAt: b.created_at,
            updatedAt: b.updated_at,
            lastUsedAt: b.last_used_at,
          })),
          tags: this.globalTags(),
          linkedInfos: this.globalLinkedInfos(),
          settings: {},
        };
        this.audit(SHIM_FINGERPRINT, '$export', 'ok');
        return {
          result: 'exported',
          json: JSON.stringify(doc, null, 2) + '\n',
          exported_at: exportedAt,
        };
      }
      case 'import-plaintext': {
        const blocked = this.lockedOrNoVault();
        if (blocked) return blocked;
        // Iron rule 3: validate EVERYTHING before changing anything.
        let doc: unknown;
        try {
          doc = JSON.parse(request.json);
        } catch {
          return { result: 'error', code: 'invalid-request', message: 'export document is not JSON' };
        }
        const err = this.validateImport(doc);
        if (err) {
          if (err.result === 'error') this.audit(SHIM_FINGERPRINT, '$import', err.code);
          return err;
        }
        const valid = doc as {
          bookmarks: Array<{
            id: string;
            title: string;
            remarks?: string;
            tags?: string[];
            linkedInfos?: string[];
            urls?: Array<{ url: string; match: 'host' | 'exact' | 'prefix' }>;
            accounts?: Array<{ username: string; password: string }>;
            records?: Array<{
              template: 'note' | 'secret' | 'ssh-key';
              name: string;
              content?: string;
              privateKey?: string;
              publicKey?: string;
              comment?: string;
              socketExposure?: SocketExposure;
            }>;
            status: BookmarkStatus;
            createdAt: number;
            updatedAt: number;
            lastUsedAt: number;
          }>;
          tags?: Array<{ id: string; name: string; color: string }>;
          linkedInfos?: Array<{ id: string; name: string; value: string }>;
        };
        const tagsById = new Map((valid.tags ?? []).map((t) => [t.id, t]));
        const infosById = new Map((valid.linkedInfos ?? []).map((l) => [l.id, l]));
        this.bookmarks = valid.bookmarks.map((b) => ({
          bookmark_id: b.id,
          title: b.title,
          remarks: b.remarks ?? '',
          status: b.status,
          tags: (b.tags ?? []).map((id) => tagsById.get(id) ?? { id, name: id, color: '' }),
          linked_infos: (b.linkedInfos ?? []).map(
            (id) => infosById.get(id) ?? { id, name: id, value: '' },
          ),
          urls: (b.urls ?? []).map((u) => ({ ...u })),
          accounts: (b.accounts ?? []).map((a) => a.username),
          passwords: Object.fromEntries((b.accounts ?? []).map((a) => [a.username, a.password])),
          records: (b.records ?? []).map((r) =>
            r.template === 'note'
              ? { name: r.name, template: 'note' as const, content: r.content ?? '' }
              : r.template === 'secret'
                ? {
                    name: r.name,
                    template: 'secret' as const,
                    content: r.content ?? '',
                    socketExposure: r.socketExposure,
                  }
                : {
                    name: r.name,
                    template: 'ssh-key' as const,
                    content: r.privateKey ?? '',
                    publicKey: r.publicKey ?? '',
                    comment: r.comment ?? '',
                    socketExposure: r.socketExposure,
                  },
          ),
          created_at: b.createdAt,
          updated_at: b.updatedAt,
          last_used_at: b.lastUsedAt,
        }));
        this.audit(SHIM_FINGERPRINT, '$import', 'ok');
        return { result: 'ok' };
      }
      case 'destroy-vault':
        // Allowed from ANY state (locked/corrupt included): explicit
        // manual recovery, ADR-0001 恢复合同 step 1.
        this.bookmarks = [];
        this.password = null;
        this.state = 'no-vault';
        this.audit(SHIM_FINGERPRINT, '$destroy-vault', 'ok');
        return { result: 'ok' };
      default:
        return { result: 'error', code: 'invalid-request', message: 'unsupported by the mock' };
    }
  }

  private buildRecord(input: RecordInput): MockRecord {
    switch (input.template) {
      case 'note':
        return { name: input.name, template: 'note', content: input.content };
      case 'secret':
        return {
          name: input.name,
          template: 'secret',
          content: input.content,
          socketExposure: input.socket_exposure ?? { mode: 'deny' },
        };
      case 'ssh-key':
        return {
          name: input.name,
          template: 'ssh-key',
          content: input.private_key,
          publicKey: input.public_key,
          comment: input.comment ?? '',
          socketExposure: input.socket_exposure ?? { mode: 'deny' },
        };
    }
  }

  /** Global tag definitions (deduped by id) for the export document. */
  private globalTags(): Array<{ id: string; name: string; color: string }> {
    const byId = new Map<string, { id: string; name: string; color: string }>();
    for (const b of this.bookmarks) for (const t of b.tags) byId.set(t.id, t);
    return [...byId.values()];
  }

  /** Global linked-info definitions (deduped by id) for the export. */
  private globalLinkedInfos(): Array<{ id: string; name: string; value: string }> {
    const byId = new Map<string, { id: string; name: string; value: string }>();
    for (const b of this.bookmarks) for (const l of b.linked_infos) byId.set(l.id, l);
    return [...byId.values()];
  }

  /**
   * Iron rule 3 validation for import (mirrors the core's documented
   * checks): envelope constants, structural shape, global title
   * uniqueness, per-bookmark record-name uniqueness, tag/linkedInfo
   * referential integrity. Returns the rejection or null when valid.
   */
  private validateImport(doc: unknown): Response | null {
    if (typeof doc !== 'object' || doc === null) {
      return { result: 'error', code: 'invalid-request', message: 'export document must be an object' };
    }
    const d = doc as {
      app?: unknown;
      version?: unknown;
      bookmarks?: unknown;
      tags?: unknown;
      linkedInfos?: unknown;
    };
    if (d.app !== 'viper') {
      return { result: 'error', code: 'invalid-request', message: `app must be "viper", got ${JSON.stringify(d.app)}` };
    }
    if (d.version !== 1) {
      return { result: 'error', code: 'invalid-request', message: `version must be 1, got ${JSON.stringify(d.version)}` };
    }
    if (!Array.isArray(d.bookmarks)) {
      return { result: 'error', code: 'invalid-request', message: 'bookmarks must be an array' };
    }
    const tagIds = new Set(
      (Array.isArray(d.tags) ? d.tags : []).map((t: { id?: unknown }) => t.id),
    );
    const infoIds = new Set(
      (Array.isArray(d.linkedInfos) ? d.linkedInfos : []).map((l: { id?: unknown }) => l.id),
    );
    const titles = new Set<string>();
    const ids = new Set<string>();
    for (const b of d.bookmarks as Array<Record<string, unknown>>) {
      if (typeof b.id !== 'string' || b.id === '' || typeof b.title !== 'string' || b.title === '') {
        return { result: 'error', code: 'invalid-request', message: 'bookmark id and title must be non-empty strings' };
      }
      if (!ids.add(b.id)) {
        return { result: 'error', code: 'duplicate', message: `duplicate bookmark id ${b.id}` };
      }
      if (!titles.add(b.title)) {
        return { result: 'error', code: 'duplicate', message: `bookmark title "${b.title}" appears more than once` };
      }
      for (const t of (b.tags as string[] | undefined) ?? []) {
        if (!tagIds.has(t)) {
          return { result: 'error', code: 'invalid-request', message: `bookmark ${b.id} references unknown tag id ${t}` };
        }
      }
      for (const l of (b.linkedInfos as string[] | undefined) ?? []) {
        if (!infoIds.has(l)) {
          return { result: 'error', code: 'invalid-request', message: `bookmark ${b.id} references unknown linkedInfo id ${l}` };
        }
      }
      const names = new Set<string>();
      for (const r of (b.records as Array<{ name?: unknown }> | undefined) ?? []) {
        if (typeof r.name !== 'string' || r.name === '') {
          return { result: 'error', code: 'invalid-request', message: 'record name must be a non-empty string' };
        }
        if (!names.add(r.name)) {
          return { result: 'error', code: 'duplicate', message: `record name "${r.name}" appears more than once in bookmark ${b.id}` };
        }
      }
    }
    return null;
  }

  /** Numeric-suffix title dedup (spec story 13), mirroring model::dedup. */
  private dedupTitle(want: string): string {    const used = new Set(this.bookmarks.map((b) => b.title));
    if (!used.has(want)) return want;
    for (let n = 2; ; n++) {
      const candidate = `${want} (${n})`;
      if (!used.has(candidate)) return candidate;
    }
  }

  /** pull/push pass-through: fail raw (verbatim) without a remote. */
  private mockSync(command: string): Response {
    if (!this.gitRemote) {
      return {
        result: 'git-output',
        command,
        exit_code: 128,
        stdout: '',
        stderr: `fatal: no configured push destination for '${command}'\n`,
      };
    }
    return { result: 'git-output', command, exit_code: 0, stdout: '', stderr: '' };
  }
}
