import { isError, type BookmarkDraft, type ViperClient } from './client';
import type {
  ListBookmark,
  PromptInfo,
  RecordInput,
  SocketExposure,
  VaultState,
} from './protocol';

/**
 * The management page's UI modes (spec stories 8, 11–16). The page is a
 * thin view over this DOM-free model; the entrypoint maps `ManageView`
 * calls onto DOM nodes.
 */
export type ManageMode =
  | 'loading'
  | 'pairing-pending'
  | 'no-vault'
  | 'locked'
  | 'unlocked'
  | 'error';

/** What the management page renders to (DOM adapter in the entrypoint). */
export interface ManageView {
  setMode(mode: ManageMode): void;
  setStatus(text: string): void;
  /** The filtered bookmark list (metadata only; safe while locked). */
  setBookmarks(bookmarks: ListBookmark[]): void;
  /** The 🔔 prompts awaiting a user decision (spec story 22; ticket 07). */
  setPrompts?(prompts: PromptInfo[]): void;
  setError(message: string): void;
}

/**
 * Locked-state search (spec story 8; DESIGN.md §7.4): case-insensitive
 * substring match over the plaintext metadata — title, remarks, tag
 * names, linked info names/values, URL rules and record names.
 */
export function matchesQuery(bookmark: ListBookmark, query: string): boolean {
  const q = query.trim().toLowerCase();
  if (q === '') return true;
  const haystacks: string[] = [
    bookmark.title,
    bookmark.remarks,
    ...bookmark.tags.map((t) => t.name),
    ...bookmark.linked_infos.flatMap((l) => [l.name, l.value]),
    ...bookmark.urls.map((u) => u.url),
    ...bookmark.records.map((r) => r.name),
  ];
  return haystacks.some((h) => h.toLowerCase().includes(q));
}

/** 条目引用 (spec story 16): `<bookmark-id>/<record-name>` — anchors on
 *  the immutable id, never the mutable title. */
export function entryRef(bookmarkId: string, recordName: string): string {
  return `${bookmarkId}/${recordName}`;
}

/**
 * The management page's orchestration: bookmark/record CRUD, archive,
 * socketExposure editing and locked-state search. All policy
 * (uniqueness, locked rejection, write-through) lives in the core; this
 * model only sequences calls, caches the list and surfaces errors.
 */
export class ManageModel {
  private state: VaultState | 'pairing-pending' | 'unreachable' = 'unreachable';
  private all: ListBookmark[] = [];
  private query = '';

  constructor(
    private readonly client: ViperClient,
    private readonly view: ManageView,
  ) {}

  /** First paint: probe the core, pick the mode, load metadata. */
  async init(): Promise<void> {
    this.view.setMode('loading');
    let status;
    try {
      status = await this.client.status();
    } catch (error) {
      // The relay/background is unreachable (SW restart, no native host,
      // core down). Surface it instead of spinning on the loading gate.
      this.state = 'unreachable';
      this.view.setMode('error');
      this.view.setError(`cannot reach viper-core: ${String(error)}`);
      return;
    }
    if (isError(status)) {
      if (status.code === 'pending') {
        this.state = 'pairing-pending';
        this.view.setMode('pairing-pending');
        this.view.setStatus(
          'This channel is not approved yet. Run `viper-cli pairing approve` for the shim fingerprint, then reload.',
        );
      } else {
        this.state = 'unreachable';
        this.view.setMode('error');
        this.view.setError(status.message);
      }
      return;
    }
    if (status.result !== 'status') return;
    this.state = status.state;
    await this.render();
  }

  /** Writes require an unlocked vault (locked vaults are read-only
   *  metadata, §7.4). */
  writable(): boolean {
    return this.state === 'unlocked';
  }

  /** The last probed core state (the DOM layer's gate routing). */
  vaultState(): VaultState | 'pairing-pending' | 'unreachable' {
    return this.state;
  }

  /** The unfiltered metadata cache (for pickers / tests). */
  bookmarks(): ListBookmark[] {
    return this.all;
  }

  private async render(): Promise<void> {
    this.view.setMode(
      this.state === 'unlocked'
        ? 'unlocked'
        : this.state === 'locked' || this.state === 'recovery-pending'
          ? 'locked'
          : this.state === 'no-vault'
            ? 'no-vault'
            : this.state === 'pairing-pending'
              ? 'pairing-pending'
              : 'error',
    );
    if (this.state === 'corrupt') {
      this.view.setError('vault.json failed to parse; the core is in read-only error state.');
      return;
    }
    // 待恢复态 banner (DESIGN.md §7.2): the unlock form renders as for
    // `locked` (manual unlock is the recovery path); metadata browsing
    // stays available below. Loud, never silent.
    if (this.state === 'recovery-pending') {
      this.view.setError(
        '待恢复：登录密码已变更，PAM 直通无法派生密钥。请输入当前主密码手动解锁；' +
          '若主密码也已遗忘，按恢复合同（明文导出）重建。',
      );
    }
    if (this.state !== 'unlocked' && this.state !== 'locked' && this.state !== 'recovery-pending')
      return;
    const list = await this.client.list();
    if (list.result !== 'list') return;
    this.all = list.bookmarks;
    this.applyFilter();
    // 🔔 prompts only exist while unlocked (the core wipes them on lock);
    // refresh them alongside the metadata.
    await this.refreshPrompts();
  }

  /** 🔔 prompt channel (ticket 07): the prompts awaiting a decision. */
  async refreshPrompts(): Promise<void> {
    const response = await this.client.pendingPrompts();
    if (response.result === 'prompts') this.view.setPrompts?.(response.prompts);
  }

  /** 批准: the core issues a TTL-bound token and the queued fetch proceeds. */
  async approvePrompt(id: string): Promise<void> {
    await this.client.resolvePrompt(id, true);
    await this.refreshPrompts();
  }

  /** 拒绝: the queued fetch fails with a clear denial. */
  async denyPrompt(id: string): Promise<void> {
    await this.client.resolvePrompt(id, false);
    await this.refreshPrompts();
  }

  /** Filter the rendered list (locked-state search keeps working). */
  setQuery(query: string): void {
    this.query = query;
    this.applyFilter();
  }

  private applyFilter(): void {
    this.view.setBookmarks(this.all.filter((b) => matchesQuery(b, this.query)));
  }

  /** Run a write; surface errors, refresh on success. Returns success. */
  private async write(op: () => Promise<import('./protocol').Response>): Promise<boolean> {
    const response = await op();
    if (isError(response)) {
      this.view.setError(response.message);
      return false;
    }
    await this.render();
    return true;
  }

  createBookmark(draft: BookmarkDraft): Promise<boolean> {
    return this.write(() => this.client.createBookmark(draft));
  }

  updateBookmark(bookmarkId: string, draft: BookmarkDraft): Promise<boolean> {
    return this.write(() => this.client.updateBookmark(bookmarkId, draft));
  }

  /** Archive (true) / unarchive (false); the title stays reserved. */
  archiveBookmark(bookmarkId: string, archived: boolean): Promise<boolean> {
    return this.write(() =>
      this.client.setBookmarkStatus(bookmarkId, archived ? 'archived' : 'active'),
    );
  }

  deleteBookmark(bookmarkId: string): Promise<boolean> {
    return this.write(() => this.client.deleteBookmark(bookmarkId));
  }

  createRecord(bookmarkId: string, record: RecordInput): Promise<boolean> {
    return this.write(() => this.client.createRecord(bookmarkId, record));
  }

  updateRecord(bookmarkId: string, name: string, record: RecordInput): Promise<boolean> {
    return this.write(() => this.client.updateRecord(bookmarkId, name, record));
  }

  deleteRecord(bookmarkId: string, name: string): Promise<boolean> {
    return this.write(() => this.client.deleteRecord(bookmarkId, name));
  }

  /** 三态开关编辑 (spec story 15). */
  setExposure(bookmarkId: string, name: string, exposure: SocketExposure): Promise<boolean> {
    return this.write(() => this.client.setSocketExposure(bookmarkId, name, exposure));
  }

  /** Reveal a record's content by 条目引用 (unlocked vault only; the
   *  error is surfaced and null returned otherwise). */
  async reveal(reference: string): Promise<string | null> {
    const response = await this.client.get(reference);
    if (response.result === 'secret') return response.content;
    if (isError(response)) this.view.setError(response.message);
    return null;
  }
}
