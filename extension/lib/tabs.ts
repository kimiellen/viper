/**
 * Tab group snapshots (ticket 09; spec story 18): save a snapshot of the
 * current window's tab groups (group titles/colors/collapsed + tab
 * URLs/pinned), list, rename, delete, and restore snapshots into new tabs
 * and groups.
 *
 * Snapshots live ONLY in extension-local `chrome.storage.local`: they
 * never enter the vault, never sync, and work regardless of the core's
 * lock state — this module takes no core/channel dependency at all.
 *
 * The browser APIs are injected as small structural seams (same pattern
 * as `IdleLike` in session-controller.ts) so the logic is testable under
 * plain vitest with in-memory fakes.
 */

/** `chrome.tabGroups.TAB_GROUP_ID_NONE` — tabs outside any group. */
export const TAB_GROUP_ID_NONE = -1;

/** The slice of `chrome.tabs` this module uses (injectable for tests). */
export interface TabsLike {
  query(queryInfo: { currentWindow?: boolean }): Promise<
    Array<{ id?: number; url?: string; pinned?: boolean; groupId?: number }>
  >;
  create(createProperties: { url: string; pinned?: boolean }): Promise<{ id?: number }>;
  group(options: { tabIds: number | [number, ...number[]] }): Promise<number>;
}

/** The slice of `chrome.tabGroups` this module uses (injectable for tests). */
export interface TabGroupsLike {
  get(groupId: number): Promise<{ title?: string; color: string; collapsed: boolean }>;
  update(
    groupId: number,
    updateProperties: { title?: string; color?: string; collapsed?: boolean },
  ): Promise<unknown>;
}

/** The slice of `chrome.storage.local` this module uses (injectable for tests). */
export interface StorageLocalLike {
  get(key: string): Promise<Record<string, unknown>>;
  set(items: Record<string, unknown>): Promise<void>;
  remove(keys: string | string[]): Promise<void>;
}

/** One captured tab: what restore needs to reopen it. */
export interface CapturedTab {
  url: string;
  pinned: boolean;
}

/** One captured tab group with its member tabs, in tab order. */
export interface GroupSnapshot {
  title: string;
  color: string;
  collapsed: boolean;
  tabs: CapturedTab[];
}

/** A full snapshot of one window's tab groups plus its ungrouped tabs. */
export interface TabSnapshot {
  id: string;
  name: string;
  createdAt: number;
  groups: GroupSnapshot[];
  ungrouped: CapturedTab[];
}

/** What `list()` returns: display data without the tab payloads. */
export interface SnapshotSummary {
  id: string;
  name: string;
  createdAt: number;
  groupCount: number;
  tabCount: number;
}

/** The single chrome.storage.local key holding the snapshot array. */
export const SNAPSHOTS_STORAGE_KEY = 'viper.tabSnapshots';

export class TabSnapshots {
  private seq = 0;

  constructor(
    private readonly deps: {
      tabs: TabsLike;
      tabGroups: TabGroupsLike;
      storage: StorageLocalLike;
      /** Clock, injectable for deterministic tests. Defaults to Date.now. */
      now?: () => number;
    },
  ) {}

  private now(): number {
    return this.deps.now?.() ?? Date.now();
  }

  private async readAll(): Promise<TabSnapshot[]> {
    const raw = await this.deps.storage.get(SNAPSHOTS_STORAGE_KEY);
    const value = raw[SNAPSHOTS_STORAGE_KEY];
    return Array.isArray(value) ? (value as TabSnapshot[]) : [];
  }

  private async writeAll(snapshots: TabSnapshot[]): Promise<void> {
    await this.deps.storage.set({ [SNAPSHOTS_STORAGE_KEY]: snapshots });
  }

  /** Capture the current window and persist it as a new snapshot. */
  async save(name?: string): Promise<TabSnapshot> {
    const createdAt = this.now();
    const tabs = await this.deps.tabs.query({ currentWindow: true });

    const groupIds: number[] = [];
    const byGroup = new Map<number, CapturedTab[]>();
    const ungrouped: CapturedTab[] = [];
    for (const tab of tabs) {
      if (!tab.url) continue; // no URL (e.g. restricted page): nothing to reopen
      const captured: CapturedTab = { url: tab.url, pinned: tab.pinned ?? false };
      const groupId = tab.groupId ?? TAB_GROUP_ID_NONE;
      if (groupId === TAB_GROUP_ID_NONE || captured.pinned) {
        // Pinned tabs cannot belong to a group; restore them as pinned.
        ungrouped.push(captured);
      } else {
        if (!byGroup.has(groupId)) {
          byGroup.set(groupId, []);
          groupIds.push(groupId);
        }
        byGroup.get(groupId)!.push(captured);
      }
    }

    const groups: GroupSnapshot[] = [];
    for (const groupId of groupIds) {
      const meta = await this.deps.tabGroups.get(groupId);
      groups.push({
        title: meta.title ?? '',
        color: meta.color,
        collapsed: meta.collapsed,
        tabs: byGroup.get(groupId)!,
      });
    }

    const snapshot: TabSnapshot = {
      id: `snap-${createdAt.toString(36)}-${this.seq++}`,
      name:
        name ??
        `${groups.length} group${groups.length === 1 ? '' : 's'} · ${new Date(createdAt)
          .toISOString()
          .slice(0, 16)
          .replace('T', ' ')}`,
      createdAt,
      groups,
      ungrouped,
    };
    const snapshots = await this.readAll();
    snapshots.push(snapshot);
    await this.writeAll(snapshots);
    return snapshot;
  }

  /** Rename a snapshot; empty names and unknown ids are rejected. */
  async rename(id: string, name: string): Promise<void> {
    const trimmed = name.trim();
    if (!trimmed) throw new Error('snapshot name must not be empty');
    const snapshots = await this.readAll();
    const snapshot = snapshots.find((s) => s.id === id);
    if (!snapshot) throw new Error(`no snapshot with id ${id}`);
    snapshot.name = trimmed;
    await this.writeAll(snapshots);
  }

  /** Permanently delete a snapshot from chrome.storage.local. */
  async delete(id: string): Promise<void> {
    const snapshots = await this.readAll();
    const remaining = snapshots.filter((s) => s.id !== id);
    if (remaining.length === snapshots.length) {
      throw new Error(`no snapshot with id ${id}`);
    }
    await this.writeAll(remaining);
  }

  /**
   * Reopen a snapshot in the current window: ungrouped (and pinned) tabs
   * first-class as saved, each group recreated via chrome.tabs.group and
   * its title/color/collapsed reapplied via chrome.tabGroups.update. The
   * snapshot itself is kept, so it can be restored again.
   */
  async restore(id: string): Promise<{ tabsCreated: number; groupsCreated: number }> {
    const snapshots = await this.readAll();
    const snapshot = snapshots.find((s) => s.id === id);
    if (!snapshot) throw new Error(`no snapshot with id ${id}`);

    let tabsCreated = 0;
    let groupsCreated = 0;
    for (const group of snapshot.groups) {
      const tabIds: number[] = [];
      for (const tab of group.tabs) {
        const created = await this.deps.tabs.create({ url: tab.url });
        tabsCreated++;
        if (created.id !== undefined) tabIds.push(created.id);
      }
      if (tabIds.length > 0) {
        const groupId = await this.deps.tabs.group({
          tabIds: tabIds as [number, ...number[]], // non-empty: guarded above
        });
        await this.deps.tabGroups.update(groupId, {
          title: group.title,
          color: group.color,
          collapsed: group.collapsed,
        });
        groupsCreated++;
      }
    }
    for (const tab of snapshot.ungrouped) {
      await this.deps.tabs.create({ url: tab.url, pinned: tab.pinned });
      tabsCreated++;
    }
    return { tabsCreated, groupsCreated };
  }

  /** Snapshot summaries, oldest first (display data only). */
  async list(): Promise<SnapshotSummary[]> {
    const snapshots = await this.readAll();
    return snapshots.map((s) => ({
      id: s.id,
      name: s.name,
      createdAt: s.createdAt,
      groupCount: s.groups.length,
      tabCount: s.groups.reduce((n, g) => n + g.tabs.length, 0) + s.ungrouped.length,
    }));
  }
}
