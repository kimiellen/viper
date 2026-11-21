import { describe, expect, it } from 'vitest';

import { TabSnapshots, type StorageLocalLike, type TabGroupsLike, type TabsLike } from '../lib/tabs';
import { MockCore } from '../lib/mock-core';
import { ViperClient } from '../lib/client';
import { SessionController } from '../lib/session-controller';

/**
 * Ticket 09 (spec story 18): tab group snapshots live in extension-local
 * chrome.storage.local only — no vault, no sync, usable while locked. The
 * browser APIs are injected as small structural seams (same pattern as
 * IdleLike in session-controller) so tests run under plain vitest.
 */

/** In-memory chrome.tabs seam: a flat list of tabs the fake "window" holds. */
function fakeTabs(initial: Array<{ id: number; url: string; pinned?: boolean; groupId?: number }>) {
  const state = {
    tabs: initial.map((t) => ({ pinned: false, groupId: -1, ...t })),
    nextId: Math.max(0, ...initial.map((t) => t.id)) + 1,
    nextGroupId: 100,
    created: [] as Array<{ url: string; pinned: boolean }>,
  };
  const tabs: TabsLike = {
    async query(queryInfo) {
      expect(queryInfo).toEqual({ currentWindow: true });
      return state.tabs.map((t) => ({ ...t }));
    },
    async create(props) {
      const tab = {
        id: state.nextId++,
        url: props.url,
        pinned: props.pinned ?? false,
        groupId: -1,
      };
      state.tabs.push(tab);
      state.created.push({ url: props.url, pinned: tab.pinned });
      return { id: tab.id };
    },
    async group(options) {
      const groupId = state.nextGroupId++;
      const ids = [options.tabIds].flat();
      for (const tab of state.tabs) {
        if (ids.includes(tab.id)) tab.groupId = groupId;
      }
      return groupId;
    },
  };
  return { tabs, state };
}

/** In-memory chrome.tabGroups seam. */
function fakeTabGroups(
  initial: Record<number, { title?: string; color: string; collapsed: boolean }>,
) {
  const groups = new Map(Object.entries(initial).map(([id, g]) => [Number(id), { ...g }]));
  const updated: Array<{ groupId: number; props: Record<string, unknown> }> = [];
  const tabGroups: TabGroupsLike = {
    async get(groupId) {
      const group = groups.get(groupId);
      if (!group) throw new Error(`no such group: ${groupId}`);
      return { ...group };
    },
    async update(groupId, props) {
      const group = groups.get(groupId) ?? { title: '', color: 'grey', collapsed: false };
      groups.set(groupId, { ...group, ...props });
      updated.push({ groupId, props: { ...props } });
    },
  };
  return { tabGroups, groups, updated };
}

/** In-memory chrome.storage.local seam (records every write). */
function fakeStorageLocal() {
  const data: Record<string, unknown> = {};
  const storage: StorageLocalLike = {
    async get(key) {
      return key in data ? { [key]: data[key] } : {};
    },
    async set(items) {
      Object.assign(data, structuredClone(items));
    },
    async remove(keys) {
      for (const key of [keys].flat()) delete data[key];
    },
  };
  return { storage, data };
}

describe('tab group snapshots (ticket 09, spec story 18)', () => {
  it('preserves group metadata and tab payloads across storage', async () => {
    const { tabs } = fakeTabs([
      { id: 1, url: 'https://a.example/', groupId: 10 },
      { id: 2, url: 'https://b.example/', groupId: 11 },
      { id: 3, url: 'https://c.example/', groupId: 10 },
      { id: 4, url: 'https://d.example/', pinned: true, groupId: 10 }, // pinned ⇒ restored ungrouped
      { id: 5, url: 'https://e.example/' }, // ungrouped
    ]);
    const { tabGroups } = fakeTabGroups({
      10: { title: 'work', color: 'blue', collapsed: false },
      11: { title: '', color: 'red', collapsed: true },
    });
    const { storage, data } = fakeStorageLocal();
    const store = new TabSnapshots({ tabs, tabGroups, storage, now: () => 42 });

    const saved = await store.save();
    // Group metadata comes from chrome.tabGroups.get, tabs keep order.
    expect(saved.groups).toEqual([
      {
        title: 'work',
        color: 'blue',
        collapsed: false,
        tabs: [{ url: 'https://a.example/', pinned: false }, { url: 'https://c.example/', pinned: false }],
      },
      {
        title: '',
        color: 'red',
        collapsed: true,
        tabs: [{ url: 'https://b.example/', pinned: false }],
      },
    ]);
    expect(saved.ungrouped).toEqual([
      { url: 'https://d.example/', pinned: true },
      { url: 'https://e.example/', pinned: false },
    ]);

    // The whole snapshot survives the storage roundtrip (storage is the
    // source of truth — a fresh store instance must see the same data).
    expect(data['viper.tabSnapshots']).toEqual([saved]);
    const reloaded = new TabSnapshots({ tabs, tabGroups, storage, now: () => 43 });
    expect(await reloaded.list()).toEqual(await store.list());
  });

  it('restores a snapshot into new tabs and groups', async () => {
    const { tabs, state } = fakeTabs([
      { id: 1, url: 'https://a.example/', groupId: 10 },
      { id: 2, url: 'https://b.example/', groupId: 10 },
      { id: 3, url: 'https://c.example/', groupId: 11 },
      { id: 4, url: 'https://p.example/', pinned: true },
    ]);
    const { tabGroups, updated } = fakeTabGroups({
      10: { title: 'work', color: 'blue', collapsed: false },
      11: { title: 'later', color: 'red', collapsed: true },
    });
    const { storage } = fakeStorageLocal();
    const store = new TabSnapshots({ tabs, tabGroups, storage, now: () => 9 });
    const saved = await store.save('session');

    // The user closed the window: nothing left to restore from.
    state.tabs.length = 0;

    const result = await store.restore(saved.id);
    expect(result).toEqual({ tabsCreated: 4, groupsCreated: 2 });

    // Tabs reopened in snapshot order, pinned flag preserved.
    expect(state.created).toEqual([
      { url: 'https://a.example/', pinned: false },
      { url: 'https://b.example/', pinned: false },
      { url: 'https://c.example/', pinned: false },
      { url: 'https://p.example/', pinned: true },
    ]);

    // Groups recreated and metadata reapplied (color is settable since
    // Chrome 89 via tabGroups.update).
    expect(updated).toEqual([
      { groupId: 100, props: { title: 'work', color: 'blue', collapsed: false } },
      { groupId: 101, props: { title: 'later', color: 'red', collapsed: true } },
    ]);
    const groupedUrls = (groupId: number) =>
      state.tabs.filter((t) => t.groupId === groupId).map((t) => t.url);
    expect(groupedUrls(100)).toEqual(['https://a.example/', 'https://b.example/']);
    expect(groupedUrls(101)).toEqual(['https://c.example/']);
    expect(state.tabs.find((t) => t.url === 'https://p.example/')?.groupId).toBe(-1);

    // Restoring twice recreates a second copy (snapshots are kept on restore).
    await store.restore(saved.id);
    expect(state.created).toHaveLength(8);

    await expect(store.restore('missing-id')).rejects.toThrow(/no snapshot/i);
  });

  it('works while the vault is locked — never touches the core', async () => {
    // A locked vault (spec story 18: tab management is unaffected).
    const core = new MockCore({ paired: true, vault: { password: 'pw' } });
    const controller = new SessionController(new ViperClient(core.channel()));
    await controller.refresh();
    expect(controller.state()).toBe('locked');

    const { tabs } = fakeTabs([{ id: 1, url: 'https://a.example/', groupId: 10 }]);
    const { tabGroups } = fakeTabGroups({ 10: { title: 'g', color: 'cyan', collapsed: false } });
    const { storage } = fakeStorageLocal();
    const store = new TabSnapshots({ tabs, tabGroups, storage });

    // Full lifecycle with the vault locked the whole time.
    const saved = await store.save('locked-session');
    expect(await store.list()).toHaveLength(1);
    await store.rename(saved.id, 'still locked');
    await store.restore(saved.id);
    await store.delete(saved.id);
    expect(await store.list()).toEqual([]);

    // Tab management never woke the core: still locked, no state change.
    expect(controller.state()).toBe('locked');
  });

  it('renames and deletes snapshots', async () => {
    const { tabs } = fakeTabs([{ id: 1, url: 'https://a.example/', groupId: 10 }]);
    const { tabGroups } = fakeTabGroups({ 10: { title: 'g', color: 'grey', collapsed: false } });
    const { storage } = fakeStorageLocal();
    const store = new TabSnapshots({ tabs, tabGroups, storage, now: () => 7 });

    const first = await store.save('one');
    const second = await store.save('two');

    await store.rename(first.id, 'renamed');
    expect((await store.list()).map((s) => s.name)).toEqual(['renamed', 'two']);

    await store.delete(second.id);
    expect((await store.list()).map((s) => s.id)).toEqual([first.id]);

    await expect(store.rename('missing-id', 'x')).rejects.toThrow(/no snapshot/i);
    await expect(store.delete('missing-id')).rejects.toThrow(/no snapshot/i);
    await expect(store.rename(first.id, '   ')).rejects.toThrow(/empty/i);
  });

  it('saves the current window and lists the snapshot summary', async () => {
    const { tabs } = fakeTabs([
      { id: 1, url: 'https://a.example/', groupId: 10 },
      { id: 2, url: 'https://b.example/', groupId: 10 },
      { id: 3, url: 'https://c.example/', pinned: true },
    ]);
    const { tabGroups } = fakeTabGroups({
      10: { title: 'work', color: 'blue', collapsed: false },
    });
    const { storage } = fakeStorageLocal();
    const now = 1_800_000_000_000;
    const store = new TabSnapshots({ tabs, tabGroups, storage, now: () => now });

    const saved = await store.save('morning research');
    expect(saved.name).toBe('morning research');
    expect(saved.createdAt).toBe(now);

    const list = await store.list();
    expect(list).toEqual([
      {
        id: saved.id,
        name: 'morning research',
        createdAt: now,
        groupCount: 1,
        tabCount: 3,
      },
    ]);
  });
});
