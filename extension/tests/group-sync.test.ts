import { describe, expect, it } from 'vitest';

import { createGroupsStore } from '../lib/groups';
import { createGroupSync, type GroupSyncDeps } from '../lib/group-sync';

/**
 * 浏览器↔管理页双向同步契约（vipper utils/groupSync.ts 移植）：
 * - 回流：tab 跳转改写未锁定条目 url/标题；关标签删未锁定条目；整窗关闭
 *   快照保留仅映射作废；chrome 组消失映射作废；进/出组与顺序由去抖
 *   resync 对齐浏览器标签顺序。回流后 notify（viper:group-synced）。
 * - group-push（管理页→浏览器）：组未打开（无映射）一律 no-op；update 改
 *   chrome 组标题/颜色；remove 关对应 tab；add 建 tab 入组并补映射；
 *   reorder 按快照顺序 move。
 */

function fakeStorage() {
  const data = new Map<string, unknown>();
  return {
    data,
    get: (key: string | null) =>
      Promise.resolve(key === null ? Object.fromEntries(data) : { [key]: data.get(key) }),
    set: (items: Record<string, unknown>) => {
      for (const [k, v] of Object.entries(items)) data.set(k, v);
      return Promise.resolve();
    },
    remove: (keys: string | string[]) => {
      for (const k of [keys].flat()) data.delete(k);
      return Promise.resolve();
    },
  };
}

interface FakeTab {
  id: number;
  windowId: number;
  groupId: number;
  url: string;
  title: string;
  index: number;
}

function rig() {
  const local = fakeStorage();
  const session = fakeStorage();
  let uuidSeq = 0;
  const groups = createGroupsStore({ local, session, uuid: () => `e-${uuidSeq++}` });

  const tabs = new Map<number, FakeTab>();
  const listeners = {
    tabUpdated: [] as Array<(tabId: number, info: { url?: string; title?: string; groupId?: number }) => void>,
    tabRemoved: [] as Array<(tabId: number, info: { isWindowClosing: boolean }) => void>,
    tabCreated: [] as Array<() => void>,
    tabMoved: [] as Array<() => void>,
    tabAttached: [] as Array<() => void>,
    tabDetached: [] as Array<() => void>,
    groupRemoved: [] as Array<(group: { id: number }) => void>,
  };
  const calls = {
    tabsCreate: [] as Array<{ windowId: number; url: string; active: boolean }>,
    tabsRemove: [] as number[],
    tabsGroup: [] as Array<{ groupId: number; tabIds: number[] }>,
    tabsMove: [] as Array<{ tabIds: number[]; index: number }>,
    groupUpdate: [] as Array<{ groupId: number; props: Record<string, unknown> }>,
  };
  let nextTabId = 1000;

  const deps: GroupSyncDeps = {
    groups,
    debounceMs: 0,
    uuid: () => `e-${uuidSeq++}`,
    tabs: {
      query: ({ groupId }) =>
        Promise.resolve(
          [...tabs.values()].filter((t) => t.groupId === groupId).sort((a, b) => a.index - b.index),
        ),
      create: (props) => {
        calls.tabsCreate.push(props);
        const tab: FakeTab = {
          id: nextTabId++, windowId: props.windowId, groupId: -1,
          url: props.url, title: props.url, index: tabs.size,
        };
        tabs.set(tab.id, tab);
        return Promise.resolve({ id: tab.id });
      },
      remove: (tabId) => {
        calls.tabsRemove.push(tabId);
        tabs.delete(tabId);
        return Promise.resolve();
      },
      group: (options) => {
        calls.tabsGroup.push({ groupId: options.groupId, tabIds: [...options.tabIds] });
        for (const id of options.tabIds) tabs.get(id)!.groupId = options.groupId;
        return Promise.resolve(options.groupId);
      },
      move: (tabIds, props) => {
        calls.tabsMove.push({ tabIds: [...tabIds], index: props.index });
        tabIds.forEach((id, i) => (tabs.get(id)!.index = props.index + i));
        return Promise.resolve({});
      },
      onUpdated: { addListener: (cb) => listeners.tabUpdated.push(cb) },
      onRemoved: { addListener: (cb) => listeners.tabRemoved.push(cb) },
      onCreated: { addListener: (cb) => listeners.tabCreated.push(cb) },
      onMoved: { addListener: (cb) => listeners.tabMoved.push(cb) },
      onAttached: { addListener: (cb) => listeners.tabAttached.push(cb) },
      onDetached: { addListener: (cb) => listeners.tabDetached.push(cb) },
    },
    tabGroups: {
      update: (groupId, props) => {
        calls.groupUpdate.push({ groupId, props });
        return Promise.resolve({});
      },
      onRemoved: { addListener: (cb) => listeners.groupRemoved.push(cb) },
    },
  };
  const notified: string[] = [];
  const sync = createGroupSync({ ...deps, notify: (id) => notified.push(id) });
  sync.setup();
  return { groups, sync, tabs, listeners, calls, notified };
}

/** 造一个已打开的组：详情 + opengrp 映射（tabId→entryId 与 entries 对齐） */
async function openGroup(
  groups: ReturnType<typeof createGroupsStore>,
  tabs: Map<number, FakeTab>,
  entries: Array<{ url: string; title?: string; locked?: boolean }>,
) {
  const def = await groups.addGroup({ title: '工作', color: 'blue' });
  const mapping = { chromeGroupId: 50, windowId: 1, tabs: {} as Record<number, string> };
  entries.forEach((e, i) => {
    const tab: FakeTab = {
      id: 100 + i, windowId: 1, groupId: 50, url: e.url, title: e.title ?? e.url, index: i,
    };
    tabs.set(tab.id, tab);
    const entry = { id: `en-${i}`, url: e.url, title: e.title ?? e.url, locked: e.locked ?? false };
    def.entries.push(entry);
    mapping.tabs[tab.id] = entry.id;
  });
  await groups.saveGroup(def);
  await groups.setOpenGroupMapping(def.id, mapping);
  return def;
}

describe('回流：tabs.onUpdated（跳转改写）', () => {
  it('url/title 改写落到未锁定条目；锁定条目不动', async () => {
    const { groups, sync, tabs, listeners, notified } = rig();
    const def = await openGroup(groups, tabs, [
      { url: 'https://a.dev', title: 'A' },
      { url: 'https://b.dev', title: 'B', locked: true },
    ]);
    listeners.tabUpdated.forEach((cb) => cb(100, { url: 'https://a2.dev', title: 'A2' }));
    listeners.tabUpdated.forEach((cb) => cb(101, { url: 'https://b2.dev', title: 'B2' }));
    await sync.idle();
    const after = await groups.getGroup(def.id);
    expect(after!.entries[0]).toMatchObject({ url: 'https://a2.dev', title: 'A2' });
    expect(after!.entries[1]).toMatchObject({ url: 'https://b.dev', title: 'B', locked: true });
    expect(notified).toEqual([def.id]);
  });

  it('无映射的 tabId 不触发任何写入', async () => {
    const { groups, sync, tabs, listeners, notified } = rig();
    const def = await openGroup(groups, tabs, [{ url: 'https://a.dev' }]);
    listeners.tabUpdated.forEach((cb) => cb(999, { url: 'https://x.dev' }));
    await sync.idle();
    const after = await groups.getGroup(def.id);
    expect(after!.entries[0]!.url).toBe('https://a.dev');
    expect(notified).toEqual([]);
  });
});

describe('回流：tabs.onRemoved（关闭语义）', () => {
  it('单个关闭 → 删未锁定条目 + 摘除映射；锁定条目保留（仅摘映射）', async () => {
    const { groups, sync, tabs, listeners, notified } = rig();
    const def = await openGroup(groups, tabs, [
      { url: 'https://a.dev' },
      { url: 'https://b.dev', locked: true },
    ]);
    listeners.tabRemoved.forEach((cb) => cb(100, { isWindowClosing: false }));
    listeners.tabRemoved.forEach((cb) => cb(101, { isWindowClosing: false }));
    await sync.idle();
    const after = await groups.getGroup(def.id);
    expect(after!.entries).toHaveLength(1);
    expect(after!.entries[0]).toMatchObject({ url: 'https://b.dev', locked: true });
    const mapping = await groups.getOpenGroupMapping(def.id);
    expect(mapping!.tabs).toEqual({});
    expect(notified).toEqual([def.id]); // 锁定条目不写盘、不 notify
  });

  it('整窗关闭（isWindowClosing）→ 快照保留，仅映射作废', async () => {
    const { groups, sync, tabs, listeners } = rig();
    const def = await openGroup(groups, tabs, [{ url: 'https://a.dev' }]);
    listeners.tabRemoved.forEach((cb) => cb(100, { isWindowClosing: true }));
    await sync.idle();
    expect((await groups.getGroup(def.id))!.entries).toHaveLength(1);
    await expect(groups.getOpenGroupMapping(def.id)).resolves.toBeNull();
  });
});

describe('回流：chrome 组消失 / 进出组对齐（去抖 resync）', () => {
  it('tabGroups.onRemoved → 映射作废，快照保留', async () => {
    const { groups, sync, tabs, listeners } = rig();
    const def = await openGroup(groups, tabs, [{ url: 'https://a.dev' }]);
    listeners.groupRemoved.forEach((cb) => cb({ id: 50 }));
    await sync.idle();
    await expect(groups.getOpenGroupMapping(def.id)).resolves.toBeNull();
    expect((await groups.getGroup(def.id))!.entries).toHaveLength(1);
  });

  it('进组：新 tab 加入 chrome 组 → 追加条目 + 补映射', async () => {
    const { groups, sync, tabs, listeners, notified } = rig();
    const def = await openGroup(groups, tabs, [{ url: 'https://a.dev' }]);
    tabs.set(200, { id: 200, windowId: 1, groupId: 50, url: 'https://new.dev', title: 'New', index: 1 });
    listeners.tabUpdated.forEach((cb) => cb(200, { groupId: 50 }));
    await sync.idle();
    const after = await groups.getGroup(def.id);
    expect(after!.entries.map((e) => e.url)).toEqual(['https://a.dev', 'https://new.dev']);
    const mapping = await groups.getOpenGroupMapping(def.id);
    expect(mapping!.tabs[200]).toBe(after!.entries[1]!.id);
    expect(notified).toContain(def.id);
  });

  it('出组：tab 离开 chrome 组 → 删未锁定条目；锁定条目保留', async () => {
    const { groups, sync, tabs, listeners } = rig();
    const def = await openGroup(groups, tabs, [
      { url: 'https://a.dev' },
      { url: 'https://b.dev', locked: true },
    ]);
    tabs.get(100)!.groupId = -1;
    listeners.tabUpdated.forEach((cb) => cb(100, { groupId: -1 }));
    await sync.idle();
    const after = await groups.getGroup(def.id);
    expect(after!.entries).toHaveLength(1);
    expect(after!.entries[0]).toMatchObject({ url: 'https://b.dev', locked: true });
    expect((await groups.getOpenGroupMapping(def.id))!.tabs).toEqual({ 101: 'en-1' });
  });

  it('全员出组（chrome 组消失）→ 快照保留、映射作废', async () => {
    const { groups, sync, tabs, listeners } = rig();
    const def = await openGroup(groups, tabs, [
      { url: 'https://a.dev' },
      { url: 'https://b.dev', locked: true },
    ]);
    tabs.get(100)!.groupId = -1;
    tabs.get(101)!.groupId = -1;
    listeners.tabUpdated.forEach((cb) => cb(100, { groupId: -1 }));
    await sync.idle();
    expect((await groups.getGroup(def.id))!.entries).toHaveLength(2);
    await expect(groups.getOpenGroupMapping(def.id)).resolves.toBeNull();
  });

  it('顺序对齐：条目顺序跟随浏览器标签顺序', async () => {
    const { groups, sync, tabs, listeners } = rig();
    const def = await openGroup(groups, tabs, [
      { url: 'https://a.dev' },
      { url: 'https://b.dev' },
    ]);
    tabs.get(100)!.index = 1;
    tabs.get(101)!.index = 0;
    listeners.tabMoved.forEach((cb) => cb());
    await sync.idle();
    const after = await groups.getGroup(def.id);
    expect(after!.entries.map((e) => e.url)).toEqual(['https://b.dev', 'https://a.dev']);
  });

  it('chrome 组已空 → 映射作废，快照保留', async () => {
    const { groups, sync, tabs, listeners } = rig();
    const def = await openGroup(groups, tabs, [{ url: 'https://a.dev' }]);
    tabs.get(100)!.groupId = -1; // 唯一成员离开 → chrome 组自动消失
    // 模拟 chrome 组消失：query 返回空
    tabs.delete(100);
    listeners.tabMoved.forEach((cb) => cb());
    await sync.idle();
    await expect(groups.getOpenGroupMapping(def.id)).resolves.toBeNull();
    expect((await groups.getGroup(def.id))!.entries).toHaveLength(1);
  });
});

describe('group-push（管理页 → 浏览器）', () => {
  it('组未打开（无映射）→ 全部 op no-op', async () => {
    const { groups, sync, calls } = rig();
    const def = await groups.addGroup({ title: '工作', color: 'blue' });
    sync.handleGroupPush(def.id, 'update');
    sync.handleGroupPush(def.id, 'remove', 'en-0');
    sync.handleGroupPush(def.id, 'add', 'en-0');
    sync.handleGroupPush(def.id, 'reorder');
    await sync.idle();
    expect(calls.groupUpdate).toEqual([]);
    expect(calls.tabsRemove).toEqual([]);
    expect(calls.tabsCreate).toEqual([]);
    expect(calls.tabsMove).toEqual([]);
  });

  it('update → chrome 组标题/颜色同步', async () => {
    const { groups, sync, tabs, calls } = rig();
    const def = await openGroup(groups, tabs, [{ url: 'https://a.dev' }]);
    const cur = (await groups.getGroup(def.id))!;
    cur.title = '改名';
    cur.color = 'red';
    await groups.saveGroup(cur);
    sync.handleGroupPush(def.id, 'update');
    await sync.idle();
    expect(calls.groupUpdate).toEqual([{ groupId: 50, props: { title: '改名', color: 'red' } }]);
  });

  it('remove → 关闭 entry 对应的 tab', async () => {
    const { groups, sync, tabs, calls } = rig();
    const def = await openGroup(groups, tabs, [{ url: 'https://a.dev' }]);
    sync.handleGroupPush(def.id, 'remove', 'en-0');
    await sync.idle();
    expect(calls.tabsRemove).toEqual([100]);
  });

  it('add → 在组窗口建 tab 并入组、补映射', async () => {
    const { groups, sync, tabs, calls } = rig();
    const def = await openGroup(groups, tabs, [{ url: 'https://a.dev' }]);
    const cur = (await groups.getGroup(def.id))!;
    cur.entries.push({ id: 'en-new', url: 'https://c.dev', title: 'C', locked: false });
    await groups.saveGroup(cur);
    sync.handleGroupPush(def.id, 'add', 'en-new');
    await sync.idle();
    expect(calls.tabsCreate).toEqual([{ windowId: 1, url: 'https://c.dev', active: false }]);
    const createdTabId = calls.tabsGroup[0]!.tabIds[0]!;
    expect(calls.tabsGroup).toEqual([{ groupId: 50, tabIds: [createdTabId] }]);
    const mapping = await groups.getOpenGroupMapping(def.id);
    expect(mapping!.tabs[createdTabId]).toBe('en-new');
  });

  it('reorder → 组内标签按快照顺序 move 到组起点', async () => {
    const { groups, sync, tabs, calls } = rig();
    const def = await openGroup(groups, tabs, [
      { url: 'https://a.dev' },
      { url: 'https://b.dev' },
    ]);
    // 快照调成 b 在前；浏览器里 a 仍在 index 0
    const cur = (await groups.getGroup(def.id))!;
    cur.entries.reverse();
    await groups.saveGroup(cur);
    sync.handleGroupPush(def.id, 'reorder');
    await sync.idle();
    expect(calls.tabsMove).toEqual([{ tabIds: [101, 100], index: 0 }]);
  });

  it('reorder：成员不一致（映射外 tab 进组）→ 放弃移动，等回流对齐', async () => {
    const { groups, sync, tabs, calls } = rig();
    const def = await openGroup(groups, tabs, [{ url: 'https://a.dev' }]);
    tabs.set(200, { id: 200, windowId: 1, groupId: 50, url: 'https://x.dev', title: 'X', index: 1 });
    sync.handleGroupPush(def.id, 'reorder');
    await sync.idle();
    expect(calls.tabsMove).toEqual([]);
  });
});
