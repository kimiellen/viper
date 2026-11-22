import { describe, expect, it } from 'vitest';

import {
  createGroupsStore,
  GROUP_COLORS,
  type GroupsStorageLike,
} from '../lib/groups';

/**
 * 标签组存储模型契约（vipper utils/groups.ts 移植）：
 * - `idx:groups`（storage.local）= 组索引，数组顺序 = chips 渲染顺序；
 * - `grp:<id>` = 组详情（title/color 9色/entries[{url,title,locked}]）；
 * - `meta:lastOpenedGroup` = 最后选中的组 id；
 * - `opengrp:<id>`（storage.session）= 打开态映射 { chromeGroupId,
 *   windowId, tabs: tabId→entryId }。
 * chrome API 注入为结构化小接口，纯 vitest 内存 fake 可测。
 */

function fakeStorage(): GroupsStorageLike & { data: Map<string, unknown> } {
  const data = new Map<string, unknown>();
  return {
    data,
    get(key) {
      if (key === null) return Promise.resolve(Object.fromEntries(data));
      return Promise.resolve({ [key]: data.get(key) });
    },
    set(items) {
      for (const [k, v] of Object.entries(items)) data.set(k, v);
      return Promise.resolve();
    },
    remove(keys) {
      for (const k of [keys].flat()) data.delete(k);
      return Promise.resolve();
    },
  };
}

function rig() {
  const local = fakeStorage();
  const session = fakeStorage();
  let now = 1000;
  let uuidSeq = 0;
  const store = createGroupsStore({
    local,
    session,
    now: () => now,
    uuid: () => `g-${uuidSeq++}`,
  });
  return { store, local, session, tick: (ms: number) => (now += ms) };
}

describe('组 CRUD（idx:groups + grp:<id>）', () => {
  it('初始索引为空；addGroup 追加索引并落详情', async () => {
    const { store } = rig();
    await expect(store.listGroups()).resolves.toEqual([]);
    const g = await store.addGroup({ title: '工作', color: 'blue' });
    expect(g).toMatchObject({ title: '工作', color: 'blue', entries: [], createdAt: 1000, updatedAt: 1000 });
    await expect(store.listGroups()).resolves.toEqual([
      { id: g.id, title: '工作', color: 'blue', entryCount: 0, updatedAt: 1000 },
    ]);
    await expect(store.getGroup(g.id)).resolves.toMatchObject({ id: g.id, title: '工作' });
    await expect(store.getGroup('nope')).resolves.toBeNull();
  });

  it('addGroup：空名（含纯空白）与非法颜色拒绝', async () => {
    const { store } = rig();
    await expect(store.addGroup({ title: '  ', color: 'blue' })).rejects.toThrow();
    await expect(
      store.addGroup({ title: 'x', color: 'magenta' as never }),
    ).rejects.toThrow();
    await expect(store.listGroups()).resolves.toEqual([]);
  });

  it('组名去空白；9 色枚举全收', async () => {
    const { store } = rig();
    const g = await store.addGroup({ title: '  阅读  ', color: 'grey' });
    expect(g.title).toBe('阅读');
    for (const color of GROUP_COLORS) {
      await expect(store.addGroup({ title: color, color })).resolves.toMatchObject({ color });
    }
    expect(GROUP_COLORS).toHaveLength(9);
  });

  it('saveGroup：写回详情并同步索引（entryCount + updatedAt 自动刷新）', async () => {
    const { store, tick } = rig();
    const g = await store.addGroup({ title: '工作', color: 'blue' });
    tick(50);
    g.entries.push({ id: 'e1', url: 'https://a.dev', title: 'A', locked: false });
    await store.saveGroup(g);
    const idx = await store.listGroups();
    expect(idx[0]).toMatchObject({ entryCount: 1, updatedAt: 1050 });
    await expect(store.getGroup(g.id)).resolves.toMatchObject({ updatedAt: 1050 });
  });

  it('saveGroup 对未知 id 追加索引（防御性）', async () => {
    const { store } = rig();
    await store.saveGroup({
      id: 'ghost', title: 'G', color: 'red', entries: [], createdAt: 1, updatedAt: 1,
    });
    await expect(store.listGroups()).resolves.toEqual([
      { id: 'ghost', title: 'G', color: 'red', entryCount: 0, updatedAt: 1000 },
    ]);
  });

  it('reorderGroups：按给定 id 顺序重写索引；未知 id 忽略，未覆盖的保持原序附后', async () => {
    const { store } = rig();
    const a = await store.addGroup({ title: 'a', color: 'blue' });
    const b = await store.addGroup({ title: 'b', color: 'red' });
    const c = await store.addGroup({ title: 'c', color: 'green' });
    await store.reorderGroups([c.id, 'unknown', a.id]);
    await expect(store.listGroups()).resolves.toMatchObject([
      { id: c.id }, { id: a.id }, { id: b.id },
    ]);
  });

  it('deleteGroup：详情、索引、打开态映射一并作废（不关浏览器标签）', async () => {
    const { store, session } = rig();
    const g = await store.addGroup({ title: '工作', color: 'blue' });
    await store.setOpenGroupMapping(g.id, { chromeGroupId: 7, windowId: 1, tabs: { 11: 'e1' } });
    await store.deleteGroup(g.id);
    await expect(store.getGroup(g.id)).resolves.toBeNull();
    await expect(store.listGroups()).resolves.toEqual([]);
    await expect(store.getOpenGroupMapping(g.id)).resolves.toBeNull();
    expect([...session.data.keys()].some((k) => k.includes(g.id))).toBe(false);
  });
});

describe('最后选中组（meta:lastOpenedGroup）', () => {
  it('初始 null；set 后可读，跨 store 实例保留（storage.local 持久）', async () => {
    const { store, local, session } = rig();
    await expect(store.getLastOpenedGroupId()).resolves.toBeNull();
    await store.setLastOpenedGroupId('g-x');
    await expect(store.getLastOpenedGroupId()).resolves.toBe('g-x');
    const reopened = createGroupsStore({ local, session });
    await expect(reopened.getLastOpenedGroupId()).resolves.toBe('g-x');
  });
});

describe('打开态映射（opengrp:<id>，storage.session）', () => {
  it('set/get/clear 单组映射', async () => {
    const { store } = rig();
    const mapping = { chromeGroupId: 7, windowId: 1, tabs: { 11: 'e1', 12: 'e2' } };
    await store.setOpenGroupMapping('g1', mapping);
    await expect(store.getOpenGroupMapping('g1')).resolves.toEqual(mapping);
    await store.clearOpenGroupMapping('g1');
    await expect(store.getOpenGroupMapping('g1')).resolves.toBeNull();
  });

  it('listOpenGroupMappings 只收 opengrp: 前缀，键回组 id', async () => {
    const { store, session } = rig();
    await store.setOpenGroupMapping('g1', { chromeGroupId: 7, windowId: 1, tabs: {} });
    await store.setOpenGroupMapping('g2', { chromeGroupId: 8, windowId: 1, tabs: {} });
    await session.set({ 'lastActive:1:implicit': 55 }); // 其他 session 键不混入
    await expect(store.listOpenGroupMappings()).resolves.toEqual({
      g1: { chromeGroupId: 7, windowId: 1, tabs: {} },
      g2: { chromeGroupId: 8, windowId: 1, tabs: {} },
    });
  });

  it('session 与 local 隔离：映射不落 local，组详情不落 session', async () => {
    const { store, local, session } = rig();
    const g = await store.addGroup({ title: '工作', color: 'blue' });
    await store.setOpenGroupMapping(g.id, { chromeGroupId: 7, windowId: 1, tabs: {} });
    expect([...local.data.keys()].every((k) => !k.startsWith('opengrp:'))).toBe(true);
    expect([...session.data.keys()].every((k) => !k.startsWith('grp:') && k !== 'idx:groups')).toBe(true);
  });
});
