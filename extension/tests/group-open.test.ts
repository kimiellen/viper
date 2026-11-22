import { describe, expect, it } from 'vitest';

import { createGroupsStore } from '../lib/groups';
import { createGroupOpener, type GroupOpenerDeps } from '../lib/group-open';

/**
 * 回车打开组（vipper background.ts:616-700 移植）契约：
 * 已打开 → 激活首个标签 + 聚焦窗口、不重复建标签；映射失效 → 清映射后重建；
 * 重建 = 按条目顺序建标签 → 合成 chrome 组 → 回填标题/颜色 → 落映射 →
 * 关 wui 弹窗 → 激活首个标签并折叠同窗口其他组；空组 no-op。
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

  const windows = new Map<number, true>([[7, true]]);
  const tabs = new Map<number, FakeTab>();
  const chromeGroups = new Map<number, { id: number; windowId: number; title: string; color: string; collapsed: boolean }>();
  const calls = {
    tabsCreate: [] as Array<{ windowId: number; url: string; active: boolean }>,
    tabsGroup: [] as Array<number[]>,
    tabsUpdate: [] as Array<{ tabId: number; active: boolean }>,
    groupUpdate: [] as Array<{ groupId: number; props: Record<string, unknown> }>,
    windowsRemove: [] as number[],
    windowsFocus: [] as number[],
    windowsCreate: [] as Array<{ url?: string }>,
  };
  let nextTabId = 100;
  let nextGroupId = 50;

  const deps: Omit<GroupOpenerDeps, 'groups'> = {
    tabs: {
      query: (q) =>
        Promise.resolve(
          [...tabs.values()]
            .filter((t) => ('groupId' in q ? t.groupId === q.groupId : t.windowId === q.windowId))
            .sort((a, b) => a.index - b.index),
        ),
      create: (props) => {
        calls.tabsCreate.push(props);
        const tab: FakeTab = {
          id: nextTabId++,
          windowId: props.windowId,
          groupId: -1,
          url: props.url,
          title: props.url,
          index: tabs.size,
        };
        tabs.set(tab.id, tab);
        return Promise.resolve({ id: tab.id });
      },
      group: ({ tabIds }) => {
        calls.tabsGroup.push([...tabIds]);
        const groupId = nextGroupId++;
        for (const id of tabIds) tabs.get(id)!.groupId = groupId;
        chromeGroups.set(groupId, {
          id: groupId,
          windowId: tabs.get(tabIds[0])!.windowId,
          title: '',
          color: 'grey',
          collapsed: false,
        });
        return Promise.resolve(groupId);
      },
      update: (tabId, props) => {
        calls.tabsUpdate.push({ tabId, active: props.active });
        return Promise.resolve({});
      },
    },
    tabGroups: {
      get: (groupId) => {
        const g = chromeGroups.get(groupId);
        return g ? Promise.resolve(g) : Promise.reject(new Error('no group'));
      },
      update: (groupId, props) => {
        calls.groupUpdate.push({ groupId, props });
        const g = chromeGroups.get(groupId);
        if (g) Object.assign(g, props);
        return Promise.resolve({});
      },
      query: ({ windowId }) =>
        Promise.resolve([...chromeGroups.values()].filter((g) => g.windowId === windowId)),
    },
    windows: {
      get: (windowId) =>
        windows.has(windowId)
          ? Promise.resolve({ id: windowId })
          : Promise.reject(new Error('no window')),
      getAll: () => Promise.resolve([...windows.keys()].map((id) => ({ id }))),
      create: (data) => {
        calls.windowsCreate.push({ url: data.url });
        const id = 8;
        windows.set(id, true);
        const tab: FakeTab = {
          id: nextTabId++,
          windowId: id,
          groupId: -1,
          url: data.url ?? 'about:blank',
          title: data.url ?? '',
          index: 0,
        };
        tabs.set(tab.id, tab);
        return Promise.resolve({ id, tabs: [{ id: tab.id }] });
      },
      remove: (windowId) => {
        calls.windowsRemove.push(windowId);
        windows.delete(windowId);
        return Promise.resolve();
      },
      update: (windowId, info) => {
        if (info.focused) calls.windowsFocus.push(windowId);
        return Promise.resolve({});
      },
    },
  };

  const opener = createGroupOpener({ ...deps, groups });
  return { groups, opener, tabs, chromeGroups, windows, calls };
}

async function seedGroup(
  groups: ReturnType<typeof createGroupsStore>,
  entries: Array<{ url: string }>,
) {
  const def = await groups.addGroup({ title: '工作', color: 'blue' });
  def.entries = entries.map((e, i) => ({
    id: `en-${i}`,
    url: e.url,
    title: e.url,
    locked: false,
  }));
  await groups.saveGroup(def);
  return def;
}

describe('回车打开组：重建', () => {
  it('按条目顺序建标签、合成 chrome 组、回填标题/颜色、落映射并关 wui 弹窗', async () => {
    const { groups, opener, tabs, chromeGroups, calls } = rig();
    const def = await seedGroup(groups, [{ url: 'https://a.dev' }, { url: 'https://b.dev' }]);

    await expect(opener.open(def.id, 7)).resolves.toBe(true);

    expect(calls.tabsCreate.map((c) => c.url)).toEqual(['https://a.dev', 'https://b.dev']);
    expect(calls.tabsCreate.every((c) => c.windowId === 7 && !c.active)).toBe(true);
    expect(calls.tabsGroup).toHaveLength(1);
    expect(calls.windowsRemove).toEqual([7]); // 先关 wui 弹窗再分组
    const mapping = await groups.getOpenGroupMapping(def.id);
    expect(chromeGroups.get(mapping!.chromeGroupId)).toMatchObject({ title: '工作', color: 'blue' });
    expect(calls.groupUpdate).toContainEqual({
      groupId: mapping!.chromeGroupId,
      props: { title: '工作', color: 'blue' },
    });
    expect(mapping!.windowId).toBe(7);
    expect(Object.values(mapping!.tabs)).toEqual(['en-0', 'en-1']);
    expect(Object.keys(mapping!.tabs)).toEqual(
      [...tabs.values()].map((t) => String(t.id)),
    );
    await expect(groups.getLastOpenedGroupId()).resolves.toBe(def.id);
    expect(calls.tabsUpdate.at(-1)).toEqual({ tabId: [...tabs.values()][0]!.id, active: true });
  });

  it('折叠同窗口其他组；新组保持展开', async () => {
    const { groups, opener, chromeGroups, calls, tabs, windows } = rig();
    const def = await seedGroup(groups, [{ url: 'https://a.dev' }]);
    // 预先在目标窗口放一个别的组
    const otherTab: FakeTab = {
      id: 900, windowId: 7, groupId: 51, url: 'https://x.dev', title: 'X', index: 0,
    };
    tabs.set(otherTab.id, otherTab);
    chromeGroups.set(51, { id: 51, windowId: 7, title: '旧', color: 'red', collapsed: false });
    windows.set(7, true);

    await opener.open(def.id, undefined); // 无来源窗口 → 复用最近正常窗口 7

    expect(calls.groupUpdate).toContainEqual({ groupId: 51, props: { collapsed: true } });
    const mapping = await groups.getOpenGroupMapping(def.id);
    expect(mapping!.tabs).toHaveProperty('100');
    expect(chromeGroups.get(mapping!.chromeGroupId)!.collapsed).toBe(false);
  });

  it('空组 → no-op（不建标签、不关窗口、不落映射）', async () => {
    const { groups, opener, calls } = rig();
    const def = await seedGroup(groups, []);
    await expect(opener.open(def.id, 7)).resolves.toBe(false);
    expect(calls.tabsCreate).toEqual([]);
    expect(calls.windowsRemove).toEqual([]);
    await expect(groups.getOpenGroupMapping(def.id)).resolves.toBeNull();
  });

  it('未知组 id → no-op', async () => {
    const { opener, calls } = rig();
    await expect(opener.open('nope', 7)).resolves.toBe(false);
    expect(calls.tabsCreate).toEqual([]);
  });
});

describe('回车打开组：已打开 / 映射失效', () => {
  it('映射有效 → 只激活组内首个标签并聚焦窗口，不重复建标签', async () => {
    const { groups, opener, tabs, chromeGroups, calls } = rig();
    const def = await seedGroup(groups, [{ url: 'https://a.dev' }]);
    const tab: FakeTab = {
      id: 700, windowId: 7, groupId: 50, url: 'https://a.dev', title: 'A', index: 0,
    };
    tabs.set(tab.id, tab);
    chromeGroups.set(50, { id: 50, windowId: 7, title: '工作', color: 'blue', collapsed: false });
    await groups.setOpenGroupMapping(def.id, { chromeGroupId: 50, windowId: 7, tabs: { 700: 'en-0' } });

    await expect(opener.open(def.id, 7)).resolves.toBe(true);

    expect(calls.tabsCreate).toEqual([]);
    expect(calls.tabsUpdate).toEqual([{ tabId: 700, active: true }]);
    expect(calls.windowsFocus).toEqual([7]);
    expect(calls.windowsRemove).toEqual([7]); // 关掉 wui 弹窗
  });

  it('映射失效（chrome 组已消失）→ 清映射后重建', async () => {
    const { groups, opener, calls } = rig();
    const def = await seedGroup(groups, [{ url: 'https://a.dev' }]);
    await groups.setOpenGroupMapping(def.id, { chromeGroupId: 404, windowId: 7, tabs: { 700: 'en-0' } });

    await expect(opener.open(def.id, 7)).resolves.toBe(true);

    expect(calls.tabsCreate.map((c) => c.url)).toEqual(['https://a.dev']);
    const mapping = await groups.getOpenGroupMapping(def.id);
    expect(mapping!.chromeGroupId).not.toBe(404);
  });

  it('无可用窗口 → 新建窗口承接首个条目，其余标签建在该窗口', async () => {
    const { groups, opener, tabs, calls, windows } = rig();
    const def = await seedGroup(groups, [{ url: 'https://a.dev' }, { url: 'https://b.dev' }]);
    windows.clear(); // 没有任何现有窗口

    await expect(opener.open(def.id, undefined)).resolves.toBe(true);

    expect(calls.windowsCreate).toEqual([{ url: 'https://a.dev' }]);
    expect(calls.tabsCreate.map((c) => c.url)).toEqual(['https://b.dev']);
    const mapping = await groups.getOpenGroupMapping(def.id);
    expect(mapping!.windowId).toBe(8);
    expect(Object.values(mapping!.tabs)).toEqual(['en-0', 'en-1']);
    expect([...tabs.values()].filter((t) => t.windowId === 8)).toHaveLength(2);
  });
});
