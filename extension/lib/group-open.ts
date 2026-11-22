/**
 * 回车打开标签组（vipper entrypoints/background.ts:616-700 移植）。
 *
 * 「快照是唯一事实来源」：打开 = 按 `entries` 顺序在原窗口（wui 来源窗口 →
 * 最近正常窗口 → 新建窗口）批量建标签，合成一个 chrome 组，回填标题/颜色，
 * 落 `opengrp:<id>` 映射，回收 wui 弹窗，并聚焦第一个标签、折叠同窗口其他组。
 *
 * 已打开（映射有效）→ 只激活组内第一个标签并聚焦其窗口，不重复建标签；
 * 扩展重载导致映射丢失但 chrome 组还在 → 先按快照重建（本模块不做启发式
 * 复用，映射即事实）。
 *
 * chrome API 全部注入为结构化小接口，纯 vitest 内存 fake 可测。
 */

import type { GroupsStore, OpenGroupMapping } from './groups';

export interface OpenerTab {
  id?: number;
  index: number;
}

export interface GroupOpenerTabsLike {
  query(queryInfo: { groupId: number } | { windowId: number }): Promise<OpenerTab[]>;
  create(createProperties: { windowId: number; url: string; active: boolean }): Promise<{ id?: number }>;
  group(options: { tabIds: [number, ...number[]] }): Promise<number>;
  update(tabId: number, updateProperties: { active: boolean }): Promise<unknown>;
}

export interface GroupOpenerWindowsLike {
  get(windowId: number): Promise<{ id?: number }>;
  getAll(queryInfo?: { windowTypes?: string[] }): Promise<Array<{ id?: number }>>;
  create(createData: {
    url?: string;
    type?: 'normal';
    focused?: boolean;
  }): Promise<{ id?: number; tabs?: Array<{ id?: number }> }>;
  remove(windowId: number): Promise<void>;
  update(windowId: number, updateInfo: { focused: boolean }): Promise<unknown>;
}

export interface GroupOpenerTabGroupsLike {
  get(groupId: number): Promise<{ id: number; windowId: number }>;
  update(
    groupId: number,
    updateProperties: { title?: string; color?: string; collapsed?: boolean },
  ): Promise<unknown>;
  query(queryInfo: { windowId: number }): Promise<Array<{ id: number }>>;
}

export interface GroupOpenerDeps {
  groups: GroupsStore;
  tabs: GroupOpenerTabsLike;
  windows: GroupOpenerWindowsLike;
  tabGroups: GroupOpenerTabGroupsLike;
}

export function createGroupOpener(deps: GroupOpenerDeps) {
  const { groups, tabs, windows, tabGroups } = deps;

  /** 激活已打开的 chrome 组；映射失效时清掉并返回 false 走重建 */
  async function activateExisting(groupId: string, mapping: OpenGroupMapping): Promise<boolean> {
    try {
      const chromeGroup = await tabGroups.get(mapping.chromeGroupId);
      const firstTabId = Number(Object.keys(mapping.tabs)[0]);
      if (!Number.isNaN(firstTabId)) await tabs.update(firstTabId, { active: true });
      await windows.update(chromeGroup.windowId, { focused: true }).catch(() => {});
      return true;
    } catch {
      await groups.clearOpenGroupMapping(groupId); // chrome 组已消失，映射作废后走重建
      return false;
    }
  }

  /** 来源窗口优先，其次最近正常窗口；都不可用则 undefined（新建窗口） */
  async function resolveTargetWindow(sourceWindowId?: number): Promise<number | undefined> {
    const candidates = [
      sourceWindowId,
      ...(await windows.getAll({ windowTypes: ['normal'] })).map((w) => w.id),
    ];
    for (const candidate of candidates) {
      if (candidate === undefined) continue;
      try {
        await windows.get(candidate);
        return candidate;
      } catch {
        // 窗口已失效，试下一个
      }
    }
    return undefined;
  }

  async function open(groupId: string, sourceWindowId?: number): Promise<boolean> {
    const def = await groups.getGroup(groupId);
    if (!def || def.entries.length === 0) return false;

    // 已打开：chrome 组还在则激活首个标签 + 聚焦窗口，不重复建标签
    const existing = await groups.getOpenGroupMapping(groupId);
    if (existing) {
      const activated = await activateExisting(groupId, existing);
      if (activated) {
        if (sourceWindowId !== undefined) await windows.remove(sourceWindowId).catch(() => {});
        return true;
      }
    }

    const windowId = await resolveTargetWindow(sourceWindowId);

    // 先关 wui 弹窗再操作：headless Chromium 有 popup 在场时分组会失败的 quirk
    if (sourceWindowId !== undefined) await windows.remove(sourceWindowId).catch(() => {});

    const tabsMap: Record<number, string> = {};
    const tabIds: number[] = [];
    let targetWindowId = windowId;
    if (targetWindowId === undefined) {
      const win = await windows.create({
        url: def.entries[0]!.url,
        type: 'normal',
        focused: true,
      });
      targetWindowId = win.id!;
      const first = win.tabs?.[0];
      if (first?.id !== undefined) {
        tabIds.push(first.id);
        tabsMap[first.id] = def.entries[0]!.id;
      }
      for (const entry of def.entries.slice(1)) {
        const t = await tabs.create({ windowId: targetWindowId, url: entry.url, active: false });
        tabIds.push(t.id!);
        tabsMap[t.id!] = entry.id;
      }
    } else {
      for (const entry of def.entries) {
        const t = await tabs.create({ windowId: targetWindowId, url: entry.url, active: false });
        tabIds.push(t.id!);
        tabsMap[t.id!] = entry.id;
      }
    }

    // entries 非空已提前返回，tabIds 必然非空
    const chromeGroupId = await tabs.group({ tabIds: tabIds as [number, ...number[]] });
    await tabGroups.update(chromeGroupId, { title: def.title, color: def.color });
    await groups.setOpenGroupMapping(groupId, {
      chromeGroupId,
      windowId: targetWindowId,
      tabs: tabsMap,
    });
    await groups.setLastOpenedGroupId(groupId);
    await tabs.update(tabIds[0]!, { active: true });

    // 打开即聚焦（spec 2026-10-30）：活动标签先移进新组，再折叠同窗口其余组。
    // 顺序不可颠倒——Chrome 拒绝折叠含活动标签的组，活动标签留在组外时新组也
    // 无从成为唯一展开组。
    const others = await tabGroups.query({ windowId: targetWindowId });
    await Promise.all(
      others
        .filter((g) => g.id !== chromeGroupId)
        .map((g) =>
          tabGroups.update(g.id, { collapsed: true }).catch(() => {
            /* 组已消失 */
          }),
        ),
    );
    return true;
  }

  return { open };
}

export type GroupOpener = ReturnType<typeof createGroupOpener>;
