/**
 * 浏览器 ↔ 管理页双向同步（vipper utils/groupSync.ts 移植）。
 *
 * 回流（浏览器 → 管理页）事件 → 语义：
 * - `tabs.onUpdated(url/title)`：同 tabId 跳转 → 改写未锁定条目的 url/标题
 * - `tabs.onRemoved`：单个标签关闭 → 删除未锁定条目；
 *   `isWindowClosing`（整窗关闭）→ 快照保留，仅映射作废
 * - `tabGroups.onRemoved`：chrome 组整体关闭 → 映射作废，快照保留
 * - `tabs.onUpdated(groupId)`：进组/出组（Chrome 154 实测会派发）；连同
 *   `tabs.onCreated/onMoved/onAttached/onDetached` → 去抖 resync：
 *   进组 = 新增条目；出组 = 删除未锁定条目；条目顺序对齐浏览器标签顺序
 *
 * 锁定条目豁免一切改写/删除。映射（opengrp:<id>）在 storage.session，
 * SW 休眠/重启不丢失；每组一个 promise 队列串行化读写，避免事件交错竞态。
 *
 * chrome API 全部注入为结构化小接口，纯 vitest 内存 fake 可测。
 */

import type { GroupEntry, GroupsStore, OpenGroupMapping } from './groups';

export interface SyncTab {
  id?: number;
  url?: string;
  title?: string;
  index: number;
}

export interface SyncTabChangeInfo {
  url?: string;
  title?: string;
  groupId?: number;
}

export interface ListenerLike<Args extends unknown[]> {
  addListener(cb: (...args: Args) => void): void;
}

/** chrome.tabs 的注入 seam（事件 + 查询/操作子集） */
export interface SyncTabsLike {
  query(queryInfo: { groupId: number }): Promise<SyncTab[]>;
  create(createProperties: { windowId: number; url: string; active: boolean }): Promise<{ id?: number }>;
  remove(tabId: number): Promise<void>;
  group(options: { groupId: number; tabIds: [number, ...number[]] }): Promise<unknown>;
  move(tabIds: [number, ...number[]], moveProperties: { index: number }): Promise<unknown>;
  onUpdated: ListenerLike<[number, SyncTabChangeInfo]>;
  onRemoved: ListenerLike<[number, { isWindowClosing: boolean }]>;
  onCreated: ListenerLike<unknown[]>;
  onMoved: ListenerLike<unknown[]>;
  onAttached: ListenerLike<unknown[]>;
  onDetached: ListenerLike<unknown[]>;
}

/** chrome.tabGroups 的注入 seam */
export interface SyncTabGroupsLike {
  update(groupId: number, updateProperties: { title?: string; color?: string }): Promise<unknown>;
  onRemoved: ListenerLike<[{ id: number }]>;
}

export type GroupPushOp = 'add' | 'remove' | 'reorder' | 'update';

export interface GroupSyncDeps {
  groups: GroupsStore;
  tabs: SyncTabsLike;
  tabGroups: SyncTabGroupsLike;
  /** 回流写入后通知 wui 实时刷新；默认 no-op（background 接线时给 sendMessage） */
  notify?: (groupId: string) => void;
  /** 新条目 id 生成；默认 crypto.randomUUID */
  uuid?: () => string;
  /** resync 去抖毫秒数（vipper 200）；测试传 0 */
  debounceMs?: number;
}

export function createGroupSync(deps: GroupSyncDeps) {
  const { groups, tabs, tabGroups } = deps;
  const notify = deps.notify ?? (() => {});
  const uuid = deps.uuid ?? (() => crypto.randomUUID());
  const debounceMs = deps.debounceMs ?? 200;

  // ---------- 每组串行队列 ----------

  const queues = new Map<string, Promise<void>>();

  function enqueue(groupId: string, fn: () => Promise<void>): void {
    const p = (queues.get(groupId) ?? Promise.resolve()).then(fn).catch(() => {});
    queues.set(groupId, p);
  }

  /**
   * 测试 seam：等所有在途事件处理与队列任务静默。事件入口的 async 体与
   * 去抖 timer 都在 `pending` 里跟踪，循环到全部排空为止。
   */
  const pending = new Set<Promise<unknown>>();
  const resyncTimers = new Map<string, ReturnType<typeof setTimeout>>();

  function track(p: Promise<unknown>): void {
    pending.add(p);
    void p.finally(() => pending.delete(p));
  }

  async function idle(): Promise<void> {
    for (;;) {
      await Promise.all([...pending]);
      await Promise.all([...queues.values()]);
      if (pending.size === 0 && resyncTimers.size === 0) {
        await Promise.all([...queues.values()]); // 队尾任务可能刚安排了新工作
        if (pending.size === 0 && resyncTimers.size === 0) return;
      }
      await new Promise((r) => setTimeout(r, 1)); // 让去抖 timer 到点入队
    }
  }

  async function findByTabId(
    tabId: number,
  ): Promise<{ groupId: string; mapping: OpenGroupMapping; entryId: string } | null> {
    const all = await groups.listOpenGroupMappings();
    for (const [groupId, mapping] of Object.entries(all)) {
      const entryId = mapping.tabs[tabId];
      if (entryId) return { groupId, mapping, entryId };
    }
    return null;
  }

  // ---------- 跳转回流：tabs.onUpdated ----------

  function onTabUpdated(tabId: number, changeInfo: SyncTabChangeInfo): void {
    if (changeInfo.groupId !== undefined) scheduleResyncAll(); // 进组/出组
    if (!changeInfo.url && !changeInfo.title) return;
    track((async () => {
      const hit = await findByTabId(tabId);
      if (!hit) return;
      enqueue(hit.groupId, async () => {
        const def = await groups.getGroup(hit.groupId);
        const entry = def?.entries.find((e) => e.id === hit.entryId);
        if (!def || !entry || entry.locked) return;
        if (changeInfo.url) entry.url = changeInfo.url;
        if (changeInfo.title) entry.title = changeInfo.title;
        await groups.saveGroup(def);
        notify(hit.groupId);
      });
    })());
  }

  // ---------- 关闭回流：tabs.onRemoved ----------

  function onTabRemoved(tabId: number, removeInfo: { isWindowClosing: boolean }): void {
    track((async () => {
      const hit = await findByTabId(tabId);
      if (!hit) return;
      const { groupId, entryId } = hit;
      if (removeInfo.isWindowClosing) {
        // 整窗关闭 ≠ 删除页面：快照保留，映射作废（chrome 组已随窗口消失）
        enqueue(groupId, () => groups.clearOpenGroupMapping(groupId));
        return;
      }
      enqueue(groupId, async () => {
        const cur = await groups.getOpenGroupMapping(groupId);
        if (!cur) return;
        delete cur.tabs[tabId];
        await groups.setOpenGroupMapping(groupId, cur);
        const def = await groups.getGroup(groupId);
        const entry = def?.entries.find((e) => e.id === entryId);
        if (def && entry && !entry.locked) {
          def.entries = def.entries.filter((e) => e.id !== entryId);
          await groups.saveGroup(def);
          notify(groupId);
        }
      });
    })());
  }

  // ---------- 进出组 + 顺序对齐：去抖 resync ----------

  function scheduleResyncAll(): void {
    track((async () => {
      const all = await groups.listOpenGroupMappings();
      for (const groupId of Object.keys(all)) {
        clearTimeout(resyncTimers.get(groupId));
        resyncTimers.set(
          groupId,
          setTimeout(() => {
            resyncTimers.delete(groupId);
            enqueue(groupId, () => resync(groupId));
          }, debounceMs),
        );
      }
    })());
  }

  /** 成员对齐：进组新增条目、出组删除未锁定条目、条目顺序对齐浏览器标签顺序 */
  async function resync(groupId: string): Promise<void> {
    const mapping = await groups.getOpenGroupMapping(groupId);
    if (!mapping) return;
    const chromeTabs = await tabs.query({ groupId: mapping.chromeGroupId });
    if (chromeTabs.length === 0) {
      // chrome 组已消失（空组自动移除）：映射作废，快照保留
      await groups.clearOpenGroupMapping(groupId);
      return;
    }
    const def = await groups.getGroup(groupId);
    if (!def) {
      await groups.clearOpenGroupMapping(groupId);
      return;
    }

    let changed = false;
    const currentIds = new Set(chromeTabs.map((t) => t.id!));
    const knownIds = new Set(Object.keys(mapping.tabs).map(Number));

    // 出组/关闭：known - current → 未锁定删条目，映射摘除
    for (const tabId of knownIds) {
      if (currentIds.has(tabId)) continue;
      const entryId = mapping.tabs[tabId]!;
      delete mapping.tabs[tabId];
      const entry = def.entries.find((e) => e.id === entryId);
      if (entry && !entry.locked) {
        def.entries = def.entries.filter((e) => e.id !== entryId);
        changed = true;
      }
    }

    // 进组：current - known → 新条目（位置由下面的顺序对齐统一处理）
    for (const tab of chromeTabs) {
      if (knownIds.has(tab.id!)) continue;
      const entry: GroupEntry = {
        id: uuid(),
        url: tab.url ?? 'about:blank',
        title: tab.title || tab.url || 'about:blank',
        locked: false,
      };
      mapping.tabs[tab.id!] = entry.id;
      def.entries.push(entry);
      changed = true;
    }

    // 顺序对齐浏览器标签顺序；无标签映射的条目（锁定且已不在组内）保持相对位置附后
    const byEntryId = new Map(def.entries.map((e) => [e.id, e]));
    const ordered: GroupEntry[] = [];
    for (const tab of chromeTabs) {
      const entryId = mapping.tabs[tab.id!];
      const entry = byEntryId.get(entryId!);
      if (entry) {
        ordered.push(entry);
        byEntryId.delete(entryId!);
      }
    }
    ordered.push(...byEntryId.values());
    if (ordered.some((e, i) => e.id !== def.entries[i]?.id)) {
      def.entries = ordered;
      changed = true;
    }

    await groups.setOpenGroupMapping(groupId, mapping);
    if (changed) {
      await groups.saveGroup(def);
      notify(groupId);
    }
  }

  // ---------- 管理页 → 浏览器：组打开时实时作用到浏览器标签 ----------

  function tabIdOf(mapping: OpenGroupMapping, entryId: string): number | undefined {
    const key = Object.keys(mapping.tabs).find((k) => mapping.tabs[Number(k)] === entryId);
    return key === undefined ? undefined : Number(key);
  }

  /**
   * wui 改完快照后推送的浏览器侧操作。组未打开（无映射）时 no-op——快照是
   * 唯一事实来源，下次回车打开时自然按快照重建。与回流路径幂等对接：
   * remove → SW 的 onRemoved 发现 entry 已删只清映射；reorder → resync 见
   * 顺序已对齐不写盘；add → 映射先于去抖 resync 落盘，不会产生重复条目；
   * update → 只改 chrome 组标题/颜色。
   */
  function handleGroupPush(groupId: string, op: GroupPushOp, entryId?: string): void {
    enqueue(groupId, async () => {
      const mapping = await groups.getOpenGroupMapping(groupId);
      if (!mapping) return;
      if (op === 'update') {
        const def = await groups.getGroup(groupId);
        if (!def) return;
        await tabGroups
          .update(mapping.chromeGroupId, { title: def.title, color: def.color })
          .catch(() => {}); // 组已消失则忽略，等回流清理映射
        return;
      }
      if (op === 'remove' && entryId) {
        const tabId = tabIdOf(mapping, entryId);
        if (tabId !== undefined) await tabs.remove(tabId).catch(() => {});
        return;
      }
      if (op === 'add' && entryId) {
        const def = await groups.getGroup(groupId);
        const entry = def?.entries.find((e) => e.id === entryId);
        if (!entry) return;
        const tab = await tabs.create({ windowId: mapping.windowId, url: entry.url, active: false });
        await tabs.group({ groupId: mapping.chromeGroupId, tabIds: [tab.id!] });
        const cur = await groups.getOpenGroupMapping(groupId);
        if (!cur) return; // 组建标签期间被整体关闭
        cur.tabs[tab.id!] = entryId;
        await groups.setOpenGroupMapping(groupId, cur);
        return;
      }
      if (op === 'reorder') {
        const def = await groups.getGroup(groupId);
        if (!def) return;
        const current = await tabs.query({ groupId: mapping.chromeGroupId });
        if (current.length < 2) return;
        const start = Math.min(...current.map((t) => t.index));
        // 组内标签按 def 条目顺序重排；锁定且无标签映射的条目不参与
        const desired = def.entries
          .map((e) => tabIdOf(mapping, e.id))
          .filter((id): id is number => id !== undefined);
        if (desired.length !== current.length) return; // 成员不一致时放弃（等回流对齐）
        await tabs.move(desired as [number, ...number[]], { index: start });
      }
    });
  }

  // ---------- 接线 ----------

  function setup(): void {
    tabs.onUpdated.addListener((tabId, changeInfo) => onTabUpdated(tabId, changeInfo));
    tabs.onRemoved.addListener((tabId, removeInfo) => onTabRemoved(tabId, removeInfo));
    tabGroups.onRemoved.addListener((group) => {
      // chrome 组整体关闭：快照保留，映射作废（与 isWindowClosing 路径幂等）
      track((async () => {
        const all = await groups.listOpenGroupMappings();
        for (const [groupId, m] of Object.entries(all)) {
          if (m.chromeGroupId === group.id) enqueue(groupId, () => groups.clearOpenGroupMapping(groupId));
        }
      })());
    });
    // 进出组主要由 onUpdated(groupId) 覆盖；这些事件兜底跨窗口移动与组内排序
    tabs.onCreated.addListener(scheduleResyncAll);
    tabs.onMoved.addListener(scheduleResyncAll);
    tabs.onAttached.addListener(scheduleResyncAll);
    tabs.onDetached.addListener(scheduleResyncAll);
  }

  return { setup, handleGroupPush, idle };
}

export type GroupSync = ReturnType<typeof createGroupSync>;
