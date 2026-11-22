/**
 * 标签组数据库（vipper utils/groups.ts 移植；spec story 18）：viper 自建
 * 的标签组管理数据，只活在本扩展的 chrome.storage.local（详情/索引）与
 * chrome.storage.session（打开态映射）——**绝不进 vault、绝不跨设备同步**，
 * 保险库锁定态照样可用（模块不依赖 core/channel）。
 *
 * 布局：
 *   idx:groups           → 组索引（chips 渲染顺序 = 数组顺序）
 *   grp:<id>             → 组详情（含 entries）
 *   meta:lastOpenedGroup → 最后一次选中（展开）的组 id（chips 光标初始位置）
 *   opengrp:<id>         → 打开态映射（storage.session；浏览器↔管理页双向
 *                          同步的事实来源，SW 回收不丢）
 *
 * Chrome 无 API 枚举 saved tab groups，本模块是唯一事实来源。无敏感信息，
 * 不加密。chrome API 注入为结构化小接口（同 lib/tabs.ts 的 seam 模式），
 * 纯 vitest 内存 fake 可测。
 */

/** Chrome tabGroups 的 9 色枚举（与 chrome.tabGroups.Color 一致） */
export const GROUP_COLORS = [
  'grey', 'blue', 'red', 'yellow', 'green', 'pink', 'purple', 'cyan', 'orange',
] as const;
export type GroupColor = (typeof GROUP_COLORS)[number];

/** 组颜色 → Catppuccin token 变量名（跟随主题，light/dark 各自取对应色值） */
export const GROUP_COLOR_VARS: Record<GroupColor, string> = {
  grey: '--fg-muted',
  blue: '--cat-blue',
  red: '--cat-red',
  yellow: '--cat-yellow',
  green: '--cat-green',
  pink: '--cat-pink',
  purple: '--cat-mauve',
  cyan: '--cat-sky',
  orange: '--cat-peach',
};

export interface GroupEntry {
  id: string;
  url: string;
  title: string;
  /** 锁定条目冻结：不参与浏览器侧回流，跳转/关闭均不改写（spec: 同步模型） */
  locked: boolean;
}

export interface TabGroupDef {
  id: string;
  title: string;
  color: GroupColor;
  entries: GroupEntry[];
  createdAt: number;
  updatedAt: number;
}

/** 索引条目：chips 渲染只需这些字段 */
export interface GroupIndexEntry {
  id: string;
  title: string;
  color: GroupColor;
  entryCount: number;
  updatedAt: number;
}

/** 组打开时的映射：chrome 组 id + tabId → entryId（双向同步的事实来源） */
export interface OpenGroupMapping {
  chromeGroupId: number;
  windowId: number;
  tabs: Record<number, string>; // tabId → entryId
}

/** chrome.storage.local / session 的注入 seam（get(null) = 全量读） */
export interface GroupsStorageLike {
  get(key: string | null): Promise<Record<string, unknown>>;
  set(items: Record<string, unknown>): Promise<void>;
  remove(keys: string | string[]): Promise<void>;
}

export interface GroupsDeps {
  local: GroupsStorageLike;
  session: GroupsStorageLike;
  /** id 生成，可注入便于确定性测试；默认 crypto.randomUUID */
  uuid?: () => string;
  /** 时钟，可注入便于确定性测试；默认 Date.now */
  now?: () => number;
}

const IDX = 'idx:groups';
const LAST_OPENED = 'meta:lastOpenedGroup';
const grpKey = (id: string) => `grp:${id}`;
const openKey = (groupId: string) => `opengrp:${groupId}`;

const toIndex = (g: TabGroupDef): GroupIndexEntry => ({
  id: g.id,
  title: g.title,
  color: g.color,
  entryCount: g.entries.length,
  updatedAt: g.updatedAt,
});

export function createGroupsStore(deps: GroupsDeps) {
  const uuid = deps.uuid ?? (() => crypto.randomUUID());
  const now = deps.now ?? (() => Date.now());

  async function listGroups(): Promise<GroupIndexEntry[]> {
    return ((await deps.local.get(IDX))[IDX] as GroupIndexEntry[] | undefined) ?? [];
  }

  async function writeIndex(entries: GroupIndexEntry[]): Promise<void> {
    await deps.local.set({ [IDX]: entries });
  }

  async function getGroup(id: string): Promise<TabGroupDef | null> {
    return ((await deps.local.get(grpKey(id)))[grpKey(id)] as TabGroupDef | undefined) ?? null;
  }

  async function addGroup(input: { title: string; color: GroupColor }): Promise<TabGroupDef> {
    const title = input.title.trim();
    if (!title) throw new Error('组名不能为空');
    if (!GROUP_COLORS.includes(input.color)) throw new Error(`非法组颜色: ${input.color}`);
    const ts = now();
    const group: TabGroupDef = {
      id: uuid(), title, color: input.color,
      entries: [], createdAt: ts, updatedAt: ts,
    };
    await deps.local.set({ [grpKey(group.id)]: group });
    await writeIndex([...(await listGroups()), toIndex(group)]);
    return group;
  }

  /** 保存组详情并同步索引（updatedAt 自动刷新） */
  async function saveGroup(group: TabGroupDef): Promise<void> {
    const toStore = { ...group, updatedAt: now() };
    await deps.local.set({ [grpKey(toStore.id)]: toStore });
    const idx = await listGroups();
    const i = idx.findIndex((e) => e.id === toStore.id);
    const entry = toIndex(toStore);
    if (i === -1) idx.push(entry);
    else idx[i] = entry;
    await writeIndex(idx);
  }

  /**
   * chips 排序：按给定 id 顺序重写索引（chips 渲染顺序 = 索引数组顺序）。
   * 未知 id 忽略；传入顺序未覆盖的条目保持原相对顺序附后（防御性）。
   */
  async function reorderGroups(ids: string[]): Promise<void> {
    const idx = await listGroups();
    const byId = new Map(idx.map((e) => [e.id, e]));
    const next: GroupIndexEntry[] = [];
    for (const id of ids) {
      const entry = byId.get(id);
      if (entry) {
        next.push(entry);
        byId.delete(id);
      }
    }
    next.push(...byId.values());
    await writeIndex(next);
  }

  /**
   * 删除组：移除详情与索引，并作废打开态映射。
   * 不关闭浏览器里已存在的标签（快照删除不等于替用户关页面）。
   */
  async function deleteGroup(id: string): Promise<void> {
    await deps.local.remove(grpKey(id));
    await writeIndex((await listGroups()).filter((e) => e.id !== id));
    await deps.session.remove(openKey(id));
  }

  /** 最后一次选中（展开）的组（chips 光标初始位置，跨重启保留） */
  async function getLastOpenedGroupId(): Promise<string | null> {
    return ((await deps.local.get(LAST_OPENED))[LAST_OPENED] as string | undefined) ?? null;
  }

  async function setLastOpenedGroupId(id: string): Promise<void> {
    await deps.local.set({ [LAST_OPENED]: id });
  }

  // ---------- 打开态映射（storage.session；SW 事件驱动不依赖内存态） ----------

  async function setOpenGroupMapping(groupId: string, mapping: OpenGroupMapping): Promise<void> {
    await deps.session.set({ [openKey(groupId)]: mapping });
  }

  async function getOpenGroupMapping(groupId: string): Promise<OpenGroupMapping | null> {
    return ((await deps.session.get(openKey(groupId)))[openKey(groupId)] as OpenGroupMapping | undefined) ?? null;
  }

  async function clearOpenGroupMapping(groupId: string): Promise<void> {
    await deps.session.remove(openKey(groupId));
  }

  /** 全部打开态映射（viper 组 id → mapping）；回流按 tabId/chromeGroupId 反查用 */
  async function listOpenGroupMappings(): Promise<Record<string, OpenGroupMapping>> {
    const all = await deps.session.get(null);
    const out: Record<string, OpenGroupMapping> = {};
    for (const [k, v] of Object.entries(all)) {
      if (k.startsWith('opengrp:')) out[k.slice('opengrp:'.length)] = v as OpenGroupMapping;
    }
    return out;
  }

  return {
    listGroups,
    getGroup,
    addGroup,
    saveGroup,
    reorderGroups,
    deleteGroup,
    getLastOpenedGroupId,
    setLastOpenedGroupId,
    setOpenGroupMapping,
    getOpenGroupMapping,
    clearOpenGroupMapping,
    listOpenGroupMappings,
  };
}

export type GroupsStore = ReturnType<typeof createGroupsStore>;
