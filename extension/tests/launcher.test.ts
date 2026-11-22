import { beforeEach, describe, expect, it } from 'vitest';

import {
  LauncherManager,
  LAUNCHER_SOURCE_KEY,
  type LauncherDeps,
} from '../lib/launcher';
import type { DisplayLike } from '../lib/launcher-size';
import { UNGROUPED } from '../lib/tabnav';

/**
 * wui 窗口管理契约（vipper background.ts:72-147 移植）：
 * - chrome.windows.create({type:'popup', focused:true})，尺寸按来源窗口
 *   所在显示器 workArea×5/6 clamp [900×600,1600×900]；
 * - Alt+.（书签视图）/ Alt+,（#groups 视图）各自独立 toggle：已开则关，
 *   未开则新建（两个 URL 判定互不干扰，可并存）；
 * - show()（锁定态 autofill 引导）只聚焦不 toggle；
 * - 开窗前把来源 tab 的 windowId/groupId 记入 storage.session（来源是
 *   wui 自身则不记）；
 * - openInSource()：在来源窗口建标签（来源组内）并关掉 wui 窗口。
 */

const WUI_BASE = 'chrome-extension://viper/wui.html';
const WUI_GROUPS = `${WUI_BASE}#groups`;

const display: DisplayLike = {
  bounds: { left: 0, top: 0, width: 1920, height: 1080 },
  workArea: { left: 0, top: 0, width: 1920, height: 1080 },
  isPrimary: true,
};

interface FakeTab {
  id?: number;
  windowId?: number;
  groupId: number;
  url?: string;
  index: number;
}

interface FakeWindow {
  id?: number;
  tabs?: FakeTab[];
  left?: number;
  top?: number;
  width?: number;
  height?: number;
}

function rig(opts: { activeTab?: FakeTab; windows?: FakeWindow[] } = {}) {
  let nextWindowId = 100;
  let nextTabId = 1000;
  const windows: FakeWindow[] = [...(opts.windows ?? [])];
  const created: Array<Record<string, unknown>> = [];
  const removed: number[] = [];
  const focused: number[] = [];
  const createdTabs: Array<{ windowId?: number; url?: string; groupId?: number }> = [];
  const grouped: Array<{ tabIds: number[]; groupId: number }> = [];
  const session: Record<string, unknown> = {};

  const deps: LauncherDeps = {
    windows: {
      getAll: () => Promise.resolve(windows),
      getLastFocused: () =>
        Promise.resolve({ left: 0, top: 0, width: 1280, height: 800 }),
      create: (options) => {
        created.push(options);
        const win: FakeWindow = {
          id: nextWindowId++,
          tabs: [{ id: nextTabId++, windowId: nextWindowId, groupId: UNGROUPED, url: options.url, index: 0 }],
        };
        win.tabs![0]!.windowId = win.id;
        windows.push(win);
        return Promise.resolve(win);
      },
      remove: (windowId) => {
        removed.push(windowId);
        const i = windows.findIndex((w) => w.id === windowId);
        if (i !== -1) windows.splice(i, 1);
        return Promise.resolve();
      },
      update: (windowId, info) => {
        if (info.focused) focused.push(windowId);
        return Promise.resolve();
      },
    },
    tabs: {
      queryActive: () => Promise.resolve(opts.activeTab ? [opts.activeTab] : []),
      create: (createProps) => {
        createdTabs.push(createProps);
        const id = nextTabId++;
        return Promise.resolve({ id });
      },
      group: (options) => {
        grouped.push(options);
        return Promise.resolve(options.groupId);
      },
    },
    session: {
      get: (key) => Promise.resolve(session[key]),
      set: (key, value) => {
        session[key] = value;
        return Promise.resolve();
      },
      remove: (key) => {
        delete session[key];
        return Promise.resolve();
      },
    },
    displays: () => Promise.resolve([display]),
    wuiUrl: (view) => (view === 'groups' ? WUI_GROUPS : WUI_BASE),
  };

  const manager = new LauncherManager(deps);
  return { manager, deps, windows, created, removed, focused, createdTabs, grouped, session };
}

const rigDepsOf = (r: ReturnType<typeof rig>): LauncherDeps => r.deps;

describe('LauncherManager 创建与尺寸', () => {
  it('新建 popup 窗口：focused，尺寸 1600×900（1920×1080 workArea 的 5/6）', async () => {
    const { manager, created } = rig({
      activeTab: { id: 1, windowId: 7, groupId: UNGROUPED, url: 'https://a.example', index: 0 },
    });
    await manager.openBookmarks();
    expect(created).toEqual([
      { url: WUI_BASE, type: 'popup', width: 1600, height: 900, focused: true },
    ]);
  });

  it('显示器信息不可用 → 回退 1600×900', async () => {
    const r = rig();
    const failing = new LauncherManager({
      ...rigDepsOf(r),
      displays: () => Promise.reject(new Error('nope')),
    });
    await failing.openBookmarks();
    expect(r.created[0]).toMatchObject({ width: 1600, height: 900, type: 'popup' });
  });

  it('开窗前记录来源 tab（windowId + groupId；未分组记 null）', async () => {
    const { manager, session } = rig({
      activeTab: { id: 1, windowId: 7, groupId: 42, url: 'https://a.example', index: 0 },
    });
    await manager.openBookmarks();
    expect(session[LAUNCHER_SOURCE_KEY]).toEqual({ windowId: 7, groupId: 42 });
  });

  it('来源是 wui 自身（含 #groups）则不覆盖来源记忆', async () => {
    const { manager, session } = rig({
      activeTab: { id: 1, windowId: 7, groupId: 3, url: WUI_GROUPS, index: 0 },
    });
    await manager.openBookmarks();
    expect(session[LAUNCHER_SOURCE_KEY]).toBeUndefined();
  });
});

describe('LauncherManager toggle 语义', () => {
  it('Alt+.：书签视图已开 → 关闭；再按 → 重开', async () => {
    const { manager, created, removed } = rig();
    await manager.openBookmarks(); // 开
    await manager.openBookmarks(); // 关
    expect(created).toHaveLength(1);
    expect(removed).toEqual([100]);
    await manager.openBookmarks(); // 重开
    expect(created).toHaveLength(2);
  });

  it('Alt+, 只认精确的 wui.html#groups URL；与书签视图独立并存', async () => {
    const { manager, created, removed } = rig();
    await manager.openBookmarks(); // 书签视图窗口
    await manager.openGroups(); // groups 窗口：书签窗口不关，二者并存
    expect(created.map((c) => c.url)).toEqual([WUI_BASE, WUI_GROUPS]);
    expect(removed).toEqual([]);
    await manager.openGroups(); // 再按 Alt+, → 只关 groups 窗口
    expect(removed).toEqual([101]);
  });

  it('Alt+. 只关书签视图窗口，不关 #groups 窗口', async () => {
    const { manager, removed } = rig();
    await manager.openGroups();
    await manager.openBookmarks();
    await manager.openBookmarks(); // toggle 关书签
    expect(removed).toEqual([101]);
  });

  it('show()：已开则聚焦（不 toggle），未开则新建', async () => {
    const { manager, created, removed, focused } = rig();
    await manager.show();
    expect(created).toHaveLength(1);
    await manager.show();
    expect(created).toHaveLength(1); // 不新建
    expect(removed).toEqual([]); // 不关闭
    expect(focused).toEqual([100]);
  });
});

describe('LauncherManager openInSource', () => {
  it('在来源窗口建标签并加入来源组，随后关闭 wui 窗口', async () => {
    const r = rig({
      activeTab: { id: 1, windowId: 7, groupId: 42, url: 'https://a.example', index: 0 },
    });
    await r.manager.openBookmarks(); // 记录来源，wui windowId = 100
    await r.manager.openInSource('https://b.example', 100);
    expect(r.createdTabs).toEqual([{ windowId: 7, url: 'https://b.example', active: true }]);
    expect(r.grouped).toEqual([{ tabIds: [1001], groupId: 42 }]);
    expect(r.removed).toEqual([100]);
  });

  it('来源未分组则不入组；无来源记忆则在当前窗口建标签', async () => {
    const r = rig({
      activeTab: { id: 1, windowId: 7, groupId: UNGROUPED, url: 'https://a.example', index: 0 },
    });
    await r.manager.openBookmarks();
    await r.manager.openInSource('https://b.example', 100);
    expect(r.grouped).toEqual([]);

    const bare = rig();
    await bare.manager.openInSource('https://c.example', undefined);
    expect(bare.createdTabs).toEqual([{ url: 'https://c.example', active: true }]);
    expect(bare.removed).toEqual([]);
  });
});
