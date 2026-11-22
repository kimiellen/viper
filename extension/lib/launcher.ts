import { computeLauncherSize, type DisplayLike, type WindowLike } from './launcher-size';
import { UNGROUPED } from './tabnav';

/**
 * wui 弹窗生命周期管理（vipper background.ts:72-147 移植）：单 wui 页面
 * 三个视图（# 书签 / #groups 标签组 / 页内解锁覆盖层）共用一个 popup 窗。
 *
 * - `chrome.windows.create({type:'popup', focused:true})`，不传 left/top
 *   （Chrome 默认居中）；尺寸按来源窗口所在显示器的 workArea×5/6，
 *   clamp [900×600, 1600×900]（见 launcher-size.ts）；
 * - Alt+. / Alt+, 纯 toggle：找到对应 URL 的窗口就关，否则新建。
 *   书签视图匹配精确的 `wui.html`，groups 视图匹配精确的
 *   `wui.html#groups`——两个窗口可并存（vipper 同款）；
 * - `show()`（锁定态 autofill 引导）只聚焦不 toggle，避免把解锁页关掉；
 * - 无 blur 自动关窗：失焦后靠再按一次快捷键或 wui 内 Esc 关闭；
 * - 开窗前把来源 tab 的 windowId/groupId 记入 storage.session，供
 *   `openInSource()` 在来源窗口（来源组）开标签后关掉 wui 弹窗；
 * - 不依赖 chrome.*：全部 API 由构造注入，测试用 fake 驱动。
 */

/** storage.session 里来源 tab 记忆的 key（service worker 可回收，不依赖内存态） */
export const LAUNCHER_SOURCE_KEY = 'launcherSource';

export interface LauncherSource {
  windowId: number;
  groupId: number | null;
}

interface WindowInfo extends WindowLike {
  id?: number;
  tabs?: Array<{ url?: string }>;
}

interface ActiveTab {
  windowId?: number;
  groupId: number;
  url?: string;
}

/** The slices of chrome.* the manager needs (injectable for tests). */
export interface LauncherDeps {
  windows: {
    getAll(): Promise<WindowInfo[]>;
    getLastFocused(): Promise<WindowLike>;
    create(options: {
      url: string;
      type: 'popup';
      width: number;
      height: number;
      focused: boolean;
    }): Promise<{ id?: number } | undefined>;
    remove(windowId: number): Promise<void>;
    update(windowId: number, info: { focused: boolean }): Promise<unknown>;
  };
  tabs: {
    queryActive(): Promise<ActiveTab[]>;
    create(options: { windowId?: number; url: string; active: boolean }): Promise<{ id?: number }>;
    group(options: { tabIds: number[]; groupId: number }): Promise<unknown>;
  };
  session: {
    get(key: string): Promise<unknown>;
    set(key: string, value: unknown): Promise<void>;
    remove(key: string): Promise<void>;
  };
  /** chrome.system.display.getInfo（可能抛错 → 回退默认尺寸） */
  displays(): Promise<DisplayLike[]>;
  /** 视图 → wui URL（'bookmarks' → wui.html；'groups' → wui.html#groups） */
  wuiUrl(view: 'bookmarks' | 'groups'): string;
}

export class LauncherManager {
  constructor(private readonly deps: LauncherDeps) {}

  /** Alt+.：toggle 书签视图（wui.html）。 */
  async openBookmarks(): Promise<void> {
    const existing = await this.findWindow(this.deps.wuiUrl('bookmarks'));
    if (existing?.id !== undefined) {
      await this.deps.windows.remove(existing.id);
      return;
    }
    await this.create('bookmarks');
  }

  /** Alt+,：toggle groups 视图（wui.html#groups）。 */
  async openGroups(): Promise<void> {
    const existing = await this.findWindow(this.deps.wuiUrl('groups'));
    if (existing?.id !== undefined) {
      await this.deps.windows.remove(existing.id);
      return;
    }
    await this.create('groups');
  }

  /** 锁定态引导：已开则聚焦（不 toggle），未开则新建书签视图。 */
  async show(): Promise<void> {
    const existing = await this.findWindow(this.deps.wuiUrl('bookmarks'));
    if (existing?.id !== undefined) {
      try {
        await this.deps.windows.update(existing.id, { focused: true });
      } catch {
        // headless 等场景不支持聚焦时忽略
      }
      return;
    }
    await this.create('bookmarks');
  }

  /**
   * 回车打开书签：在来源窗口建标签（来源组非空则入组），随后关掉 wui
   * 弹窗（senderWindowId 由 onMessage 的 sender.tab.windowId 提供）。
   */
  async openInSource(url: string, senderWindowId: number | undefined): Promise<void> {
    const source = (await this.deps.session.get(LAUNCHER_SOURCE_KEY)) as
      | LauncherSource
      | undefined;
    const tab = await this.deps.tabs.create({
      ...(source ? { windowId: source.windowId } : {}),
      url,
      active: true,
    });
    if (source?.groupId != null && tab.id !== undefined) {
      try {
        await this.deps.tabs.group({ tabIds: [tab.id], groupId: source.groupId });
      } catch {
        // 来源组可能已不存在（被 Ungroup）——标签已建好，入组失败无害
      }
    }
    if (senderWindowId !== undefined) {
      await this.deps.windows.remove(senderWindowId).catch(() => undefined);
    }
  }

  /** 精确 URL 匹配（vipper：书签与 #groups 各自独立判定，可并存）。 */
  private async findWindow(url: string): Promise<WindowInfo | undefined> {
    return (await this.deps.windows.getAll()).find((w) => w.tabs?.some((t) => t.url === url));
  }

  private async create(view: 'bookmarks' | 'groups'): Promise<void> {
    await this.rememberSource();
    const { width, height } = await this.size();
    await this.deps.windows.create({
      url: this.deps.wuiUrl(view),
      type: 'popup',
      width,
      height,
      focused: true,
    });
  }

  /** 记录来源 tab；来源是 wui 自身（含 #groups）则不覆盖。 */
  private async rememberSource(): Promise<void> {
    const wuiBase = this.deps.wuiUrl('bookmarks');
    const [source] = await this.deps.tabs.queryActive();
    if (source?.windowId === undefined || source.url?.startsWith(wuiBase)) return;
    await this.deps.session.set(LAUNCHER_SOURCE_KEY, {
      windowId: source.windowId,
      groupId: source.groupId === UNGROUPED ? null : source.groupId,
    } satisfies LauncherSource);
  }

  private async size(): Promise<{ width: number; height: number }> {
    let displays: DisplayLike[] = [];
    try {
      displays = await this.deps.displays();
    } catch {
      // 权限缺失或平台不支持 → 回退默认尺寸
    }
    let source: WindowLike | undefined;
    try {
      source = await this.deps.windows.getLastFocused();
    } catch {
      // headless 等场景无焦点窗口
    }
    return computeLauncherSize(displays, source);
  }
}
