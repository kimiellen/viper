import type { WuiView } from './wui-router';

/**
 * wui 键盘分层（vipper entrypoints/wui/main.ts:2137-2434 移植的判定层）：
 * 纯函数，不碰 DOM；wui/main.ts 的全局 keydown 监听把页面状态压成
 * `WuiKeyState` 喂进来，按返回的动作执行。
 *
 * Esc 分层（内层优先）：
 *   确认弹窗（模态，自行处理）→ 二级菜单 → 书签编辑态 → groups 表单 →
 *   groups 搜索 blur → 关窗口。
 */

export interface WuiKeyState {
  view: WuiView;
  /** 通用确认弹窗打开（模态：Esc 由弹窗自行 stopPropagation 处理） */
  confirmOpen: boolean;
  /** 多 URL 二级菜单打开（书签打开 / groups 加组共用的全局模态） */
  submenuOpen: boolean;
  /** 书签编辑态 */
  editing: boolean;
  /** groups 视图内表单/菜单打开（Wave 3 实体；壳恒为 false） */
  groupsFormOpen: boolean;
  /** groups 视图右侧搜索框聚焦 */
  groupsSearchFocused: boolean;
}

export type EscAction =
  /** 确认弹窗是模态：页面不动作（Esc 由弹窗自身处理） */
  | 'modal'
  /** 关闭多 URL 二级菜单 */
  | 'close-submenu'
  /** 退出书签编辑态 */
  | 'exit-edit'
  /** 关闭 groups 视图内表单/菜单 */
  | 'close-form'
  /** groups 搜索框 blur，焦点回 chips */
  | 'blur-search'
  /** 最外层：关闭 wui 窗口 */
  | 'close-window';

export function resolveEscape(state: WuiKeyState): EscAction {
  if (state.confirmOpen) return 'modal';
  if (state.submenuOpen) return 'close-submenu';
  if (state.editing) return 'exit-edit';
  if (state.view === 'groups') {
    if (state.groupsFormOpen) return 'close-form';
    if (state.groupsSearchFocused) return 'blur-search';
  }
  return 'close-window';
}

// ---------- 书签视图键位 ----------

export interface SlashKeyEvent {
  key: string;
  ctrlKey?: boolean;
  metaKey?: boolean;
  altKey?: boolean;
}

/**
 * 书签视图 '/' 快捷键：焦点不在输入控件（input/textarea/contentEditable）
 * 时劫持 '/' 聚焦搜索栏（'/' 本身不输入）；焦点已在输入控件时 '/' 是普通
 * 字符。带 Ctrl/Cmd/Alt 修饰的 '/' 不劫持（留给浏览器/系统快捷键）。
 */
export function slashFocusesSearch(event: SlashKeyEvent, inTextField: boolean): boolean {
  if (event.key !== '/' || event.ctrlKey || event.metaKey || event.altKey) return false;
  return !inTextField;
}

// ---------- groups 视图键位（Wave 2 壳：chips + 搜索框两层焦点） ----------

export interface GroupsKeyEvent {
  key: string;
  ctrlKey?: boolean;
  metaKey?: boolean;
}

export interface GroupsKeyContext {
  /** 右侧搜索框是否聚焦（false = chips 层） */
  searchFocused: boolean;
}

export type GroupsKeyAction =
  | { type: 'move-chip'; delta: -1 | 1 }
  | { type: 'open-group' }
  | { type: 'focus-search' }
  | { type: 'blur-search' }
  | { type: 'move-result'; delta: -1 | 1 }
  | { type: 'pick-result' };

/**
 * groups 视图按键 → 动作；返回 null = 不劫持（输入框正常输入等）。
 * Wave 2 壳只消费 move-chip / focus-search / blur-search；open-group、
 * move-result、pick-result 是 Wave 3 的挂载点（壳里无结果列表/组数据）。
 */
export function groupsKey(
  event: GroupsKeyEvent,
  ctx: GroupsKeyContext,
): GroupsKeyAction | null {
  if (event.key === '/' && (event.ctrlKey || event.metaKey)) {
    return ctx.searchFocused ? { type: 'blur-search' } : null;
  }
  if (ctx.searchFocused) {
    if (event.key === 'ArrowDown') return { type: 'move-result', delta: 1 };
    if (event.key === 'ArrowUp') return { type: 'move-result', delta: -1 };
    if (event.key === 'Enter') return { type: 'pick-result' };
    return null; // 搜索框内其余键（含 '/'）是普通输入
  }
  if (event.key === 'ArrowLeft') return { type: 'move-chip', delta: -1 };
  if (event.key === 'ArrowRight') return { type: 'move-chip', delta: 1 };
  if (event.key === '/') return { type: 'focus-search' };
  if (event.key === 'Enter') return { type: 'open-group' };
  return null;
}
