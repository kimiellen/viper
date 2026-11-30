import { describe, expect, it } from 'vitest';

import { groupsKey, resolveEscape, slashFocusesSearch, type WuiKeyState } from '../lib/wui-keys';

/**
 * wui 键盘分层契约（vipper entrypoints/wui/main.ts:2137-2434 移植）：
 * Esc 逐层退出——二级菜单 → 编辑态 → groups 表单/搜索 → 关窗口；
 * 确认弹窗是模态（自行处理 Esc）；
 * groups 视图键位（Wave 2 壳）：←/→ chips、'/' 聚焦搜索、Ctrl+/ 回 chips、
 * Esc 逐层。
 */

const base: WuiKeyState = {
  view: 'bookmarks',
  confirmOpen: false,
  submenuOpen: false,
  editing: false,
  groupsFormOpen: false,
  groupsSearchFocused: false,
};

describe('resolveEscape（Esc 分层，内层优先）', () => {
  it('确认弹窗打开 → 模态自理（页面不动作）', () => {
    expect(resolveEscape({ ...base, confirmOpen: true, submenuOpen: true })).toBe('modal');
  });

  it('二级菜单 → 关菜单（书签与 groups 视图同款全局模态）', () => {
    expect(resolveEscape({ ...base, submenuOpen: true })).toBe('close-submenu');
    expect(resolveEscape({ ...base, view: 'groups', submenuOpen: true })).toBe('close-submenu');
  });

  it('书签编辑态 → 退出编辑（不劫持其他键）', () => {
    expect(resolveEscape({ ...base, editing: true })).toBe('exit-edit');
  });

  it('书签视图无内层状态 → 关窗口', () => {
    expect(resolveEscape(base)).toBe('close-window');
  });

  it('groups 视图：表单 → 关表单；搜索聚焦 → blur 回 chips；否则关窗口', () => {
    expect(resolveEscape({ ...base, view: 'groups', groupsFormOpen: true })).toBe('close-form');
    expect(resolveEscape({ ...base, view: 'groups', groupsSearchFocused: true })).toBe(
      'blur-search',
    );
    expect(resolveEscape({ ...base, view: 'groups' })).toBe('close-window');
  });

  it('内层优先于外层：编辑态优先于关窗口', () => {
    expect(resolveEscape({ ...base, editing: true, groupsFormOpen: true })).toBe('exit-edit');
  });
});

describe('slashFocusesSearch（书签视图 / 聚焦搜索栏）', () => {
  it('焦点不在输入控件 → 劫持 / 聚焦搜索栏', () => {
    expect(slashFocusesSearch({ key: '/' }, false)).toBe(true);
  });

  it('焦点在输入控件 → / 是普通字符', () => {
    expect(slashFocusesSearch({ key: '/' }, true)).toBe(false);
  });

  it('带 Ctrl/Cmd/Alt 修饰的 / 不劫持（留给系统/浏览器）', () => {
    expect(slashFocusesSearch({ key: '/', ctrlKey: true }, false)).toBe(false);
    expect(slashFocusesSearch({ key: '/', metaKey: true }, false)).toBe(false);
    expect(slashFocusesSearch({ key: '/', altKey: true }, false)).toBe(false);
  });

  it('其他键不劫持', () => {
    expect(slashFocusesSearch({ key: 'a' }, false)).toBe(false);
    expect(slashFocusesSearch({ key: 'Enter' }, false)).toBe(false);
  });
});

describe('groupsKey（groups 视图键位，Wave 2 壳）', () => {
  it('←/→ 在 chips 上移动选中组', () => {
    expect(groupsKey({ key: 'ArrowLeft' }, { searchFocused: false })).toEqual({
      type: 'move-chip',
      delta: -1,
    });
    expect(groupsKey({ key: 'ArrowRight' }, { searchFocused: false })).toEqual({
      type: 'move-chip',
      delta: 1,
    });
  });

  it("/ 聚焦搜索框；搜索框内 / 是普通字符", () => {
    expect(groupsKey({ key: '/' }, { searchFocused: false })).toEqual({ type: 'focus-search' });
    expect(groupsKey({ key: '/' }, { searchFocused: true })).toBeNull();
  });

  it('搜索框内 Ctrl+/（或 Cmd+/）blur 回 chips', () => {
    expect(groupsKey({ key: '/', ctrlKey: true }, { searchFocused: true })).toEqual({
      type: 'blur-search',
    });
    expect(groupsKey({ key: '/', metaKey: true }, { searchFocused: true })).toEqual({
      type: 'blur-search',
    });
    // chips 上 Ctrl+/ 无意义
    expect(groupsKey({ key: '/', ctrlKey: true }, { searchFocused: false })).toBeNull();
  });

  it('搜索框内 ↑/↓ 移动结果选中（Wave 3 挂真实结果列表）', () => {
    expect(groupsKey({ key: 'ArrowDown' }, { searchFocused: true })).toEqual({
      type: 'move-result',
      delta: 1,
    });
    expect(groupsKey({ key: 'ArrowUp' }, { searchFocused: true })).toEqual({
      type: 'move-result',
      delta: -1,
    });
  });

  it('chips 上 Enter 打开选中组；搜索框内 Enter 选中结果', () => {
    expect(groupsKey({ key: 'Enter' }, { searchFocused: false })).toEqual({ type: 'open-group' });
    expect(groupsKey({ key: 'Enter' }, { searchFocused: true })).toEqual({ type: 'pick-result' });
  });

  it('chips 上其他键不劫持', () => {
    expect(groupsKey({ key: 'a' }, { searchFocused: false })).toBeNull();
    expect(groupsKey({ key: 'ArrowDown' }, { searchFocused: false })).toBeNull();
  });
});
