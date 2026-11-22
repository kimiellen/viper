import { describe, expect, it } from 'vitest';

import { viewFromHash, WuiRouter, type WuiView } from '../lib/wui-router';

/**
 * wui 单页三视图路由契约（vipper wui 同构）：
 * - `#` / 空 hash → 书签视图；
 * - `#groups` → 标签组视图；
 * - 未知 hash → 书签视图（容错）；
 * - 解锁是页内覆盖层，不参与 hash 路由。
 */

describe('viewFromHash', () => {
  it('空 hash / # → 书签视图', () => {
    expect(viewFromHash('')).toBe('bookmarks');
    expect(viewFromHash('#')).toBe('bookmarks');
  });

  it('#groups → 标签组视图', () => {
    expect(viewFromHash('#groups')).toBe('groups');
  });

  it('未知 hash → 书签视图', () => {
    expect(viewFromHash('#nope')).toBe('bookmarks');
    expect(viewFromHash('#groups/extra')).toBe('bookmarks');
  });
});

describe('WuiRouter', () => {
  it('初始 hash 决定初始视图，onView 立即回调一次', () => {
    const seen: WuiView[] = [];
    const router = new WuiRouter({ initialHash: '#groups', onView: (v) => seen.push(v) });
    expect(router.view).toBe('groups');
    expect(seen).toEqual(['groups']);
  });

  it('navigate 切换视图；同视图重复 navigate 不重复回调', () => {
    const seen: WuiView[] = [];
    const router = new WuiRouter({ initialHash: '', onView: (v) => seen.push(v) });
    router.navigate('#groups');
    router.navigate('#groups');
    router.navigate('#');
    expect(router.view).toBe('bookmarks');
    expect(seen).toEqual(['bookmarks', 'groups', 'bookmarks']);
  });

  it('未知 hash 归一到书签视图', () => {
    const router = new WuiRouter({ initialHash: '#groups', onView: () => {} });
    router.navigate('#whatever');
    expect(router.view).toBe('bookmarks');
  });
});
