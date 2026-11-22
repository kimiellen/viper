/**
 * wui 单页视图路由（vipper entrypoints/wui 同构）：单 HTML 页面按 hash
 * 切视图——`#`（空）= 书签视图，`#groups` = 标签组视图；解锁是页内全屏
 * 覆盖层，不参与 hash 路由。
 *
 * DOM 胶水（隐藏/显示 page div、写 data-view）留在 wui/main.ts 的
 * onView 回调里；本模块只做"hash → 视图"的判定与去重分发。
 */

export type WuiView = 'bookmarks' | 'groups';

/** hash → 视图；未知 hash 归一到书签视图。 */
export function viewFromHash(hash: string): WuiView {
  return hash === '#groups' ? 'groups' : 'bookmarks';
}

export class WuiRouter {
  private current: WuiView;

  constructor(
    private readonly deps: {
      initialHash: string;
      onView: (view: WuiView) => void;
    },
  ) {
    this.current = viewFromHash(deps.initialHash);
    deps.onView(this.current);
  }

  get view(): WuiView {
    return this.current;
  }

  /** hash 变化入口（hashchange 监听 / 程序化导航）；同视图不重复分发。 */
  navigate(hash: string): void {
    const next = viewFromHash(hash);
    if (next === this.current) return;
    this.current = next;
    this.deps.onView(next);
  }
}
