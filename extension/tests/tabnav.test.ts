import { describe, expect, it } from 'vitest';

import {
  buildGroupSequence,
  resolveTargetGroup,
  resolveTargetTab,
  UNGROUPED,
  type TabLike,
} from '../lib/tabnav';

/**
 * 标签组导航契约（vipper utils/tabnav.ts 移植）：
 * - 真实组按组内首个标签的位置排序；连续未分组标签构成隐式组；
 * - 切组/组内切标签均不环绕。
 */

const tab = (id: number, groupId: number): TabLike => ({ id, groupId });

describe('buildGroupSequence', () => {
  it('连续同组标签折叠为一个条目；未分组段是隐式组', () => {
    const seq = buildGroupSequence([
      tab(1, UNGROUPED),
      tab(2, UNGROUPED),
      tab(3, 10),
      tab(4, 10),
      tab(5, UNGROUPED),
      tab(6, 11),
    ]);
    expect(seq).toEqual([
      { groupId: null, tabIds: [1, 2] },
      { groupId: 10, tabIds: [3, 4] },
      { groupId: null, tabIds: [5] },
      { groupId: 11, tabIds: [6] },
    ]);
  });

  it('被真实组隔断的两段散标签是不同的隐式组', () => {
    const seq = buildGroupSequence([tab(1, UNGROUPED), tab(2, 10), tab(3, UNGROUPED)]);
    expect(seq.map((g) => g.groupId)).toEqual([null, 10, null]);
  });

  it('无 id 的标签被跳过', () => {
    const seq = buildGroupSequence([{ groupId: 10 }, tab(2, 10)]);
    expect(seq).toEqual([{ groupId: 10, tabIds: [2] }]);
  });
});

describe('resolveTargetGroup（不环绕）', () => {
  const seq = buildGroupSequence([
    tab(1, UNGROUPED),
    tab(2, 10),
    tab(3, 10),
    tab(4, 11),
  ]);

  it('前/后一个组', () => {
    expect(resolveTargetGroup(seq, 2, -1)?.groupId).toBeNull();
    expect(resolveTargetGroup(seq, 2, 1)?.groupId).toBe(11);
  });

  it('到达边界返回 null（不环绕）', () => {
    expect(resolveTargetGroup(seq, 1, -1)).toBeNull();
    expect(resolveTargetGroup(seq, 4, 1)).toBeNull();
  });

  it('当前标签不在序列中返回 null', () => {
    expect(resolveTargetGroup(seq, 99, 1)).toBeNull();
  });
});

describe('resolveTargetTab（组内，不跨组不环绕）', () => {
  const entry = { groupId: 10, tabIds: [2, 3, 4] };

  it('组内左/右移动', () => {
    expect(resolveTargetTab(entry, 3, -1)).toBe(2);
    expect(resolveTargetTab(entry, 3, 1)).toBe(4);
  });

  it('组内边界返回 null（不跨组、不环绕）', () => {
    expect(resolveTargetTab(entry, 2, -1)).toBeNull();
    expect(resolveTargetTab(entry, 4, 1)).toBeNull();
  });

  it('标签不在组内返回 null', () => {
    expect(resolveTargetTab(entry, 99, 1)).toBeNull();
  });
});
