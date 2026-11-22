import { describe, expect, it } from 'vitest';

import type { ListBookmark } from '../lib/protocol';
import { filterBookmarks } from '../lib/search';

function bm(partial: Partial<ListBookmark> & { title: string }): ListBookmark {
  return {
    bookmark_id: partial.bookmark_id ?? partial.title,
    remarks: '',
    status: 'active',
    tags: [],
    linked_infos: [],
    urls: [],
    accounts: [],
    records: [],
    created_at: 1,
    updated_at: 1,
    last_used_at: 1,
    ...partial,
  };
}

describe('filterBookmarks（vipper 拼音检索移植）', () => {
  const list = [
    bm({ title: '工作邮箱', remarks: 'corp mail', last_used_at: 1 }),
    bm({ title: 'bank', urls: [{ url: 'https://bank.example.com', match: 'host' }], last_used_at: 3 }),
    bm({ title: 'github', remarks: '代码托管', last_used_at: 2 }),
  ];

  it('空查询返回全部，按 lastUsedAt 降序', () => {
    const out = filterBookmarks(list, '');
    expect(out.map((b) => b.title)).toEqual(['bank', 'github', '工作邮箱']);
  });

  it('直接子串：标题 / 备注 / url', () => {
    expect(filterBookmarks(list, 'bank').map((b) => b.title)).toEqual(['bank']);
    expect(filterBookmarks(list, 'corp').map((b) => b.title)).toEqual(['工作邮箱']);
    expect(filterBookmarks(list, 'bank.example').map((b) => b.title)).toEqual(['bank']);
    expect(filterBookmarks(list, '代码').map((b) => b.title)).toEqual(['github']);
  });

  it('拼音首拼与全拼命中标题/备注', () => {
    // 工作邮箱 → gzyx（首拼）/ gongzuoyouxiang（全拼）
    expect(filterBookmarks(list, 'gzyx').map((b) => b.title)).toEqual(['工作邮箱']);
    expect(filterBookmarks(list, 'gongzuo').map((b) => b.title)).toEqual(['工作邮箱']);
    // 代码托管 → dmtg / daimatuoguan
    expect(filterBookmarks(list, 'dmtg').map((b) => b.title)).toEqual(['github']);
    expect(filterBookmarks(list, 'tuoguan').map((b) => b.title)).toEqual(['github']);
  });

  it('未命中返回空；查询大小写不敏感', () => {
    expect(filterBookmarks(list, 'zzzz')).toEqual([]);
    expect(filterBookmarks(list, 'BANK').map((b) => b.title)).toEqual(['bank']);
  });
});
