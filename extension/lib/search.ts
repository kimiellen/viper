/**
 * 检索（vipper utils/search.ts 移植）：直接子串 + 中文拼音（首拼 / 全拼）。
 *
 * 拼音转换只在这里发生，且本模块只允许页面层（manage 等）引用——
 * pinyin-pro 词典约 140KB gzip，不能进入 service worker 包。
 *
 * 与 lib/manage-model.ts 的 matchesQuery 的关系：matchesQuery 是
 * DOM-free 模型的保守子串匹配（含 locked 状态搜索的既有测试）；
 * 本模块是 wui 结果表的完整检索（多拼音、按 lastUsedAt 降序）。
 */

import { pinyin } from 'pinyin-pro';

import type { ListBookmark } from './protocol';

interface PinyinHaystack {
  first: string;
  full: string;
}

/** 按文本缓存转换结果：条目量小，搜索时同一 title/remarks 只转换一次 */
const haystacks = new Map<string, PinyinHaystack>();

function haystack(text: string): PinyinHaystack {
  let h = haystacks.get(text);
  if (!h) {
    // nonZh: 'removed'：拼音串只保留汉字读音，英文/标点仍由直接子串匹配覆盖
    h = {
      first: pinyin(text, { pattern: 'first', toneType: 'none', type: 'array', nonZh: 'removed' })
        .join('')
        .toLowerCase(),
      full: pinyin(text, { toneType: 'none', type: 'array', nonZh: 'removed', v: true })
        .join('')
        .toLowerCase(),
    };
    haystacks.set(text, h);
  }
  return h;
}

/** 拼音查询归一化：ü 归一为 v，其余只保留小写字母数字（空格/标点不参与拼音匹配） */
const pinyinQuery = (q: string) => q.toLowerCase().replace(/ü/g, 'v').replace(/[^a-z0-9]/g, '');

/**
 * 书签列表检索：标题/备注/tag/关联信息/URL/记录名直接包含查询串，
 * 或标题/备注的拼音首拼/全拼命中；空查询返回全部（按 lastUsedAt 降序）。
 */
export function filterBookmarks(bookmarks: ListBookmark[], query: string): ListBookmark[] {
  const sorted = [...bookmarks].sort((a, b) => b.last_used_at - a.last_used_at);
  const q = query.trim().toLowerCase();
  if (!q) return sorted;
  const qp = pinyinQuery(q);
  return sorted.filter((b) => {
    const direct =
      b.title.toLowerCase().includes(q) ||
      b.remarks.toLowerCase().includes(q) ||
      b.tags.some((t) => t.name.toLowerCase().includes(q)) ||
      b.linked_infos.some(
        (l) => l.name.toLowerCase().includes(q) || l.value.toLowerCase().includes(q),
      ) ||
      b.urls.some((u) => u.url.toLowerCase().includes(q)) ||
      b.records.some((r) => r.name.toLowerCase().includes(q));
    if (direct || !qp) return direct;
    return [b.title, b.remarks].some((text) => {
      const h = haystack(text);
      return h.first.includes(qp) || h.full.includes(qp);
    });
  });
}
