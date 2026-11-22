/**
 * 静态文案 i18n（vipper 移植）：`data-zh`/`data-en` 切换文本、
 * `data-zh-ph`/`data-en-ph` 切换 placeholder。动态内容由各页面自行重渲染。
 */

import type { Lang } from './prefs';

export function applyStaticLang(lang: Lang, root: ParentNode = document): void {
  if (root === document) {
    document.documentElement.lang = lang === 'zh' ? 'zh-CN' : 'en';
  }
  root.querySelectorAll<HTMLElement>('[data-zh]').forEach((n) => {
    n.textContent = lang === 'zh' ? n.dataset.zh! : n.dataset.en!;
  });
  root.querySelectorAll<HTMLInputElement>('[data-zh-ph]').forEach((n) => {
    n.placeholder = lang === 'zh' ? n.dataset.zhPh! : n.dataset.enPh!;
  });
}
