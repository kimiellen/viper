// @vitest-environment happy-dom
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { ViperClient, type MessageChannel } from '../lib/client';
import { MockCore } from '../lib/mock-core';

/**
 * 真实 wui 入口的过滤器契约：书签数据走 MockCore，浏览器 API 只在
 * `wxt/browser` 边界替换。重开用例重新求值 main.ts，但保留同一个
 * storage.session，模拟 Alt+. 关窗后重新创建页面。
 */

const state = vi.hoisted(() => ({
  channel: null as MessageChannel | null,
  local: new Map<string, unknown>(),
  session: new Map<string, unknown>(),
  openedUrls: [] as string[],
}));

vi.mock('wxt/browser', () => {
  const area = (data: Map<string, unknown>) => ({
    get(key: string | null) {
      if (key === null) return Promise.resolve(Object.fromEntries(data));
      return Promise.resolve({ [key]: data.get(key) });
    },
    set(items: Record<string, unknown>) {
      for (const [key, value] of Object.entries(items)) data.set(key, value);
      return Promise.resolve();
    },
    remove(keys: string | string[]) {
      for (const key of [keys].flat()) data.delete(key);
      return Promise.resolve();
    },
  });
  return {
    browser: {
      storage: { local: area(state.local), session: area(state.session) },
      runtime: {
        sendMessage(message: {
          type?: string;
          url?: string;
          request?: Parameters<MessageChannel['call']>[0];
        }) {
          if (message?.type === 'core-request') return state.channel!.call(message.request!);
          if (message?.type === 'viper:open-url' && message.url) state.openedUrls.push(message.url);
          return Promise.resolve(undefined);
        },
        onMessage: { addListener: () => {} },
        getURL: (path: string) => `chrome-extension://test${path}`,
      },
      windows: { create: () => Promise.resolve({ id: 1 }) },
      tabs: { create: () => Promise.resolve({ id: 1 }) },
    },
  };
});

const html = readFileSync(resolve(process.cwd(), 'entrypoints/wui/index.html'), 'utf8');
const bodyMatch = html.match(/<body>([\s\S]*)<\/body>/)?.[1];
if (!bodyMatch) throw new Error('wui index.html has no body');
const body = bodyMatch.replace(/<script\b[^>]*>[\s\S]*?<\/script>/g, '');

function mountPage(): void {
  document.body.innerHTML = body;
  document.documentElement.dataset.view = 'bookmarks';
}

async function fixture(): Promise<MockCore> {
  const core = new MockCore({ paired: true });
  const client = new ViperClient(core.channel());
  await client.create('pw');
  for (const [title, tag, link] of [
    ['alpha only', 'alpha', 'one'],
    ['beta only', 'beta', 'two'],
  ] as const) {
    const response = await client.createBookmark({
      title,
      remarks: '',
      tags: [{ name: tag, color: 'blue' }],
      linkedInfos: [{ name: link, value: `${link} value` }],
      urls: [{ url: `https://${tag}.example`, match: 'host' }],
    });
    expect(response.result).toBe('bookmark-created');
    core.advanceTime(1_000);
  }
  const empty = await client.createBookmark({
    title: 'neither',
    remarks: '',
    tags: [],
    linkedInfos: [],
    urls: [{ url: 'https://neither.example', match: 'host' }],
  });
  expect(empty.result).toBe('bookmark-created');
  return core;
}

async function openWui(
  core: MockCore,
  expectedTitles = ['alpha only', 'beta only', 'neither'],
): Promise<void> {
  state.channel = core.channel();
  mountPage();
  await import('../entrypoints/wui/main');
  await vi.waitFor(() => {
    expect(new Set(resultTitles())).toEqual(new Set(expectedTitles));
    expect(document.querySelectorAll('#tag-filter-pop input[type="checkbox"]')).toHaveLength(2);
    expect(document.querySelectorAll('#link-filter-pop input[type="checkbox"]')).toHaveLength(2);
  });
}

function closeWui(): void {
  window.dispatchEvent(new Event('pagehide'));
}

async function reopenWui(core: MockCore, expectedTitles: string[]): Promise<void> {
  closeWui();
  vi.resetModules();
  await openWui(core, expectedTitles);
}

function setOption(pop: string, name: string, checked = true): void {
  const labels = [...document.querySelectorAll<HTMLLabelElement>(`#${pop} label`)];
  const label = labels.find((item) => item.textContent === name);
  expect(label, `${pop} should contain ${name}`).toBeDefined();
  const input = label!.querySelector('input')!;
  input.checked = checked;
  input.dispatchEvent(new Event('change', { bubbles: true }));
}

function optionChecked(pop: string, name: string): boolean {
  const labels = [...document.querySelectorAll<HTMLLabelElement>(`#${pop} label`)];
  return labels.find((item) => item.textContent === name)!.querySelector('input')!.checked;
}

function resultTitles(): string[] {
  return [...document.querySelectorAll('#results-body tr')].map(
    (row) => row.querySelector('td:nth-child(2)')?.textContent ?? '',
  );
}

function groupResultTitles(): string[] {
  return [...document.querySelectorAll('#gp-results .gp-result-title')].map(
    (item) => item.textContent ?? '',
  );
}

function selectResult(title: string): void {
  const row = [...document.querySelectorAll<HTMLTableRowElement>('#results-body tr')].find(
    (item) => item.querySelector('td:nth-child(2)')?.textContent === title,
  );
  expect(row, `results should contain ${title}`).toBeDefined();
  row!.click();
}

async function bookmarkTimes(core: MockCore, title: string) {
  const response = await new ViperClient(core.channel()).list();
  if (response.result !== 'list') throw new Error('list failed');
  const bookmark = response.bookmarks.find((item) => item.title === title);
  if (!bookmark) throw new Error(`missing bookmark ${title}`);
  return { used: bookmark.last_used_at, updated: bookmark.updated_at };
}

beforeEach(() => {
  vi.resetModules();
  state.local.clear();
  state.session.clear();
  state.openedUrls.length = 0;
  state.channel = null;
  // happy-dom 未提供浏览器全局 Option 构造器；保留 main.ts 使用的 DOM 语义。
  vi.stubGlobal('Option', function (
    text: string,
    value: string,
    defaultSelected: boolean,
    selected: boolean,
  ) {
    const option = document.createElement('option');
    option.text = text;
    option.value = value;
    option.defaultSelected = defaultSelected;
    option.selected = selected;
    return option;
  });
});

afterEach(() => {
  closeWui();
  vi.unstubAllGlobals();
});

describe('wui TAGS/LINS 多选与重开恢复', () => {
  it('TAGS 多选按 OR 匹配任一标签', async () => {
    const core = await fixture();
    await openWui(core);

    setOption('tag-filter-pop', 'alpha');
    expect(resultTitles()).toEqual(['alpha only']);
    setOption('tag-filter-pop', 'beta');
    expect(new Set(resultTitles())).toEqual(new Set(['alpha only', 'beta only']));
  });

  it('LINS 多选按 OR 匹配任一关联信息', async () => {
    const core = await fixture();
    await openWui(core);

    setOption('link-filter-pop', 'one');
    expect(resultTitles()).toEqual(['alpha only']);
    setOption('link-filter-pop', 'two');
    expect(new Set(resultTitles())).toEqual(new Set(['alpha only', 'beta only']));
  });

  it('重开 wui 恢复 TAGS/LINS 勾选和筛选结果', async () => {
    const core = await fixture();
    await openWui(core);
    setOption('tag-filter-pop', 'alpha');
    setOption('link-filter-pop', 'one');
    expect(resultTitles()).toEqual(['alpha only']);

    await reopenWui(core, ['alpha only']);

    expect(optionChecked('tag-filter-pop', 'alpha')).toBe(true);
    expect(optionChecked('tag-filter-pop', 'beta')).toBe(false);
    expect(optionChecked('link-filter-pop', 'one')).toBe(true);
    expect(optionChecked('link-filter-pop', 'two')).toBe(false);
    expect(resultTitles()).toEqual(['alpha only']);
  });

  it('按 lastUsedAt 降序，TAGS/LINS 过滤和 groups 保持顺序', async () => {
    const core = await fixture();
    await openWui(core);
    expect(resultTitles()).toEqual(['neither', 'beta only', 'alpha only']);
    expect(groupResultTitles()).toEqual(['neither', 'beta only', 'alpha only']);

    setOption('tag-filter-pop', 'alpha');
    setOption('tag-filter-pop', 'beta');
    setOption('link-filter-pop', 'one');
    setOption('link-filter-pop', 'two');
    expect(resultTitles()).toEqual(['beta only', 'alpha only']);
    expect(groupResultTitles()).toEqual(['beta only', 'alpha only']);
  });

  it('保存修改刷新 lastUsedAt，并在过滤结果与 groups 中置顶', async () => {
    const core = await fixture();
    await openWui(core);
    setOption('tag-filter-pop', 'alpha');
    setOption('tag-filter-pop', 'beta');
    setOption('link-filter-pop', 'one');
    setOption('link-filter-pop', 'two');
    const before = await bookmarkTimes(core, 'alpha only');

    selectResult('alpha only');
    await vi.waitFor(() => {
      expect(document.querySelector('#contents-view [title="编辑"]')).not.toBeNull();
    });
    document.querySelector<HTMLButtonElement>('#contents-view [title="编辑"]')!.click();
    await vi.waitFor(() => expect(document.querySelector('#edit-save')).not.toBeNull());
    document.querySelector<HTMLTextAreaElement>('#edit-remarks')!.value = 'changed';
    core.advanceTime(60_000);
    document.querySelector<HTMLButtonElement>('#edit-save')!.click();

    await vi.waitFor(() => expect(resultTitles()).toEqual(['alpha only', 'beta only']));
    expect(groupResultTitles()).toEqual(['alpha only', 'beta only']);
    const after = await bookmarkTimes(core, 'alpha only');
    expect(after.used).toBeGreaterThan(before.used);
    expect(after.updated).toBeGreaterThan(before.updated);
  });

  it('回车在浏览器打开网站后，当前过滤结果与 groups 立即重排', async () => {
    const core = await fixture();
    await openWui(core);
    setOption('tag-filter-pop', 'alpha');
    setOption('tag-filter-pop', 'beta');
    const before = await bookmarkTimes(core, 'alpha only');
    selectResult('alpha only');
    document.querySelector<HTMLInputElement>('#search')!.focus();
    core.advanceTime(60_000);

    document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }));

    await vi.waitFor(() => expect(state.openedUrls).toContain('https://alpha.example'));
    expect(resultTitles()).toEqual(['alpha only', 'beta only']);
    expect(groupResultTitles()).toEqual(['alpha only', 'beta only']);
    expect((await bookmarkTimes(core, 'alpha only')).used).toBeGreaterThan(before.used);
  });
});
