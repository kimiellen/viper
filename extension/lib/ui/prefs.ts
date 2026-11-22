import { browser } from 'wxt/browser';

/**
 * UI 偏好（vipper Settings→general 的 viper 侧持久化）：主题、语言与
 * 生成器规则。与 vault 无关，存 chrome.storage.local；页面加载时读取。
 */

export type Theme = 'dark' | 'light' | 'system';
export type Lang = 'zh' | 'en';

export interface UiPrefs {
  theme: Theme;
  lang: Lang;
  genWordLen: number;
  genDigitLen: number;
  genPassLen: number;
  genPassSymbols: boolean;
}

const KEY = 'ui:prefs';

const DEFAULTS: UiPrefs = {
  theme: 'dark',
  lang: 'zh',
  genWordLen: 10,
  genDigitLen: 2,
  genPassLen: 16,
  genPassSymbols: true,
};

export async function loadPrefs(): Promise<UiPrefs> {
  const got = (await browser.storage.local.get(KEY))[KEY] as Partial<UiPrefs> | undefined;
  return { ...DEFAULTS, ...(got ?? {}) };
}

export async function savePrefs(patch: Partial<UiPrefs>): Promise<void> {
  const current = await loadPrefs();
  await browser.storage.local.set({ [KEY]: { ...current, ...patch } satisfies UiPrefs });
}

const systemLight = window.matchMedia('(prefers-color-scheme: light)');

/** 主题应用：light（显式或 system 命中）→ <html data-theme="light">。 */
export function applyTheme(theme: Theme): void {
  const light = theme === 'light' || (theme === 'system' && systemLight.matches);
  if (light) document.documentElement.setAttribute('data-theme', 'light');
  else document.documentElement.removeAttribute('data-theme');
}

/** system 主题跟随系统切换（监听一次，各页面共享模块级单例）。 */
export function watchSystemTheme(getTheme: () => Theme): void {
  systemLight.addEventListener('change', () => {
    if (getTheme() === 'system') applyTheme('system');
  });
}
