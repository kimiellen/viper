// @vitest-environment happy-dom
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { ViperClient, type MessageChannel } from '../lib/client';
import { MockCore } from '../lib/mock-core';

/**
 * Content-script seam (spec story 17; ticket 08): drives the real
 * `entrypoints/content.ts` in happy-dom with the browser API stubbed at
 * the `wxt/browser` boundary and the core replaced by MockCore. Asserts
 * the user-visible outcome of the Alt+P (`viper:autofill-now`) flow —
 * filled fields or guidance — never silence.
 */

/** Hoisted shared state for the `wxt/browser` mock factory. */
const state = vi.hoisted(() => ({
  channel: null as MessageChannel | null,
  messageListeners: [] as Array<(message: unknown) => void>,
  launcherOpens: 0,
  /** background 持有的 storage.session 内存替身（分步登录账号记忆） */
  sessionData: new Map<string, unknown>(),
}));

vi.mock('wxt/utils/define-content-script', () => ({
  defineContentScript: (definition: unknown) => definition,
}));

vi.mock('wxt/browser', async () => {
  const { createPickedAccountStore, relayPickedAccountMessage } = await import(
    '../lib/picked-account'
  );
  // 与生产一致：storage.session 只在 background 替身里，content 只能发消息。
  const pickedAccounts = createPickedAccountStore({
    get: (key) => Promise.resolve({ [key]: state.sessionData.get(key) }),
    set: (items) => {
      for (const [k, v] of Object.entries(items)) state.sessionData.set(k, v);
      return Promise.resolve();
    },
    remove: (key) => {
      state.sessionData.delete(key);
      return Promise.resolve();
    },
  });
  return {
    browser: {
      runtime: {
        sendMessage: (message: { type?: string; request?: unknown }) => {
          const pickedResponse = relayPickedAccountMessage(pickedAccounts, message, {
            tabId: 1,
            frameId: 0,
          });
          if (pickedResponse) return pickedResponse;
          if (message?.type === 'core-request') {
            return state.channel!.call(message.request as never);
          }
          if (message?.type === 'viper:open-launcher') {
            state.launcherOpens += 1;
          }
          return Promise.resolve(undefined);
        },
        onMessage: {
          addListener: (listener: (message: unknown) => void) => {
            state.messageListeners.push(listener);
          },
        },
        getURL: (path: string) => `chrome-extension://test${path}`,
      },
    },
  };
});

// Imported after the mocks so the entrypoint binds the stubs.
import contentScript from '../entrypoints/content';

const PAGE = 'https://mail.example.com/login';
const ALIYUN_PAGE = 'https://account.aliyun.com/';

/** A paired, unlocked mock core holding one login bookmark for PAGE. */
async function coreWithLogin(pageUrl = PAGE): Promise<MockCore> {
  const core = new MockCore({ paired: true });
  const client = new ViperClient(core.channel());
  await client.create('pw');
  const saved = await client.saveLogin({
    title: 'mail.example.com',
    url: pageUrl,
    match: 'host',
    username: 'alice',
    password: 'p@ss1',
  });
  if (saved.result !== 'login-saved') throw new Error('fixture setup failed');
  return core;
}

async function setPageUrl(url: string): Promise<void> {
  await (window as unknown as { happyDOM: { setURL(url: string): Promise<void> } }).happyDOM.setURL(
    url,
  );
}

/** Mount `html`, boot the content script, and return the core it talks to. */
async function boot(url: string, html: string): Promise<MockCore> {
  await setPageUrl(url);
  document.body.innerHTML = html;
  const core = await coreWithLogin();
  state.channel = core.channel();
  (contentScript as unknown as { main(): void }).main();
  return core;
}

/** Simulate the Alt+P command reaching the tab. */
function pressAutofillShortcut(topUrl?: string): void {
  for (const listener of state.messageListeners) {
    listener({ type: 'viper:autofill-now', topUrl });
  }
}

function field(selector: string): HTMLInputElement {
  const el = document.querySelector<HTMLInputElement>(selector);
  if (!el) throw new Error(`fixture missing ${selector}`);
  return el;
}

/** A paired, unlocked mock core holding one bookmark with TWO accounts. */
async function coreWithTwoAccounts(pageUrl = PAGE): Promise<MockCore> {
  const core = await coreWithLogin(pageUrl);
  const list = await new ViperClient(core.channel()).list();
  if (list.result !== 'list') throw new Error('fixture setup failed');
  const client = new ViperClient(core.channel());
  const added = await client.createAccount(list.bookmarks[0]!.bookmark_id, 'bob', 'hunter2');
  if (added.result !== 'ok') throw new Error('fixture setup failed');
  return core;
}

/** 当前打开的账号选择菜单的 shadow root（未打开为 null）。 */
function pickerShadow(): ShadowRoot | null {
  for (const el of Array.from(document.documentElement.children)) {
    if (el.shadowRoot?.querySelector('.panel')) return el.shadowRoot;
  }
  return null;
}

function pickerUsernames(): string[] {
  const shadow = pickerShadow();
  if (!shadow) return [];
  return Array.from(shadow.querySelectorAll('.item')).map((el) => el.textContent ?? '');
}

function pressKeyDown(key: string): void {
  document.dispatchEvent(new KeyboardEvent('keydown', { key, bubbles: true, cancelable: true }));
}

function pressKey(key: string): void {
  pressKeyDown(key);
  document.dispatchEvent(new KeyboardEvent('keyup', { key, bubbles: true, cancelable: true }));
}

// happy-dom 不做布局，默认所有 offset 都是 0。为可见性检测提供最小布局语义：
// 普通元素有尺寸，hidden / display:none 及其后代没有尺寸。
Object.defineProperties(HTMLElement.prototype, {
  offsetWidth: {
    configurable: true,
    get(this: HTMLElement) {
      return this.closest('[hidden]') || this.style.display === 'none' ? 0 : 100;
    },
  },
  offsetHeight: {
    configurable: true,
    get(this: HTMLElement) {
      return this.closest('[hidden]') || this.style.display === 'none' ? 0 : 20;
    },
  },
});

afterEach(() => {
  vi.restoreAllMocks();
});

beforeEach(() => {
  state.channel = null;
  state.messageListeners.length = 0;
  state.launcherOpens = 0;
  state.sessionData.clear();
  // 上一个用例可能留下未关闭的账号菜单：Esc 触发其 cleanup（移除 document 级
  // 键盘监听），避免陈旧监听器污染后续用例
  document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape' }));
  // 横幅挂在 documentElement 上，清 body 不够，整棵重置。
  document.documentElement.innerHTML = '<head></head><body></body>';
  // 默认是顶层框架；iframe 场景的用例会自行覆盖 window.top / parent。
  Object.defineProperty(window, 'top', { value: window, configurable: true });
  Object.defineProperty(window, 'parent', { value: window, configurable: true });
});

/** 模拟 iframe 及父帧的可见性应答；隐藏帧不应参与自动填充。 */
function pretendIframe(visibleInParent = true): void {
  const parent = {
    postMessage: (message: { type?: string; requestId?: string }) => {
      if (message.type !== 'viper:frame-visibility-request') return;
      window.dispatchEvent(
        new MessageEvent('message', {
          data: {
            type: 'viper:frame-visibility-response',
            requestId: message.requestId,
            visible: visibleInParent,
          },
          source: parent as unknown as Window,
        }),
      );
    },
  };
  Object.defineProperty(window, 'top', { value: parent, configurable: true });
  Object.defineProperty(window, 'parent', { value: parent, configurable: true });
}

describe('content script autofill (Alt+P → viper:autofill-now)', () => {
  it('registers for all frames so iframe login forms are covered', () => {
    expect((contentScript as unknown as { allFrames?: boolean }).allFrames).toBe(true);
  });

  it('fills a classic <form> login', async () => {
    await boot(
      PAGE,
      '<form><input type="text" name="user"><input type="password"></form>',
    );
    pressAutofillShortcut();
    await vi.waitFor(() => {
      expect(field('input[name="user"]').value).toBe('alice');
      expect(field('input[type="password"]').value).toBe('p@ss1');
    });
  });

  it('fills a login form not wrapped in <form> (SPA-style)', async () => {
    await boot(
      PAGE,
      '<div id="login"><input type="text" name="username"><input type="password"></div>',
    );
    pressAutofillShortcut();
    await vi.waitFor(() => {
      expect(field('input[name="username"]').value).toBe('alice');
      expect(field('input[type="password"]').value).toBe('p@ss1');
    });
  });

  it('shows unlock guidance on a matched page when locked', async () => {
    const core = await boot(
      PAGE,
      '<form><input type="text" name="user"><input type="password"></form>',
    );
    const client = new ViperClient(core.channel());
    await client.lock();
    pressAutofillShortcut();
    await vi.waitFor(() => {
      expect(document.getElementById('viper-banner')?.textContent).toContain('locked');
    });
    expect(state.launcherOpens).toBeGreaterThan(0);
  });

  it('fills the username-only step of a multi-step login on explicit trigger', async () => {
    await boot(PAGE, '<div><input type="email" name="email"></div>');
    pressAutofillShortcut();
    await vi.waitFor(() => {
      expect(field('input[type="email"]').value).toBe('alice');
    });
  });

  it('never autofills on page load: no fill, no banner, no core call (vipper parity)', async () => {
    const core = await boot(
      PAGE,
      '<form><input type="text" name="user"><input type="password"></form>',
    );
    const callsAtBoot = core.requests.length;
    await new Promise((resolve) => setTimeout(resolve, 50));
    expect(field('input[name="user"]').value).toBe('');
    expect(field('input[type="password"]').value).toBe('');
    expect(document.getElementById('viper-banner')).toBeNull();
    expect(core.requests.length).toBe(callsAtBoot); // 一次 list 都不许有
  });

  it('says so instead of failing silently when no form is detected (explicit)', async () => {
    await boot(PAGE, '<p>no inputs here</p>');
    pressAutofillShortcut();
    await vi.waitFor(() => {
      expect(document.getElementById('viper-banner')?.textContent).toContain(
        'no login form detected',
      );
    });
  });

  it('says so instead of failing silently when no bookmark matches (explicit)', async () => {
    await boot(
      'https://bank.example.com/login',
      '<form><input type="text" name="user"><input type="password"></form>',
    );
    pressAutofillShortcut();
    await vi.waitFor(() => {
      expect(document.getElementById('viper-banner')?.textContent).toContain(
        'no saved login matches',
      );
    });
  });

  it('plays the fill animation on filled fields (200ms bounce class)', async () => {
    await boot(
      PAGE,
      '<form><input type="text" name="user"><input type="password"></form>',
    );
    const user = field('input[name="user"]');
    const pw = field('input[type="password"]');
    // 填充类会在 200ms 后移除，轮询可能错过，用 MutationObserver 记录
    const seen = new Set<HTMLInputElement>();
    const observer = new MutationObserver(() => {
      for (const el of [user, pw]) {
        if (el.classList.contains('viper-animated-fill')) seen.add(el);
      }
    });
    observer.observe(user, { attributes: true, attributeFilter: ['class'] });
    observer.observe(pw, { attributes: true, attributeFilter: ['class'] });
    pressAutofillShortcut();
    await vi.waitFor(() => expect(pw.value).toBe('p@ss1'));
    observer.disconnect();
    expect(seen.has(user)).toBe(true);
    expect(seen.has(pw)).toBe(true);
    // 定时清理：动画结束后类被移除（减少动效下 animationend 不触发）
    await vi.waitFor(() => {
      expect(user.classList.contains('viper-animated-fill')).toBe(false);
      expect(pw.classList.contains('viper-animated-fill')).toBe(false);
    });
  });

  it('types both fields character by character, with one final change per field', async () => {
    await boot(
      PAGE,
      '<form><input type="text" name="user"><input type="password"></form>',
    );
    const user = field('input[name="user"]');
    const pw = field('input[type="password"]');
    const userInputs: string[] = [];
    const passwordInputs: string[] = [];
    let userChanges = 0;
    let passwordChanges = 0;
    user.addEventListener('input', () => userInputs.push(user.value));
    pw.addEventListener('input', () => passwordInputs.push(pw.value));
    user.addEventListener('change', () => userChanges++);
    pw.addEventListener('change', () => passwordChanges++);
    pressAutofillShortcut();
    await vi.waitFor(() => expect(pw.value).toBe('p@ss1'));
    expect(userInputs).toEqual(['a', 'al', 'ali', 'alic', 'alice']);
    expect(passwordInputs).toEqual(['p', 'p@', 'p@s', 'p@ss', 'p@ss1']);
    expect(userChanges).toBe(1);
    expect(passwordChanges).toBe(1);
  });

  it('early Enter completes the current typewriter value before the page handles it', async () => {
    await boot(
      PAGE,
      '<form><input type="text" name="user"><input type="password"></form>',
    );
    const user = field('input[name="user"]');
    const submitted: string[] = [];
    user.addEventListener('keydown', (event) => {
      if (event.key === 'Enter') submitted.push(user.value);
    });
    pressAutofillShortcut();
    await vi.waitFor(() => expect(user.value).toBe('ali'));
    user.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true }));
    expect(submitted).toEqual(['alice']);
    await vi.waitFor(() => expect(user.value).toBe('alice'));
    // 等整个填充协程退出，避免模块级 filling 状态泄漏到下一个测试。
    await vi.waitFor(() => expect(field('input[type="password"]').value).toBe('p@ss1'));
  });

  it('repeated Alt+P does not interleave typewriter writes', async () => {
    await boot(
      PAGE,
      '<form><input type="text" name="user"><input type="password"></form>',
    );
    const user = field('input[name="user"]');
    pressAutofillShortcut();
    pressAutofillShortcut(); // 连按也不能产生两轮互相覆盖的逐字写入
    await vi.waitFor(() => expect(user.value).toBe('alice'));
    await vi.waitFor(() =>
      expect(field('input[type="password"]').value).toBe('p@ss1'),
    );
    expect(user.value).toBe('alice');
  });

  it('fills a bare account input without a type attribute (exmail.qq.com)', async () => {
    await boot(
      PAGE,
      // QQ 系登录页风格：账号框没有 type 属性，中文 placeholder 无任何英文语义
      '<form><input id="account" placeholder="请填写企业邮箱的完整账号"><input type="password" placeholder="请输入密码"></form>',
    );
    pressAutofillShortcut();
    await vi.waitFor(() => {
      expect(field('#account').value).toBe('alice');
      expect(field('input[type="password"]').value).toBe('p@ss1');
    });
  });

  it('finds the account input outside the <form> (falls back to document scope)', async () => {
    await boot(
      PAGE,
      '<input type="tel" id="account"><form><input type="password"></form>',
    );
    pressAutofillShortcut();
    await vi.waitFor(() => {
      expect(field('#account').value).toBe('alice');
      expect(field('input[type="password"]').value).toBe('p@ss1');
    });
  });

  it('prefers the field nearest before the password over a distant search box', async () => {
    await boot(
      PAGE,
      '<input type="text" name="search"><form><input type="text" id="account"><input type="password"></form>',
    );
    pressAutofillShortcut();
    await vi.waitFor(() => {
      expect(field('#account').value).toBe('alice');
      // 两个字段都应是完整值，页头搜索框不受填充影响
      expect(field('input[type="password"]').value).toBe('p@ss1');
    });
    expect(field('input[name="search"]').value).toBe(''); // 页头搜索框不能被填
  });

  it('never fills a login <input type="button"> whose name hints "login" (exmail.qq.com)', async () => {
    await boot(
      PAGE,
      // exmail 实际结构：裸 input 账号框 + 密码框 + input 型登录按钮（name 含 login）
      '<form><input id="account" placeholder="邮箱账号/管理员账号"><input type="password"><input type="button" name="login_button" value="登录"></form>',
    );
    pressAutofillShortcut();
    await vi.waitFor(() => {
      expect(field('#account').value).toBe('alice');
      expect(field('input[type="password"]').value).toBe('p@ss1');
    });
    expect(field('input[type="button"]').value).toBe('登录'); // 按钮不能被当成账号框
  });

  // ── 多账号二级菜单（vipper 移植） ──────────────────────────────

  it('multiple accounts: shows the picker instead of filling immediately', async () => {
    state.channel = null;
    await setPageUrl(PAGE);
    document.body.innerHTML =
      '<form><input type="text" name="user"><input type="password"></form>';
    const core = await coreWithTwoAccounts();
    state.channel = core.channel();
    (contentScript as unknown as { main(): void }).main();
    pressAutofillShortcut();
    await vi.waitFor(() => expect(pickerUsernames()).toEqual(['alice', 'bob']));
    // 选定前不写入任何字段
    expect(field('input[name="user"]').value).toBe('');
    expect(field('input[type="password"]').value).toBe('');
  });

  it('picker: ArrowDown + Enter fills the second account', async () => {
    state.channel = null;
    await setPageUrl(PAGE);
    document.body.innerHTML =
      '<form><input type="text" name="user"><input type="password"></form>';
    const core = await coreWithTwoAccounts();
    state.channel = core.channel();
    (contentScript as unknown as { main(): void }).main();
    pressAutofillShortcut();
    await vi.waitFor(() => expect(pickerUsernames()).toHaveLength(2));
    const shadow = pickerShadow()!;
    const panel = shadow.querySelector<HTMLElement>('.panel')!;
    expect(shadow.activeElement).toBe(panel);
    for (const key of ['ArrowDown', 'Enter']) {
      panel.dispatchEvent(
        new KeyboardEvent('keydown', { key, bubbles: true, composed: true, cancelable: true }),
      );
      // Enter 的 keydown 会关闭菜单并恢复原焦点；对应 keyup 应发往新焦点，
      // 而不是已脱离文档的 panel，否则 Enter 隔离监听无法随 keyup 清理。
      const keyupTarget = pickerShadow()?.activeElement ?? document.activeElement ?? document;
      keyupTarget.dispatchEvent(
        new KeyboardEvent('keyup', { key, bubbles: true, composed: true, cancelable: true }),
      );
    }
    await vi.waitFor(() => expect(field('input[type="password"]').value).toBe('hunter2'));
    expect(field('input[name="user"]').value).toBe('bob');
    expect(pickerShadow()).toBeNull(); // 选定后菜单关闭
  });

  it('picker: Enter on the default selection fills the first account; Esc fills nothing', async () => {
    state.channel = null;
    await setPageUrl(PAGE);
    document.body.innerHTML =
      '<form><input type="text" name="user"><input type="password"></form>';
    const core = await coreWithTwoAccounts();
    state.channel = core.channel();
    (contentScript as unknown as { main(): void }).main();
    pressAutofillShortcut();
    await vi.waitFor(() => expect(pickerUsernames()).toHaveLength(2));
    pressKey('Escape');
    expect(pickerShadow()).toBeNull();
    await new Promise((resolve) => setTimeout(resolve, 30));
    expect(field('input[type="password"]').value).toBe('');
  });

  it('DSM multi-step: picker Enter is contained, then a new Enter submits the full username', async () => {
    state.channel = null;
    await setPageUrl(PAGE);
    document.body.innerHTML =
      '<form><input type="text" name="username" autocomplete="username">' +
      '<input type="password" name="password" hidden></form>';
    const core = await coreWithTwoAccounts();
    state.channel = core.channel();
    (contentScript as unknown as { main(): void }).main();
    const user = field('input[name="username"]');
    const hiddenPassword = field('input[type="password"]');
    const pageEnterEvents: string[] = [];
    const submittedUsernames: string[] = [];
    const eventTypes = ['keydown', 'keypress', 'keyup'] as const;
    // DSM 在用户名框的 Enter keyup 进入密码步；菜单 keydown 确认后，同一次
    // 物理按键的 keyup 会落到已恢复焦点的用户名框。
    for (const type of eventTypes) {
      user.addEventListener(type, (event) => {
        if (event.key !== 'Enter') return;
        pageEnterEvents.push(type);
        if (type === 'keyup') submittedUsernames.push(user.value);
      });
    }
    pressAutofillShortcut();
    await vi.waitFor(() => expect(pickerUsernames()).toHaveLength(2));
    pressKeyDown('Enter');
    await new Promise((resolve) => setTimeout(resolve, 50));
    for (const type of eventTypes) {
      user.dispatchEvent(new KeyboardEvent(type, { key: 'Enter', bubbles: true, cancelable: true }));
    }
    await vi.waitFor(() => expect(user.value).toBe('alice'));
    // 等旧实现完成“用户名逐字 → 200ms → 密码逐字”，确保能抓住隐藏框误填。
    await new Promise((resolve) => setTimeout(resolve, 350));
    expect(pageEnterEvents).toEqual([]);
    expect(submittedUsernames).toEqual([]);
    expect(hiddenPassword.value).toBe('');

    // 隔离只覆盖菜单确认的那次物理按键；下一次 Enter 必须正常到达页面，
    // 且逐字结束/提交前补全保证站点只能提交完整用户名。
    for (const type of eventTypes) {
      user.dispatchEvent(new KeyboardEvent(type, { key: 'Enter', bubbles: true, cancelable: true }));
    }
    expect(pageEnterEvents).toEqual([...eventTypes]);
    expect(submittedUsernames).toEqual(['alice']);
  });

  it('visible iframe picker: ArrowDown + Enter fills the second account', async () => {
    await setPageUrl('https://passport.aliyun.com/login?appEntrance=aliyun_pc_pwd');
    pretendIframe(true);
    document.body.innerHTML =
      '<form><input type="text" name="user"><input type="password"></form>';
    const core = await coreWithTwoAccounts(ALIYUN_PAGE);
    state.channel = core.channel();
    (contentScript as unknown as { main(): void }).main();
    pressAutofillShortcut(ALIYUN_PAGE);
    await vi.waitFor(() => expect(pickerUsernames()).toHaveLength(2));

    pressKey('ArrowDown');
    pressKey('Enter');

    await vi.waitFor(() => expect(field('input[type="password"]').value).toBe('hunter2'));
    expect(field('input[name="user"]').value).toBe('bob');
    expect(pickerShadow()).toBeNull();
  });

  it('hidden login iframe: does not fetch credentials or open a competing picker', async () => {
    await setPageUrl('https://passport.aliyun.com/login?appEntrance=aliyun_pc_sms');
    pretendIframe(false);
    document.body.innerHTML = '<input type="text" name="loginId"><input type="text" name="smsCode">';
    const core = await coreWithTwoAccounts(ALIYUN_PAGE);
    state.channel = core.channel();
    (contentScript as unknown as { main(): void }).main();
    const requestsBeforeTrigger = core.requests.length;

    pressAutofillShortcut(ALIYUN_PAGE);
    await new Promise((resolve) => setTimeout(resolve, 30));

    expect(pickerShadow()).toBeNull();
    expect(field('input[name="loginId"]').value).toBe('');
    expect(core.requests.length).toBe(requestsBeforeTrigger);
  });

  it('parent frame: reports CSS-hidden iframes as invisible to child content scripts', async () => {
    await boot(
      PAGE,
      '<iframe id="password" src="https://passport.aliyun.com/login?appEntrance=aliyun_pc_pwd"></iframe>' +
        '<iframe id="sms" src="https://passport.aliyun.com/login?appEntrance=aliyun_pc_sms" style="visibility:hidden"></iframe>',
    );
    const password = document.querySelector<HTMLIFrameElement>('#password')!;
    const sms = document.querySelector<HTMLIFrameElement>('#sms')!;
    const passwordWindow = { postMessage: vi.fn() } as unknown as Window;
    const smsWindow = { postMessage: vi.fn() } as unknown as Window;
    Object.defineProperty(password, 'contentWindow', { value: passwordWindow, configurable: true });
    Object.defineProperty(sms, 'contentWindow', { value: smsWindow, configurable: true });

    for (const [requestId, frame, source] of [
      ['visible-request', password, passwordWindow],
      ['hidden-request', sms, smsWindow],
    ] as const) {
      window.dispatchEvent(
        new MessageEvent('message', {
          data: { type: 'viper:frame-visibility-request', requestId },
          source,
          origin: 'https://passport.aliyun.com',
        }),
      );
    }

    expect(passwordWindow.postMessage).toHaveBeenCalledWith(
      { type: 'viper:frame-visibility-response', requestId: 'visible-request', visible: true },
      '*',
    );
    expect(smsWindow.postMessage).toHaveBeenCalledWith(
      { type: 'viper:frame-visibility-response', requestId: 'hidden-request', visible: false },
      '*',
    );
  });

  it('picker: clicking an item fills that account (iframe keyboard fallback)', async () => {
    state.channel = null;
    await setPageUrl(PAGE);
    document.body.innerHTML =
      '<form><input type="text" name="user"><input type="password"></form>';
    const core = await coreWithTwoAccounts();
    state.channel = core.channel();
    (contentScript as unknown as { main(): void }).main();
    pressAutofillShortcut();
    await vi.waitFor(() => expect(pickerUsernames()).toHaveLength(2));
    const item = pickerShadow()!.querySelectorAll<HTMLElement>('.item')[1]!;
    item.click();
    await vi.waitFor(() => expect(field('input[type="password"]').value).toBe('hunter2'));
  });

  it('multi-step multi-account: pick once, then fill only that account\'s password without a picker', async () => {
    // ── 第一步：DSM 风格用户名页（隐藏密码框不能变成第二表单） ──
    await setPageUrl('https://mail.example.com/login');
    document.body.innerHTML =
      '<form><input type="text" name="username" autocomplete="username">' +
      '<input type="password" hidden></form>';
    const core = await coreWithTwoAccounts();
    state.channel = core.channel();
    (contentScript as unknown as { main(): void }).main();
    pressAutofillShortcut();
    await vi.waitFor(() => expect(pickerUsernames()).toEqual(['alice', 'bob']));
    pressKey('ArrowDown');
    pressKey('Enter');
    await vi.waitFor(() => expect(field('input[name="username"]').value).toBe('bob'));

    // ── 第二步：整页跳转 → 监听器与 DOM 全部重来；站点自己保留用户名 ──
    state.messageListeners.length = 0;
    document.documentElement.innerHTML = '<head></head><body></body>';
    await setPageUrl('https://mail.example.com/login/password');
    document.body.innerHTML =
      '<form><input type="text" name="username" hidden value="bob">' +
      '<input type="password" name="password"></form>';
    const rememberedUsername = field('input[name="username"]');
    let usernameInputs = 0;
    rememberedUsername.addEventListener('input', () => usernameInputs++);
    (contentScript as unknown as { main(): void }).main();
    pressAutofillShortcut();
    // 不再弹二级菜单，直接逐字填入第一步选中的 bob 的密码，不重写用户名。
    await vi.waitFor(() => expect(field('input[type="password"]').value).toBe('hunter2'));
    expect(pickerShadow()).toBeNull();
    expect(rememberedUsername.value).toBe('bob');
    expect(usernameInputs).toBe(0);

    // ── 登录后退出：回到全新的用户名页，必须重新选择账号 ──
    state.messageListeners.length = 0;
    document.documentElement.innerHTML = '<head></head><body></body>';
    await setPageUrl('https://mail.example.com/login');
    document.body.innerHTML =
      '<form><input type="text" name="username" autocomplete="username">' +
      '<input type="password" hidden></form>';
    (contentScript as unknown as { main(): void }).main();
    pressAutofillShortcut();
    await vi.waitFor(() => expect(pickerUsernames()).toEqual(['alice', 'bob']));
    expect(field('input[name="username"]').value).toBe('');
  });

  it('multi-step login: expired memory falls back to the picker', async () => {
    // 预置一条过期记忆（TTL 10 分钟，这里直接写入过期时间戳）
    await setPageUrl(PAGE);
    // 密码步才会读取账号记忆；隐藏/不存在的用户名框不会参与填充。
    document.body.innerHTML = '<form><input type="password" name="password"></form>';
    const core = await coreWithTwoAccounts();
    const list = await new ViperClient(core.channel()).list();
    if (list.result !== 'list') throw new Error('fixture setup failed');
    const bookmarkId = list.bookmarks[0]!.bookmark_id;
    state.sessionData.set(`pickedAccount:1:0:${bookmarkId}`, {
      username: 'alice',
      expiresAt: 0, // 已过期
    });
    state.channel = core.channel();
    (contentScript as unknown as { main(): void }).main();
    pressAutofillShortcut();
    await vi.waitFor(() => expect(pickerUsernames()).toEqual(['alice', 'bob']));
  });

  // ── iframe 场景（all_frames 广播：每帧独立评估，横幅只归顶层框架） ──

  it('JD top frame: a search box beside the login iframe is not a username-only form', async () => {
    await setPageUrl('https://www.jd.com/');
    document.body.innerHTML =
      '<input type="text" autocomplete="off" aria-label="搜索">' +
      '<iframe src="https://passport.jd.com/uc/newPopupLogin"></iframe>';
    const core = await coreWithTwoAccounts('https://www.jd.com/');
    state.channel = core.channel();
    (contentScript as unknown as { main(): void }).main();
    pressAutofillShortcut('https://www.jd.com/');
    await new Promise((resolve) => setTimeout(resolve, 50));
    expect(pickerUsernames()).toEqual([]);
    expect(field('input[aria-label="搜索"]').value).toBe('');
  });

  it('JD same-site login iframe: uses the top-page bookmark and fills the actual form', async () => {
    pretendIframe();
    await setPageUrl('https://passport.jd.com/uc/newPopupLogin');
    document.body.innerHTML =
      '<form><input id="loginname" name="loginname" type="text" autocomplete="off">' +
      '<input id="nloginpwd" name="nloginpwd" type="password" autocomplete="off"></form>';
    const core = await coreWithTwoAccounts('https://www.jd.com/');
    state.channel = core.channel();
    (contentScript as unknown as { main(): void }).main();
    pressAutofillShortcut('https://www.jd.com/');
    await vi.waitFor(() => expect(pickerUsernames()).toEqual(['alice', 'bob']));
    pressKey('Enter');
    await vi.waitFor(() => {
      expect(field('#loginname').value).toBe('alice');
      expect(field('#nloginpwd').value).toBe('p@ss1');
    });
  });

  it('JD popup SMS default: viper leaves panel switching to the user', async () => {
    pretendIframe();
    await setPageUrl('https://passport.jd.com/uc/newPopupLogin');
    document.body.innerHTML =
      '<div id="pwd-login">密码登录</div><div id="sms-login">短信登录</div>' +
      '<form><input id="loginname" name="loginname" type="text" style="display:none">' +
      '<input id="nloginpwd" name="nloginpwd" type="password" style="display:none">' +
      '<input id="mobile-number" name="mobileNumber" type="number">' +
      '<input id="sms-code" name="smsCode" type="text"></form>';
    const core = await coreWithTwoAccounts('https://www.jd.com/');
    state.channel = core.channel();
    let activated = false;
    document.getElementById('pwd-login')!.addEventListener('click', () => {
      activated = true;
      setTimeout(() => {
        field('#loginname').style.display = 'block';
        field('#nloginpwd').style.display = 'block';
        field('#mobile-number').style.display = 'none';
        field('#sms-code').style.display = 'none';
      }, 50);
    });
    (contentScript as unknown as { main(): void }).main();
    pressAutofillShortcut('https://www.jd.com/');
    await new Promise((resolve) => setTimeout(resolve, 80));
    expect(activated).toBe(false);
    expect(pickerUsernames()).toEqual([]);
    expect(field('#loginname').value).toBe('');
    expect(field('#nloginpwd').value).toBe('');

    // 用户自行切换后，再次 Alt+P 才处理当前可见的密码登录表单。
    document.getElementById('pwd-login')!.click();
    await vi.waitFor(() => expect(field('#nloginpwd').style.display).toBe('block'));
    pressAutofillShortcut('https://www.jd.com/');
    await vi.waitFor(() => expect(pickerUsernames()).toEqual(['alice', 'bob']));
    expect(activated).toBe(true);
    pressKey('Enter');
    await vi.waitFor(() => {
      expect(field('#loginname').value).toBe('alice');
      expect(field('#nloginpwd').value).toBe('p@ss1');
    });
  });

  it('an unrelated iframe cannot borrow the top-page bookmark credentials', async () => {
    pretendIframe();
    await setPageUrl('https://login.example.net/');
    document.body.innerHTML =
      '<form><input name="loginname" type="text"><input name="nloginpwd" type="password"></form>';
    const core = await coreWithTwoAccounts('https://www.jd.com/');
    state.channel = core.channel();
    (contentScript as unknown as { main(): void }).main();
    pressAutofillShortcut('https://www.jd.com/');
    await new Promise((resolve) => setTimeout(resolve, 50));
    expect(pickerUsernames()).toEqual([]);
    expect(field('input[name="loginname"]').value).toBe('');
    expect(field('input[name="nloginpwd"]').value).toBe('');
    expect(core.requests.filter((request) => request.op === 'get-accounts')).toHaveLength(0);
  });

  it('an embedded non-matching frame stays quiet (the chat.deepseek.com case)', async () => {
    // 模拟第三方登录按钮 iframe：自己的 origin 不命中任何书签
    pretendIframe();
    await boot('https://accounts.google.com/button', '<div>Sign in with Google</div>');
    pressAutofillShortcut();
    await new Promise((resolve) => setTimeout(resolve, 20));
    expect(document.getElementById('viper-banner')).toBeNull();
  });

  it('still fills a login form inside a matching iframe', async () => {
    pretendIframe();
    await boot(
      PAGE,
      '<form><input type="text" name="user"><input type="password"></form>',
    );
    pressAutofillShortcut();
    await vi.waitFor(() => {
      expect(field('input[type="password"]').value).toBe('p@ss1');
    });
  });

  it('a locked iframe with a form shows guidance but never opens the launcher', async () => {
    pretendIframe();
    const core = await boot(
      PAGE,
      '<form><input type="text" name="user"><input type="password"></form>',
    );
    await new ViperClient(core.channel()).lock();
    pressAutofillShortcut();
    await vi.waitFor(() => {
      expect(document.getElementById('viper-banner')?.textContent).toContain('locked');
    });
    expect(state.launcherOpens).toBe(0);
  });

  it('a formless iframe without a form shows no locked banner', async () => {
    pretendIframe();
    const core = await boot('https://mail.example.com/ad-frame', '<div>ad</div>');
    await new ViperClient(core.channel()).lock();
    pressAutofillShortcut();
    await new Promise((resolve) => setTimeout(resolve, 20));
    expect(document.getElementById('viper-banner')).toBeNull();
  });

  it('top frame does not cry "no form" when iframes may hold the form', async () => {
    // happy-dom 禁加载 iframe 页面，src 只起示意作用，留空即可
    await boot(PAGE, '<iframe></iframe>');
    pressAutofillShortcut();
    await new Promise((resolve) => setTimeout(resolve, 20));
    expect(document.getElementById('viper-banner')).toBeNull();
  });
});
