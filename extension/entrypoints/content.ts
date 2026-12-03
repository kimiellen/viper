import { browser } from 'wxt/browser';
import { defineContentScript } from 'wxt/utils/define-content-script';

import { autofillForUrl, resolveAutofillUrl } from '../lib/autofill';
import { ViperClient, type MessageChannel } from '../lib/client';
import { createPickedAccountClient } from '../lib/picked-account';
import type { AccountCredentials, Request, Response } from '../lib/protocol';
import { interceptLogin, type CapturedLogin } from '../lib/save-intercept';

import '../assets/fill-animation.css';

/**
 * Content script (spec story 17; ticket 08): the thin DOM adapter for
 * autofill + save interception. All matching/message logic lives in
 * `lib/url-match.ts`, `lib/autofill.ts`, and `lib/save-intercept.ts`
 * (unit-tested without a DOM); this file only detects login forms, moves
 * values in and out of fields, and renders the prompt/guidance banners.
 *
 * No side channels: every read/write goes through the background's core
 * relay; nothing is persisted in extension-local state — captured
 * credentials live only in the transient prompt closure.
 */

/** Relays protocol requests to the background's SessionController. */
class BackgroundChannel implements MessageChannel {
  async call(request: Request): Promise<Response> {
    return (await browser.runtime.sendMessage({
      type: 'core-request',
      request,
    })) as Response;
  }
}

interface LoginForm {
  username: HTMLInputElement | null;
  password: HTMLInputElement | null;
}

/** 账号框候选（vipper 口径）：只收文本类输入框。name 模糊匹配绝不能进选择器——
 *  否则 <input type="button" name="login_button"> 这种登录按钮会变成候选
 *  （exmail 案例：账号被填进按钮）；name 语义只在候选内部做排序提示。 */
const USERNAME_SELECTOR =
  'input[autocomplete="username"], input[autocomplete="email"], input[type="email"], input[type="text"], input[type="tel"], input:not([type])';

/** name/id/placeholder/aria-label 里的账号语义提示词（vipper 移植） */
const USERNAME_HINT_RE = /user|email|login|account|phone|name/i;

/** 部分站点会放 0 尺寸的隐藏框作诱饵（如 163 邮箱），填充只认可见字段 */
function isVisible(el: HTMLElement): boolean {
  // happy-dom 等无布局环境也应至少尊重显式隐藏语义；浏览器再补几何判定。
  if (el.hidden || el.closest('[hidden]')) return false;
  const style = getComputedStyle(el);
  if (style.display === 'none' || style.visibility === 'hidden' || style.visibility === 'collapse') {
    return false;
  }
  return !!(el.offsetWidth || el.offsetHeight || el.getClientRects().length);
}

const FRAME_VISIBILITY_REQUEST = 'viper:frame-visibility-request';
const FRAME_VISIBILITY_RESPONSE = 'viper:frame-visibility-response';
const FRAME_VISIBILITY_TIMEOUT_MS = 200;

interface FrameVisibilityMessage {
  type?: unknown;
  requestId?: unknown;
  visible?: unknown;
}

let frameVisibilityResponderInstalled = false;

/** 每个帧都为直接子帧应答可见性；只比较 WindowProxy，不读取跨域文档。 */
function installFrameVisibilityResponder(): void {
  if (frameVisibilityResponderInstalled) return;
  frameVisibilityResponderInstalled = true;
  window.addEventListener('message', (event) => {
    const data = event.data as FrameVisibilityMessage | null;
    if (data?.type !== FRAME_VISIBILITY_REQUEST || typeof data.requestId !== 'string') return;
    const frame = Array.from(document.querySelectorAll('iframe')).find(
      (candidate) => candidate.contentWindow === event.source,
    );
    if (!frame) return;
    // 响应仅包含布局状态，不含书签或凭据；'*' 可覆盖跨域及 sandbox 的 null origin。
    frame.contentWindow?.postMessage(
      {
        type: FRAME_VISIBILITY_RESPONSE,
        requestId: data.requestId,
        visible: isVisible(frame),
      },
      '*',
    );
  });
}

let nextFrameVisibilityRequestId = 0;

/**
 * 子帧无法读取跨域 frameElement；阿里云等页面会把整个登录 iframe 设为
 * visibility:hidden，但帧内输入框仍有尺寸。弹菜单前必须让父帧排除这些
 * 隐藏登录区，否则多个菜单竞争焦点，键盘会落到用户看不见的菜单上。
 */
function isFrameVisibleInParent(): Promise<boolean> {
  if (isTopFrame()) return Promise.resolve(true);
  return new Promise((resolve) => {
    const requestId = `viper:${++nextFrameVisibilityRequestId}`;
    // 父帧尚未注入时超时放行，保留原有自动填充能力；正常应答只需短消息往返。
    const timeout = setTimeout(() => finish(true), FRAME_VISIBILITY_TIMEOUT_MS);
    const onMessage = (event: MessageEvent) => {
      if (event.source !== window.parent) return;
      const data = event.data as FrameVisibilityMessage | null;
      if (data?.type !== FRAME_VISIBILITY_RESPONSE || data.requestId !== requestId) return;
      finish(data.visible === true);
    };
    function finish(visible: boolean): void {
      clearTimeout(timeout);
      window.removeEventListener('message', onMessage);
      resolve(visible);
    }
    window.addEventListener('message', onMessage);
    window.parent.postMessage({ type: FRAME_VISIBILITY_REQUEST, requestId }, '*');
  });
}

function usernameHinted(el: HTMLInputElement): boolean {
  return USERNAME_HINT_RE.test(
    `${el.name} ${el.id} ${el.placeholder} ${el.getAttribute('aria-label') ?? ''}`,
  );
}

/**
 * Find the username-ish field paired with a password field（vipper 口径）：
 * 覆盖无 type 属性的裸 input（QQ 系登录页）与 tel；可见性优先（诱饵框除外），
 * autocomplete 标注 > 语义提示词 > 离密码框最近的先行候选；form 内无候选时
 * 退回整篇文档（不规范标记：账号框在 form 外，如 exmail）。
 */
function findUsernameField(scope: ParentNode, password: HTMLInputElement): HTMLInputElement | null {
  let candidates = Array.from(scope.querySelectorAll<HTMLInputElement>(USERNAME_SELECTOR)).filter(
    (el) => !el.disabled && el.type !== 'hidden',
  );
  const shown = candidates.filter(isVisible);
  if (shown.length > 0) candidates = shown;
  if (candidates.length === 0) {
    return scope === document ? null : findUsernameField(document, password);
  }
  const byAutocomplete = candidates.find((el) =>
    el.matches('input[autocomplete="username"], input[autocomplete="email"]'),
  );
  if (byAutocomplete) return byAutocomplete;
  const hinted = candidates.find(usernameHinted);
  if (hinted) return hinted;
  // 离密码框最近的先行候选：页头搜索框也在前文，取最远会填错（Steam 案例）
  const before = candidates.filter(
    (el) => !!(el.compareDocumentPosition(password) & Node.DOCUMENT_POSITION_FOLLOWING),
  );
  return before[before.length - 1] ?? candidates[0] ?? null;
}

/**
 * The login forms currently in the page (a password field marks one).
 * 密码框不一定包在 <form> 里（SPA 常见）：无 form 时回退到整篇文档作为
 * 配对范围，所有无 form 密码框共享文档范围、只取第一个。
 */
function visiblePasswordFields(): HTMLInputElement[] {
  return Array.from(document.querySelectorAll<HTMLInputElement>('input[type="password"]')).filter(
    (el) => !el.disabled && isVisible(el),
  );
}

function detectLoginForms(): LoginForm[] {
  const forms: LoginForm[] = [];
  const scopes = new Set<ParentNode>();
  for (const password of visiblePasswordFields()) {
    const scope: ParentNode = password.form ?? document;
    if (scopes.has(scope)) continue;
    scopes.add(scope);
    forms.push({ username: findUsernameField(scope, password), password });
  }
  return forms;
}

/** 分步登录的账号步：只有具备账号语义的可见输入框才可单独成表单。
 *  不能把任意文本框当账号框——京东顶层只有搜索框，真正登录表单在 iframe。 */
function detectUsernameOnlyForm(): LoginForm | null {
  if (visiblePasswordFields().length > 0) return null;
  let candidates = Array.from(
    document.querySelectorAll<HTMLInputElement>(USERNAME_SELECTOR),
  ).filter((el) => !el.disabled && el.type !== 'hidden');
  const shown = candidates.filter(isVisible);
  if (shown.length > 0) candidates = shown;
  const username = candidates.find(
    (el) =>
      el.matches('input[autocomplete="username"], input[autocomplete="email"]') ||
      el.type === 'email' ||
      el.type === 'tel' ||
      usernameHinted(el),
  );
  return username ? { username, password: null } : null;
}

/** 填充反馈：加类触发 assets/fill-animation.css 的 200ms 弹跳；定时清理（减少动效下 animationend 不触发） */
const FILL_ANIM_CLASS = 'viper-animated-fill';
const FILL_ANIM_MS = 200;

function animateFill(el: HTMLInputElement): void {
  el.classList.add(FILL_ANIM_CLASS);
  setTimeout(() => el.classList.remove(FILL_ANIM_CLASS), FILL_ANIM_MS);
}

/** 原生 setter：React/Vue 受控组件会忽略直接赋值的 el.value =（vipper 移植） */
const nativeValueSetter = Object.getOwnPropertyDescriptor(
  HTMLInputElement.prototype,
  'value',
)!.set!;

/** 写值并派发 input；change 只在完整值就绪时派发。 */
function writeValue(el: HTMLInputElement, value: string): void {
  nativeValueSetter.call(el, value);
  el.dispatchEvent(new Event('input', { bubbles: true }));
}

/** 减少动效时不逐字，直接写完整值。 */
function setNativeValue(el: HTMLInputElement, value: string): void {
  writeValue(el, value);
  el.dispatchEvent(new Event('change', { bubbles: true }));
}

const reduceMotion = (): boolean => matchMedia('(prefers-reduced-motion: reduce)').matches;

/** 逐字输入速度：20ms/字，总预算 1000ms；后台帧定时器被节流时直接补全。 */
const TYPE_INTERVAL_MS = 20;
const TYPE_BUDGET_MS = 1000;
const TIMER_CLAMP_SLACK_MS = 120;
let timersClamped = false;

async function waitWithClampCheck(ms: number): Promise<boolean> {
  const start = performance.now();
  await new Promise((resolve) => setTimeout(resolve, ms));
  return performance.now() - start > ms + TIMER_CLAMP_SLACK_MS;
}

interface ActiveTypewriter {
  /** 在当前 Enter/点击/提交进入站点前，同步补全并派发唯一的 change。 */
  finish(): void;
}

let activeTypewriter: ActiveTypewriter | null = null;

/** 逐字写入；finish 幂等，正常结束与提前提交共用同一条补全路径。 */
async function typeInto(el: HTMLInputElement, value: string): Promise<void> {
  let finished = false;
  const finish = () => {
    if (finished) return;
    finished = true;
    if (activeTypewriter?.finish === finish) activeTypewriter = null;
    if (el.value !== value) writeValue(el, value);
    el.dispatchEvent(new Event('change', { bubbles: true }));
  };
  activeTypewriter = { finish };
  try {
    const interval = Math.max(
      8,
      Math.min(TYPE_INTERVAL_MS, Math.floor(TYPE_BUDGET_MS / Math.max(value.length, 1))),
    );
    for (let i = 1; i <= value.length; i++) {
      if (finished) return;
      writeValue(el, value.slice(0, i));
      if (i === value.length) break;
      const clamped = await waitWithClampCheck(interval);
      if (finished) return;
      if (clamped) {
        timersClamped = true;
        finish();
        return;
      }
    }
    finish();
  } finally {
    if (activeTypewriter?.finish === finish) activeTypewriter = null;
  }
}

/** 在 window 捕获阶段补全，先于站点 document/target 监听器看到本次提交。 */
let typewriterSubmissionGuardsInstalled = false;
function installTypewriterSubmissionGuards(): void {
  if (typewriterSubmissionGuardsInstalled) return;
  typewriterSubmissionGuardsInstalled = true;
  window.addEventListener(
    'keydown',
    (event) => {
      if (event.key === 'Enter') activeTypewriter?.finish();
    },
    true,
  );
  window.addEventListener('click', () => activeTypewriter?.finish(), true);
  window.addEventListener('submit', () => activeTypewriter?.finish(), true);
}

/** 逐字输入耗时较长，避免连按 Alt+P 时两轮写入互相覆盖。 */
let filling = false;

async function fillFields(target: LoginForm, username: string, password: string): Promise<void> {
  if (filling) return;
  filling = true;
  timersClamped = false;
  try {
    const reduced = reduceMotion();
    if (target.username) {
      if (reduced) setNativeValue(target.username, username);
      else await typeInto(target.username, username);
      animateFill(target.username);
      if (target.password && !reduced && !timersClamped) {
        if (await waitWithClampCheck(FILL_ANIM_MS)) timersClamped = true;
      }
    }
    if (target.password) {
      // 站点可能在用户名输入后替换密码框，失效则重新探测
      const pw = document.contains(target.password)
        ? target.password
        : (detectLoginForms()[0]?.password ?? target.password);
      if (reduced) setNativeValue(pw, password);
      else await typeInto(pw, password);
      animateFill(pw);
    }
  } finally {
    filling = false;
  }
}

/** A transient in-page banner (guidance / confirmation). */
function showBanner(
  text: string,
  actions: Array<{ label: string; onClick: () => void }> = [],
): void {
  document.getElementById('viper-banner')?.remove();
  const banner = document.createElement('div');
  banner.id = 'viper-banner';
  banner.style.cssText =
    'position:fixed;top:0;left:0;right:0;z-index:2147483647;display:flex;gap:12px;' +
    'align-items:center;padding:8px 16px;background:#1f2933;color:#f5f7fa;' +
    'font:14px/1.4 sans-serif;box-shadow:0 2px 8px rgba(0,0,0,.4)';
  const label = document.createElement('span');
  label.textContent = text;
  banner.appendChild(label);
  for (const action of actions) {
    const button = document.createElement('button');
    button.textContent = action.label;
    button.style.cssText = 'padding:2px 10px;font:inherit;cursor:pointer';
    button.addEventListener('click', () => {
      banner.remove();
      action.onClick();
    });
    banner.appendChild(button);
  }
  if (actions.length === 0) {
    const dismiss = document.createElement('button');
    dismiss.textContent = '×';
    dismiss.style.cssText = 'margin-left:auto;background:none;border:none;color:inherit;' +
      'font:inherit;cursor:pointer';
    dismiss.addEventListener('click', () => banner.remove());
    banner.appendChild(dismiss);
  }
  document.documentElement.appendChild(banner);
}

// ---------- 账号二级菜单（vipper 移植：shadow DOM 浮层，↑/↓/点击选择，Enter 确认，Esc 关闭） ----------

const PICKER_CSS = `
  .panel {
    position: fixed; top: 20%; left: 50%; transform: translateX(-50%);
    min-width: 280px; max-width: 90vw; z-index: 2147483647;
    background: #1e1e2e; color: #cdd6f4; border: 1px solid #45475a; border-radius: 10px;
    font: 14px/1.5 system-ui, sans-serif; padding: 10px;
    box-shadow: 0 8px 30px rgba(0,0,0,.5);
    outline: none; /* 程序化聚焦用于接住键盘，不需要焦点环 */
  }
  .item { padding: 8px 12px; border-radius: 6px; cursor: pointer; }
  .item.selected { background: #45475a; }
`;

let overlayHost: HTMLDivElement | null = null;

function closeOverlay(): void {
  overlayHost?.remove();
  overlayHost = null;
}

/** 多账号选择菜单显示在「有可见登录表单的那个帧」自己的文档里。 */
function showAccountPicker(
  accounts: AccountCredentials[],
  onPick: (account: AccountCredentials) => void,
): void {
  // 不转移焦点的话键盘事件不会到达本帧 document；关闭时焦点还给原来的元素
  const previousFocus =
    document.activeElement instanceof HTMLElement ? document.activeElement : null;
  closeOverlay();
  overlayHost = document.createElement('div');
  const shadow = overlayHost.attachShadow({ mode: 'open' });
  const style = document.createElement('style');
  style.textContent = PICKER_CSS;
  const panel = document.createElement('div');
  panel.className = 'panel';
  panel.tabIndex = -1;
  let selected = 0;

  const render = () => {
    panel.innerHTML = '';
    accounts.forEach((account, i) => {
      const div = document.createElement('div');
      div.className = `item${i === selected ? ' selected' : ''}`;
      div.textContent = account.username;
      div.addEventListener('click', () => pick(i));
      panel.append(div);
    });
  };
  const cleanup = () => {
    document.removeEventListener('keydown', onKey, true);
    closeOverlay();
    if (previousFocus?.isConnected) previousFocus.focus({ preventScroll: true });
  };
  // Enter 的 keydown 在菜单里确认后，焦点会还给输入框。必须继续隔离同一
  // 物理按键的 keypress / 重复 keydown / keyup，否则 DSM 会在 keyup 进入
  // 密码步。窗口失焦时清理，避免浏览器丢失 keyup 后永久吞掉后续 Enter。
  const removeEnterGuard = () => {
    document.removeEventListener('keydown', guardPickedEnter, true);
    document.removeEventListener('keypress', guardPickedEnter, true);
    document.removeEventListener('keyup', guardPickedEnter, true);
    window.removeEventListener('blur', removeEnterGuard);
  };
  const guardPickedEnter = (e: KeyboardEvent) => {
    if (e.key !== 'Enter') return;
    e.preventDefault();
    e.stopImmediatePropagation();
    if (e.type === 'keyup') removeEnterGuard();
  };
  const armEnterGuard = () => {
    document.addEventListener('keydown', guardPickedEnter, true);
    document.addEventListener('keypress', guardPickedEnter, true);
    document.addEventListener('keyup', guardPickedEnter, true);
    window.addEventListener('blur', removeEnterGuard, { once: true });
  };
  const pick = (i: number, fromKeyboard = false) => {
    if (fromKeyboard) armEnterGuard();
    cleanup();
    const account = accounts[i];
    if (account) onPick(account);
  };
  const onKey = (e: KeyboardEvent) => {
    if (e.key === 'ArrowDown') {
      selected = Math.min(selected + 1, accounts.length - 1);
      render();
    } else if (e.key === 'ArrowUp') {
      selected = Math.max(selected - 1, 0);
      render();
    } else if (e.key === 'Enter') {
      pick(selected, true);
    } else if (e.key === 'Escape') {
      cleanup();
    } else return;
    e.preventDefault();
    e.stopImmediatePropagation();
  };
  render();
  shadow.append(style, panel);
  document.documentElement.append(overlayHost);
  panel.focus({ preventScroll: true });
  document.addEventListener('keydown', onKey, true);
}

const UNLOCK_GUIDANCE =
  'viper: vault is locked — press the viper launcher shortcut (Alt+.) to unlock.';

/** 顶层框架判定：all_frames 广播下每个 iframe 独立评估匹配，反馈横幅只
 *  由顶层框架出——否则嵌入的第三方帧（Google 登录按钮、验证码等）不命中
 *  书签时会在自己的小视口里刷出误导性的「无匹配」横幅。 */
function isTopFrame(): boolean {
  return window === window.top;
}

export default defineContentScript({
  matches: ['<all_urls>'],
  // iframe 里的登录框（常见嵌入方案）也要覆盖：每帧各跑一个实例，
  // background 的 tabs.sendMessage 不指定 frameId 时广播到所有帧。
  allFrames: true,
  runAt: 'document_idle',
  main() {
    installFrameVisibilityResponder();
    installTypewriterSubmissionGuards();
    const client = new ViperClient(new BackgroundChannel());
    // 分步登录的账号选择记忆（整页跳转后模块状态重置，必须跨页面持久化）
    const pickedAccounts = createPickedAccountClient((message) =>
      browser.runtime.sendMessage(message),
    );

    // ── Autofill (spec story 17)：只在 Alt+P 显式触发时填充（对齐 vipper：
    //    无页面加载被动填充）。background 把 `viper:autofill-now` 广播到所有
    //    帧，每帧独立填充自己文档里的表单。锁定态引导打开 wui 解锁页
    //    （show() 聚焦语义，不 toggle）。显式触发绝不静默——但反馈横幅只由
    //    顶层框架出（例外：锁定引导也允许出现在「自己就有登录表单」的
    //    iframe 里）。 ──────────────────────────────────────────────
    const runAutofill = async (topUrl?: string): Promise<void> => {
      if (!(await isFrameVisibleInParent())) return;
      const forms = detectLoginForms();
      const matchUrl = resolveAutofillUrl(location.href, topUrl);
      const outcome = await autofillForUrl(client, matchUrl);
      switch (outcome.kind) {
        case 'fill': {
          const target = forms[0] ?? detectUsernameOnlyForm();
          if (!target) {
            if (isTopFrame() && !document.querySelector('iframe')) {
              // 页面嵌了 iframe 时表单可能在帧内（已由该帧自己填充），不误报
              showBanner('viper: no login form detected on this page.');
            }
            break;
          }
          if (outcome.accounts.length === 1) {
            const account = outcome.accounts[0]!;
            void fillFields(target, account.username, account.password);
            break;
          }
          // 只有「有可见密码框、没有可见用户名框」才是分步登录的密码步，
          // 此时直接沿用账号步选择。用户名页/普通完整表单始终重新弹菜单，
          // 否则退出登录后会错误复用上一次的账号，用户无法切换账号。
          const passwordOnlyStep =
            target.password !== null && (!target.username || !isVisible(target.username));
          const remembered = passwordOnlyStep
            ? await pickedAccounts.get(outcome.bookmark.bookmark_id).catch(() => null)
            : null;
          const hit = remembered
            ? outcome.accounts.find((a) => a.username === remembered)
            : undefined;
          if (hit) {
            // 站点已从账号步带来用户名，密码步只填密码，不重写隐藏用户名。
            void fillFields({ ...target, username: null }, hit.username, hit.password);
            break;
          }
          // 二级菜单选定后再填；选择期间站点可能重建表单，填充前重新探测
          showAccountPicker(outcome.accounts, (account) => {
            void pickedAccounts
              .set(outcome.bookmark.bookmark_id, account.username)
              .catch(() => {});
            const fresh = detectLoginForms()[0] ?? detectUsernameOnlyForm() ?? target;
            void fillFields(fresh, account.username, account.password);
          });
          break;
        }
        case 'locked':
          if (isTopFrame() || forms.length > 0) showBanner(UNLOCK_GUIDANCE);
          // 只让顶层框架请求打开 wui，避免 N 个帧重复触发
          if (isTopFrame()) {
            void browser.runtime
              .sendMessage({ type: 'viper:open-launcher' })
              .catch(() => undefined);
          }
          break;
        case 'none':
          if (isTopFrame()) showBanner('viper: no saved login matches this page.');
          break;
        case 'error':
          console.warn('viper: autofill failed:', outcome.message);
          if (isTopFrame()) showBanner(`viper: autofill failed: ${outcome.message}`);
          break;
      }
    };
    browser.runtime.onMessage.addListener((message) => {
      if (message?.type === 'viper:autofill-now') {
        void runAutofill(typeof message.topUrl === 'string' ? message.topUrl : undefined);
      }
    });

    // ── Save interception (spec stories 13, 17) ──────────────────────
    // Document-level listener (capture phase) so dynamically added login
    // forms are covered too.
    document.addEventListener(
      'submit',
      (event) => {
        const form = event.target;
        if (!(form instanceof HTMLFormElement)) return;
        const password = form.querySelector<HTMLInputElement>('input[type="password"]');
        if (!password?.value) return;
        const username = findUsernameField(form, password);
        const capture: CapturedLogin = {
          pageUrl: location.href,
          username: username?.value ?? '',
          password: password.value,
        };
        void interceptLogin(client, capture, (prompt) => {
          return new Promise<boolean>((resolve) => {
            const message =
              prompt.action === 'Add account'
                ? `viper: Add account “${prompt.username}” to ${prompt.title}?`
                : `viper: Save login “${prompt.username}” for ${prompt.title}?`;
            showBanner(message, [
              { label: prompt.action, onClick: () => resolve(true) },
              { label: 'Not now', onClick: () => resolve(false) },
            ]);
          });
        }).then((outcome) => {
          switch (outcome.kind) {
            case 'saved':
              showBanner(`viper: saved “${outcome.username}” to ${outcome.title}.`);
              break;
            case 'locked':
              showBanner(`viper: vault is locked — unlock to save this login. ${UNLOCK_GUIDANCE}`);
              break;
            case 'error':
              showBanner(`viper: could not save the login: ${outcome.message}`);
              break;
            case 'existing-account':
            case 'declined':
            case 'invalid':
              break;
          }
        });
      },
      true,
    );
  },
});
