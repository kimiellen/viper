import { browser } from 'wxt/browser';
import { defineContentScript } from 'wxt/utils/define-content-script';

import { autofillForUrl } from '../lib/autofill';
import { ViperClient, type MessageChannel } from '../lib/client';
import type { Request, Response } from '../lib/protocol';
import { interceptLogin, type CapturedLogin } from '../lib/save-intercept';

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
  form: HTMLFormElement;
  username: HTMLInputElement | null;
  password: HTMLInputElement;
}

/** Find the username-ish field paired with a password field. */
function findUsernameField(form: HTMLFormElement, password: HTMLInputElement): HTMLInputElement | null {
  const candidates = Array.from(
    form.querySelectorAll<HTMLInputElement>(
      'input[autocomplete="username"], input[type="email"], input[type="text"], input[name*="user" i], input[name*="email" i], input[name*="login" i]',
    ),
  ).filter((el) => !el.hidden && el.type !== 'hidden');
  if (candidates.length === 0) return null;
  // Prefer the field preceding the password field in document order.
  const before = candidates.filter(
    (el) => !!(el.compareDocumentPosition(password) & Node.DOCUMENT_POSITION_FOLLOWING),
  );
  return before[0] ?? candidates[0];
}

/** The login forms currently in the page (a password field marks one). */
function detectLoginForms(): LoginForm[] {
  const forms: LoginForm[] = [];
  for (const password of document.querySelectorAll<HTMLInputElement>('input[type="password"]')) {
    const form = password.form;
    if (!form) continue;
    if (forms.some((f) => f.form === form)) continue;
    forms.push({ form, username: findUsernameField(form, password), password });
  }
  return forms;
}

/** Fill credentials, notifying the page's scripts like real typing. */
function fillFields(target: LoginForm, username: string, password: string): void {
  const set = (el: HTMLInputElement, value: string) => {
    el.value = value;
    el.dispatchEvent(new Event('input', { bubbles: true }));
    el.dispatchEvent(new Event('change', { bubbles: true }));
  };
  if (target.username) set(target.username, username);
  set(target.password, password);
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

const UNLOCK_GUIDANCE =
  'viper: vault is locked — press the viper launcher shortcut (Alt+.) to unlock.';

export default defineContentScript({
  matches: ['<all_urls>'],
  runAt: 'document_idle',
  main() {
    const client = new ViperClient(new BackgroundChannel());

    // ── Autofill (spec story 17)：页面加载时被动跑一次；Alt+P 命令经
    //    background 发 `viper:autofill-now` 主动触发同一流程。锁定态引导
    //    打开 wui 解锁页（show() 聚焦语义，不 toggle）。 ────────────────
    const runAutofill = (): void => {
      const forms = detectLoginForms();
      if (forms.length === 0) return;
      void autofillForUrl(client, location.href).then((outcome) => {
        switch (outcome.kind) {
          case 'fill': {
            const account = outcome.accounts[0]!;
            fillFields(forms[0]!, account.username, account.password);
            break;
          }
          case 'locked':
            showBanner(UNLOCK_GUIDANCE);
            void browser.runtime
              .sendMessage({ type: 'viper:open-launcher' })
              .catch(() => undefined);
            break;
          case 'none':
            break;
          case 'error':
            console.warn('viper: autofill failed:', outcome.message);
            break;
        }
      });
    };
    runAutofill();
    browser.runtime.onMessage.addListener((message) => {
      if (message?.type === 'viper:autofill-now') runAutofill();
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
