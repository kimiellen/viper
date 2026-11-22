import { browser } from 'wxt/browser';

import '../../lib/ui/base.css';

import { isError, ViperClient } from '../../lib/client';
import type { PromptInfo, Request, Response } from '../../lib/protocol';
import { applyTheme, loadPrefs } from '../../lib/ui/prefs';

/**
 * 确认窗（vipper confirm 移植；spec story 22 的 🔔 提示收口）：
 * chrome.windows.create 拉起的独立小窗。
 *
 * - kind=authz  授权确认：某客户端正排队读取某条私密记录
 *   （条目引用 `<bookmark-id>/<record-name>`）。「仅此一次」=
 *   resolve-prompt(allow)；「记住此客户端」= 先把该条目的
 *   socketExposure 置为 ✅ allow + 此指纹，再放行。
 * - kind=pair   配对确认：viper 的配对批准在 CLI 侧
 *   （`viper-cli pairing approve`），本面板只做说明（stub）。
 *
 * 决定经 background 的 `core-request` 中继到 viper-core；提示存活由
 * `pending-prompts` 轮询确认（消失 = 已在他处结案）。
 */

class BackgroundChannel {
  async call(request: Request): Promise<Response> {
    return (await browser.runtime.sendMessage({
      type: 'core-request',
      request,
    })) as Response;
  }
}

const client = new ViperClient(new BackgroundChannel());

const params = new URLSearchParams(location.search);
const promptId = params.get('req');
const kind = params.get('kind') === 'pair' ? 'pair' : 'authz';

function $(id: string): HTMLElement {
  const el = document.getElementById(id);
  if (!el) throw new Error(`#${id} 不存在`);
  return el;
}

function showExpired(reason: string): void {
  $('panel').hidden = true;
  $('panel-authz').hidden = true;
  $('expired').hidden = false;
  $('expired-reason').textContent = reason;
}

async function readPrompt(): Promise<PromptInfo | null> {
  if (!promptId) return null;
  const res = await client.pendingPrompts();
  if (res.result !== 'prompts') return null;
  return res.prompts.find((p) => p.id === promptId) ?? null;
}

function fmtTime(ts: number): string {
  const d = new Date(ts);
  const p = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`;
}

function renderAuthz(p: PromptInfo): void {
  $('panel-authz').hidden = false;
  $('a-name-lead').textContent = `${p.client.slice(0, 16)}…`;
  $('a-path').textContent = p.reference;
  $('a-name').textContent = `${p.client.slice(0, 16)}…`;
  $('a-fp').textContent = p.client;
  $('a-at').textContent = fmtTime(p.asked_at);
}

async function decideAuthz(decision: 'once' | 'remember' | 'deny'): Promise<void> {
  if (!promptId) return;
  const prompt = await readPrompt();
  if (!prompt) {
    showExpired('该请求已被处理或已失效。');
    return;
  }
  if (decision === 'remember') {
    // ✅ 永久允许：把该条目的 socketExposure 置为 allow + 此指纹。
    // 条目引用 = <bookmark-id>/<record-name>。
    const slash = prompt.reference.indexOf('/');
    const bookmarkId = prompt.reference.slice(0, slash);
    const recordName = prompt.reference.slice(slash + 1);
    const setRes = await client.setSocketExposure(bookmarkId, recordName, {
      mode: 'allow',
      clients: [prompt.client],
    });
    if (isError(setRes)) {
      showExpired(`记住客户端失败：${setRes.message}`);
      return;
    }
  }
  const res = await client.resolvePrompt(promptId, decision !== 'deny');
  if (isError(res)) {
    showExpired('该请求已被处理或已失效。');
    return;
  }
  window.close();
}

async function main(): Promise<void> {
  // 主题与 manage/popup 一致（confirm 无语言切换，静态中文与 vipper 相同）
  const prefs = await loadPrefs();
  applyTheme(prefs.theme);

  if (kind === 'pair') {
    $('panel').hidden = false;
    $('btn-close').addEventListener('click', () => window.close());
    return;
  }
  const prompt = await readPrompt();
  if (!prompt) {
    showExpired('该请求已失效（可能已被处理、超时或核心已锁定）。');
    return;
  }
  renderAuthz(prompt);
  $('a-btn-once').addEventListener('click', () => void decideAuthz('once'));
  $('a-btn-remember').addEventListener('click', () => void decideAuthz('remember'));
  $('a-btn-deny').addEventListener('click', () => void decideAuthz('deny'));

  // pending 存活轮询：他处结案即时反映
  setInterval(() => {
    void readPrompt().then((p) => {
      if (!p) showExpired('该请求已被处理。');
    });
  }, 2000);
}

void main();
