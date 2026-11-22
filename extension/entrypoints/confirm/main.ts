import { browser } from 'wxt/browser';

import '../../lib/ui/base.css';

import { isError, ViperClient } from '../../lib/client';
import { remainingSeconds, rememberClientWhitelist } from '../../lib/confirm-model';
import { PairPanel } from '../../lib/pair-panel';
import type { ClientInfo, PromptInfo, Request, Response } from '../../lib/protocol';
import { applyTheme, loadPrefs } from '../../lib/ui/prefs';

/**
 * 确认窗（vipper confirm 移植；spec story 22 的 🔔 提示收口）：
 * chrome.windows.create 拉起的独立 440×380 popup。
 *
 * - kind=authz  授权确认：某客户端正排队读取某条私密记录
 *   （条目引用 `<bookmark-id>/<record-name>`）。「仅此一次」=
 *   resolve-prompt(allow)；「记住此客户端」= 把该指纹**并入**条目
 *   现有 socketExposure 白名单（✅ allow），再放行。60s 倒计时与
 *   background 的超时默认拒绝同口径；关窗 = 拒绝（background 的
 *   windows.onRemoved 兜底）。
 * - kind=pair   配对面板（例外，纯信息展示）：viper 的配对批准在
 *   CLI 侧（`viper-cli pairing approve`），本面板轮询 list-clients
 *   展示 pending 客户端，无超时拒绝。
 * - kind=git-commit  本地提交确认（wui 三按钮）：收集 commit message，
 *   确认后经 runtime 消息广播回 wui（由 wui 的 GitButtonsModel 执行
 *   commit）；空输入 = 默认消息（wui 侧套用）；Esc/关窗 = 取消，不
 *   发送任何消息——与 authz 的「关窗 = 拒绝」语义不同，这里关窗仅
 *   表示什么都不做。
 *
 * 键盘：Tab 循环焦点（原生），Esc 取消（= 关窗 = authz 拒绝）。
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
const kindParam = params.get('kind');
const kind = kindParam === 'pair' ? 'pair' : kindParam === 'git-commit' ? 'git-commit' : 'authz';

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
    // ✅ 永久允许：把该指纹**并入**条目现有白名单（替换式会踢掉既有
    // 客户端——已修复为合并）。
    const setRes = await rememberClientWhitelist(client, prompt.reference, prompt.client);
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

function renderPairClients(clients: ClientInfo[]): void {
  const list = $('pair-list');
  list.textContent = '';
  $('pair-empty').hidden = clients.length > 0;
  for (const c of clients) {
    const item = document.createElement('div');
    item.className = 'pair-client';
    const name = document.createElement('span');
    name.className = 'pair-client-name';
    name.textContent = c.name;
    const fp = document.createElement('span');
    fp.className = 'pair-client-fp mono';
    fp.textContent = c.fingerprint;
    const state = document.createElement('span');
    state.className = 'pair-client-state';
    state.textContent = c.state === 'pending' ? '待批准' : c.state;
    item.append(name, fp, state);
    list.append(item);
  }
}

async function main(): Promise<void> {
  // 主题与 manage/popup 一致（confirm 无语言切换，静态中文与 vipper 相同）
  const prefs = await loadPrefs();
  applyTheme(prefs.theme);

  // 键盘：Esc 取消（authz 关窗即拒绝，由 background onRemoved 兜底）；
  // Tab 循环为原生行为，不加其他绑定。
  window.addEventListener('keydown', (event) => {
    if (event.key === 'Escape') window.close();
  });

  if (kind === 'pair') {
    $('panel').hidden = false;
    $('btn-close').addEventListener('click', () => window.close());
    const panel = new PairPanel(client, { renderClients: renderPairClients });
    panel.start();
    window.addEventListener('unload', () => panel.stop());
    return;
  }

  if (kind === 'git-commit') {
    $('panel-git-commit').hidden = false;
    const input = $('g-message') as HTMLInputElement;
    let sent = false;
    const submit = (): void => {
      if (sent) return;
      sent = true;
      // 广播回 wui（GitButtonsModel.commit）；空 message 由 wui 套默认
      // `viper: snapshot <ISO>`。wui 未开时无人接收，忽略即可。
      void browser.runtime
        .sendMessage({ type: 'viper:git-commit', message: input.value })
        .catch(() => undefined)
        .finally(() => window.close());
    };
    input.addEventListener('keydown', (event) => {
      if (event.key === 'Enter' && !event.isComposing) submit();
    });
    $('g-btn-cancel').addEventListener('click', () => window.close());
    $('g-btn-ok').addEventListener('click', submit);
    input.focus();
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
  // 默认焦点在「拒绝」（取消语义，与 vipper 确认弹窗一致）。
  $('a-btn-deny').focus();

  // 倒计时 + pending 存活轮询：超时/他处结案即时反映（background 侧
  // 60s 默认拒绝收口）。
  setInterval(() => {
    const remain = remainingSeconds(prompt.asked_at, Date.now());
    if (remain <= 0) {
      showExpired('请求已超时（60s 未决定，默认拒绝）。');
      return;
    }
    $('a-countdown').textContent = `${remain}s 后自动拒绝`;
    void readPrompt().then((p) => {
      if (!p) showExpired('该请求已被处理。');
    });
  }, 1000);
}

void main();
