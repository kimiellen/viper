import type { ViperClient } from './client';

/**
 * 确认窗管理（vipper `socketEndpoint.ts` §7 移植；spec story 22）：
 * background 侧的窗口生命周期收口。
 *
 * - 每个 🔔 authz 提示开一个 440×380 的 popup（`focused`），同一提示
 *   去重；
 * - **关窗 = 拒绝**（MetaMask 同款语义：安全问句必须得到真实回答才
 *   放行）——`windows.onRemoved` 对未结案的提示补一发
 *   `resolve-prompt(allow=false)`；
 * - **60s 超时默认拒绝**——定时器到点 deny 并关窗；手动结案
 *   （`notifyResolved`，由 background 的 `core-request` 中继在转发
 *   `resolve-prompt` 时调用）清除定时器，页面随后自行 `window.close()`
 *   不再触发补拒；
 * - pair 面板是**例外**：viper 的配对批准在 CLI 侧
 *   （`viper-cli pairing approve`），面板纯信息展示（轮询
 *   `list-clients`），无超时拒绝，core 侧 pending 持续存在。
 */

/** The slice of `chrome.windows` the manager needs (injectable for tests). */
export interface ConfirmWindows {
  create(options: {
    url: string;
    type: 'popup';
    width: number;
    height: number;
    focused: boolean;
  }): Promise<{ id?: number } | undefined>;
  remove(windowId: number): Promise<void>;
  onRemoved: {
    addListener(callback: (windowId: number) => void): void;
  };
}

/** Fixed confirm-window geometry (vipper socketEndpoint.ts:568). */
export const CONFIRM_WINDOW_WIDTH = 440;
export const CONFIRM_WINDOW_HEIGHT = 380;

/** 超时默认拒绝口径（vipper confirm/main.ts TIMEOUT_MS）。 */
export const CONFIRM_TIMEOUT_MS = 60_000;

interface AuthzEntry {
  promptId: string;
  windowId: number | null;
  timer: ReturnType<typeof setTimeout>;
}

export class ConfirmWindowManager {
  private readonly authzByWindow = new Map<number, AuthzEntry>();
  private readonly authzByPrompt = new Map<string, AuthzEntry>();
  private pairWindowId: number | null = null;

  constructor(
    private readonly deps: {
      client: ViperClient;
      windows: ConfirmWindows;
      /** Map a query string to the confirm page URL. */
      confirmUrl: (query: string) => string;
      timeoutMs?: number;
    },
  ) {
    this.deps.windows.onRemoved.addListener((windowId) => this.onWindowRemoved(windowId));
  }

  /** Open (or dedupe) the authz confirm window for a 🔔 prompt. */
  async openAuthz(promptId: string): Promise<void> {
    if (this.authzByPrompt.has(promptId)) return;
    const entry: AuthzEntry = {
      promptId,
      windowId: null,
      timer: setTimeout(
        () => void this.timeout(entry),
        this.deps.timeoutMs ?? CONFIRM_TIMEOUT_MS,
      ),
    };
    this.authzByPrompt.set(promptId, entry);
    try {
      const win = await this.deps.windows.create({
        url: this.deps.confirmUrl(`?kind=authz&req=${encodeURIComponent(promptId)}`),
        type: 'popup',
        width: CONFIRM_WINDOW_WIDTH,
        height: CONFIRM_WINDOW_HEIGHT,
        focused: true,
      });
      const windowId = win?.id;
      if (windowId === undefined) throw new Error('window without id');
      entry.windowId = windowId;
      this.authzByWindow.set(windowId, entry);
    } catch {
      // 创建失败：提示仍在 core 里 pending；保留超时兜底，只是没有窗口。
    }
  }

  /** Open (or dedupe) the informational pair panel — no timeout deny. */
  async openPair(): Promise<void> {
    if (this.pairWindowId !== null) return;
    try {
      const win = await this.deps.windows.create({
        url: this.deps.confirmUrl('?kind=pair'),
        type: 'popup',
        width: CONFIRM_WINDOW_WIDTH,
        height: CONFIRM_WINDOW_HEIGHT,
        focused: true,
      });
      const windowId = win?.id;
      if (windowId === undefined) throw new Error('window without id');
      this.pairWindowId = windowId;
    } catch {
      // 信息面板开不出来无害：配对批准本来就在 CLI 侧。
    }
  }

  /**
   * A `resolve-prompt` decision was relayed to the core (the confirm
   * page's button, or any other surface): the prompt is settled — clear
   * its timeout so neither the timer nor the page's own `window.close()`
   * re-denies it.
   */
  notifyResolved(promptId: string): void {
    const entry = this.authzByPrompt.get(promptId);
    if (!entry) return;
    clearTimeout(entry.timer);
    this.forget(entry);
  }

  private async timeout(entry: AuthzEntry): Promise<void> {
    this.forget(entry);
    // 默认拒绝兜底：提示可能已在 core 侧结案（not-found），无害。
    await this.deps.client.resolvePrompt(entry.promptId, false).catch(() => undefined);
    if (entry.windowId !== null) {
      await this.deps.windows.remove(entry.windowId).catch(() => undefined);
    }
  }

  private onWindowRemoved(windowId: number): void {
    if (this.pairWindowId === windowId) {
      this.pairWindowId = null;
      return; // pair 面板纯信息展示，关闭不结案任何提示。
    }
    const entry = this.authzByWindow.get(windowId);
    if (!entry) return;
    clearTimeout(entry.timer);
    this.forget(entry);
    void this.deps.client.resolvePrompt(entry.promptId, false).catch(() => undefined);
  }

  private forget(entry: AuthzEntry): void {
    this.authzByPrompt.delete(entry.promptId);
    if (entry.windowId !== null) this.authzByWindow.delete(entry.windowId);
  }
}
