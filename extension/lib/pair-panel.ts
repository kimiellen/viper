import type { ViperClient } from './client';
import type { ClientInfo } from './protocol';

/**
 * Pair 面板模型（vipper confirm kind=pair 的 viper 变体）：viper 的
 * 配对批准在 CLI 侧进行（`viper-cli pairing approve`，DESIGN.md §3
 * out-of-band），面板只做信息展示——轮询 `list-clients`，把 pending
 * 客户端渲染给视图。无超时拒绝：core 侧的 pending 登记持续存在。
 *
 * 视图接口与 `popup-model.ts` 的 View 同款：DOM 胶水留在页面里，
 * 契约测试用假视图断言可观察行为。
 */

/** The slice of the confirm page the panel drives. */
export interface PairPanelView {
  /** Render the currently-pending clients (empty = 无待批准). */
  renderClients(clients: ClientInfo[]): void;
}

export class PairPanel {
  private timer: ReturnType<typeof setInterval> | null = null;

  constructor(
    private readonly client: ViperClient,
    private readonly view: PairPanelView,
    private readonly intervalMs = 2000,
  ) {}

  start(): void {
    if (this.timer !== null) return;
    this.timer = setInterval(() => void this.poll(), this.intervalMs);
    void this.poll();
  }

  stop(): void {
    if (this.timer !== null) clearInterval(this.timer);
    this.timer = null;
  }

  /** Poll once; renders only the pending clients. Poll failures are
   *  swallowed — the next tick retries. */
  async poll(): Promise<ClientInfo[]> {
    const response = await this.client.listClients().catch(() => null);
    if (response === null || response.result !== 'clients') return [];
    const pending = response.clients.filter((c) => c.state === 'pending');
    this.view.renderClients(pending);
    return pending;
  }
}
