import type { ViperClient } from './client';
import type { PromptInfo } from './protocol';

/**
 * 🔔 prompt channel driver (spec story 22; ticket 07): the core surfaces
 * exposure prompts through the `pending-prompts` op, and the extension
 * POLLS it — a documented choice over core-pushed frames: the shim is a
 * verbatim pipe and the wire protocol is strictly request/response, so
 * polling needs no channel changes and survives the extension being
 * closed (prompts stay pending in the core; the queued fetch waits).
 *
 * The background service worker runs one watcher (badge + opening the
 * manage page on new prompts); the manage page runs its own while open
 * for snappy rendering. Poll failures (core unreachable mid-suspend) are
 * swallowed — the next tick retries.
 */
export class PromptWatcher {
  private timer: ReturnType<typeof setInterval> | null = null;
  private prompts: PromptInfo[] = [];
  private listeners = new Set<(prompts: PromptInfo[]) => void>();
  /** Whether the last poll failed (UI may show staleness). */
  private pollFailed = false;

  constructor(
    private readonly client: ViperClient,
    private readonly intervalMs = 2000,
  ) {}

  /** Current snapshot (empty until the first successful poll). */
  current(): PromptInfo[] {
    return this.prompts;
  }

  /** Subscribe to prompt-list changes; fires immediately with the cache. */
  subscribe(listener: (prompts: PromptInfo[]) => void): void {
    this.listeners.add(listener);
    listener(this.prompts);
  }

  start(): void {
    if (this.timer !== null) return;
    this.timer = setInterval(() => void this.poll(), this.intervalMs);
    void this.poll();
  }

  stop(): void {
    if (this.timer !== null) clearInterval(this.timer);
    this.timer = null;
  }

  /** Poll once; publishes only on change. Returns the current list. */
  async poll(): Promise<PromptInfo[]> {
    const response = await this.client.pendingPrompts().catch(() => null);
    if (response === null) {
      this.pollFailed = true;
      return this.prompts;
    }
    if (response.result !== 'prompts') {
      this.pollFailed = true;
      return this.prompts;
    }
    this.pollFailed = false;
    const changed =
      response.prompts.length !== this.prompts.length ||
      response.prompts.some((p, i) => p.id !== this.prompts[i]?.id);
    this.prompts = response.prompts;
    if (changed) {
      for (const listener of this.listeners) listener(this.prompts);
    }
    return this.prompts;
  }

  /** 批准: issue the TTL-bound token and release the queued fetch. */
  async approve(id: string): Promise<void> {
    await this.client.resolvePrompt(id, true);
    await this.poll();
  }

  /** 拒绝: the queued fetch fails with a clear denial. */
  async deny(id: string): Promise<void> {
    await this.client.resolvePrompt(id, false);
    await this.poll();
  }

  /** Test hook: did the last poll fail? */
  lastPollFailed(): boolean {
    return this.pollFailed;
  }
}
