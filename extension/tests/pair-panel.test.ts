import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { ViperClient } from '../lib/client';
import { MockCore } from '../lib/mock-core';
import { PairPanel, type PairPanelView } from '../lib/pair-panel';
import type { ClientInfo } from '../lib/protocol';

/**
 * Pair 面板契约（vipper confirm kind=pair 的 viper 变体）：viper 的
 * 配对批准在 CLI 侧（`viper-cli pairing approve`），面板纯信息展示——
 * 每 2s 轮询 `list-clients`，渲染 pending 客户端（名称/指纹/状态），
 * 批准后下一轮渲染消失。无超时拒绝。
 */

function fakeView() {
  const renders: ClientInfo[][] = [];
  const view: PairPanelView = {
    renderClients: (clients) => renders.push(clients),
  };
  return { view, renders };
}

describe('PairPanel (informational; approval is CLI-side)', () => {
  beforeEach(() => vi.useFakeTimers());
  afterEach(() => vi.useRealTimers());

  it('polls list-clients and renders pending clients (name/fingerprint/state)', async () => {
    const core = new MockCore({ paired: true });
    core.registerPendingClient('fp-cli-alice', "alice's cli");
    core.registerPendingClient('fp-cli-bob', "bob's cli");
    const client = new ViperClient(core.channel());
    const { view, renders } = fakeView();
    const panel = new PairPanel(client, view);

    panel.start();
    await vi.advanceTimersByTimeAsync(0);
    expect(renders.at(-1)).toEqual([
      { fingerprint: 'fp-cli-alice', name: "alice's cli", state: 'pending' },
      { fingerprint: 'fp-cli-bob', name: "bob's cli", state: 'pending' },
    ]);

    // CLI-side approval → the next poll drops the client.
    await client.approveClient('fp-cli-alice');
    await vi.advanceTimersByTimeAsync(2000);
    expect(renders.at(-1)).toEqual([
      { fingerprint: 'fp-cli-bob', name: "bob's cli", state: 'pending' },
    ]);

    panel.stop();
    const count = renders.length;
    await vi.advanceTimersByTimeAsync(6000);
    expect(renders).toHaveLength(count);
  });

  it('renders the empty state when nothing is pending', async () => {
    const core = new MockCore({ paired: true });
    const client = new ViperClient(core.channel());
    const { view, renders } = fakeView();
    const panel = new PairPanel(client, view);
    panel.start();
    await vi.advanceTimersByTimeAsync(0);
    expect(renders.at(-1)).toEqual([]);
    panel.stop();
  });

  it('swallows poll failures (core unreachable) and retries next tick', async () => {
    const core = new MockCore({ paired: true });
    const client = new ViperClient(core.channel());
    const { view, renders } = fakeView();
    let fail = true;
    const flaky = new ViperClient({
      call: (request) => (fail ? Promise.reject(new Error('down')) : client.call(request)),
    });
    const panel = new PairPanel(flaky, view);
    panel.start();
    await vi.advanceTimersByTimeAsync(0);
    expect(renders).toHaveLength(0);
    core.registerPendingClient('fp-cli-alice', "alice's cli");
    fail = false;
    await vi.advanceTimersByTimeAsync(2000);
    expect(renders.at(-1)).toHaveLength(1);
    panel.stop();
  });
});
