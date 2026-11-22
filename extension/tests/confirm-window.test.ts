import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { ViperClient } from '../lib/client';
import { ConfirmWindowManager, type ConfirmWindows } from '../lib/confirm-window';
import { MockCore } from '../lib/mock-core';
import type { Request } from '../lib/protocol';

/**
 * 确认窗行为契约（vipper socketEndpoint.ts §7 移植）：
 * - 440×380 popup，focused；
 * - 关窗 = 拒绝（windows.onRemoved → resolve-prompt deny，MetaMask 语义）；
 * - 60s 超时默认拒绝；手动结案（resolve-prompt 中继）清除定时器；
 * - pair 面板是例外：纯信息展示，无超时拒绝。
 */

interface FakeWindow {
  id: number;
  url: string;
  type: string;
  width: number;
  height: number;
  focused: boolean;
}

function fakeWindows() {
  let nextId = 1;
  const opened: FakeWindow[] = [];
  const removed: number[] = [];
  const listeners: Array<(windowId: number) => void> = [];
  const windows: ConfirmWindows = {
    create: (options) => {
      const win: FakeWindow = { id: nextId++, ...options };
      opened.push(win);
      return Promise.resolve({ id: win.id });
    },
    remove: (windowId) => {
      removed.push(windowId);
      for (const listener of listeners) listener(windowId);
      return Promise.resolve();
    },
    onRemoved: {
      addListener: (cb) => listeners.push(cb),
    },
  };
  const close = (windowId: number) => {
    removed.push(windowId);
    for (const listener of listeners) listener(windowId);
  };
  return { windows, opened, removed, close };
}

/** A client that records every request (backed by MockCore semantics). */
function rig() {
  const core = new MockCore({ paired: true });
  const client = new ViperClient(core.channel());
  const fakes = fakeWindows();
  const manager = new ConfirmWindowManager({
    client,
    windows: fakes.windows,
    confirmUrl: (query) => `chrome-extension://viper/confirm.html${query}`,
  });
  return { core, client, fakes, manager };
}

function denyRequests(core: MockCore): Request[] {
  return core.requests.filter((r) => r.op === 'resolve-prompt' && r.allow === false);
}

describe('ConfirmWindowManager (vipper §7 确认窗)', () => {
  beforeEach(() => vi.useFakeTimers());
  afterEach(() => vi.useRealTimers());

  it('opens a focused 440×380 popup for the authz prompt', async () => {
    const { fakes, manager } = rig();
    await manager.openAuthz('prompt-1');
    expect(fakes.opened).toEqual([
      {
        id: 1,
        url: 'chrome-extension://viper/confirm.html?kind=authz&req=prompt-1',
        type: 'popup',
        width: 440,
        height: 380,
        focused: true,
      },
    ]);
  });

  it('dedupes: the same prompt opens only one window', async () => {
    const { fakes, manager } = rig();
    await manager.openAuthz('prompt-1');
    await manager.openAuthz('prompt-1');
    expect(fakes.opened).toHaveLength(1);
  });

  it('timeout: 60s undecided → default deny + window closed', async () => {
    const { core, fakes, manager } = rig();
    await manager.openAuthz('prompt-1');
    await vi.advanceTimersByTimeAsync(59_999);
    expect(denyRequests(core)).toEqual([]);
    await vi.advanceTimersByTimeAsync(1);
    expect(denyRequests(core)).toEqual([
      { op: 'resolve-prompt', id: 'prompt-1', allow: false },
    ]);
    expect(fakes.removed).toEqual([1]);
    // The remove triggers onRemoved; the entry is already resolved, so
    // no second deny is sent.
    expect(denyRequests(core)).toHaveLength(1);
  });

  it('close = deny: onRemoved resolves the prompt denied and clears the timer', async () => {
    const { core, fakes, manager } = rig();
    await manager.openAuthz('prompt-1');
    fakes.close(1);
    expect(denyRequests(core)).toEqual([
      { op: 'resolve-prompt', id: 'prompt-1', allow: false },
    ]);
    // No later timeout double-deny.
    await vi.advanceTimersByTimeAsync(120_000);
    expect(denyRequests(core)).toHaveLength(1);
  });

  it('manual resolve clears the timeout; the page closing its window does not deny', async () => {
    const { core, fakes, manager } = rig();
    await manager.openAuthz('prompt-1');
    manager.notifyResolved('prompt-1');
    fakes.close(1);
    await vi.advanceTimersByTimeAsync(120_000);
    expect(denyRequests(core)).toEqual([]);
  });

  it('unrelated window removals are ignored', async () => {
    const { core, fakes, manager } = rig();
    await manager.openAuthz('prompt-1');
    fakes.close(999);
    expect(denyRequests(core)).toEqual([]);
  });

  it('pair panel is the exception: informational, no timeout deny', async () => {
    const { core, fakes, manager } = rig();
    await manager.openPair();
    expect(fakes.opened).toEqual([
      {
        id: 1,
        url: 'chrome-extension://viper/confirm.html?kind=pair',
        type: 'popup',
        width: 440,
        height: 380,
        focused: true,
      },
    ]);
    await vi.advanceTimersByTimeAsync(10 * 60_000);
    expect(denyRequests(core)).toEqual([]);
    // Closing it denies nothing either.
    fakes.close(1);
    expect(core.requests.filter((r) => r.op === 'resolve-prompt')).toEqual([]);
  });

  it('pair window is a singleton', async () => {
    const { fakes, manager } = rig();
    await manager.openPair();
    await manager.openPair();
    expect(fakes.opened).toHaveLength(1);
  });
});
