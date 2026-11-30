import { describe, expect, it, vi } from 'vitest';

import { ViperClient } from '../lib/client';
import { MockCore } from '../lib/mock-core';
import { SessionController, wireIdleLock, type IdleLike } from '../lib/session-controller';

/**
 * chrome.idle locked detection → notify core to lock (spec story 7; v1
 * interim until system signals arrive in v1.1).
 */
describe('idle lock', () => {
  function fakeIdle() {
    const listeners: Array<(state: string) => void> = [];
    const idle: IdleLike = {
      onStateChanged: {
        addListener: (cb) => listeners.push(cb),
      },
    };
    return { idle, fire: (state: string) => listeners.forEach((cb) => cb(state)) };
  }

  it("locks the vault when the system reports 'locked'", async () => {
    const core = new MockCore({ paired: true, vault: { password: 'pw' } });
    const client = new ViperClient(core.channel());
    await client.unlock('pw');
    const controller = new SessionController(client);
    const { idle, fire } = fakeIdle();
    wireIdleLock(idle, controller);

    fire('locked');
    await vi.waitFor(async () => {
      expect(await client.status()).toEqual({ result: 'status', state: 'locked', unlock_mode: 'manual' });
    });
  });

  it("does not lock on 'active' or 'idle'", async () => {
    const core = new MockCore({ paired: true, vault: { password: 'pw' } });
    const client = new ViperClient(core.channel());
    await client.unlock('pw');
    const controller = new SessionController(client);
    const { idle, fire } = fakeIdle();
    wireIdleLock(idle, controller);

    fire('idle');
    fire('active');
    expect(await client.status()).toEqual({ result: 'status', state: 'unlocked', unlock_mode: 'manual' });
  });

  it('idle-lock while already locked is harmless', async () => {
    const core = new MockCore({ paired: true, vault: { password: 'pw' } });
    const client = new ViperClient(core.channel());
    // Never unlocked: core reports locked; the idle event must not throw
    // or wedge the controller.
    const controller = new SessionController(client);
    const { idle, fire } = fakeIdle();
    wireIdleLock(idle, controller);
    fire('locked');
    await controller.whenIdle();
    expect(await client.status()).toEqual({ result: 'status', state: 'locked', unlock_mode: 'manual' });
  });
});
