import { describe, expect, it } from 'vitest';

import { ViperClient } from '../lib/client';
import { MockCore } from '../lib/mock-core';
import { PopupModel, modeForState, type View } from '../lib/popup-model';
import { SessionController } from '../lib/session-controller';

/** Records every render call so tests can assert the observable UI. */
function fakeView() {
  const calls: Array<{ method: string; arg: unknown }> = [];
  const view: View = {
    setMode: (mode) => calls.push({ method: 'setMode', arg: mode }),
    setStatus: (text) => calls.push({ method: 'setStatus', arg: text }),
    setBookmarks: (bookmarks) => calls.push({ method: 'setBookmarks', arg: bookmarks }),
    setError: (message) => calls.push({ method: 'setError', arg: message }),
  };
  return { view, calls };
}

describe('popup UI states', () => {
  it('maps core states to UI modes', () => {
    expect(modeForState('no-vault')).toBe('create-password');
    expect(modeForState('locked')).toBe('unlock');
    expect(modeForState('unlocked')).toBe('unlocked');
    expect(modeForState('corrupt')).toBe('error');
    expect(modeForState('pairing-pending')).toBe('pairing-pending');
    expect(modeForState('unreachable')).toBe('error');
  });

  it('first run prompts to create the master password', async () => {
    const controller = new SessionController(new ViperClient(new MockCore({ paired: true }).channel()));
    const { view, calls } = fakeView();
    const popup = new PopupModel(controller, view);
    await popup.init();
    expect(calls).toContainEqual({ method: 'setMode', arg: 'create-password' });

    await popup.createMasterPassword('pw');
    expect(calls).toContainEqual({ method: 'setMode', arg: 'unlocked' });
  });

  it('unlock form drives unlock; wrong password shows the error and stays', async () => {
    const controller = new SessionController(
      new ViperClient(new MockCore({ paired: true, vault: { password: 'pw' } }).channel()),
    );
    const { view, calls } = fakeView();
    const popup = new PopupModel(controller, view);
    await popup.init();
    expect(calls).toContainEqual({ method: 'setMode', arg: 'unlock' });

    await popup.unlock('nope');
    expect(calls).toContainEqual({
      method: 'setError',
      arg: expect.stringContaining('wrong'),
    });
    expect(controller.state()).toBe('locked');

    await popup.unlock('pw');
    expect(calls).toContainEqual({ method: 'setMode', arg: 'unlocked' });
  });

  it('lock button locks and returns to the unlock form', async () => {
    const controller = new SessionController(
      new ViperClient(new MockCore({ paired: true, vault: { password: 'pw' } }).channel()),
    );
    const { view, calls } = fakeView();
    const popup = new PopupModel(controller, view);
    await popup.init();
    await popup.unlock('pw');
    await popup.lock();
    expect(calls).toContainEqual({ method: 'setMode', arg: 'unlock' });
  });

  it('locked state keeps metadata list readable (spec story 8)', async () => {
    const core = new MockCore({ paired: true, vault: { password: 'pw' } });
    const client = new ViperClient(core.channel());
    await client.unlock('pw');
    await client.putSecret('work email', 'api-key', 's3cr3t');
    await client.lock();

    const controller = new SessionController(client);
    const { view, calls } = fakeView();
    const popup = new PopupModel(controller, view);
    await popup.init();

    const mode = calls.filter((c) => c.method === 'setMode').at(-1);
    expect(mode).toEqual({ method: 'setMode', arg: 'unlock' });
    const bookmarks = calls.find((c) => c.method === 'setBookmarks');
    expect(bookmarks).toEqual({
      method: 'setBookmarks',
      arg: [
        expect.objectContaining({
          bookmark_id: expect.stringMatching(/^00000000-/),
          title: 'work email',
          records: [{ name: 'api-key', template: 'secret', socket_exposure: { mode: 'deny' } }],
        }),
      ],
    });
  });

  it('pairing pending explains the out-of-band approval step', async () => {
    const controller = new SessionController(new ViperClient(new MockCore().channel()));
    const { view, calls } = fakeView();
    const popup = new PopupModel(controller, view);
    await popup.init();
    expect(calls).toContainEqual({ method: 'setMode', arg: 'pairing-pending' });
    expect(calls).toContainEqual({
      method: 'setStatus',
      arg: expect.stringContaining('pairing approve'),
    });
  });
});
