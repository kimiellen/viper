import { describe, expect, it } from 'vitest';

import { ViperClient, type MessageChannel } from '../lib/client';
import {
  buttonStates,
  GIT_DIRTY_KEY,
  GitButtonsModel,
  trackVaultWrites,
  type FlagStore,
  type GitButtonsView,
  type GitButtonStates,
} from '../lib/git-buttons';
import { MockCore } from '../lib/mock-core';
import type { Request, Response } from '../lib/protocol';

/**
 * wui Settings → 常规 git 三按钮（ADR-0002 + 修正）：
 * commit / push / pull，颜色由「repo 存在 · dirty · remote ·
 * ahead/behind」驱动——未初始化全灰；commit 脏红净紫；push/pull 无远程
 * 灰、同步紫、ahead/behind>0 红。dirty 由扩展自跟踪（写操作置位、
 * commit 成功清除）+ wui 打开时一次 sync-status 校准；打开时一次静默
 * git-fetch（唯一获准的自动网络操作）。
 */

class FakeView implements GitButtonsView {
  states: GitButtonStates = { commit: 'grey', push: 'grey', pull: 'grey' };
  output = '';

  setButtonStates(states: GitButtonStates): void {
    this.states = states;
  }
  setOutput(text: string): void {
    this.output = text;
  }
}

class FakeStore implements FlagStore {
  data = new Map<string, unknown>();
  get(key: string): Promise<unknown> {
    return Promise.resolve(this.data.get(key));
  }
  set(key: string, value: unknown): Promise<void> {
    this.data.set(key, value);
    return Promise.resolve();
  }
}

function setup(opts: { now?: () => Date } = {}) {
  const core = new MockCore({ paired: true });
  const store = new FakeStore();
  const channel = trackVaultWrites(core.channel(), store);
  const client = new ViperClient(channel);
  const view = new FakeView();
  const opened: string[] = [];
  const model = new GitButtonsModel(client, store, view, () => opened.push('commit-window'), opts.now);
  return { core, store, client, view, model, opened };
}

const opsOf = (core: MockCore, op: string): Request[] =>
  core.requests.filter((r) => r.op === op);

describe('buttonStates color logic', () => {
  const base = { initialized: true, remote_configured: true, dirty: false, ahead: 0, behind: 0 };

  it('greys everything when the data dir has no repo', () => {
    expect(
      buttonStates({ ...base, initialized: false, remote_configured: false }, false),
    ).toEqual({ commit: 'grey', push: 'grey', pull: 'grey' });
  });

  it('commit is mauve when clean, red when dirty', () => {
    expect(buttonStates(base, false).commit).toBe('mauve');
    expect(buttonStates(base, true).commit).toBe('red');
  });

  it('push/pull are grey without a remote, mauve in sync', () => {
    const noRemote = buttonStates({ ...base, remote_configured: false }, false);
    expect(noRemote.push).toBe('grey');
    expect(noRemote.pull).toBe('grey');
    const synced = buttonStates(base, false);
    expect(synced.push).toBe('mauve');
    expect(synced.pull).toBe('mauve');
  });

  it('push is red when ahead, pull is red when behind', () => {
    expect(buttonStates({ ...base, ahead: 2 }, false).push).toBe('red');
    expect(buttonStates({ ...base, ahead: 2 }, false).pull).toBe('mauve');
    expect(buttonStates({ ...base, behind: 1 }, false).pull).toBe('red');
    expect(buttonStates({ ...base, behind: 1 }, false).push).toBe('mauve');
  });
});

describe('git buttons model', () => {
  it('starts all grey without a repo, and fires exactly one silent fetch on open', async () => {
    const { core, view, model } = setup();
    await model.open();
    expect(view.states).toEqual({ commit: 'grey', push: 'grey', pull: 'grey' });
    const order = core.requests
      .map((r) => r.op)
      .filter((op) => op === 'git-fetch' || op === 'git-sync-status');
    // 一次静默 fetch，随后一次本地 sync-status 校准——顺序固定。
    expect(order).toEqual(['git-fetch', 'git-sync-status']);
  });

  it('open() is idempotent: a second call fires no further fetch', async () => {
    const { core, model } = setup();
    await model.open();
    await model.open();
    expect(opsOf(core, 'git-fetch')).toHaveLength(1);
  });

  it('calibrates the dirty flag from sync-status on open (porcelain ground truth)', async () => {
    const { core, store, view, model } = setup();
    core.setGitState({ initialized: true, remote: 'git@gitea.local:me/vault.git', dirty: true });
    await model.open();
    expect(store.data.get(GIT_DIRTY_KEY)).toBe(true);
    expect(view.states.commit).toBe('red');
  });

  it('a stored dirty flag paints commit red even before calibration lands', async () => {
    const { core, store, view, model } = setup();
    core.setGitState({ initialized: true, remote: 'r', dirty: true });
    store.data.set(GIT_DIRTY_KEY, true);
    await model.open();
    expect(view.states.commit).toBe('red');
  });

  it('refresh re-reads sync-status after an op (behind → pull red; ahead → push red)', async () => {
    const { core, view, model } = setup();
    core.setGitState({ initialized: true, remote: 'r', ahead: 2, behind: 1 });
    await model.open();
    expect(view.states.push).toBe('red');
    expect(view.states.pull).toBe('red');
    expect(view.states.commit).toBe('mauve');
  });

  it('requestCommit opens the confirm window and commits nothing by itself', async () => {
    const { core, model, opened } = setup();
    core.setGitState({ initialized: true, dirty: true });
    await model.open();
    model.requestCommit();
    expect(opened).toEqual(['commit-window']);
    // Esc/close on the confirm window = cancel: no commit ever reaches core.
    expect(opsOf(core, 'git-commit')).toHaveLength(0);
  });

  it('commit with a custom message passes it through and clears dirty on success', async () => {
    const { core, store, view, model } = setup();
    core.setGitState({ initialized: true, remote: 'r', dirty: true });
    await model.open();
    store.data.set(GIT_DIRTY_KEY, true);
    await model.commit('add gmail entry');
    const commits = opsOf(core, 'git-commit');
    expect(commits).toHaveLength(1);
    expect(commits[0]).toMatchObject({ op: 'git-commit', message: 'add gmail entry' });
    expect(store.data.get(GIT_DIRTY_KEY)).toBe(false);
    // Output shown verbatim; state refreshed (commit → ahead+1 → push red).
    expect(view.output).toContain('git add -A && git commit -m add gmail entry');
    expect(view.states.commit).toBe('mauve');
    expect(view.states.push).toBe('red');
  });

  it('commit with an empty message falls back to the default snapshot message', async () => {
    const now = new Date('2026-11-22T15:05:00.000Z');
    const { core, model } = setup({ now: () => now });
    core.setGitState({ initialized: true, dirty: true });
    await model.open();
    await model.commit('   ');
    expect(opsOf(core, 'git-commit')[0]).toMatchObject({
      message: `viper: snapshot ${now.toISOString()}`,
    });
  });

  it('a failed commit keeps the dirty flag set', async () => {
    const { core, store, model } = setup();
    // Mock fails a commit on an uninitialized repo (exit 128).
    await model.open();
    store.data.set(GIT_DIRTY_KEY, true);
    await model.commit('doomed');
    expect(store.data.get(GIT_DIRTY_KEY)).toBe(true);
  });

  it('push/pull show raw output and refresh the sync state', async () => {
    const { core, view, model } = setup();
    core.setGitState({ initialized: true, remote: 'r', ahead: 1, behind: 2 });
    await model.open();
    await model.push();
    expect(opsOf(core, 'git-push')).toHaveLength(1);
    expect(opsOf(core, 'git-fetch')).toHaveLength(1); // 打开时那一次，不再自动联网
    expect(view.output).toContain('$ git push');
    expect(view.states.push).toBe('mauve'); // ahead reset by the push
    expect(view.states.pull).toBe('red'); // behind untouched
    await model.pull();
    expect(view.states.pull).toBe('mauve');
  });

  it('render() re-applies the last known state (settings DOM re-render)', async () => {
    const { core, model } = setup();
    core.setGitState({ initialized: true, remote: 'r', dirty: true });
    await model.open();
    const freshView = new FakeView();
    model.setView(freshView);
    model.render();
    expect(freshView.states.commit).toBe('red');
  });
});

describe('trackVaultWrites dirty tracking', () => {
  const writeRequest: Request = {
    op: 'create-bookmark',
    title: 'gmail',
    urls: [{ url: 'https://mail.google.com', match: 'host' }],
  };

  it('a successful vault-mutating call sets the dirty flag', async () => {
    const core = new MockCore({ paired: true, vault: { password: 'pw' } });
    await new ViperClient(core.channel()).unlock('pw');
    const store = new FakeStore();
    const client = new ViperClient(trackVaultWrites(core.channel(), store));
    const res = await client.call(writeRequest);
    expect(res.result).toBe('bookmark-created');
    expect(store.data.get(GIT_DIRTY_KEY)).toBe(true);
  });

  it('read-only ops do not set the dirty flag', async () => {
    const core = new MockCore({ paired: true, vault: { password: 'pw' } });
    await new ViperClient(core.channel()).unlock('pw');
    const store = new FakeStore();
    const channel = trackVaultWrites(core.channel(), store);
    await channel.call({ op: 'list' });
    await channel.call({ op: 'git-status' });
    await channel.call({ op: 'git-sync-status' });
    await channel.call({ op: 'git-fetch' });
    expect(store.data.has(GIT_DIRTY_KEY)).toBe(false);
  });

  it('a failed write does not set the dirty flag', async () => {
    const core = new MockCore({ paired: true, vault: { password: 'pw' } });
    // Still locked → the write is refused.
    const store = new FakeStore();
    const channel = trackVaultWrites(core.channel(), store);
    const res: Response = await channel.call(writeRequest);
    expect(res.result).toBe('error');
    expect(store.data.get(GIT_DIRTY_KEY)).toBeUndefined();
  });
});
