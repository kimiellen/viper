import { describe, expect, it } from 'vitest';

import { ViperClient } from '../lib/client';
import { GitSettingsModel, type GitSettingsView } from '../lib/git-settings';
import { MockCore } from '../lib/mock-core';
import { SessionController } from '../lib/session-controller';

/**
 * Ticket 10 (spec stories 31–35, ADR-0002): the settings-page git
 * buttons are thin wrappers over the core's `git-*` ops, with grey
 * logic driven by `git-status` — commit disabled until the repo exists,
 * pull/push disabled until a remote is configured. Raw git output is
 * shown verbatim.
 */

class FakeView implements GitSettingsView {
  remoteAddress = '';
  initEnabled = true;
  commitEnabled = false;
  syncEnabled = false;
  output = '';
  error = '';

  setRemoteAddress(remote: string): void {
    this.remoteAddress = remote;
  }
  setInitEnabled(enabled: boolean): void {
    this.initEnabled = enabled;
  }
  setCommitEnabled(enabled: boolean): void {
    this.commitEnabled = enabled;
  }
  setSyncEnabled(enabled: boolean): void {
    this.syncEnabled = enabled;
  }
  setGitOutput(text: string): void {
    this.output = text;
  }
  setError(message: string): void {
    this.error = message;
  }
}

function setup(opts: { paired?: boolean } = {}) {
  const core = new MockCore({ paired: opts.paired ?? true });
  const controller = new SessionController(new ViperClient(core.channel()));
  const view = new FakeView();
  const model = new GitSettingsModel(controller, view);
  return { core, controller, view, model };
}

describe('git settings model', () => {
  it('greys commit until the repo exists and pull/push until a remote is configured', async () => {
    const { view, model } = setup();
    await model.refresh();
    expect(view.initEnabled).toBe(true);
    expect(view.commitEnabled).toBe(false);
    expect(view.syncEnabled).toBe(false);
  });

  it('init button runs git init -b main and enables commit', async () => {
    const { core, view, model } = setup();
    await model.initRepo();
    expect(core.requests.map((r) => r.op)).toEqual(['git-init', 'git-status']);
    expect(view.output).toContain('git init -b main');
    expect(view.initEnabled).toBe(false);
    expect(view.commitEnabled).toBe(true);
    expect(view.syncEnabled).toBe(false);
  });

  it('saving the remote address runs git remote add origin and enables pull/push', async () => {
    const { core, view, model } = setup();
    await model.initRepo();
    await model.saveRemote('git@gitea.local:me/vault.git');
    const ops = core.requests.map((r) => r.op);
    expect(ops).toContain('git-set-remote');
    const setRemote = core.requests.find((r) => r.op === 'git-set-remote');
    expect(setRemote).toEqual({ op: 'git-set-remote', remote: 'git@gitea.local:me/vault.git' });
    expect(view.syncEnabled).toBe(true);
    expect(view.remoteAddress).toBe('git@gitea.local:me/vault.git');
  });

  it('commit button sends the user message verbatim', async () => {
    const { core, view, model } = setup();
    await model.initRepo();
    await model.commit('add gmail entry');
    const commit = core.requests.find((r) => r.op === 'git-commit');
    expect(commit).toEqual({ op: 'git-commit', message: 'add gmail entry' });
    expect(view.output).toContain('git commit -m add gmail entry');
  });

  it('pull and push are bare pass-throughs', async () => {
    const { core, model } = setup();
    await model.initRepo();
    await model.saveRemote('git@gitea.local:me/vault.git');
    await model.pull();
    await model.push();
    const ops = core.requests.map((r) => r.op);
    expect(ops).toContain('git-pull');
    expect(ops).toContain('git-push');
  });

  it('shows raw git output verbatim, including failures', async () => {
    const { view, model } = setup();
    // Pull with no remote configured: the core returns git's raw
    // failure; viper interprets nothing (ADR-0002).
    await model.pull();
    expect(view.output).toContain('git pull');
    expect(view.output).toContain('exit code');
  });

  it('reloads grey states from git-status on refresh (persistence across reopen)', async () => {
    const { core, controller, model } = setup();
    await model.initRepo();
    await model.saveRemote('git@gitea.local:me/vault.git');
    // A fresh model over the same core sees the same grey states.
    const view2 = new FakeView();
    const model2 = new GitSettingsModel(controller, view2);
    expect(core.requests.length).toBeGreaterThan(0);
    await model2.refresh();
    expect(view2.initEnabled).toBe(false);
    expect(view2.commitEnabled).toBe(true);
    expect(view2.syncEnabled).toBe(true);
    expect(view2.remoteAddress).toBe('git@gitea.local:me/vault.git');
  });

  it('rejects an empty commit message locally without calling the core', async () => {
    const { core, view, model } = setup();
    await model.initRepo();
    const before = core.requests.length;
    await model.commit('   ');
    expect(core.requests.length).toBe(before);
    expect(view.error).not.toBe('');
  });
});
