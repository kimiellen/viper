import { browser } from 'wxt/browser';

import '../../lib/ui/base.css';

import { ViperClient } from '../../lib/client';
import type { MessageChannel } from '../../lib/client';
import { GitSettingsModel, type GitSettingsView } from '../../lib/git-settings';
import type { Request, Response } from '../../lib/protocol';
import { SessionController } from '../../lib/session-controller';
import { applyTheme, loadPrefs } from '../../lib/ui/prefs';

/**
 * Options page (ticket 10; spec stories 31–35; ADR-0002): the manual
 * git sync panel — remote-address field, 「初始化本地仓库」, 「本地提交」
 * with the user's message, 「拉取」/「推送」. Grey logic: commit disabled
 * until the repo exists, pull/push disabled until a remote is
 * configured; git output is shown verbatim.
 *
 * Like the popup, this page never touches the native port: requests are
 * relayed through the background service worker.
 */

/** Relays protocol requests to the background's controller. */
class BackgroundChannel implements MessageChannel {
  async call(request: Request): Promise<Response> {
    return (await browser.runtime.sendMessage({
      type: 'core-request',
      request,
    })) as Response;
  }
}

function el<T extends HTMLElement>(id: string): T {
  return document.getElementById(id) as T;
}

function button(id: string): HTMLButtonElement {
  return el<HTMLButtonElement>(id);
}

/** Maps `GitSettingsView` calls onto the options-page DOM. */
class DomGitView implements GitSettingsView {
  setRemoteAddress(remote: string): void {
    el<HTMLInputElement>('git-remote').value = remote;
  }

  setInitEnabled(enabled: boolean): void {
    button('git-init-btn').disabled = !enabled;
  }

  setCommitEnabled(enabled: boolean): void {
    button('git-commit-btn').disabled = !enabled;
  }

  setSyncEnabled(enabled: boolean): void {
    button('git-pull-btn').disabled = !enabled;
    button('git-push-btn').disabled = !enabled;
  }

  setGitOutput(text: string): void {
    el('git-output').textContent = text;
  }

  setError(message: string): void {
    el('git-error').textContent = message;
  }
}

const model = new GitSettingsModel(
  new SessionController(new ViperClient(new BackgroundChannel())),
  new DomGitView(),
);

button('git-init-btn').addEventListener('click', () => void model.initRepo());
button('git-save-remote-btn').addEventListener('click', () => {
  void model.saveRemote(el<HTMLInputElement>('git-remote').value.trim());
});
button('git-commit-btn').addEventListener('click', () => {
  const message = el<HTMLInputElement>('git-commit-message').value;
  void model.commit(message).then(() => {
    el<HTMLInputElement>('git-commit-message').value = '';
  });
});
button('git-pull-btn').addEventListener('click', () => void model.pull());
button('git-push-btn').addEventListener('click', () => void model.push());

void loadPrefs().then((prefs) => applyTheme(prefs.theme));
void model.refresh();
