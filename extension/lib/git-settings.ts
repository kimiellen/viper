import { isError } from './client';
import type { Response } from './protocol';
import type { SessionController } from './session-controller';

/**
 * Settings-page git panel (ticket 10; spec stories 31–35; ADR-0002):
 * manual git sync buttons as thin wrappers over the core's `git-*` ops.
 * The model holds the orchestration (grey logic, verbatim output) so it
 * is testable without a DOM; the options entrypoint maps `GitSettingsView`
 * calls onto DOM nodes.
 *
 * Grey logic (story 33): commit is disabled until the repo exists;
 * pull/push are disabled until a remote is configured. viper interprets
 * no git output — whatever git says is shown verbatim, failures included.
 */

/** What the settings page renders to (DOM adapter in the entrypoint). */
export interface GitSettingsView {
  /** Prefill the remote-address field with the configured remote. */
  setRemoteAddress(remote: string): void;
  /** Grey logic: init disabled once the repo exists. */
  setInitEnabled(enabled: boolean): void;
  /** Grey logic: commit disabled until the repo exists. */
  setCommitEnabled(enabled: boolean): void;
  /** Grey logic: pull/push disabled until a remote is configured. */
  setSyncEnabled(enabled: boolean): void;
  /** Raw git output, verbatim. */
  setGitOutput(text: string): void;
  setError(message: string): void;
}

/** Render a `git-output` response as the user should see it: verbatim. */
export function formatGitOutput(response: Response): string {
  if (response.result !== 'git-output') return '';
  let text = `$ ${response.command}\n${response.stdout}${response.stderr}`;
  if (response.exit_code !== 0) text += `(exit code ${response.exit_code})\n`;
  return text;
}

export class GitSettingsModel {
  constructor(
    private readonly controller: SessionController,
    private readonly view: GitSettingsView,
  ) {}

  /** Load git state and apply the grey logic. */
  async refresh(): Promise<void> {
    const response = await this.controller.gitStatus();
    if (isError(response)) {
      this.view.setError(response.message);
      return;
    }
    if (response.result !== 'git-status') return;
    this.view.setInitEnabled(!response.initialized);
    this.view.setCommitEnabled(response.initialized);
    this.view.setSyncEnabled(response.remote !== null);
    if (response.remote !== null) this.view.setRemoteAddress(response.remote);
  }

  /** 「初始化本地仓库」: `git init -b main`. */
  async initRepo(): Promise<void> {
    await this.runGitOp(() => this.controller.gitInit());
  }

  /** Settings-page remote address: `git remote add origin <remote>`. */
  async saveRemote(remote: string): Promise<void> {
    await this.runGitOp(() => this.controller.gitSetRemote(remote));
  }

  /** 「本地提交」: commit the working tree with the user's message. */
  async commit(message: string): Promise<void> {
    if (!message.trim()) {
      this.view.setError('Commit message must be non-empty.');
      return;
    }
    await this.runGitOp(() => this.controller.gitCommit(message));
  }

  /** 「拉取」: `git pull` pass-through. */
  async pull(): Promise<void> {
    await this.runGitOp(() => this.controller.gitPull());
  }

  /** 「推送」: `git push` pass-through. */
  async push(): Promise<void> {
    await this.runGitOp(() => this.controller.gitPush());
  }

  private async runGitOp(op: () => Promise<Response>): Promise<void> {
    this.view.setError('');
    const response = await op();
    if (isError(response)) {
      this.view.setError(response.message);
    } else if (response.result === 'git-output') {
      this.view.setGitOutput(formatGitOutput(response));
    }
    // Every op can change the grey states (init creates the repo,
    // set-remote configures the remote); reload them.
    await this.refresh();
  }
}
