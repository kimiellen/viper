import { isError, type MessageChannel, type ViperClient } from './client';
import type { Request, Response } from './protocol';

/**
 * wui Settings → 常规 的 git 三按钮（ADR-0002 + 修正；确认设计见
 * ticket：commit / push / pull，别无其他 git 设置）。
 *
 * 颜色逻辑（Catppuccin tokens）：
 * - 数据目录不是 git 仓库 → 三个按钮全灰（disabled）；
 * - commit：repo 存在即可用；有未提交改动红（--cat-red），干净紫
 *   （--cat-mauve）；
 * - push / pull：未配置远程灰；同步紫；ahead>0 推红 / behind>0 拉红。
 *
 * dirty 检测（无轮询）：扩展自跟踪——任何经由 client 的成功 vault
 * 写操作置位 storage.local 的 dirty 标志（`trackVaultWrites`），成功
 * commit 清除；wui 打开时做一次本地校准（sync-status 的 porcelain，
 * 无网络），并在打开时发一次**静默只读** `git-fetch`（ADR-0002 修正
 * 允许的唯一自动网络操作）后读 sync-status。每次 git 操作后刷新
 * sync-status。
 *
 * commit message：点击 commit 只打开确认窗（confirm.html
 * ?kind=git-commit）；窗口回来 message（空 = 默认
 * `viper: snapshot <ISO>`）；Esc/关窗 = 取消，什么都不发生。
 */

/** storage.local key for the extension-tracked dirty flag. */
export const GIT_DIRTY_KEY = 'viper:git-dirty';

/** Button colors as semantic states; the DOM adapter maps them onto
 *  Catppuccin tokens (grey = disabled, mauve = --cat-mauve, red =
 *  --cat-red). */
export type GitButtonColor = 'grey' | 'mauve' | 'red';

export interface GitButtonStates {
  commit: GitButtonColor;
  push: GitButtonColor;
  pull: GitButtonColor;
}

/** The `git-sync-status` payload the color logic consumes. */
export interface GitSyncState {
  initialized: boolean;
  remote_configured: boolean;
  dirty: boolean;
  ahead: number;
  behind: number;
}

const INITIAL_STATE: GitSyncState = {
  initialized: false,
  remote_configured: false,
  dirty: false,
  ahead: 0,
  behind: 0,
};

/** The pure color logic (see module docs). */
export function buttonStates(state: GitSyncState, dirty: boolean): GitButtonStates {
  if (!state.initialized) return { commit: 'grey', push: 'grey', pull: 'grey' };
  return {
    commit: dirty ? 'red' : 'mauve',
    push: !state.remote_configured ? 'grey' : state.ahead > 0 ? 'red' : 'mauve',
    pull: !state.remote_configured ? 'grey' : state.behind > 0 ? 'red' : 'mauve',
  };
}

/** Render a `git-output` response as the user should see it: verbatim. */
export function formatGitOutput(response: Response): string {
  if (response.result !== 'git-output') return '';
  let text = `$ ${response.command}\n${response.stdout}${response.stderr}`;
  if (response.exit_code !== 0) text += `(exit code ${response.exit_code})\n`;
  return text;
}

/** The minimal storage.local slice the dirty flag needs (wui passes its
 *  existing KeyValueStore-shaped object). */
export interface FlagStore {
  get(key: string): Promise<unknown>;
  set(key: string, value: unknown): Promise<void>;
}

/** Ops whose success mutates vault.json — after any of them the repo
 *  has uncommitted changes. (`get-accounts` refreshes lastUsedAt → it
 *  writes too.) Read ops, pairing/prompt machinery and the git ops
 *  themselves are excluded; git state is re-calibrated from sync-status
 *  after every git op and on open. */
const MUTATING_OPS: ReadonlySet<Request['op']> = new Set([
  'create',
  'put-secret',
  'create-bookmark',
  'update-bookmark',
  'set-bookmark-status',
  'delete-bookmark',
  'create-record',
  'update-record',
  'delete-record',
  'set-socket-exposure',
  'get-accounts',
  'save-login',
  'import-plaintext',
  'destroy-vault',
]);

/**
 * Channel decorator implementing the extension-side dirty tracking:
 * any successful vault-mutating call sets the storage.local dirty flag.
 * Failures (error responses) never set it; a successful commit clears
 * it (in the model).
 */
export function trackVaultWrites(channel: MessageChannel, store: FlagStore): MessageChannel {
  return {
    async call(request: Request): Promise<Response> {
      const response = await channel.call(request);
      if (MUTATING_OPS.has(request.op) && !isError(response)) {
        await store.set(GIT_DIRTY_KEY, true).catch(() => undefined);
      }
      return response;
    },
  };
}

/** What the wui DOM adapter renders. */
export interface GitButtonsView {
  setButtonStates(states: GitButtonStates): void;
  /** Raw git stdout/stderr, shown briefly as a compact status line. */
  setOutput(text: string): void;
}

export class GitButtonsModel {
  private syncState: GitSyncState = INITIAL_STATE;
  private dirty = false;
  private opened = false;
  private output = '';

  constructor(
    private readonly client: ViperClient,
    private readonly store: FlagStore,
    private view: GitButtonsView,
    /** Opens the commit-message confirm window (confirm.html?kind=git-commit). */
    private readonly openCommitWindow: () => void,
    private readonly now: () => Date = () => new Date(),
  ) {}

  /** Swap the view after the settings DOM re-renders (fresh nodes). */
  setView(view: GitButtonsView): void {
    this.view = view;
    this.render();
  }

  /**
   * wui 打开时调用一次：先按持久化的 dirty 标志上色（不等网络），再发
   * 一次静默只读 fetch，然后读 sync-status 做本地校准。幂等。
   */
  async open(): Promise<void> {
    if (this.opened) {
      this.render();
      return;
    }
    this.opened = true;
    this.dirty = (await this.store.get(GIT_DIRTY_KEY).catch(() => false)) === true;
    this.render();
    // 唯一获准的自动网络操作（ADR-0002 修正）：静默、只读；失败无碍。
    await this.client.gitFetch().catch(() => undefined);
    await this.refresh();
  }

  /** Re-apply the last known state to the view. */
  render(): void {
    this.view.setButtonStates(buttonStates(this.syncState, this.dirty));
    this.view.setOutput(this.output);
  }

  /** Re-read sync-status (after any git op) and calibrate the dirty
   *  flag from porcelain ground truth. */
  async refresh(): Promise<void> {
    const response = await this.client.gitSyncStatus().catch(() => null);
    if (!response || isError(response) || response.result !== 'git-sync-status') return;
    this.syncState = {
      initialized: response.initialized,
      remote_configured: response.remote_configured,
      dirty: response.dirty,
      ahead: response.ahead,
      behind: response.behind,
    };
    // 校准 dirty（porcelain 是地面真值）——仅当 repo 存在时；无 repo 时
    // porcelain 无意义，扩展自跟踪的标志原样保留（反正按钮全灰）。
    if (response.initialized) {
      this.dirty = response.dirty;
      await this.store.set(GIT_DIRTY_KEY, this.dirty).catch(() => undefined);
    }
    this.render();
  }

  /** 点击 commit：只打开确认窗。Esc/关窗 = 取消（什么都没有发生）。 */
  requestCommit(): void {
    if (buttonStates(this.syncState, this.dirty).commit === 'grey') return;
    this.openCommitWindow();
  }

  /** The confirm window returned a message: empty/blank → the default
   *  snapshot message. A successful commit clears the dirty flag. */
  async commit(message: string): Promise<void> {
    const effective =
      message.trim() === '' ? `viper: snapshot ${this.now().toISOString()}` : message;
    const response = await this.client.gitCommit(effective);
    this.showOutput(response);
    if (!isError(response) && response.result === 'git-output' && response.exit_code === 0) {
      this.dirty = false;
      await this.store.set(GIT_DIRTY_KEY, false).catch(() => undefined);
    }
    await this.refresh();
  }

  /** 「推送」: `git push` pass-through; raw output shown, state refreshed. */
  async push(): Promise<void> {
    this.showOutput(await this.client.gitPush());
    await this.refresh();
  }

  /** 「拉取」: `git pull` pass-through; raw output shown, state refreshed. */
  async pull(): Promise<void> {
    this.showOutput(await this.client.gitPull());
    await this.refresh();
  }

  private showOutput(response: Response): void {
    this.output = isError(response) ? response.message : formatGitOutput(response);
    this.render();
  }
}
