import { isError } from './client';
import type { ListBookmark, VaultState } from './protocol';
import type { SessionController } from './session-controller';

/**
 * The popup's UI modes (spec stories 3, 5–8). The popup is a thin view
 * over the background's `SessionController`; this model holds the
 * orchestration so it is testable without a DOM, and the entrypoint maps
 * `View` calls onto DOM nodes.
 */
export type UiMode =
  | 'loading'
  | 'pairing-pending'
  | 'create-password'
  | 'unlock'
  | 'unlocked'
  | 'error';

/** What the popup renders to (DOM adapter in the entrypoint). */
export interface View {
  setMode(mode: UiMode): void;
  setStatus(text: string): void;
  /** Plaintext metadata; shown in both unlocked and locked modes (§7.4). */
  setBookmarks(bookmarks: ListBookmark[]): void;
  setError(message: string): void;
}

/** Map the last known core state to a UI mode. */
export function modeForState(
  state: VaultState | 'pairing-pending' | 'unreachable',
): UiMode {
  switch (state) {
    case 'no-vault':
      return 'create-password';
    case 'locked':
      return 'unlock';
    case 'unlocked':
      return 'unlocked';
    case 'pairing-pending':
      return 'pairing-pending';
    default:
      return 'error';
  }
}

export class PopupModel {
  constructor(
    private readonly controller: SessionController,
    private readonly view: View,
  ) {}

  /** First paint: refresh the status, pick the mode, load metadata. */
  async init(): Promise<void> {
    this.view.setMode('loading');
    const response = await this.controller.refresh();
    if (isError(response) && response.code === 'pending') {
      this.view.setMode('pairing-pending');
      this.view.setStatus(
        'This channel is not approved yet. Run `viper-cli pairing approve` for the shim fingerprint, then reopen the popup.',
      );
      return;
    }
    await this.render();
  }

  private async render(): Promise<void> {
    const state = this.controller.state();
    const mode = modeForState(state);
    this.view.setMode(mode);
    if (state === 'corrupt') {
      this.view.setError('vault.json failed to parse; the core is in read-only error state.');
    }
    if (state === 'unreachable') {
      this.view.setError('Cannot reach viper-core. Is the daemon running?');
    }
    // §7.4: search/list keep working while locked — load the plaintext
    // metadata in both unlocked and unlock (locked) modes.
    if (state === 'unlocked' || state === 'locked') {
      const list = await this.controller.list();
      if (list.result === 'list') this.view.setBookmarks(list.bookmarks);
    }
  }

  /** First run: create the master password (spec story 3). */
  async createMasterPassword(masterPassword: string): Promise<void> {
    const response = await this.controller.create(masterPassword);
    if (isError(response)) this.view.setError(response.message);
    await this.render();
  }

  async unlock(masterPassword: string): Promise<void> {
    const response = await this.controller.unlock(masterPassword);
    if (isError(response)) this.view.setError(response.message);
    await this.render();
  }

  /** The prominent lock button (spec story 6). */
  async lock(): Promise<void> {
    const response = await this.controller.lock();
    if (isError(response)) this.view.setError(response.message);
    await this.render();
  }
}
