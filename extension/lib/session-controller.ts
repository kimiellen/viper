import type { ViperClient } from './client';
import type { Request, Response, UnlockMode, VaultState } from './protocol';

/** The slice of `chrome.idle` the background wires up (injectable for tests). */
export interface IdleLike {
  onStateChanged: {
    addListener(callback: (newState: string) => void): void;
  };
}

/**
 * The extension-side session driver (background service worker): owns the
 * current vault state as last reported by the core and serializes the
 * management operations the UI and the idle watcher trigger. All policy
 * stays in the core; this class only orchestrates calls and remembers the
 * latest status so the popup can render immediately.
 */
export class SessionController {
  private lastState: VaultState | 'pairing-pending' | 'unreachable' = 'unreachable';
  /** Last unlock mode reported by the core (DESIGN.md §7); the core's
   *  pre-v1.1 responses lack the field, so `manual` is the safe default.
   *  Drives the `chrome.idle` interim-lock gating (manual only). */
  private lastMode: UnlockMode = 'manual';
  private queue: Promise<unknown> = Promise.resolve();
  private listeners = new Set<(state: VaultState | 'pairing-pending' | 'unreachable') => void>();

  constructor(private readonly client: ViperClient) {}

  /** Latest known state (for the popup's first paint). */
  state(): VaultState | 'pairing-pending' | 'unreachable' {
    return this.lastState;
  }

  /** Latest known unlock mode (DESIGN.md §7): `manual` wires the
   *  `chrome.idle` interim lock, `login` leaves locking to the system
   *  signals (v1.1, §7.2/§7.3). */
  unlockMode(): UnlockMode {
    return this.lastMode;
  }

  /** Subscribe to state changes (popup rendering, badge text). */
  subscribe(listener: (state: VaultState | 'pairing-pending' | 'unreachable') => void): void {
    this.listeners.add(listener);
    listener(this.lastState);
  }

  /** Serialize operations: the native channel is one request in flight. */
  private run<T>(op: () => Promise<T>): Promise<T> {
    const next = this.queue.then(op, op);
    this.queue = next.catch(() => {});
    return next;
  }

  private publish(response: Response): void {
    if (response.result === 'status') {
      this.lastState = response.state;
      this.lastMode = response.unlock_mode;
    } else if (response.result === 'error' && response.code === 'pending') {
      this.lastState = 'pairing-pending';
    }
    for (const listener of this.listeners) listener(this.lastState);
  }

  /** Synthetic status for successful lifecycle ops (create/unlock/lock/
   *  destroy): the core's `ok` carries no state, so the controller
   *  publishes the known result itself — with the CURRENT mode. */
  private publishState(state: VaultState): void {
    this.publish({ result: 'status', state, unlock_mode: this.lastMode });
  }

  async refresh(): Promise<Response> {
    const response = await this.run(() => this.client.status());
    this.publish(response);
    return response;
  }

  async create(masterPassword: string): Promise<Response> {
    const response = await this.run(() => this.client.create(masterPassword));
    if (response.result === 'ok') this.publishState('unlocked');
    else this.publish(response);
    return response;
  }

  async unlock(masterPassword: string): Promise<Response> {
    const response = await this.run(() => this.client.unlock(masterPassword));
    if (response.result === 'ok') this.publishState('unlocked');
    else this.publish(response);
    return response;
  }

  /** Manual lock (button) or system lock (chrome.idle 'locked'). */
  async lock(): Promise<Response> {
    const response = await this.run(() => this.client.lock());
    if (response.result === 'ok') this.publishState('locked');
    else this.publish(response);
    return response;
  }

  /** Plaintext metadata; readable while locked (§7.4). */
  list(): Promise<Response> {
    return this.run(() => this.client.list());
  }

  /** Passthrough for ops with no controller-side state to track (CRUD,
   *  get, exposure edits — ticket 06). The core owns all policy. */
  call(request: Request): Promise<Response> {
    return this.run(() => this.client.call(request));
  }

  /**
   * Manual git sync (ADR-0002, spec stories 31–35): serialized
   * pass-throughs. Git never changes the vault state, so these do not
   * publish.
   */
  gitStatus(): Promise<Response> {
    return this.run(() => this.client.gitStatus());
  }

  gitInit(): Promise<Response> {
    return this.run(() => this.client.gitInit());
  }

  gitSetRemote(remote: string): Promise<Response> {
    return this.run(() => this.client.gitSetRemote(remote));
  }

  gitCommit(message: string): Promise<Response> {
    return this.run(() => this.client.gitCommit(message));
  }

  gitPull(): Promise<Response> {
    return this.run(() => this.client.gitPull());
  }

  gitPush(): Promise<Response> {
    return this.run(() => this.client.gitPush());
  }

  // ── Plaintext export / import (spec stories 30, 36–39; ticket 11) ────

  /** Plaintext export; does not change the vault state (no publish). */
  exportPlaintext(): Promise<Response> {
    return this.run(() => this.client.exportPlaintext());
  }

  /** Plaintext import; does not change the lock state (no publish). */
  importPlaintext(json: string): Promise<Response> {
    return this.run(() => this.client.importPlaintext(json));
  }

  /** Clear local vault data (password-change step 1): on success the
   *  vault is gone, so the session publishes `no-vault` — the popup then
   *  offers the create-master-password prompt (step 2). */
  async destroyVault(): Promise<Response> {
    const response = await this.run(() => this.client.destroyVault());
    if (response.result === 'ok') this.publishState('no-vault');
    else this.publish(response);
    return response;
  }

  /** Test hook: settle all queued operations. */
  async whenIdle(): Promise<void> {
    await this.queue;
  }
}

/**
 * v1 interim auto-lock (spec story 7): when chrome.idle reports the
 * system `locked` state, tell the core to lock. Gated by the unlock mode
 * (DESIGN.md §7, v1.1): only `manual` mode uses this interim — `login`
 * mode leaves locking to the system signals (logind `LockedHint` /
 * macOS screen-lock notifications), which are authoritative there. The
 * check happens at EVENT time, so a late-arriving first `status` (or a
 * later mode switch) is always honored. Failures (core unreachable
 * mid-suspend) are logged, never thrown — the next state change retries.
 */
export function wireIdleLock(idle: IdleLike, controller: SessionController): void {
  idle.onStateChanged.addListener((newState) => {
    if (newState === 'locked' && controller.unlockMode() === 'manual') {
      controller.lock().catch((e) => console.warn('viper: idle lock failed', e));
    }
  });
}
