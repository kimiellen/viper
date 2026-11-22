import { browser, type Browser } from 'wxt/browser';
import { defineBackground } from 'wxt/utils/define-background';

import { ViperClient } from '../lib/client';
import { ConfirmWindowManager } from '../lib/confirm-window';
import { NativeChannel, type FrameTransport } from '../lib/native';
import { PromptWatcher } from '../lib/prompts';
import { SessionController, wireIdleLock } from '../lib/session-controller';
import type { Request } from '../lib/protocol';

/**
 * Background service worker (MV3): owns the native messaging port to the
 * shim (Chrome spawns `viper-cli native-shim`; the port keeps the worker
 * alive), the pairing handshake + channel crypto (via `NativeChannel`),
 * and the v1 interim auto-lock: `chrome.idle` reporting the system
 * `locked` state → lock the core (spec story 7).
 *
 * The popup never touches the native port; it sends request messages here
 * and gets the core's responses relayed back.
 */

/** Native messaging host name (see native-messaging/com.viper.shim.json). */
const NATIVE_HOST = 'com.viper.shim';

/** Frames over a native messaging port: already JSON objects. */
class PortFrameTransport implements FrameTransport {
  constructor(private readonly port: Browser.runtime.Port) {}

  send(frame: unknown): void {
    this.port.postMessage(frame);
  }

  onFrame(callback: (frame: unknown) => void): void {
    this.port.onMessage.addListener(callback);
  }

  onClose(callback: () => void): void {
    this.port.onDisconnect.addListener(callback);
  }

  close(): void {
    this.port.disconnect();
  }
}

export default defineBackground(() => {
  let controllerPromise: Promise<SessionController> | null = null;
  // 确认窗管理（vipper §7）：跟踪 windowId→prompt、关窗=拒绝、60s 超时。
  let confirmWindows: ConfirmWindowManager | null = null;

  async function ensureController(): Promise<SessionController> {
    if (!controllerPromise) {
      controllerPromise = (async () => {
        const port = browser.runtime.connectNative(NATIVE_HOST);
        const channel = await NativeChannel.connect(new PortFrameTransport(port));
        const controller = new SessionController(new ViperClient(channel));
        // v1 interim (replaced by system signals in v1.1): lock the vault
        // when the screen locks.
        wireIdleLock(browser.idle, controller);
        confirmWindows = new ConfirmWindowManager({
          client: new ViperClient(channel),
          windows: browser.windows,
          confirmUrl: (query) => browser.runtime.getURL(`/confirm.html${query}`),
        });
        // Shim 自身待批准（`viper-cli pairing approve` 未跑）→ 信息型
        // pair 面板：轮询 list-clients 展示 pending 客户端（例外：无
        // 超时拒绝，配对批准在 CLI 侧）。
        controller.subscribe((state) => {
          if (state === 'pairing-pending') void confirmWindows?.openPair();
        });
        // 🔔 prompt channel (ticket 07): poll the core for exposure
        // prompts; badge the action and surface the confirm window when
        // one arrives (the queued cli fetch waits for the decision).
        const watcher = new PromptWatcher(new ViperClient(channel));
        let knownPromptIds = new Set<string>();
        watcher.subscribe((prompts) => {
          void browser.action.setBadgeText({ text: prompts.length > 0 ? '🔔' : '' });
          const fresh = prompts.filter((p) => !knownPromptIds.has(p.id));
          knownPromptIds = new Set(prompts.map((p) => p.id));
          for (const prompt of fresh) {
            void confirmWindows?.openAuthz(prompt.id);
          }
        });
        watcher.start();
        return controller;
      })();
      // A dead shim/daemon must not wedge later requests: next call
      // respawns the connection (Chrome respawns the shim).
      controllerPromise.catch(() => {
        controllerPromise = null;
      });
    }
    return controllerPromise;
  }

  browser.runtime.onMessage.addListener((message, _sender, sendResponse) => {
    const request = message?.request as Request | undefined;
    if (message?.type !== 'core-request' || !request?.op) return undefined;
    // 确认窗手动结案：清除 60s 超时兜底，页面随后自行 window.close()
    // 时 onRemoved 不再补拒（vipper §7 关窗=拒绝语义只针对未结案提示）。
    if (request.op === 'resolve-prompt') confirmWindows?.notifyResolved(request.id);
    (async () => {
      const controller = await ensureController();
      switch (request.op) {
        case 'status':
          return controller.refresh();
        case 'create':
          return controller.create(request.master_password);
        case 'unlock':
          return controller.unlock(request.master_password);
        case 'lock':
          return controller.lock();
        case 'list':
          return controller.list();
        // Manual git sync (ADR-0002, ticket 10): the settings page's
        // buttons, relayed to the core as-is.
        case 'git-status':
          return controller.gitStatus();
        case 'git-init':
          return controller.gitInit();
        case 'git-set-remote':
          return controller.gitSetRemote(request.remote);
        case 'git-commit':
          return controller.gitCommit(request.message);
        case 'git-pull':
          return controller.gitPull();
        case 'git-push':
          return controller.gitPush();
        // Password-change step 1 (ADR-0001, ticket 11): state-changing —
        // go through the controller so the popup flips to no-vault.
        case 'destroy-vault':
          return controller.destroyVault();
        default:
          // CRUD / get / exposure ops (ticket 06) and later surfaces
          // (export) pass through; the core owns all policy and rejects
          // anything unsupported.
          return controller.call(request);
      }
    })().then(
      (response) => sendResponse(response),
      (error) =>
        sendResponse({
          result: 'error',
          code: 'internal',
          message: `viper background: ${String(error)}`,
        }),
    );
    return true; // async sendResponse
  });
});
