import { browser, type Browser } from 'wxt/browser';
import { defineBackground } from 'wxt/utils/define-background';

import { ViperClient } from '../lib/client';
import { NativeChannel, type FrameTransport } from '../lib/native';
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

  async function ensureController(): Promise<SessionController> {
    if (!controllerPromise) {
      controllerPromise = (async () => {
        const port = browser.runtime.connectNative(NATIVE_HOST);
        const channel = await NativeChannel.connect(new PortFrameTransport(port));
        const controller = new SessionController(new ViperClient(channel));
        // v1 interim (replaced by system signals in v1.1): lock the vault
        // when the screen locks.
        wireIdleLock(browser.idle, controller);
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
        default:
          // Later tickets extend the surface (put-secret, get,
          // export); everything else is refused here.
          return {
            result: 'error',
            code: 'invalid-request',
            message: `unsupported op: ${String(request.op)}`,
          };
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
