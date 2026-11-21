import { clientHandshakeSession, type Session } from './channel';
import type { MessageChannel } from './client';
import {
  parseResponse,
  type HandshakeFrame,
  type Packet,
  type Request,
  type Response,
  type ShimHello,
} from './protocol';

/**
 * Transport seam for native messaging frames. In Chrome this wraps the
 * `chrome.runtime.Port` from `connectNative` (frames are already JSON
 * objects; Chrome owns the 4-byte LE stdio framing). In Node tests it
 * wraps the shim child's stdio with explicit LE framing.
 */
export interface FrameTransport {
  send(frame: unknown): void;
  onFrame(callback: (frame: unknown) => void): void;
  onClose(callback: () => void): void;
  close(): void;
}

interface Waiter {
  resolve: (frame: unknown) => void;
  reject: (error: Error) => void;
}

/**
 * The real `MessageChannel` (spec: 扩展经 shim 连 core): frames travel
 * verbatim through the dumb shim pipe, so the extension runs the
 * `$peer.hello` handshake itself — claiming the shim's dedicated identity
 * (announced in the shim-local `$shim.hello` frame; ADR-0003 binds that
 * fingerprint to `full`) and the shim's pid (what the core's peercred
 * check observes) — and then speaks AES-GCM-encrypted request/response.
 *
 * The protocol is strictly one request in flight (the core serves each
 * connection sequentially); calls are serialized on a queue.
 */
export class NativeChannel implements MessageChannel {
  private waiters: Waiter[] = [];
  private queue: Promise<unknown> = Promise.resolve();

  private constructor(
    private readonly transport: FrameTransport,
    readonly shimHello: ShimHello,
    private readonly session: Session,
    route: { current: (frame: unknown) => void },
  ) {
    // Hand the frame routing over from the handshake to steady state.
    route.current = (frame) => {
      const waiter = this.waiters.shift();
      if (waiter) waiter.resolve(frame);
    };
  }

  /**
   * Connect through the shim: read its `$shim.hello` announcement, run
   * the pairing handshake claiming the shim identity, and return the
   * ready channel.
   */
  static async connect(
    transport: FrameTransport,
    opts: { name?: string; timeoutMs?: number } = {},
  ): Promise<NativeChannel> {
    const timeoutMs = opts.timeoutMs ?? 10_000;
    const handshakeWaiters: Waiter[] = [];
    // One routing indirection: handshake frames first, then the channel.
    const route = {
      current: (frame: unknown) => {
        const waiter = handshakeWaiters.shift();
        if (waiter) waiter.resolve(frame);
      },
    };
    transport.onFrame((frame) => route.current(frame));
    transport.onClose(() => {
      const error = new Error('shim connection closed');
      while (handshakeWaiters.length) handshakeWaiters.shift()!.reject(error);
    });

    const nextFrame = () =>
      new Promise<unknown>((resolve, reject) => {
        const timer = setTimeout(
          () => reject(new Error('timed out waiting for a shim frame')),
          timeoutMs,
        );
        handshakeWaiters.push({
          resolve: (frame) => {
            clearTimeout(timer);
            resolve(frame);
          },
          reject: (error) => {
            clearTimeout(timer);
            reject(error);
          },
        });
      });

    try {
      const shimHello = (await nextFrame()) as ShimHello;
      if (shimHello?.type !== '$shim.hello') {
        throw new Error(`expected $shim.hello, got ${JSON.stringify(shimHello)}`);
      }
      const session = await clientHandshakeSession(
        { identity: shimHello.identity, pid: shimHello.pid, name: opts.name ?? 'viper-extension' },
        async (hello: HandshakeFrame) => {
          transport.send(hello);
          return (await nextFrame()) as HandshakeFrame;
        },
      );
      return new NativeChannel(transport, shimHello, session, route);
    } catch (e) {
      transport.close();
      throw e;
    }
  }

  private nextPacket(): Promise<Packet> {
    return new Promise((resolve, reject) => {
      this.waiters.push({ resolve: resolve as (f: unknown) => void, reject });
    });
  }

  /** One encrypted request/response round-trip; serialized. */
  call(request: Request): Promise<Response> {
    const run = async (): Promise<Response> => {
      const plaintext = new TextEncoder().encode(JSON.stringify(request));
      const packet = await this.session.seal(plaintext);
      const incoming = this.nextPacket();
      this.transport.send(packet);
      const responsePacket = await incoming;
      const responsePlaintext = await this.session.open(responsePacket);
      return parseResponse(JSON.parse(new TextDecoder().decode(responsePlaintext)));
    };
    const next = this.queue.then(run, run);
    this.queue = next.catch(() => {});
    return next;
  }

  close(): void {
    this.transport.close();
  }
}
