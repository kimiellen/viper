import { describe, expect, it } from 'vitest';

import { b64decode, b64encode, Session } from '../lib/channel';
import { NativeChannel, type FrameTransport } from '../lib/native';
import type { Packet, Request } from '../lib/protocol';

/**
 * NativeChannel 稳态断开契约（"Native host has exited" 场景）：
 * shim 在 core socket 断开时退出，Chrome 触发 port.onDisconnect——
 * - 在途调用必须立即以 'shim connection closed' 拒绝（不得悬挂）；
 * - 断开后的新调用必须快速失败（不得再挂起等待帧）；
 * - 断开前的正常请求/响应不受影响。
 *
 * 测试用 FakeTransport 扮演 core 对端：应答 `$shim.hello` 后的
 * `$peer.hello` 握手（真实 X25519 密钥交换），密封包按脚本处理。
 */
class FakeTransport implements FrameTransport {
  private frameCb: ((frame: unknown) => void) | null = null;
  private closeCb: (() => void) | null = null;
  /** 收到密封包时是否应答（false = 模拟 core 无响应，调用悬挂在途）。 */
  answerPackets = true;
  private server: Session | null = null;
  private clientSessionPub: Uint8Array | null = null;

  send(frame: unknown): void {
    const hello = frame as { type?: string; ephemeral?: string };
    if (hello.type === '$peer.hello') {
      void (async () => {
        const serverEph = await Session.generateEphemeral();
        const clientPub = b64decode(hello.ephemeral!);
        this.clientSessionPub = clientPub;
        const shared = await Session.x25519(serverEph.privateKey, clientPub);
        this.server = await Session.derive(shared, clientPub, serverEph.publicKey);
        this.emit({ type: '$peer.welcome', ephemeral: b64encode(serverEph.publicKey) });
      })();
      return;
    }
    if (this.answerPackets && this.server) {
      void (async () => {
        // 解开请求、回一个最小合法响应（仅验证通道可用性）。
        await this.server!.open(frame as Packet);
        const reply = await this.server!.seal(
          new TextEncoder().encode(JSON.stringify({ result: 'locked' })),
        );
        this.emit(reply);
      })();
    }
  }

  onFrame(callback: (frame: unknown) => void): void {
    this.frameCb = callback;
  }

  onClose(callback: () => void): void {
    this.closeCb = callback;
  }

  close(): void {
    this.fireClose();
  }

  emit(frame: unknown): void {
    const cb = this.frameCb;
    queueMicrotask(() => cb?.(frame));
  }

  fireClose(): void {
    this.closeCb?.();
  }
}

async function connectedChannel(): Promise<{ channel: NativeChannel; transport: FakeTransport }> {
  const transport = new FakeTransport();
  const pending = NativeChannel.connect(transport);
  transport.emit({ type: '$shim.hello', identity: b64encode(new Uint8Array(32)), pid: 1234 });
  return { channel: await pending, transport };
}

const tick = (): Promise<void> => new Promise((resolve) => setTimeout(resolve, 0));

describe('NativeChannel 稳态断开', () => {
  it('断开前：握手 + 加密请求/响应正常往返', async () => {
    const { channel } = await connectedChannel();
    const res = await channel.call({ op: 'status' } as Request);
    expect(res.result).toBe('locked');
  });

  it('断开：在途调用立即以 shim connection closed 拒绝', async () => {
    const { channel, transport } = await connectedChannel();
    transport.answerPackets = false; // core 不应答 → 调用悬挂在途
    const pending = channel.call({ op: 'status' } as Request);
    const assertion = expect(pending).rejects.toThrow('shim connection closed');
    await tick(); // 等密封完成、waiter 注册
    transport.fireClose();
    await assertion;
  });

  it('断开后：新调用快速失败，不再挂起', async () => {
    const { channel, transport } = await connectedChannel();
    transport.fireClose();
    await expect(channel.call({ op: 'status' } as Request)).rejects.toThrow(
      'shim connection closed',
    );
  });
});
