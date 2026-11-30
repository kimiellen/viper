import { spawn, spawnSync, type ChildProcess } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { b64decode } from '../lib/channel';
import { ViperClient } from '../lib/client';
import { NativeChannel, type FrameTransport } from '../lib/native';

/**
 * E2E interop (stretch goal, spec §Testing Decisions — Extension): the TS
 * client, channel crypto, and native framing against the REAL core via
 * the REAL shim binary. Skipped when the Rust binaries are not built
 * (`cargo build --workspace` produces them). This is what proves the
 * hand-mirrored X25519/HKDF/AES-GCM actually interoperates.
 */

const TARGET = join(__dirname, '..', '..', 'target', 'debug');
const CLI_BIN = join(TARGET, 'viper-cli');
const CORE_BIN = join(TARGET, 'viper-core');
const HAVE_BINARIES = existsSync(CLI_BIN) && existsSync(CORE_BIN);

/** LE-length-prefixed JSON frames over a child process's stdio. */
class StdioFrameTransport implements FrameTransport {
  private frameListeners: Array<(frame: unknown) => void> = [];
  private closeListeners: Array<() => void> = [];
  private buffer = Buffer.alloc(0);

  constructor(private readonly child: ChildProcess) {
    child.stdout!.on('data', (chunk: Buffer) => {
      this.buffer = Buffer.concat([this.buffer, chunk]);
      for (;;) {
        if (this.buffer.length < 4) return;
        const len = this.buffer.readUInt32LE(0);
        if (this.buffer.length < 4 + len) return;
        const payload = this.buffer.subarray(4, 4 + len);
        this.buffer = this.buffer.subarray(4 + len);
        for (const cb of this.frameListeners) cb(JSON.parse(payload.toString('utf8')));
      }
    });
    child.on('exit', () => this.closeListeners.forEach((cb) => cb()));
  }

  send(frame: unknown): void {
    const payload = Buffer.from(JSON.stringify(frame), 'utf8');
    const header = Buffer.alloc(4);
    header.writeUInt32LE(payload.length);
    this.child.stdin!.write(Buffer.concat([header, payload]));
  }

  onFrame(cb: (frame: unknown) => void): void {
    this.frameListeners.push(cb);
  }

  onClose(cb: () => void): void {
    this.closeListeners.push(cb);
  }

  close(): void {
    this.child.kill();
  }
}

describe.skipIf(!HAVE_BINARIES)('e2e: TS client ↔ real shim ↔ real core', () => {
  let tmp: string;
  let core: ChildProcess;
  let shim: ChildProcess;
  let client: ViperClient;
  let nativeChannel: NativeChannel;

  const env = () => ({
    ...process.env,
    XDG_DATA_HOME: join(tmp, 'data-home'),
    XDG_CONFIG_HOME: join(tmp, 'config'),
    XDG_RUNTIME_DIR: join(tmp, 'run'),
    VIPER_KDF_PROFILE: 'testing',
  });

  beforeAll(async () => {
    tmp = mkdtempSync(join(tmpdir(), 'viper-e2e-'));
    core = spawn(CORE_BIN, [], { env: env(), stdio: 'ignore' });
    const socket = join(tmp, 'run', 'viper', 'core.sock');
    const deadline = Date.now() + 10_000;
    while (!existsSync(socket)) {
      if (Date.now() > deadline) throw new Error('core did not start listening');
      await new Promise((r) => setTimeout(r, 20));
    }
    shim = spawn(CLI_BIN, ['native-shim'], {
      env: env(),
      stdio: ['pipe', 'pipe', 'ignore'],
    });
    nativeChannel = await NativeChannel.connect(new StdioFrameTransport(shim));
    client = new ViperClient(nativeChannel);
  }, 20_000);

  afterAll(() => {
    shim?.kill();
    core?.kill();
    if (tmp) rmSync(tmp, { recursive: true, force: true });
  });

  it('runs the full extension lifecycle through the encrypted shim pipe', async () => {
    // Pairing gate: first connect registers pending and gets NOTHING.
    const pending = await client.status();
    expect(pending.result).toBe('error');
    expect((pending as { code: string }).code).toBe('pending');

    // Out-of-band approval via the real cli binary: fingerprint =
    // hex SHA-256 of the shim identity pubkey announced in $shim.hello.
    const fingerprint = createHash('sha256')
      .update(b64decode(nativeChannel.shimHello.identity))
      .digest('hex');
    const approve = spawnSync(CLI_BIN, ['pairing', 'approve', fingerprint], { env: env() });
    expect(approve.status).toBe(0);

    // First run → create master password → unlocked.
    expect(await client.status()).toEqual({ result: 'status', state: 'no-vault', unlock_mode: 'manual' });
    expect(await client.create('pw')).toEqual({ result: 'ok' });
    expect(await client.status()).toEqual({ result: 'status', state: 'unlocked', unlock_mode: 'manual' });

    const put = await client.putSecret('work email', 'api-key', 's3cr3t-value');
    expect(put.result).toBe('put-secret');
    const reference = (put as { reference: string }).reference;

    // Lock: metadata readable; secret fetches QUEUE (§7.4, ticket 07) —
    // a bounded wait (`wait_seconds`) fails with a clear wait-timeout.
    expect(await client.lock()).toEqual({ result: 'ok' });
    const list = await client.list();
    expect(list.result).toBe('list');
    expect((list as { bookmarks: unknown[] }).bookmarks).toHaveLength(1);
    const lockedGet = await client.call({ op: 'get', reference, wait_seconds: 1 });
    expect(lockedGet.result).toBe('error');
    expect((lockedGet as { code: string }).code).toBe('wait-timeout');

    // Unlock: wrong password rejected, right password restores.
    const wrong = await client.unlock('nope');
    expect(wrong.result).toBe('error');
    expect((wrong as { code: string }).code).toBe('wrong-password');
    expect(await client.unlock('pw')).toEqual({ result: 'ok' });
    expect(await client.get(reference)).toEqual({
      result: 'secret',
      reference,
      content: 's3cr3t-value',
    });
  }, 30_000);
});
