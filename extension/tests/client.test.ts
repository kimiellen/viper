import { describe, expect, it } from 'vitest';

import { ViperClient } from '../lib/client';
import { MockCore } from '../lib/mock-core';

/**
 * Contract tests (spec §Testing Decisions — Extension): the extension's
 * client against a protocol mock implementing the same message types
 * (hand-mirrored from crates/viper-vault/src/wire.rs). The mock plays the
 * core's documented semantics: pairing gate, capability matrix, unlock
 * model (manual), locked-state metadata readability.
 */
describe('ViperClient contract', () => {
  it('first run: pending pairing, approval, create master password', async () => {
    const core = new MockCore();
    const client = new ViperClient(core.channel());

    // First connect registers pending and gets NOTHING (DESIGN.md §3).
    expect(await client.status()).toEqual({
      result: 'error',
      code: 'pending',
      message: expect.stringContaining('pairing'),
    });

    // Out-of-band approval (deploy-time `pairing approve`); the shim's
    // dedicated identity is the full client (ADR-0003).
    await core.approveShimOutOfBand();
    expect(await client.status()).toEqual({ result: 'status', state: 'no-vault' });

    // First run: no vault → create the master password; starts unlocked.
    expect(await client.create('correct horse')).toEqual({ result: 'ok' });
    expect(await client.status()).toEqual({ result: 'status', state: 'unlocked' });
  });

  it('unlock/lock roundtrip with wrong-password rejection', async () => {
    const core = new MockCore({ paired: true, vault: { password: 'pw' } });
    const client = new ViperClient(core.channel());

    expect(await client.status()).toEqual({ result: 'status', state: 'locked' });

    expect(await client.unlock('nope')).toEqual({
      result: 'error',
      code: 'wrong-password',
      message: expect.any(String),
    });
    expect(await client.status()).toEqual({ result: 'status', state: 'locked' });

    expect(await client.unlock('pw')).toEqual({ result: 'ok' });
    expect(await client.status()).toEqual({ result: 'status', state: 'unlocked' });

    expect(await client.lock()).toEqual({ result: 'ok' });
    expect(await client.status()).toEqual({ result: 'status', state: 'locked' });
  });

  it('locked state keeps metadata readable but rejects secret fetches', async () => {
    const core = new MockCore({ paired: true, vault: { password: 'pw' } });
    const client = new ViperClient(core.channel());
    await client.unlock('pw');
    const put = await client.putSecret('work email', 'api-key', 's3cr3t');
    expect(put.result).toBe('put-secret');
    const reference = (put as { reference: string }).reference;
    expect(reference).toMatch(/\/api-key$/);

    await client.lock();

    // §7.4: plaintext metadata (search/list) stays readable while locked.
    const list = await client.list();
    if (list.result !== 'list') throw new Error('list failed');
    expect(list.bookmarks).toHaveLength(1);
    expect(list.bookmarks[0]).toMatchObject({
      bookmark_id: reference.split('/')[0],
      title: 'work email',
      status: 'active',
      records: [{ name: 'api-key', template: 'secret' }],
    });
    // …but the secret itself is locked away with a clear code.
    expect(await client.get(reference)).toEqual({
      result: 'error',
      code: 'locked',
      message: expect.any(String),
    });

    await client.unlock('pw');
    expect(await client.get(reference)).toEqual({
      result: 'secret',
      reference,
      content: 's3cr3t',
    });
  });

  it('duplicate record names and double create are rejected clearly', async () => {
    const core = new MockCore({ paired: true });
    const client = new ViperClient(core.channel());
    expect((await client.create('pw')).result).toBe('ok');
    expect((await client.create('pw')).result).toBe('error');
    expect((await client.create('pw') as { code: string }).code).toBe('vault-exists');
    expect((await client.putSecret('b', 'n', 'v1')).result).toBe('put-secret');
    const dup = await client.putSecret('b', 'n', 'v2');
    expect(dup).toEqual({ result: 'error', code: 'duplicate', message: expect.any(String) });
  });
});
