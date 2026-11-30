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
    expect(await client.status()).toEqual({ result: 'status', state: 'no-vault', unlock_mode: 'manual' });

    // First run: no vault → create the master password; starts unlocked.
    expect(await client.create('correct horse')).toEqual({ result: 'ok' });
    expect(await client.status()).toEqual({ result: 'status', state: 'unlocked', unlock_mode: 'manual' });
  });

  it('unlock/lock roundtrip with wrong-password rejection', async () => {
    const core = new MockCore({ paired: true, vault: { password: 'pw' } });
    const client = new ViperClient(core.channel());

    expect(await client.status()).toEqual({ result: 'status', state: 'locked', unlock_mode: 'manual' });

    expect(await client.unlock('nope')).toEqual({
      result: 'error',
      code: 'wrong-password',
      message: expect.any(String),
    });
    expect(await client.status()).toEqual({ result: 'status', state: 'locked', unlock_mode: 'manual' });

    expect(await client.unlock('pw')).toEqual({ result: 'ok' });
    expect(await client.status()).toEqual({ result: 'status', state: 'unlocked', unlock_mode: 'manual' });

    expect(await client.lock()).toEqual({ result: 'ok' });
    expect(await client.status()).toEqual({ result: 'status', state: 'locked', unlock_mode: 'manual' });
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

  it('待恢复态 (DESIGN.md §7.2): PAM unlock failure enters it; manual unlock recovers', async () => {
    const core = new MockCore({ paired: true, vault: { password: 'pw' } });
    core.setUnlockMode('login');
    const client = new ViperClient(core.channel());
    await client.unlock('pw');
    const put = await client.putSecret('work email', 'api-key', 's3cr3t');
    expect(put.result).toBe('put-secret');
    const reference = (put as { reference: string }).reference;
    await client.lock();

    // The PAM pass-through path delivers a changed login password → 待恢复态.
    expect(core.simulateSessionUnlock('changed-login-pw')).toEqual({
      result: 'error',
      code: 'recovery-pending',
      message: expect.any(String),
    });
    expect(await client.status()).toEqual({
      result: 'status',
      state: 'recovery-pending',
      unlock_mode: 'login',
    });
    // §7.4 unchanged: metadata readable; fetches surface the loud code.
    expect((await client.list()).result).toBe('list');
    expect(await client.get(reference)).toEqual({
      result: 'error',
      code: 'recovery-pending',
      message: expect.any(String),
    });
    // A manual wrong password stays an ordinary error (no state change).
    expect(await client.unlock('nope')).toEqual({
      result: 'error',
      code: 'wrong-password',
      message: expect.any(String),
    });
    expect(await client.status()).toEqual({
      result: 'status',
      state: 'recovery-pending',
      unlock_mode: 'login',
    });
    // Manual unlock with the current master password recovers.
    expect(await client.unlock('pw')).toEqual({ result: 'ok' });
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

describe('list-clients (pairing registry mirror; wire.rs ListClients)', () => {
  it('lists approved + pending clients; approve flips state and grants get-exposed', async () => {
    const core = new MockCore({ paired: true });
    const client = new ViperClient(core.channel());
    core.registerPendingClient('fp-cli-alice', "alice's cli");

    expect(await client.listClients()).toEqual({
      result: 'clients',
      clients: [
        {
          fingerprint: 'shim',
          name: 'viper extension shim',
          state: 'approved',
          capability: 'full',
        },
        { fingerprint: 'fp-cli-alice', name: "alice's cli", state: 'pending' },
      ],
    });

    // Out-of-band approval (`viper-cli pairing approve <fp>`): the core
    // derives the capability — non-shim clients get `get-exposed`.
    expect(await client.approveClient('fp-cli-alice')).toEqual({ result: 'ok' });
    expect(await client.listClients()).toEqual({
      result: 'clients',
      clients: [
        {
          fingerprint: 'shim',
          name: 'viper extension shim',
          state: 'approved',
          capability: 'full',
        },
        {
          fingerprint: 'fp-cli-alice',
          name: "alice's cli",
          state: 'approved',
          capability: 'get-exposed',
        },
      ],
    });
  });

  it('list-clients answers ANY local client, even while the shim is unpaired', async () => {
    // wire.rs: pairing administration ops are accepted regardless of
    // pairing state — peercred already proves the caller is local.
    const core = new MockCore();
    const client = new ViperClient(core.channel());
    core.registerPendingClient('fp-cli-bob', "bob's cli");
    const listed = await client.listClients();
    expect(listed.result).toBe('clients');
    if (listed.result !== 'clients') throw new Error('unreachable');
    expect(listed.clients).toEqual([
      { fingerprint: 'shim', name: 'viper extension shim', state: 'pending' },
      { fingerprint: 'fp-cli-bob', name: "bob's cli", state: 'pending' },
    ]);
  });

  it('revoke removes the client from the registry', async () => {
    const core = new MockCore({ paired: true });
    const client = new ViperClient(core.channel());
    core.registerPendingClient('fp-cli-alice', "alice's cli");
    await client.approveClient('fp-cli-alice');
    expect(await client.revokeClient('fp-cli-alice')).toEqual({ result: 'ok' });
    const listed = await client.listClients();
    if (listed.result !== 'clients') throw new Error('unreachable');
    expect(listed.clients.map((c) => c.fingerprint)).toEqual(['shim']);
  });
});

