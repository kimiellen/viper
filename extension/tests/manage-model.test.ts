import { describe, expect, it } from 'vitest';

import { ViperClient } from '../lib/client';
import { entryRef, ManageModel, matchesQuery, type ManageView } from '../lib/manage-model';
import { MockCore } from '../lib/mock-core';
import type { ListBookmark } from '../lib/protocol';

/** Records every render call so tests can assert the observable UI. */
function fakeView() {
  const calls: Array<{ method: string; arg: unknown }> = [];
  const view: ManageView = {
    setMode: (mode) => calls.push({ method: 'setMode', arg: mode }),
    setStatus: (text) => calls.push({ method: 'setStatus', arg: text }),
    setBookmarks: (bookmarks) => calls.push({ method: 'setBookmarks', arg: bookmarks }),
    setError: (message) => calls.push({ method: 'setError', arg: message }),
  };
  return { view, calls };
}

async function unlockedModel(opts: { password?: string } = {}) {
  const core = new MockCore({ paired: true });
  const client = new ViperClient(core.channel());
  await client.create(opts.password ?? 'pw');
  const { view, calls } = fakeView();
  const model = new ManageModel(client, view);
  await model.init();
  return { core, client, model, view, calls };
}

function lastBookmarks(calls: Array<{ method: string; arg: unknown }>): ListBookmark[] {
  const call = calls.filter((c) => c.method === 'setBookmarks').at(-1);
  if (!call) throw new Error('no setBookmarks call');
  return call.arg as ListBookmark[];
}

describe('unreachable core (background/native host down)', () => {
  it('surfaces an error mode instead of spinning on the loading gate', async () => {
    const { view, calls } = fakeView();
    const failing = {
      status: () => Promise.reject(new Error('receiving end does not exist')),
    } as unknown as ViperClient;
    const model = new ManageModel(failing, view);
    await model.init();
    expect(calls[0]).toEqual({ method: 'setMode', arg: 'loading' });
    expect(calls.filter((c) => c.method === 'setMode').at(-1)?.arg).toBe('error');
    expect(model.vaultState()).toBe('unreachable');
    const err = calls.filter((c) => c.method === 'setError').at(-1);
    expect(String(err?.arg)).toContain('cannot reach viper-core');
  });
});

describe('待恢复态 banner (DESIGN.md §7.2)', () => {
  it('renders the locked gate with a loud banner; metadata stays browsable', async () => {
    const core = new MockCore({ paired: true, vault: { password: 'pw' } });
    core.setUnlockMode('login');
    const client = new ViperClient(core.channel());
    await client.unlock('pw');
    await client.putSecret('work email', 'api-key', 's3cr3t');
    await client.lock();
    // The PAM pass-through path delivers a changed login password.
    core.simulateSessionUnlock('changed-login-pw');

    const { view, calls } = fakeView();
    const model = new ManageModel(client, view);
    await model.init();

    expect(model.vaultState()).toBe('recovery-pending');
    // The unlock form renders (locked gate); the banner is loud guidance.
    expect(calls.filter((c) => c.method === 'setMode').at(-1)?.arg).toBe('locked');
    const banner = calls.filter((c) => c.method === 'setError').at(-1);
    expect(String(banner?.arg)).toContain('待恢复');
    expect(String(banner?.arg)).toContain('恢复合同');
    // §7.4 unchanged: metadata browsing keeps working; writes stay off.
    expect(lastBookmarks(calls)).toHaveLength(1);
    expect(model.writable()).toBe(false);
  });
});

describe('matchesQuery (locked-state search, spec story 8)', () => {
  const bookmark: ListBookmark = {
    bookmark_id: 'id',
    title: 'Work Email',
    remarks: 'corp mail',
    status: 'active',
    tags: [{ id: 't1', name: 'work', color: 'blue' }],
    linked_infos: [{ id: 'l1', name: 'backup', value: 'backup@example.com' }],
    urls: [{ url: 'https://mail.example.com', match: 'host' }],
    accounts: [],
    records: [{ name: 'api-key', template: 'secret' }],
    created_at: 1,
    updated_at: 1,
    last_used_at: 1,
  };

  it('matches titles, remarks, tags, linked infos, urls and record names', () => {
    for (const q of ['email', 'CORP', 'work', 'backup@example', 'mail.example', 'api-key']) {
      expect(matchesQuery(bookmark, q), q).toBe(true);
    }
  });

  it('empty query matches everything; misses return false', () => {
    expect(matchesQuery(bookmark, '')).toBe(true);
    expect(matchesQuery(bookmark, '   ')).toBe(true);
    expect(matchesQuery(bookmark, 'bank')).toBe(false);
  });
});

describe('entryRef (spec story 16)', () => {
  it('is <bookmark-id>/<record-name>, never the mutable title', () => {
    expect(entryRef('abc-123', 'api-key')).toBe('abc-123/api-key');
  });
});

describe('management page model', () => {
  it('init lists bookmarks in both locked and unlocked states (story 8)', async () => {
    const { model, client, calls } = await unlockedModel();
    // Create while unlocked, then lock: list + search keep working.
    expect(
      await model.createBookmark({
        title: 'work email',
        remarks: '',
        tags: [],
        linkedInfos: [],
        urls: [{ url: 'https://mail.example.com', match: 'host' }],
      }),
    ).toBe(true);
    await client.lock();
    const { view, calls: lockedCalls } = fakeView();
    const locked = new ManageModel(client, view);
    await locked.init();
    expect(locked.writable()).toBe(false);
    expect(lockedCalls).toContainEqual({ method: 'setMode', arg: 'locked' });
    const shown = lastBookmarks(lockedCalls);
    expect(shown).toHaveLength(1);
    expect(shown[0]!.title).toBe('work email');
    expect(shown[0]!.urls[0]!.match).toBe('host');
    void calls;
  });

  it('create bookmark → appears with metadata; duplicate title surfaces the error', async () => {
    const { model, calls } = await unlockedModel();
    expect(
      await model.createBookmark({
        title: 'work email',
        remarks: 'corp',
        tags: [{ name: 'work', color: 'blue' }],
        linkedInfos: [{ name: 'backup', value: 'b@example.com' }],
        urls: [{ url: 'https://mail.example.com', match: 'host' }],
      }),
    ).toBe(true);
    const bookmarks = lastBookmarks(calls);
    expect(bookmarks).toHaveLength(1);
    expect(bookmarks[0]!.remarks).toBe('corp');
    expect(bookmarks[0]!.tags[0]!.name).toBe('work');
    expect(bookmarks[0]!.linked_infos[0]!.value).toBe('b@example.com');

    // Story 12: global title uniqueness; the error is shown, not thrown.
    expect(
      await model.createBookmark({
        title: 'work email',
        remarks: '',
        tags: [],
        linkedInfos: [],
        urls: [],
      }),
    ).toBe(false);
    expect(calls).toContainEqual({
      method: 'setError',
      arg: expect.stringContaining('work email'),
    });
  });

  it('edit bookmark replaces metadata; rename onto a taken title is rejected', async () => {
    const { model, calls } = await unlockedModel();
    await model.createBookmark({ title: 'a', remarks: '', tags: [], linkedInfos: [], urls: [] });
    await model.createBookmark({ title: 'b', remarks: '', tags: [], linkedInfos: [], urls: [] });
    const idA = lastBookmarks(calls).find((b) => b.title === 'a')!.bookmark_id;

    expect(
      await model.updateBookmark(idA, {
        title: 'a2',
        remarks: 'updated',
        tags: [],
        linkedInfos: [],
        urls: [{ url: 'https://a.example/', match: 'prefix' }],
      }),
    ).toBe(true);
    let shown = lastBookmarks(calls);
    expect(shown.find((b) => b.bookmark_id === idA)).toMatchObject({
      title: 'a2',
      remarks: 'updated',
    });
    expect(shown.find((b) => b.bookmark_id === idA)!.urls[0]!.match).toBe('prefix');

    expect(
      await model.updateBookmark(idA, {
        title: 'b',
        remarks: '',
        tags: [],
        linkedInfos: [],
        urls: [],
      }),
    ).toBe(false);
    shown = lastBookmarks(calls);
    expect(shown.find((b) => b.bookmark_id === idA)!.title).toBe('a2');
  });

  it('archive reserves the title; delete frees it (stories 11–12)', async () => {
    const { model, calls } = await unlockedModel();
    await model.createBookmark({ title: 'old', remarks: '', tags: [], linkedInfos: [], urls: [] });
    const id = lastBookmarks(calls)[0]!.bookmark_id;

    expect(await model.archiveBookmark(id, true)).toBe(true);
    expect(lastBookmarks(calls)[0]!.status).toBe('archived');
    // Archived titles stay reserved (active + archived).
    expect(
      await model.createBookmark({ title: 'old', remarks: '', tags: [], linkedInfos: [], urls: [] }),
    ).toBe(false);

    expect(await model.archiveBookmark(id, false)).toBe(true);
    expect(lastBookmarks(calls)[0]!.status).toBe('active');

    expect(await model.deleteBookmark(id)).toBe(true);
    expect(lastBookmarks(calls)).toHaveLength(0);
    expect(
      await model.createBookmark({ title: 'old', remarks: '', tags: [], linkedInfos: [], urls: [] }),
    ).toBe(true);
  });

  it('record CRUD for the three templates (story 14)', async () => {
    const { model, calls } = await unlockedModel();
    await model.createBookmark({ title: 'infra', remarks: '', tags: [], linkedInfos: [], urls: [] });
    const bid = lastBookmarks(calls)[0]!.bookmark_id;

    expect(
      await model.createRecord(bid, { template: 'note', name: 'runbook', content: 'steps' }),
    ).toBe(true);
    expect(
      await model.createRecord(bid, { template: 'secret', name: 'api-key', content: 's3cr3t' }),
    ).toBe(true);
    expect(
      await model.createRecord(bid, {
        template: 'ssh-key',
        name: 'deploy',
        private_key: 'PRIV',
        public_key: 'ssh-ed25519 AAAA',
        comment: 'deploy key',
      }),
    ).toBe(true);

    const records = lastBookmarks(calls)[0]!.records;
    expect(records.map((r) => r.template)).toEqual(['note', 'secret', 'ssh-key']);
    expect(records[2]!.public_key).toBe('ssh-ed25519 AAAA');
    // Default socketExposure is ⛔.
    expect(records[1]!.socket_exposure).toEqual({ mode: 'deny' });

    // Duplicate record name surfaces the error.
    expect(
      await model.createRecord(bid, { template: 'note', name: 'api-key', content: 'x' }),
    ).toBe(false);
    expect(calls).toContainEqual({
      method: 'setError',
      arg: expect.stringContaining('duplicate'),
    });

    // Rename + rotate.
    expect(
      await model.updateRecord(bid, 'api-key', {
        template: 'secret',
        name: 'api-key-2026',
        content: 'rotated',
      }),
    ).toBe(true);
    expect(await model.reveal(entryRef(bid, 'api-key-2026'))).toBe('rotated');
    expect(await model.reveal(entryRef(bid, 'api-key'))).toBeNull();

    expect(await model.deleteRecord(bid, 'runbook')).toBe(true);
    expect(lastBookmarks(calls)[0]!.records.map((r) => r.name)).not.toContain('runbook');
  });

  it('socketExposure 三态编辑 (story 15)', async () => {
    const { model, calls } = await unlockedModel();
    await model.createBookmark({ title: 'infra', remarks: '', tags: [], linkedInfos: [], urls: [] });
    const bid = lastBookmarks(calls)[0]!.bookmark_id;
    await model.createRecord(bid, { template: 'secret', name: 'api-key', content: 'v' });
    await model.createRecord(bid, { template: 'note', name: 'note', content: 'x' });

    // ⛔ → 🔔.
    expect(await model.setExposure(bid, 'api-key', { mode: 'ask' })).toBe(true);
    expect(lastBookmarks(calls)[0]!.records[0]!.socket_exposure).toMatchObject({ mode: 'ask' });
    // 🔔 → ✅ with a client fingerprint whitelist.
    expect(
      await model.setExposure(bid, 'api-key', { mode: 'allow', clients: ['fp-a', 'fp-b'] }),
    ).toBe(true);
    expect(lastBookmarks(calls)[0]!.records[0]!.socket_exposure).toEqual({
      mode: 'allow',
      clients: ['fp-a', 'fp-b'],
    });
    // ✅ with an empty whitelist is rejected.
    expect(await model.setExposure(bid, 'api-key', { mode: 'allow', clients: [] })).toBe(false);
    // Notes have no socketExposure.
    expect(await model.setExposure(bid, 'note', { mode: 'ask' })).toBe(false);
  });

  it('search filters the rendered list while locked', async () => {
    const { model, client } = await unlockedModel();
    await model.createBookmark({
      title: 'work email',
      remarks: '',
      tags: [{ name: 'work', color: 'blue' }],
      linkedInfos: [],
      urls: [],
    });
    await model.createBookmark({ title: 'bank', remarks: '', tags: [], linkedInfos: [], urls: [] });
    await client.lock();

    const { view, calls } = fakeView();
    const locked = new ManageModel(client, view);
    await locked.init();
    locked.setQuery('work');
    let shown = lastBookmarks(calls);
    expect(shown).toHaveLength(1);
    expect(shown[0]!.title).toBe('work email');
    locked.setQuery('');
    shown = lastBookmarks(calls);
    expect(shown).toHaveLength(2);
  });

  it('writes are refused while locked with a clear error, reads still work', async () => {
    const { model, client, calls } = await unlockedModel();
    await model.createBookmark({ title: 'b', remarks: '', tags: [], linkedInfos: [], urls: [] });
    const bid = lastBookmarks(calls)[0]!.bookmark_id;
    await model.createRecord(bid, { template: 'secret', name: 's', content: 'v' });
    await client.lock();

    const { view } = fakeView();
    const locked = new ManageModel(client, view);
    await locked.init();
    expect(locked.writable()).toBe(false);
    expect(
      await locked.createBookmark({ title: 'x', remarks: '', tags: [], linkedInfos: [], urls: [] }),
    ).toBe(false);
    expect(await locked.deleteBookmark(bid)).toBe(false);
    // reveal is a read of a ciphertext field: rejected while locked.
    expect(await locked.reveal(entryRef(bid, 's'))).toBeNull();
  });
});
