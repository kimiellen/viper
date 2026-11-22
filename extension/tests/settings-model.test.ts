import { describe, expect, it } from 'vitest';

import { ViperClient } from '../lib/client';
import { MockCore } from '../lib/mock-core';
import type { Request } from '../lib/protocol';

/**
 * B-class management ops (wave-3): the TS mirror of the wave-1 core ops
 * in crates/viper-vault/src/wire.rs — settings, audit, tag/linkedInfo
 * management tables and account CRUD. Contract tests assert the exact
 * wire shapes (kebab-case op tags + field names) against MockCore, which
 * plays the core's documented semantics: all writes require an unlocked
 * vault; get-settings and read-audit are readable in any vault state;
 * tag/linkedInfo names are globally unique; deleting a tag/linkedInfo
 * STRIPS its references from every bookmark.
 */

/** An unlocked, paired mock + client; requests recorded for wire-shape assertions. */
async function unlockedHarness() {
  const core = new MockCore({ paired: true });
  const client = new ViperClient(core.channel());
  await client.create('pw');
  return { core, client };
}

function lastRequest(core: MockCore): Request {
  const request = core.requests.at(-1);
  if (!request) throw new Error('no request recorded');
  return request;
}

describe('B-class wire shapes (mirrors of wire.rs)', () => {
  it('get-settings / set-settings use the kebab-case ops and snake_case fields', async () => {
    const { core, client } = await unlockedHarness();

    expect(await client.getSettings()).toEqual({ result: 'settings', auto_archive_days: 0 });
    expect(lastRequest(core)).toEqual({ op: 'get-settings' });

    expect(await client.setSettings(30)).toEqual({ result: 'ok' });
    expect(lastRequest(core)).toEqual({ op: 'set-settings', auto_archive_days: 30 });

    expect(await client.getSettings()).toEqual({ result: 'settings', auto_archive_days: 30 });
  });

  it('read-audit sends {op, limit} and returns newest-first entries', async () => {
    const { core, client } = await unlockedHarness();
    expect(await client.readAudit(50)).toEqual({ result: 'audit', entries: [] });
    expect(lastRequest(core)).toEqual({ op: 'read-audit', limit: 50 });
  });

  it('tag ops carry {name,color} / {id,name,color} / {id}', async () => {
    const { core, client } = await unlockedHarness();

    const created = await client.createTag('work', 'blue');
    expect(created).toEqual({ result: 'tag-created', id: expect.any(String) });
    expect(lastRequest(core)).toEqual({ op: 'create-tag', name: 'work', color: 'blue' });
    const id = created.result === 'tag-created' ? created.id : '';

    expect(await client.updateTag(id, 'work-2', 'red')).toEqual({ result: 'ok' });
    expect(lastRequest(core)).toEqual({ op: 'update-tag', id, name: 'work-2', color: 'red' });

    expect(await client.deleteTag(id)).toEqual({ result: 'ok' });
    expect(lastRequest(core)).toEqual({ op: 'delete-tag', id });
  });

  it('linked-info ops carry {name,value} / {id,name,value} / {id}', async () => {
    const { core, client } = await unlockedHarness();

    const created = await client.createLinkedInfo('backup', 'backup@example.com');
    expect(created).toEqual({ result: 'linked-info-created', id: expect.any(String) });
    expect(lastRequest(core)).toEqual({
      op: 'create-linked-info',
      name: 'backup',
      value: 'backup@example.com',
    });
    const id = created.result === 'linked-info-created' ? created.id : '';

    expect(await client.updateLinkedInfo(id, 'recovery', 'r@example.com')).toEqual({
      result: 'ok',
    });
    expect(lastRequest(core)).toEqual({
      op: 'update-linked-info',
      id,
      name: 'recovery',
      value: 'r@example.com',
    });

    expect(await client.deleteLinkedInfo(id)).toEqual({ result: 'ok' });
    expect(lastRequest(core)).toEqual({ op: 'delete-linked-info', id });
  });

  it('account ops carry {bookmark_id,username,password} / delete without password', async () => {
    const { core, client } = await unlockedHarness();
    const created = await client.createBookmark({
      title: 'mail',
      remarks: '',
      tags: [],
      linkedInfos: [],
      urls: [],
    });
    const bookmarkId = created.result === 'bookmark-created' ? created.bookmark_id : '';

    expect(await client.createAccount(bookmarkId, 'alice', 'p@ss')).toEqual({ result: 'ok' });
    expect(lastRequest(core)).toEqual({
      op: 'create-account',
      bookmark_id: bookmarkId,
      username: 'alice',
      password: 'p@ss',
    });

    expect(await client.updateAccount(bookmarkId, 'alice', 'n3w')).toEqual({ result: 'ok' });
    expect(lastRequest(core)).toEqual({
      op: 'update-account',
      bookmark_id: bookmarkId,
      username: 'alice',
      password: 'n3w',
    });

    expect(await client.deleteAccount(bookmarkId, 'alice')).toEqual({ result: 'ok' });
    expect(lastRequest(core)).toEqual({
      op: 'delete-account',
      bookmark_id: bookmarkId,
      username: 'alice',
    });
    // delete-account carries no password on the wire.
    expect('password' in lastRequest(core)).toBe(false);
  });
});

// ── Settings / audit semantics ──────────────────────────────────────────

describe('settings semantics (wave-1 get/set-settings)', () => {
  it('get-settings is readable while locked; set-settings is a write', async () => {
    const core = new MockCore({ paired: true, vault: { password: 'pw' } });
    const client = new ViperClient(core.channel());
    await client.unlock('pw');
    await client.setSettings(30);
    await client.lock();

    // Readable while locked (plaintext metadata, §7.4).
    expect(await client.getSettings()).toEqual({ result: 'settings', auto_archive_days: 30 });
    // …but replacing them is a vault write: locked out.
    expect(await client.setSettings(0)).toMatchObject({ result: 'error', code: 'locked' });
    expect(await client.getSettings()).toEqual({ result: 'settings', auto_archive_days: 30 });
  });
});

describe('read-audit semantics (spec stories 25–26)', () => {
  it('serves the last `limit` entries, NEWEST FIRST, readable while locked', async () => {
    const { core, client } = await unlockedHarness();
    const created = await client.createBookmark({
      title: 'mail',
      remarks: '',
      tags: [],
      linkedInfos: [],
      urls: [],
    });
    const bookmarkId = created.result === 'bookmark-created' ? created.bookmark_id : '';
    await client.createRecord(bookmarkId, {
      template: 'secret',
      name: 'api-key',
      content: 's3cret',
    });
    // Two audited reads (get + get-accounts), then lock: audit is a
    // per-device security record, readable in any vault state.
    await client.get(`${bookmarkId}/api-key`);
    await client.createAccount(bookmarkId, 'alice', 'p@ss');
    await client.getAccounts(bookmarkId);
    await client.lock();

    const res = await client.readAudit(50);
    expect(res.result).toBe('audit');
    if (res.result !== 'audit') return;
    const refs = res.entries.map((e) => `${e.client} ${e.reference} ${e.result}`);
    expect(refs).toEqual([
      `shim ${bookmarkId}/alice ok`,
      `shim ${bookmarkId}/api-key ok`,
    ]);
    // limit honored: only the newest entry comes back.
    const one = await client.readAudit(1);
    expect(one.result).toBe('audit');
    if (one.result !== 'audit') return;
    expect(one.entries).toHaveLength(1);
    expect(one.entries[0]!.reference).toBe(`${bookmarkId}/alice`);
  });
});

// ── Tag / linkedInfo management-table semantics ─────────────────────────

describe('tag CRUD semantics (management table; referenced delete rejected)', () => {
  it('enforces global name uniqueness, rejects empty names, and rejects deleting referenced tags', async () => {
    const { client } = await unlockedHarness();

    // Empty name → invalid-request (no id assigned).
    expect(await client.createTag('', 'blue')).toMatchObject({
      result: 'error',
      code: 'invalid-request',
    });

    const work = await client.createTag('work', 'blue');
    const workId = work.result === 'tag-created' ? work.id : '';
    // Global name uniqueness on create.
    expect(await client.createTag('work', 'red')).toMatchObject({
      result: 'error',
      code: 'duplicate',
    });

    // Two bookmarks referencing the tag (via update-bookmark upsert with id).
    const mk = async (title: string) => {
      const res = await client.createBookmark({
        title,
        remarks: '',
        tags: [{ id: workId, name: 'work', color: 'blue' }],
        linkedInfos: [],
        urls: [],
      });
      return res.result === 'bookmark-created' ? res.bookmark_id : '';
    };
    const b1 = await mk('one');
    const b2 = await mk('two');

    // Rename + recolor: uniqueness excludes the tag itself.
    expect(await client.updateTag(workId, 'work', 'mauve')).toEqual({ result: 'ok' });
    expect(await client.createTag('work', 'red')).toMatchObject({
      result: 'error',
      code: 'duplicate',
    });
    expect(await client.updateTag('no-such', 'x', 'red')).toMatchObject({
      result: 'error',
      code: 'not-found',
    });
    // The rename propagates to referencing bookmarks.
    let list = await client.list();
    if (list.result !== 'list') throw new Error('list failed');
    expect(list.bookmarks.find((b) => b.bookmark_id === b1)?.tags).toEqual([
      { id: workId, name: 'work', color: 'mauve' },
    ]);

    // Still referenced → delete is rejected and nothing changes.
    expect(await client.deleteTag(workId)).toMatchObject({
      result: 'error',
      code: 'invalid-request',
    });
    list = await client.list();
    if (list.result !== 'list') throw new Error('list failed');
    for (const id of [b1, b2]) {
      expect(list.bookmarks.find((b) => b.bookmark_id === id)?.tags).toEqual([
        { id: workId, name: 'work', color: 'mauve' },
      ]);
    }

    // Unbind both bookmarks, then the delete succeeds.
    for (const id of [b1, b2]) {
      expect(
        await client.updateBookmark(id, {
          title: id === b1 ? 'one' : 'two',
          remarks: '',
          tags: [],
          linkedInfos: [],
          urls: [],
        }),
      ).toEqual({ result: 'ok' });
    }
    expect(await client.deleteTag(workId)).toEqual({ result: 'ok' });
    expect(await client.deleteTag(workId)).toMatchObject({ result: 'error', code: 'not-found' });
    list = await client.list();
    if (list.result !== 'list') throw new Error('list failed');
    for (const id of [b1, b2]) {
      expect(list.bookmarks.find((b) => b.bookmark_id === id)?.tags).toEqual([]);
    }
  });

  it('rejects all tag writes while locked', async () => {
    const core = new MockCore({ paired: true, vault: { password: 'pw' } });
    const client = new ViperClient(core.channel());
    await client.unlock('pw');
    const created = await client.createTag('work', 'blue');
    const id = created.result === 'tag-created' ? created.id : '';
    await client.lock();
    expect(await client.createTag('play', 'red')).toMatchObject({ result: 'error', code: 'locked' });
    expect(await client.updateTag(id, 'w', 'red')).toMatchObject({ result: 'error', code: 'locked' });
    expect(await client.deleteTag(id)).toMatchObject({ result: 'error', code: 'locked' });
  });
});

describe('linked-info CRUD semantics', () => {
  it('name+value uniqueness, update propagation, referenced delete rejected', async () => {
    const { client } = await unlockedHarness();
    const created = await client.createLinkedInfo('backup', 'b@example.com');
    const id = created.result === 'linked-info-created' ? created.id : '';
    expect(await client.createLinkedInfo('backup', 'x')).toMatchObject({
      result: 'error',
      code: 'duplicate',
    });
    // Values are unique too (vipper checks both fields).
    expect(await client.createLinkedInfo('other', 'b@example.com')).toMatchObject({
      result: 'error',
      code: 'duplicate',
    });

    const bm = await client.createBookmark({
      title: 'mail',
      remarks: '',
      tags: [],
      linkedInfos: [{ id, name: 'backup', value: 'b@example.com' }],
      urls: [],
    });
    const bookmarkId = bm.result === 'bookmark-created' ? bm.bookmark_id : '';

    expect(await client.updateLinkedInfo(id, 'recovery', 'r@example.com')).toEqual({
      result: 'ok',
    });
    let list = await client.list();
    if (list.result !== 'list') throw new Error('list failed');
    expect(list.bookmarks[0]?.linked_infos).toEqual([
      { id, name: 'recovery', value: 'r@example.com' },
    ]);

    // Referenced → rejected; unbind, then delete succeeds.
    expect(await client.deleteLinkedInfo(id)).toMatchObject({
      result: 'error',
      code: 'invalid-request',
    });
    expect(
      await client.updateBookmark(bookmarkId, {
        title: 'mail',
        remarks: '',
        tags: [],
        linkedInfos: [],
        urls: [],
      }),
    ).toEqual({ result: 'ok' });
    expect(await client.deleteLinkedInfo(id)).toEqual({ result: 'ok' });
    expect(await client.deleteLinkedInfo(id)).toMatchObject({
      result: 'error',
      code: 'not-found',
    });
    list = await client.list();
    if (list.result !== 'list') throw new Error('list failed');
    expect(list.bookmarks.find((b) => b.bookmark_id === bookmarkId)?.linked_infos).toEqual([]);
  });

  it('rejects linked-info writes while locked', async () => {
    const core = new MockCore({ paired: true, vault: { password: 'pw' } });
    const client = new ViperClient(core.channel());
    await client.unlock('pw');
    await client.lock();
    expect(await client.createLinkedInfo('n', 'v')).toMatchObject({
      result: 'error',
      code: 'locked',
    });
    expect(await client.updateLinkedInfo('i', 'n', 'v')).toMatchObject({
      result: 'error',
      code: 'locked',
    });
    expect(await client.deleteLinkedInfo('i')).toMatchObject({ result: 'error', code: 'locked' });
  });
});

// ── Account CRUD semantics (bookmark edit flow) ─────────────────────────

describe('account CRUD semantics (username is the per-bookmark handle)', () => {
  it('create / update-password / delete roundtrip via get-accounts', async () => {
    const { client } = await unlockedHarness();
    const bm = await client.createBookmark({
      title: 'mail',
      remarks: '',
      tags: [],
      linkedInfos: [],
      urls: [],
    });
    const bookmarkId = bm.result === 'bookmark-created' ? bm.bookmark_id : '';

    // Empty fields rejected.
    expect(await client.createAccount(bookmarkId, '', 'p')).toMatchObject({
      result: 'error',
      code: 'invalid-request',
    });
    expect(await client.createAccount(bookmarkId, 'alice', '')).toMatchObject({
      result: 'error',
      code: 'invalid-request',
    });

    // Create → the username lists; the password serves via get-accounts.
    expect(await client.createAccount(bookmarkId, 'alice', 'p@ss')).toEqual({ result: 'ok' });
    // Manual path rejects duplicates (unlike save-login's in-place update).
    expect(await client.createAccount(bookmarkId, 'alice', 'other')).toMatchObject({
      result: 'error',
      code: 'duplicate',
    });

    // Update the password (re-encrypted core-side), verified by get-accounts.
    expect(await client.updateAccount(bookmarkId, 'alice', 'n3w')).toEqual({ result: 'ok' });
    const accounts = await client.getAccounts(bookmarkId);
    expect(accounts).toEqual({
      result: 'accounts',
      bookmark_id: bookmarkId,
      accounts: [{ username: 'alice', password: 'n3w' }],
    });

    // Unknown usernames are not-found on update/delete.
    expect(await client.updateAccount(bookmarkId, 'bob', 'x')).toMatchObject({
      result: 'error',
      code: 'not-found',
    });
    expect(await client.deleteAccount(bookmarkId, 'bob')).toMatchObject({
      result: 'error',
      code: 'not-found',
    });

    // Delete → gone from the list projection and get-accounts.
    expect(await client.deleteAccount(bookmarkId, 'alice')).toEqual({ result: 'ok' });
    const after = await client.getAccounts(bookmarkId);
    expect(after).toEqual({ result: 'accounts', bookmark_id: bookmarkId, accounts: [] });
  });

  it('rejects account writes while locked', async () => {
    const core = new MockCore({ paired: true, vault: { password: 'pw' } });
    const client = new ViperClient(core.channel());
    await client.unlock('pw');
    const bm = await client.createBookmark({
      title: 'mail',
      remarks: '',
      tags: [],
      linkedInfos: [],
      urls: [],
    });
    const bookmarkId = bm.result === 'bookmark-created' ? bm.bookmark_id : '';
    await client.lock();
    expect(await client.createAccount(bookmarkId, 'a', 'p')).toMatchObject({
      result: 'error',
      code: 'locked',
    });
    expect(await client.updateAccount(bookmarkId, 'a', 'p')).toMatchObject({
      result: 'error',
      code: 'locked',
    });
    expect(await client.deleteAccount(bookmarkId, 'a')).toMatchObject({
      result: 'error',
      code: 'locked',
    });
  });
});

// ── DOM-free view helpers (lib/settings-model.ts) ───────────────────────

import {
  abbrevFingerprint,
  auditRows,
  countLinkedInfoReferences,
  countTagReferences,
} from '../lib/settings-model';
import type { AuditEntryInfo, ListBookmark } from '../lib/protocol';

function bookmarkWith(partial: Partial<ListBookmark>): ListBookmark {
  return {
    bookmark_id: 'b',
    title: 't',
    remarks: '',
    status: 'active',
    tags: [],
    linked_infos: [],
    urls: [],
    accounts: [],
    records: [],
    created_at: 1,
    updated_at: 1,
    last_used_at: 1,
    ...partial,
  };
}

describe('abbrevFingerprint', () => {
  it('keeps the first 12 chars + ellipsis (prompt-banner pattern)', () => {
    expect(abbrevFingerprint('0123456789abcdef')).toBe('0123456789ab…');
    expect(abbrevFingerprint('short')).toBe('short');
    expect(abbrevFingerprint('$core')).toBe('$core');
  });
});

describe('reference counting for the delete-strips confirm dialog', () => {
  const bookmarks = [
    bookmarkWith({ bookmark_id: 'b1', tags: [{ id: 't1', name: 'work', color: 'blue' }] }),
    bookmarkWith({
      bookmark_id: 'b2',
      tags: [
        { id: 't1', name: 'work', color: 'blue' },
        { id: 't2', name: 'play', color: 'red' },
      ],
      linked_infos: [{ id: 'l1', name: 'backup', value: 'v' }],
    }),
    bookmarkWith({ bookmark_id: 'b3' }),
  ];

  it('counts the bookmarks referencing a tag / linked info', () => {
    expect(countTagReferences(bookmarks, 't1')).toBe(2);
    expect(countTagReferences(bookmarks, 't2')).toBe(1);
    expect(countTagReferences(bookmarks, 'nope')).toBe(0);
    expect(countLinkedInfoReferences(bookmarks, 'l1')).toBe(1);
    expect(countLinkedInfoReferences(bookmarks, 'nope')).toBe(0);
  });

  // 被引用的 tag 删除被拒绝（vipper assertNotReferenced），计数保持；
  // 解绑后删除成功，再渲染同一区块时计数归零。
  it('the reference count marks the delete as blocked until the bookmark unbinds', async () => {
    const { client } = await unlockedHarness();
    const created = await client.createTag('work', 'blue');
    const tagId = created.result === 'tag-created' ? created.id : '';
    await client.createBookmark({
      title: 'mail',
      remarks: '',
      tags: [{ id: tagId, name: 'work', color: 'blue' }],
      linkedInfos: [],
      urls: [],
    });

    const before = await client.list();
    if (before.result !== 'list') throw new Error('list failed');
    expect(countTagReferences(before.bookmarks, tagId)).toBe(1);

    expect(await client.deleteTag(tagId)).toMatchObject({
      result: 'error',
      code: 'invalid-request',
    });

    let after = await client.list();
    if (after.result !== 'list') throw new Error('list failed');
    expect(countTagReferences(after.bookmarks, tagId)).toBe(1);

    const bmId = after.bookmarks[0]!.bookmark_id;
    expect(
      await client.updateBookmark(bmId, {
        title: 'mail',
        remarks: '',
        tags: [],
        linkedInfos: [],
        urls: [],
      }),
    ).toEqual({ result: 'ok' });
    expect(await client.deleteTag(tagId)).toEqual({ result: 'ok' });

    after = await client.list();
    if (after.result !== 'list') throw new Error('list failed');
    expect(countTagReferences(after.bookmarks, tagId)).toBe(0);
    expect(after.bookmarks[0]?.tags).toEqual([]);
  });
});

describe('auditRows (audit-log view-model)', () => {
  const entries: AuditEntryInfo[] = [
    {
      time: new Date(2026, 10, 22, 9, 5).getTime(),
      client: '0123456789abcdef',
      reference: 'b/api-key',
      result: 'ok',
    },
    { time: new Date(2026, 10, 22, 9, 4).getTime(), client: '$core', reference: '$auto-archive', result: 'archived:2' },
    { time: new Date(2026, 10, 22, 9, 3).getTime(), client: 'fp-cli', reference: 'b/ssh', result: 'denied' },
  ];

  it('formats the time, abbreviates fingerprints, flags failures', () => {
    const rows = auditRows(entries);
    expect(rows).toEqual([
      {
        time: '2026-11-22 09:05',
        client: '0123456789ab…',
        reference: 'b/api-key',
        result: 'ok',
        ok: true,
      },
      {
        time: '2026-11-22 09:04',
        client: '$core',
        reference: '$auto-archive',
        result: 'archived:2',
        ok: true,
      },
      { time: '2026-11-22 09:03', client: 'fp-cli', reference: 'b/ssh', result: 'denied', ok: false },
    ]);
  });
});
