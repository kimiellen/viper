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
