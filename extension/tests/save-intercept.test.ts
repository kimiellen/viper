import { describe, expect, it } from 'vitest';

import { ViperClient } from '../lib/client';
import { MockCore } from '../lib/mock-core';
import { defaultTitle, interceptLogin, type SavePrompt } from '../lib/save-intercept';

/**
 * Save interception (spec stories 13, 17; ticket 08) at the message seam:
 * missing bookmarks/accounts are confirmed with the user, then written through
 * the core's automatic path (numeric-suffix dedup on title clashes — capture
 * never blocks on naming). Existing accounts are silent no-ops. Writes happen
 * only while unlocked; a locked vault produces unlock guidance and NO write attempt.
 */

const yes = () => Promise.resolve(true);
const no = () => Promise.resolve(false);

async function unlockedClient(): Promise<{ core: MockCore; client: ViperClient }> {
  const core = new MockCore({ paired: true });
  const client = new ViperClient(core.channel());
  await client.create('pw');
  return { core, client };
}

describe('defaultTitle', () => {
  it('is the page hostname (what the user recognizes)', () => {
    expect(defaultTitle('https://mail.example.com/login?x=1')).toBe('mail.example.com');
  });

  it('falls back to the raw URL when it does not parse', () => {
    expect(defaultTitle('not a url')).toBe('not a url');
  });
});

describe('interceptLogin', () => {
  it('confirms, then creates a new bookmark via the automatic path', async () => {
    const { core, client } = await unlockedClient();
    const prompted: SavePrompt[] = [];
    const outcome = await interceptLogin(
      client,
      { pageUrl: 'https://mail.example.com/login', username: 'alice', password: 'p@ss1' },
      (info) => {
        prompted.push(info);
        return yes();
      },
    );
    expect(prompted).toEqual([
      { title: 'mail.example.com', username: 'alice', action: 'Save' },
    ]);
    expect(outcome).toEqual({
      kind: 'saved',
      bookmarkId: expect.any(String),
      title: 'mail.example.com',
      username: 'alice',
    });
    // The write went through the core protocol with a host rule attached.
    const write = core.requests.find((r) => r.op === 'save-login');
    expect(write).toMatchObject({
      op: 'save-login',
      url: 'https://mail.example.com/login',
      match: 'host',
      username: 'alice',
    });
    // …and the next visit autofills: metadata + credentials round-trip.
    const list = await client.list();
    if (list.result !== 'list') throw new Error('list failed');
    expect(list.bookmarks[0].urls).toEqual([
      { url: 'https://mail.example.com/login', match: 'host' },
    ]);
    expect(list.bookmarks[0].accounts).toEqual(['alice']);
  });

  it('declining the prompt writes nothing', async () => {
    const { core, client } = await unlockedClient();
    const outcome = await interceptLogin(
      client,
      { pageUrl: 'https://mail.example.com/login', username: 'alice', password: 'x' },
      no,
    );
    expect(outcome).toEqual({ kind: 'declined' });
    expect(core.requests.some((r) => r.op === 'save-login')).toBe(false);
  });

  it('offers Add account when the matched bookmark lacks the submitted username', async () => {
    const { core, client } = await unlockedClient();
    const prompted: string[] = [];
    const confirm = (prompt: SavePrompt) => {
      prompted.push(prompt.action);
      return yes();
    };
    const first = await interceptLogin(
      client,
      { pageUrl: 'https://mail.example.com/login', username: 'alice', password: 'pw1' },
      confirm,
    );
    if (first.kind !== 'saved') throw new Error('first save failed');

    // A second login on the same site: appended to the same bookmark.
    const second = await interceptLogin(
      client,
      { pageUrl: 'https://mail.example.com/login', username: 'bob', password: 'pw2' },
      confirm,
    );
    expect(second).toEqual({
      kind: 'saved',
      bookmarkId: first.bookmarkId,
      title: 'mail.example.com',
      username: 'bob',
    });
    expect(prompted).toEqual(['Save', 'Add account']);

    // Still ONE bookmark — capture never multiplies entries for one site.
    const list = await client.list();
    if (list.result !== 'list') throw new Error('list failed');
    expect(list.bookmarks).toHaveLength(1);
    expect(list.bookmarks[0].accounts.sort()).toEqual(['alice', 'bob']);
    void core;
  });

  it('silently ignores an existing username without updating its password', async () => {
    const { core, client } = await unlockedClient();
    const first = await interceptLogin(
      client,
      { pageUrl: 'https://mail.example.com/login', username: 'alice', password: 'pw1' },
      yes,
    );
    if (first.kind !== 'saved') throw new Error('first save failed');
    const writes = core.requests.filter((r) => r.op === 'save-login').length;

    // Neither an identical login nor a changed password triggers Update.
    for (const password of ['pw1', 'pw1-new']) {
      let prompted = false;
      const outcome = await interceptLogin(
        client,
        { pageUrl: 'https://mail.example.com/login', username: 'alice', password },
        () => {
          prompted = true;
          return yes();
        },
      );
      expect(outcome).toEqual({ kind: 'existing-account' });
      expect(prompted).toBe(false);
    }
    expect(core.requests.filter((r) => r.op === 'save-login')).toHaveLength(writes);
    await expect(client.getAccounts(first.bookmarkId)).resolves.toMatchObject({
      result: 'accounts',
      accounts: [{ username: 'alice', password: 'pw1' }],
    });
  });

  it('dedups a clashing title with a numeric suffix instead of failing (story 13)', async () => {
    const { client } = await unlockedClient();
    // A manually managed bookmark already owns the title but not the URL.
    await client.createBookmark({
      title: 'mail.example.com',
      remarks: '',
      tags: [],
      linkedInfos: [],
      urls: [{ url: 'https://unrelated.example.org', match: 'host' }],
    });
    const outcome = await interceptLogin(
      client,
      { pageUrl: 'https://mail.example.com/login', username: 'alice', password: 'pw' },
      yes,
    );
    expect(outcome).toEqual({
      kind: 'saved',
      bookmarkId: expect.any(String),
      title: 'mail.example.com (2)',
      username: 'alice',
    });
  });

  it('writes nothing while locked: no prompt, no write attempt, unlock guidance', async () => {
    const { core, client } = await unlockedClient();
    await client.lock();
    let prompted = false;
    const outcome = await interceptLogin(
      client,
      { pageUrl: 'https://mail.example.com/login', username: 'alice', password: 'pw' },
      () => {
        prompted = true;
        return yes();
      },
    );
    expect(outcome).toEqual({ kind: 'locked' });
    expect(prompted).toBe(false);
    expect(core.requests.some((r) => r.op === 'save-login')).toBe(false);

    // After unlocking the same capture saves cleanly (the guidance path
    // leads somewhere).
    await client.unlock('pw');
    const retry = await interceptLogin(
      client,
      { pageUrl: 'https://mail.example.com/login', username: 'alice', password: 'pw' },
      yes,
    );
    expect(retry.kind).toBe('saved');
  });

  it('rejects empty credentials before any core write', async () => {
    const { core, client } = await unlockedClient();
    for (const capture of [
      { pageUrl: 'https://a.example.com', username: '', password: 'pw' },
      { pageUrl: 'https://a.example.com', username: 'alice', password: '' },
    ]) {
      const outcome = await interceptLogin(client, capture, yes);
      expect(outcome.kind).toBe('invalid');
    }
    expect(core.requests.some((r) => r.op === 'save-login')).toBe(false);
  });
});
