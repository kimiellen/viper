import { describe, expect, it } from 'vitest';

import { autofillForUrl, resolveAutofillUrl } from '../lib/autofill';
import { ViperClient } from '../lib/client';
import { MockCore } from '../lib/mock-core';

/**
 * The autofill flow (spec story 17; ticket 08) at the message seam: URL
 * matching runs on plaintext metadata (works while locked), the credential
 * fetch goes through the core protocol, and a locked vault becomes unlock
 * guidance — never a silent failure.
 */

const PAGE = 'https://mail.example.com/login';

/** A paired mock with an unlocked vault holding one login bookmark. */
async function coreWithLogin(): Promise<{ core: MockCore; client: ViperClient }> {
  const core = new MockCore({ paired: true });
  const client = new ViperClient(core.channel());
  await client.create('pw');
  const saved = await client.saveLogin({
    title: 'mail.example.com',
    url: 'https://mail.example.com/login',
    match: 'host',
    username: 'alice',
    password: 'p@ss1',
  });
  if (saved.result !== 'login-saved') throw new Error('fixture setup failed');
  return { core, client };
}

describe('autofillForUrl', () => {
  it('fills the matching bookmark’s decrypted credentials', async () => {
    const { client } = await coreWithLogin();
    const outcome = await autofillForUrl(client, PAGE);
    expect(outcome).toEqual({
      kind: 'fill',
      bookmark: expect.objectContaining({ title: 'mail.example.com' }),
      accounts: [{ username: 'alice', password: 'p@ss1' }],
    });
  });

  it('matches any page on a host-rule site, not just the saved URL', async () => {
    const { client } = await coreWithLogin();
    const outcome = await autofillForUrl(client, 'https://mail.example.com/settings/password');
    expect(outcome.kind).toBe('fill');
  });

  it('reports no match when no URL rule applies', async () => {
    const { client } = await coreWithLogin();
    const outcome = await autofillForUrl(client, 'https://bank.example.com/login');
    expect(outcome).toEqual({ kind: 'none' });
  });

  it('guides the user to unlock when the vault is locked (no silent failure)', async () => {
    const { core, client } = await coreWithLogin();
    await client.lock();
    const outcome = await autofillForUrl(client, PAGE);
    // Matching still worked (plaintext metadata), the fetch was refused.
    expect(outcome).toEqual({
      kind: 'locked',
      bookmark: expect.objectContaining({ title: 'mail.example.com' }),
    });
    // Unlocking and retrying fills — the guidance path leads somewhere.
    await client.unlock('pw');
    const retry = await autofillForUrl(client, PAGE);
    expect(retry.kind).toBe('fill');
    expect(core.requests.map((r) => r.op)).toContain('get-accounts');
  });

  it('reports no match for a matching bookmark with zero accounts', async () => {
    const core = new MockCore({ paired: true });
    const client = new ViperClient(core.channel());
    await client.create('pw');
    await client.createBookmark({
      title: 'empty',
      remarks: '',
      tags: [],
      linkedInfos: [],
      urls: [{ url: 'https://empty.example.com', match: 'host' }],
    });
    const outcome = await autofillForUrl(client, 'https://empty.example.com/');
    expect(outcome).toEqual({ kind: 'none' });
  });

  it('picks the most specific match when several bookmarks match', async () => {
    const core = new MockCore({ paired: true });
    const client = new ViperClient(core.channel());
    await client.create('pw');
    await client.saveLogin({
      title: 'host-wide',
      url: 'https://mail.example.com',
      match: 'host',
      username: 'shared',
      password: 'shared-pw',
    });
    await client.saveLogin({
      title: 'exact-login',
      url: PAGE,
      match: 'exact',
      username: 'specific',
      password: 'specific-pw',
    });
    const outcome = await autofillForUrl(client, PAGE);
    expect(outcome).toEqual({
      kind: 'fill',
      bookmark: expect.objectContaining({ title: 'exact-login' }),
      accounts: [{ username: 'specific', password: 'specific-pw' }],
    });
  });

  it('surfaces a core error (never throws, never fills silently)', async () => {
    const core = new MockCore({ paired: true });
    const client = new ViperClient(core.channel());
    // No vault at all: list fails with no-vault.
    const outcome = await autofillForUrl(client, PAGE);
    expect(outcome.kind).toBe('error');
    if (outcome.kind === 'error') expect(outcome.message).toBeTruthy();
  });
});

describe('resolveAutofillUrl', () => {
  it('allows login frames on the same registrable domain, including multi-part suffixes', () => {
    expect(
      resolveAutofillUrl('https://passport.jd.com/uc/newPopupLogin', 'https://www.jd.com/'),
    ).toBe('https://www.jd.com/');
    expect(
      resolveAutofillUrl(
        'https://passport.example.co.uk/login',
        'https://www.example.co.uk/',
      ),
    ).toBe('https://www.example.co.uk/');
    expect(
      resolveAutofillUrl('https://passport.example.com/login', 'https://mail.example.com/'),
    ).toBe('https://mail.example.com/');
  });

  it('denies unrelated sites, public-suffix tenants and protocol downgrades', () => {
    const unrelated = 'https://evil.co.uk/login';
    expect(resolveAutofillUrl(unrelated, 'https://www.example.co.uk/')).toBe(unrelated);
    const otherTenant = 'https://other.github.io/login';
    expect(resolveAutofillUrl(otherTenant, 'https://www.github.io/')).toBe(otherTenant);
    const downgraded = 'http://passport.jd.com/login';
    expect(resolveAutofillUrl(downgraded, 'https://www.jd.com/')).toBe(downgraded);
  });

  it('falls back to the frame URL without a valid top-page URL', () => {
    const frame = 'https://passport.jd.com/login';
    expect(resolveAutofillUrl(frame)).toBe(frame);
    expect(resolveAutofillUrl(frame, 'not-a-url')).toBe(frame);
  });
});
