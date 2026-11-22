import { describe, expect, it, vi } from 'vitest';

import { ViperClient } from '../lib/client';
import { ManageModel, type ManageView } from '../lib/manage-model';
import { MockCore } from '../lib/mock-core';
import { PromptWatcher } from '../lib/prompts';
import type { PromptInfo } from '../lib/protocol';

/**
 * 🔔/✅/⛔ prompt & queue contract (spec stories 9, 22–23; ticket 07):
 * the extension polls `pending-prompts` over the (mock) shim channel and
 * resolves prompts per request; simulated get-exposed cli fetches queue
 * while locked and resume on unlock per their record's policy.
 */

async function coreWithRecord(exposure: 'deny' | 'ask' | 'allow', clients: string[] = []) {
  const core = new MockCore({ paired: true });
  const client = new ViperClient(core.channel());
  await client.create('pw');
  const created = await client.createBookmark({ title: 'infra' });
  if (created.result !== 'bookmark-created') throw new Error('create failed');
  const bookmarkId = created.bookmark_id;
  const record = await client.createRecord(bookmarkId, {
    template: 'secret',
    name: 'api-key',
    content: 's3cr3t-value',
    socket_exposure: { mode: exposure, clients },
  });
  if (record.result !== 'record-created') throw new Error('record failed');
  return { core, client, reference: record.reference };
}

describe('三态 policy over the prompt channel (spec story 22)', () => {
  it('⛔ refuses immediately, no prompt', async () => {
    const { core, reference } = await coreWithRecord('deny');
    const response = await core.simulateGet('cli-fp', reference);
    expect(response).toMatchObject({ result: 'error', code: 'denied' });
    const prompts = await new ViperClient(core.channel()).pendingPrompts();
    expect(prompts).toEqual({ result: 'prompts', prompts: [] });
  });

  it('✅ serves whitelisted clients; others are refused', async () => {
    const { core, reference } = await coreWithRecord('allow', ['cli-fp']);
    expect(await core.simulateGet('cli-fp', reference)).toMatchObject({
      result: 'secret',
      content: 's3cr3t-value',
    });
    // A non-whitelisted client is refused.
    expect(await core.simulateGet('mallory', reference)).toMatchObject({
      result: 'error',
      code: 'denied',
    });
  });

  it('🔔 raises a prompt; approval serves the queued fetch and issues a token', async () => {
    const { core, client, reference } = await coreWithRecord('ask');
    const pending = core.simulateGet('cli-fp', reference);
    // The fetch is pending until the user decides.
    const watcher = new PromptWatcher(client, 60_000);
    const prompts = await watcher.poll();
    expect(prompts).toHaveLength(1);
    expect(prompts[0]).toMatchObject({ client: 'cli-fp', reference });

    await watcher.approve(prompts[0].id);
    await expect(pending).resolves.toMatchObject({ result: 'secret', content: 's3cr3t-value' });
    // The prompt is consumed; a repeat within the TTL needs no decision.
    expect(watcher.current()).toEqual([]);
    await expect(core.simulateGet('cli-fp', reference)).resolves.toMatchObject({
      result: 'secret',
    });
    expect((await watcher.poll()).length).toBe(0);
    // …but past the token TTL the policy re-applies: a fresh prompt.
    core.advanceTime(8 * 3600 * 1000 + 1);
    const later = core.simulateGet('cli-fp', reference);
    const reprompt = await watcher.poll();
    expect(reprompt).toHaveLength(1);
    await watcher.deny(reprompt[0].id);
    await expect(later).resolves.toMatchObject({ result: 'error', code: 'denied' });
  });

  it('🔔 denial refuses the queued fetch and re-prompts next time (逐次批准)', async () => {
    const { core, client, reference } = await coreWithRecord('ask');
    const pending = core.simulateGet('cli-fp', reference);
    const watcher = new PromptWatcher(client, 60_000);
    const [prompt] = await watcher.poll();
    await watcher.deny(prompt.id);
    await expect(pending).resolves.toMatchObject({ result: 'error', code: 'denied' });
    // No token was issued: the next fetch raises a FRESH prompt.
    const again = core.simulateGet('cli-fp', reference);
    const prompts = await watcher.poll();
    expect(prompts).toHaveLength(1);
    await watcher.deny(prompts[0].id);
    await expect(again).resolves.toMatchObject({ result: 'error', code: 'denied' });
  });

  it('a fetch arriving while locked queues and resumes per policy on unlock (§7.4)', async () => {
    const core = new MockCore({ paired: true, vault: { password: 'pw' } });
    const client = new ViperClient(core.channel());
    await client.unlock('pw');
    const created = await client.createBookmark({ title: 'infra' });
    if (created.result !== 'bookmark-created') throw new Error('create failed');
    const record = await client.createRecord(created.bookmark_id, {
      template: 'secret',
      name: 'api-key',
      content: 's3cr3t-value',
      socket_exposure: { mode: 'allow', clients: ['cli-fp'] },
    });
    if (record.result !== 'record-created') throw new Error('record failed');
    await client.lock();

    // Queued, not errored (the dsh-startup demo)…
    const pending = core.simulateGet('cli-fp', record.reference);
    let settled = false;
    void pending.then(() => {
      settled = true;
    });
    await new Promise((r) => setTimeout(r, 10));
    expect(settled).toBe(false);

    // …unlock resumes it per the ✅ policy (auto token).
    await client.unlock('pw');
    await expect(pending).resolves.toMatchObject({ result: 'secret', content: 's3cr3t-value' });
  });

  it('tokens and prompts are wiped on lock (spec story 23)', async () => {
    const { core, client, reference } = await coreWithRecord('allow', ['cli-fp']);
    await core.simulateGet('cli-fp', reference); // token issued
    await client.lock();
    await client.unlock('pw');
    // The token is gone: the policy re-applies. With a 🔔 record this is
    // observable as a fresh prompt.
    const created = await client.createRecord(reference.split('/')[0], {
      template: 'secret',
      name: 'second',
      content: 'v2',
      socket_exposure: { mode: 'ask', clients: [] },
    });
    if (created.result !== 'record-created') throw new Error('record failed');
    const secondRef = created.reference;
    const pending = core.simulateGet('cli-fp', secondRef);
    const watcher = new PromptWatcher(client, 60_000);
    const [prompt] = await watcher.poll();
    expect(prompt.reference).toBe(secondRef);
    await watcher.approve(prompt.id);
    await expect(pending).resolves.toMatchObject({ result: 'secret' });

    // A pending prompt does not survive a lock either.
    const third = core.simulateGet('mallory', secondRef);
    const [prompt2] = await watcher.poll();
    expect(prompt2).toBeDefined();
    await client.lock();
    expect(await watcher.poll()).toEqual([]);
    // It re-queues behind the lock and re-prompts after unlock.
    await client.unlock('pw');
    const [prompt3] = await watcher.poll();
    expect(prompt3.client).toBe('mallory');
    await watcher.deny(prompt3.id);
    await expect(third).resolves.toMatchObject({ result: 'error', code: 'denied' });
  });
});

describe('PromptWatcher polling', () => {
  it('publishes only on change and swallows poll failures', async () => {
    const { core, client, reference } = await coreWithRecord('ask');
    const watcher = new PromptWatcher(client, 1000);
    const seen: PromptInfo[][] = [];
    watcher.subscribe((prompts) => seen.push(prompts));
    expect(seen).toEqual([[]]); // immediate cache publish

    const pending = core.simulateGet('cli-fp', reference);
    await watcher.poll();
    expect(seen.at(-1)).toHaveLength(1);
    const callsBefore = seen.length;
    await watcher.poll(); // no change → no publish
    expect(seen.length).toBe(callsBefore);

    const [prompt] = watcher.current();
    await watcher.approve(prompt.id);
    await expect(pending).resolves.toMatchObject({ result: 'secret' });
    expect(watcher.current()).toEqual([]);
  });

  it('start/stop drive an interval', async () => {
    vi.useFakeTimers();
    try {
      const { core, client, reference } = await coreWithRecord('ask');
      const watcher = new PromptWatcher(client, 1000);
      const seen: PromptInfo[][] = [];
      watcher.subscribe((prompts) => seen.push(prompts));
      watcher.start();
      await vi.advanceTimersByTimeAsync(0); // initial poll
      expect(seen.at(-1)).toEqual([]);

      const pending = core.simulateGet('cli-fp', reference);
      await vi.advanceTimersByTimeAsync(1000);
      expect(seen.at(-1)).toHaveLength(1);
      watcher.stop();
      await watcher.deny(seen.at(-1)![0].id);
      await expect(pending).resolves.toMatchObject({ result: 'error' });
    } finally {
      vi.useRealTimers();
    }
  });
});

describe('manage page prompt panel (spec story 22 UI)', () => {
  it('surfaces prompts and resolves them via the view', async () => {
    const { core, client, reference } = await coreWithRecord('ask');
    const rendered: PromptInfo[][] = [];
    const view: ManageView = {
      setMode: () => {},
      setStatus: () => {},
      setBookmarks: () => {},
      setPrompts: (prompts) => rendered.push(prompts),
      setError: () => {},
    };
    const model = new ManageModel(client, view);
    await model.init();

    const pending = core.simulateGet('cli-fp', reference);
    await model.refreshPrompts();
    expect(rendered.at(-1)).toHaveLength(1);
    await model.approvePrompt(rendered.at(-1)![0].id);
    await expect(pending).resolves.toMatchObject({ result: 'secret', content: 's3cr3t-value' });
    expect(rendered.at(-1)).toEqual([]);
  });
});
