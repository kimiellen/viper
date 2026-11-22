import { describe, expect, it } from 'vitest';

import { ViperClient } from '../lib/client';
import { MockCore } from '../lib/mock-core';

/**
 * `touch` 契约（core state.rs `Request::Touch`；wire op = "touch"）：
 * 刷新书签的 lastUsedAt（使用 时间），不动 updatedAt；仅解锁态 +
 * `full` capability 可写——锁定/无库返回错误（groups 视图 fire-and-forget
 * 地忽略）。
 */

async function unlockedClient() {
  const core = new MockCore({ paired: true, vault: { password: 'pw' } });
  const client = new ViperClient(core.channel());
  await client.unlock('pw');
  return { core, client };
}

describe('touch（使用 时间刷新）', () => {
  it('wire 形状：{ op: "touch", bookmark_id }', async () => {
    const { core, client } = await unlockedClient();
    const created = await client.createBookmark({ title: 'a', urls: [{ url: 'https://a.dev', match: 'host' }] });
    if (created.result !== 'bookmark-created') throw new Error('create failed');
    await client.touch(created.bookmark_id);
    expect(core.requests.at(-1)).toEqual({ op: 'touch', bookmark_id: created.bookmark_id });
  });

  it('解锁态：ok 且 last_used_at 前进，updated_at 不变', async () => {
    const { core, client } = await unlockedClient();
    const created = await client.createBookmark({ title: 'a', urls: [{ url: 'https://a.dev', match: 'host' }] });
    if (created.result !== 'bookmark-created') throw new Error('create failed');
    const before = await client.list();
    if (before.result !== 'list') throw new Error('list failed');
    const bm = before.bookmarks[0]!;

    core.advanceTime(60_000);
    expect(await client.touch(bm.bookmark_id)).toEqual({ result: 'ok' });

    const after = await client.list();
    if (after.result !== 'list') throw new Error('list failed');
    expect(after.bookmarks[0]!.last_used_at).toBeGreaterThan(bm.last_used_at);
    expect(after.bookmarks[0]!.updated_at).toBe(bm.updated_at);
  });

  it('锁定态：拒绝（locked）；未知书签：not-found', async () => {
    const core = new MockCore({ paired: true, vault: { password: 'pw' } });
    const client = new ViperClient(core.channel());
    await client.unlock('pw');
    const created = await client.createBookmark({ title: 'a', urls: [{ url: 'https://a.dev', match: 'host' }] });
    if (created.result !== 'bookmark-created') throw new Error('create failed');
    await client.lock();
    expect(await client.touch(created.bookmark_id)).toMatchObject({ result: 'error', code: 'locked' });
    await client.unlock('pw');
    expect(await client.touch('no-such-id')).toMatchObject({ result: 'error', code: 'not-found' });
  });
});
