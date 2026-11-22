import { describe, expect, it } from 'vitest';

import { ViperClient } from '../lib/client';
import { mergeWhitelistClients, rememberClientWhitelist, remainingSeconds } from '../lib/confirm-model';
import { MockCore } from '../lib/mock-core';
import type { SocketExposure } from '../lib/protocol';

/**
 * 「记住此客户端」白名单合并契约（vipper socketEndpoint.ts:540-551
 * 移植；修复"替换式"白名单覆盖既有客户端的 bug）：
 * remember = 把该指纹并入条目现有 socketExposure 白名单（并集，去重，
 * 保留既有顺序），模式置为 ✅ allow。
 */

async function rig(exposure?: SocketExposure) {
  const core = new MockCore({ paired: true });
  const client = new ViperClient(core.channel());
  await client.create('pw');
  const created = await client.createBookmark({ title: 'infra' });
  if (created.result !== 'bookmark-created') throw new Error('create failed');
  const record = await client.createRecord(created.bookmark_id, {
    template: 'secret',
    name: 'api-key',
    content: 's3cr3t-value',
    ...(exposure ? { socket_exposure: exposure } : {}),
  });
  if (record.result !== 'record-created') throw new Error('record failed');
  return { core, client, bookmarkId: created.bookmark_id, reference: record.reference };
}

async function exposureOf(client: ViperClient, bookmarkId: string) {
  const listed = await client.list();
  if (listed.result !== 'list') throw new Error('list failed');
  const record = listed.bookmarks
    .find((b) => b.bookmark_id === bookmarkId)
    ?.records.find((r) => r.name === 'api-key');
  return record?.socket_exposure;
}

describe('rememberClientWhitelist (whitelist MERGE fix)', () => {
  it('merges with the existing whitelist instead of replacing it', async () => {
    const { client, bookmarkId, reference } = await rig({
      mode: 'allow',
      clients: ['fp-old'],
    });
    const res = await rememberClientWhitelist(client, reference, 'fp-new');
    expect(res).toEqual({ result: 'ok' });
    expect(await exposureOf(client, bookmarkId)).toEqual({
      mode: 'allow',
      clients: ['fp-old', 'fp-new'],
    });
  });

  it('upgrades a 🔔 ask record to ✅ allow with the new fingerprint', async () => {
    const { client, bookmarkId, reference } = await rig({ mode: 'ask' });
    await rememberClientWhitelist(client, reference, 'fp-new');
    expect(await exposureOf(client, bookmarkId)).toEqual({
      mode: 'allow',
      clients: ['fp-new'],
    });
  });

  it('does not duplicate an already-whitelisted fingerprint', async () => {
    const { client, bookmarkId, reference } = await rig({
      mode: 'allow',
      clients: ['fp-old', 'fp-new'],
    });
    await rememberClientWhitelist(client, reference, 'fp-new');
    expect(await exposureOf(client, bookmarkId)).toEqual({
      mode: 'allow',
      clients: ['fp-old', 'fp-new'],
    });
  });

  it('surfaces the core error when the record is gone', async () => {
    const { client } = await rig();
    const res = await rememberClientWhitelist(client, 'missing-id/api-key', 'fp-new');
    expect(res.result).toBe('error');
  });
});

describe('mergeWhitelistClients (pure)', () => {
  it('appends new fingerprints, preserving order and deduping', () => {
    expect(mergeWhitelistClients(['a', 'b'], 'c')).toEqual(['a', 'b', 'c']);
    expect(mergeWhitelistClients(['a', 'b'], 'a')).toEqual(['a', 'b']);
    expect(mergeWhitelistClients(undefined, 'x')).toEqual(['x']);
  });
});

describe('remainingSeconds (countdown)', () => {
  const askedAt = 1_700_000_000_000;
  it('counts down from 60 and clamps at 0', () => {
    expect(remainingSeconds(askedAt, askedAt)).toBe(60);
    expect(remainingSeconds(askedAt, askedAt + 30_000)).toBe(30);
    expect(remainingSeconds(askedAt, askedAt + 59_500)).toBe(1);
    expect(remainingSeconds(askedAt, askedAt + 60_000)).toBe(0);
    expect(remainingSeconds(askedAt, askedAt + 90_000)).toBe(0);
  });
});
