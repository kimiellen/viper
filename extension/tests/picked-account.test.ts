import { describe, expect, it } from 'vitest';

import {
  createPickedAccountClient,
  createPickedAccountStore,
  PICKED_ACCOUNT_TTL_MS,
  relayPickedAccountMessage,
  type PickedAccountStorage,
} from '../lib/picked-account';

/** 分步登录的账号选择记忆：TTL 内命中、过期清除、脏数据不炸。 */

function memStorage(): PickedAccountStorage & { data: Map<string, unknown> } {
  const data = new Map<string, unknown>();
  return {
    data,
    get: (key) => Promise.resolve({ [key]: data.get(key) }),
    set: (items) => {
      for (const [k, v] of Object.entries(items)) data.set(k, v);
      return Promise.resolve();
    },
    remove: (key) => {
      data.delete(key);
      return Promise.resolve();
    },
  };
}

describe('picked-account store（分步登录账号记忆）', () => {
  it('set 后 TTL 内 get 命中；不同书签互不影响', async () => {
    const store = createPickedAccountStore(memStorage(), () => 1000);
    await store.set('b1', 'alice');
    expect(await store.get('b1')).toBe('alice');
    expect(await store.get('b2')).toBeNull();
  });

  it('过期返回 null 并清除记录', async () => {
    const storage = memStorage();
    let now = 1000;
    const store = createPickedAccountStore(storage, () => now);
    await store.set('b1', 'alice');
    now += PICKED_ACCOUNT_TTL_MS;
    expect(await store.get('b1')).toBeNull();
    expect(storage.data.has('pickedAccount:b1')).toBe(false);
  });

  it('数据损坏（非预期形状）返回 null', async () => {
    const storage = memStorage();
    storage.data.set('pickedAccount:b1', 'not-an-object');
    const store = createPickedAccountStore(storage);
    expect(await store.get('b1')).toBeNull();
  });

  it('content client 只经 runtime message 读写', async () => {
    const messages: unknown[] = [];
    const client = createPickedAccountClient((message) => {
      messages.push(message);
      const { type } = message as { type: string };
      return Promise.resolve(
        type === 'viper:picked-account-get' ? { username: 'alice' } : { ok: true },
      );
    });
    expect(await client.get('b1')).toBe('alice');
    await client.set('b1', 'alice');
    expect(messages).toEqual([
      { type: 'viper:picked-account-get', bookmarkId: 'b1' },
      { type: 'viper:picked-account-set', bookmarkId: 'b1', username: 'alice' },
    ]);
  });

  it('background relay 按 tab 与 frame 隔离同一书签的账号记忆', async () => {
    const store = createPickedAccountStore(memStorage());
    const set = (tabId: number, frameId: number, username: string) =>
      relayPickedAccountMessage(
        store,
        { type: 'viper:picked-account-set', bookmarkId: 'b1', username },
        { tabId, frameId },
      )!;
    const get = (tabId: number, frameId: number) =>
      relayPickedAccountMessage(
        store,
        { type: 'viper:picked-account-get', bookmarkId: 'b1' },
        { tabId, frameId },
      )!;
    await set(1, 0, 'alice');
    await set(1, 2, 'carol');
    await set(2, 0, 'bob');
    expect(await get(1, 0)).toEqual({ username: 'alice' });
    expect(await get(1, 2)).toEqual({ username: 'carol' });
    expect(await get(2, 0)).toEqual({ username: 'bob' });
    expect(await get(3, 0)).toEqual({ username: null });
  });
});
