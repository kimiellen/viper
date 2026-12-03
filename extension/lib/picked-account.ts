/**
 * 分步登录的账号选择记忆（spec story 17 体验优化，如 Google：账号步 Alt+P
 * 选过一次，密码步 Alt+P 直接填同一账号，不再弹二级菜单）。
 *
 * 账号步与密码步之间是整页跳转，content script 模块状态随页面加载重置，
 * 所以记忆放 background 持有的 storage.session（浏览器会话级）。Chrome
 * 默认禁止 content script 直接访问 storage.session，读写必须经 runtime
 * message 中继。TTL 内命中直接使用；过期或账号已删除则回落到二级菜单。
 */

export const PICKED_ACCOUNT_TTL_MS = 10 * 60 * 1000;

interface PickedEntry {
  username: string;
  expiresAt: number;
}

/** chrome.storage.session 的结构子集（便于测试替身）。 */
export interface PickedAccountStorage {
  get(key: string): Promise<Record<string, unknown>>;
  set(items: Record<string, unknown>): Promise<void>;
  remove(key: string): Promise<void>;
}

export interface PickedAccountStore {
  /** 未过期的选中账号 username；无记录/过期/数据损坏均为 null。 */
  get(bookmarkId: string): Promise<string | null>;
  set(bookmarkId: string, username: string): Promise<void>;
}

export function createPickedAccountStore(
  storage: PickedAccountStorage,
  now: () => number = Date.now,
): PickedAccountStore {
  const key = (bookmarkId: string): string => `pickedAccount:${bookmarkId}`;
  return {
    async get(bookmarkId: string): Promise<string | null> {
      const raw = (await storage.get(key(bookmarkId)))[key(bookmarkId)] as
        | PickedEntry
        | undefined;
      if (!raw || typeof raw.username !== 'string' || typeof raw.expiresAt !== 'number') {
        return null;
      }
      if (raw.expiresAt <= now()) {
        await storage.remove(key(bookmarkId)).catch(() => {});
        return null;
      }
      return raw.username;
    },
    async set(bookmarkId: string, username: string): Promise<void> {
      await storage.set({
        [key(bookmarkId)]: { username, expiresAt: now() + PICKED_ACCOUNT_TTL_MS },
      });
    },
  };
}

/** content script 的账号记忆客户端；实际存储只存在 background。 */
export function createPickedAccountClient(
  sendMessage: (message: unknown) => Promise<unknown>,
): PickedAccountStore {
  return {
    async get(bookmarkId: string): Promise<string | null> {
      const response = (await sendMessage({
        type: 'viper:picked-account-get',
        bookmarkId,
      })) as { username?: unknown } | undefined;
      return typeof response?.username === 'string' ? response.username : null;
    },
    async set(bookmarkId: string, username: string): Promise<void> {
      const response = (await sendMessage({
        type: 'viper:picked-account-set',
        bookmarkId,
        username,
      })) as { ok?: unknown } | undefined;
      if (response?.ok !== true) throw new Error('viper: could not remember picked account');
    },
  };
}

export type PickedAccountRelayResponse = { username: string | null } | { ok: boolean };

/**
 * background 的消息入口。返回 undefined 表示消息不属于账号记忆协议；否则
 * 返回可 sendResponse 的结果。tab + frame 是记忆边界，避免同一会话的不同
 * 登录页/iframe 串账号；整页跳转保持相同 tabId/frameId，因此仍能命中。
 */
export function relayPickedAccountMessage(
  store: PickedAccountStore,
  message: unknown,
  sender: { tabId?: number; frameId?: number },
): Promise<PickedAccountRelayResponse> | undefined {
  if (typeof message !== 'object' || message === null) return undefined;
  const { type, bookmarkId, username } = message as Record<string, unknown>;
  if (
    (type !== 'viper:picked-account-get' && type !== 'viper:picked-account-set') ||
    typeof bookmarkId !== 'string'
  ) {
    return undefined;
  }
  if (type === 'viper:picked-account-set' && typeof username !== 'string') return undefined;
  if (sender.tabId === undefined) {
    return Promise.resolve(type === 'viper:picked-account-get' ? { username: null } : { ok: false });
  }
  const scopedId = `${sender.tabId}:${sender.frameId ?? 0}:${bookmarkId}`;
  if (type === 'viper:picked-account-get') {
    return store.get(scopedId).then(
      (value) => ({ username: value }),
      () => ({ username: null }),
    );
  }
  return store.set(scopedId, username as string).then(
    () => ({ ok: true }),
    () => ({ ok: false }),
  );
}
