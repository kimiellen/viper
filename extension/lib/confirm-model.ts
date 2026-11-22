import type { ViperClient } from './client';
import type { Response } from './protocol';
import { CONFIRM_TIMEOUT_MS } from './confirm-window';

/**
 * 确认窗页面侧的可测逻辑（confirm/main.ts 保持薄 DOM 胶水）：
 * - 「记住此客户端」的白名单**合并**（vipper
 *   `socketEndpoint.ts:540-551` 移植）：先 `list` 取条目当前
 *   socketExposure，把该指纹并入白名单（并集、去重、保序），再
 *   `set-socket-exposure` 置 ✅ allow。修复"替换式"白名单覆盖既有
 *   客户端的 bug。
 * - 倒计时口径：与 background 的 60s 超时默认拒绝一致。
 */

/** Union of an existing whitelist and a fingerprint (order-preserving). */
export function mergeWhitelistClients(existing: string[] | undefined, fingerprint: string): string[] {
  return [...new Set([...(existing ?? []), fingerprint])];
}

/**
 * 「记住此客户端」: merge `fingerprint` into the record's existing
 * socketExposure whitelist and set the mode to ✅ allow. Returns the
 * core's response (the page surfaces errors as "已失效" style messages).
 */
export async function rememberClientWhitelist(
  client: ViperClient,
  reference: string,
  fingerprint: string,
): Promise<Response> {
  const slash = reference.indexOf('/');
  const bookmarkId = reference.slice(0, slash);
  const recordName = reference.slice(slash + 1);
  const listed = await client.list();
  if (listed.result !== 'list') return listed;
  const record = listed.bookmarks
    .find((b) => b.bookmark_id === bookmarkId)
    ?.records.find((r) => r.name === recordName);
  if (!record) {
    return {
      result: 'error',
      code: 'not-found',
      message: `no such 条目引用 ${reference}`,
    };
  }
  return client.setSocketExposure(bookmarkId, recordName, {
    mode: 'allow',
    clients: mergeWhitelistClients(record.socket_exposure?.clients, fingerprint),
  });
}

/** Whole seconds until the background's default-deny timeout fires. */
export function remainingSeconds(
  askedAt: number,
  now: number,
  timeoutMs: number = CONFIRM_TIMEOUT_MS,
): number {
  return Math.max(0, Math.ceil((askedAt + timeoutMs - now) / 1000));
}
