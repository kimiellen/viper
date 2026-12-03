import { getDomain } from 'tldts';

import { isError, type ViperClient } from './client';
import type { AccountCredentials, ListBookmark } from './protocol';
import { matchingBookmarks } from './url-match';

/**
 * The autofill flow (spec story 17; ticket 08), DOM-free: matching runs on
 * the plaintext metadata from `list` (readable while locked, §7.4); the
 * credential fetch is a `get-accounts` call through the core protocol —
 * the only channel secrets ever travel (no extension-local persistence).
 *
 * A locked vault is a first-class outcome: the content script turns
 * `locked` into visible unlock guidance instead of failing silently.
 */
export type AutofillOutcome =
  /** No active bookmark's URL rule matches, or the match has no accounts. */
  | { kind: 'none' }
  /** A bookmark matched but the vault is locked — guide the user to unlock. */
  | { kind: 'locked'; bookmark: ListBookmark }
  /** Credentials ready to fill into the page's login form. */
  | { kind: 'fill'; bookmark: ListBookmark; accounts: AccountCredentials[] }
  /** The core rejected the flow; `message` is its verbatim explanation. */
  | { kind: 'error'; message: string };

/**
 * Resolve the matching URL for a frame. A login iframe may borrow the top-page
 * bookmark only when both URLs have the same registrable domain according to
 * the Public Suffix List (for example www.jd.com and passport.jd.com).
 * Unrelated sites, different public-suffix tenants, protocol changes and
 * malformed URLs keep using their own URL, so third-party frames cannot read
 * the top site's credentials. Exact hostnames still work without a suffix.
 */
export function resolveAutofillUrl(frameUrl: string, topUrl?: string): string {
  if (!topUrl) return frameUrl;
  try {
    const frame = new URL(frameUrl);
    const top = new URL(topUrl);
    if (
      frame.protocol !== top.protocol ||
      (frame.protocol !== 'https:' && frame.protocol !== 'http:')
    ) {
      return frameUrl;
    }
    const frameHost = frame.hostname.toLowerCase().replace(/\.$/, '');
    const topHost = top.hostname.toLowerCase().replace(/\.$/, '');
    const frameDomain = getDomain(frameHost, { allowPrivateDomains: true });
    const topDomain = getDomain(topHost, { allowPrivateDomains: true });
    if (frameHost === topHost || (frameDomain && frameDomain === topDomain)) {
      return top.href;
    }
    return frameUrl;
  } catch {
    return frameUrl;
  }
}

/**
 * Resolve the page URL to fillable credentials: list → match → fetch.
 * Never throws; every core rejection becomes an outcome.
 */
export async function autofillForUrl(
  client: Pick<ViperClient, 'list' | 'getAccounts'>,
  pageUrl: string,
): Promise<AutofillOutcome> {
  const list = await client.list();
  if (list.result !== 'list') {
    return isError(list)
      ? { kind: 'error', message: list.message }
      : { kind: 'error', message: `unexpected response to list: ${list.result}` };
  }
  const [bookmark] = matchingBookmarks(list.bookmarks, pageUrl);
  if (!bookmark || bookmark.accounts.length === 0) return { kind: 'none' };
  const response = await client.getAccounts(bookmark.bookmark_id);
  if (response.result === 'accounts') {
    if (response.accounts.length === 0) return { kind: 'none' };
    return { kind: 'fill', bookmark, accounts: response.accounts };
  }
  if (isError(response) && response.code === 'locked') {
    return { kind: 'locked', bookmark };
  }
  return isError(response)
    ? { kind: 'error', message: response.message }
    : { kind: 'error', message: `unexpected response to get-accounts: ${response.result}` };
}
