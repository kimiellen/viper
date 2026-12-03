import { isError, type ViperClient } from './client';
import type { MatchRule } from './protocol';
import { matchingBookmarks } from './url-match';

/**
 * Save interception (spec stories 13, 17; ticket 08), DOM-free: a captured
 * login-form submit creates a missing bookmark or account through the core's
 * automatic path after confirmation — the core dedups clashing titles with
 * numeric suffixes, so capture never blocks on naming. Existing accounts are
 * left untouched. All writes go through the core protocol (no extension-local
 * persistence); a locked vault writes nothing and yields unlock guidance instead.
 */

/** A login form submission as the content script captured it. */
export interface CapturedLogin {
  pageUrl: string;
  username: string;
  password: string;
}

/** What the confirmation prompt needs to render. */
export interface SavePrompt {
  /** The title the new bookmark will get (or the existing one). */
  title: string;
  username: string;
  /** Create a bookmark or append the missing username to a matched bookmark. */
  action: 'Save' | 'Add account';
}

export type SaveInterceptionOutcome =
  /** Written: the core's bookmark id + effective (possibly deduped) title. */
  | { kind: 'saved'; bookmarkId: string; title: string; username: string }
  /** The matched bookmark already has this username; never update it here. */
  | { kind: 'existing-account' }
  /** The user dismissed the prompt; nothing was sent to the core. */
  | { kind: 'declined' }
  /** Locked vault: no prompt, no write attempt — guide the user to unlock. */
  | { kind: 'locked' }
  /** Empty username/password; rejected before touching the core. */
  | { kind: 'invalid'; message: string }
  /** The core rejected the write; `message` is its verbatim explanation. */
  | { kind: 'error'; message: string };

/** The default title for a captured login: the page's hostname. */
export function defaultTitle(pageUrl: string): string {
  try {
    return new URL(pageUrl).hostname || pageUrl;
  } catch {
    return pageUrl;
  }
}

/** The default URL rule for a captured login: host match (vipper heritage). */
export function defaultMatchRule(_pageUrl: string): MatchRule {
  return 'host';
}

/**
 * The interception flow: validate → locked check (writes only while
 * unlocked) → prompt → save via the core's automatic path. A URL match
 * whose accounts already include the submitted username is a silent no-op;
 * password updates belong to the management UI. A match without that
 * username offers Add account; no match offers Save for a new bookmark.
 */
export async function interceptLogin(
  client: Pick<ViperClient, 'status' | 'list' | 'saveLogin'>,
  capture: CapturedLogin,
  confirm: (prompt: SavePrompt) => Promise<boolean>,
): Promise<SaveInterceptionOutcome> {
  if (!capture.username || !capture.password) {
    return { kind: 'invalid', message: 'username and password must be non-empty' };
  }
  // Writes only while unlocked (ticket 08): check before prompting so the
  // user is guided to unlock instead of nagged with a prompt that cannot
  // complete.
  const status = await client.status();
  if (status.result === 'status' && status.state === 'locked') {
    return { kind: 'locked' };
  }
  if (isError(status)) return { kind: 'error', message: status.message };

  // Attach a missing username to the best matching bookmark. An existing
  // username is never updated by login interception, even if its password differs.
  let bookmarkId: string | undefined;
  let title = defaultTitle(capture.pageUrl);
  const list = await client.list();
  if (list.result === 'list') {
    const [match] = matchingBookmarks(list.bookmarks, capture.pageUrl);
    if (match?.accounts.includes(capture.username)) return { kind: 'existing-account' };
    if (match) {
      bookmarkId = match.bookmark_id;
      title = match.title;
    }
  }

  const accepted = await confirm({
    title,
    username: capture.username,
    action: bookmarkId === undefined ? 'Save' : 'Add account',
  });
  if (!accepted) return { kind: 'declined' };

  const response = await client.saveLogin({
    ...(bookmarkId !== undefined ? { bookmarkId } : { title }),
    url: capture.pageUrl,
    match: defaultMatchRule(capture.pageUrl),
    username: capture.username,
    password: capture.password,
  });
  if (response.result === 'login-saved') {
    return {
      kind: 'saved',
      bookmarkId: response.bookmark_id,
      title: response.title,
      username: response.username,
    };
  }
  if (isError(response) && response.code === 'locked') {
    // Locked between the status check and the write — same guidance.
    return { kind: 'locked' };
  }
  return isError(response)
    ? { kind: 'error', message: response.message }
    : { kind: 'error', message: `unexpected response to save-login: ${response.result}` };
}
