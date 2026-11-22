import { isError, type ViperClient } from './client';
import type { MatchRule } from './protocol';
import { matchingBookmarks } from './url-match';

/**
 * Save interception (spec stories 13, 17; ticket 08), DOM-free: a captured
 * login-form submit is confirmed with the user and written through the
 * core's automatic path — the core dedups clashing titles with numeric
 * suffixes, so capture never blocks on naming. All writes go through the
 * core protocol (no extension-local persistence); a locked vault writes
 * nothing and yields unlock guidance instead.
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
  /** True when attaching to a bookmark that already matches the page. */
  existing: boolean;
}

export type SaveInterceptionOutcome =
  /** Written: the core's bookmark id + effective (possibly deduped) title. */
  | { kind: 'saved'; bookmarkId: string; title: string; username: string; updated: boolean }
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
 * unlocked) → prompt → save via the core's automatic path. When a
 * bookmark's URL rule already matches the page, the login attaches to it
 * (a repeated username updates its password in place); otherwise a new
 * bookmark is created with a host rule for the page.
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

  // Attach to an already-matching bookmark when there is one.
  let bookmarkId: string | undefined;
  let title = defaultTitle(capture.pageUrl);
  const list = await client.list();
  if (list.result === 'list') {
    const [match] = matchingBookmarks(list.bookmarks, capture.pageUrl);
    if (match) {
      bookmarkId = match.bookmark_id;
      title = match.title;
    }
  }

  const accepted = await confirm({ title, username: capture.username, existing: !!bookmarkId });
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
      updated: response.updated,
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
