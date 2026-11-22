import type { ListBookmark, MatchRule, UrlRule } from './protocol';

/**
 * The URL match engine driving autofill (spec story 17; DESIGN.md §4
 * `host|exact|prefix` rules). Pure functions over plaintext metadata — the
 * `list` response is readable while locked (§7.4), so matching works in
 * every vault state; only the credential fetch requires an unlock.
 *
 * Semantics (no vipper source survives; this is the documented reading of
 * the rule kinds):
 *
 * - `host`: hostname equality, case-insensitive. The rule may be a full
 *   URL or a bare hostname; the page's scheme/port/path are irrelevant.
 *   A parent domain does NOT match its subdomains or vice versa.
 * - `exact`: whole-URL equality after URL-parser normalization (so a
 *   trailing-slash difference on a bare origin is equal); unparseable
 *   inputs fall back to raw string equality.
 * - `prefix`: the page URL starts with the rule (compared on normalized
 *   hrefs when both parse, else raw strings).
 */

/** Rule specificity for ranking autofill candidates. */
const SPECIFICITY: Record<MatchRule, number> = { exact: 3, prefix: 2, host: 1 };

/** Parse a URL; the rule side also accepts a bare hostname. */
function parseUrl(raw: string, ruleSide: boolean): URL | null {
  try {
    return new URL(raw);
  } catch {
    if (ruleSide && raw && !raw.includes('/')) {
      try {
        return new URL(`https://${raw}`);
      } catch {
        return null;
      }
    }
    return null;
  }
}

function matchHost(rule: URL | null, page: URL | null): boolean {
  if (!rule || !page || !page.hostname) return false;
  return rule.hostname.toLowerCase() === page.hostname.toLowerCase();
}

function matchExact(rule: URL | null, page: URL | null, rawRule: string, rawPage: string): boolean {
  if (rule && page) return rule.href === page.href;
  return rawRule === rawPage;
}

function matchPrefix(
  rule: URL | null,
  page: URL | null,
  rawRule: string,
  rawPage: string,
): boolean {
  if (rule && page) return page.href.startsWith(rule.href);
  return rawRule.length > 0 && rawPage.startsWith(rawRule);
}

/** Does one URL rule match the page being visited? */
export function matchesRule(rule: UrlRule, pageUrl: string): boolean {
  const page = parseUrl(pageUrl, false);
  const parsedRule = parseUrl(rule.url, true);
  switch (rule.match) {
    case 'host':
      return matchHost(parsedRule, page);
    case 'exact':
      return matchExact(parsedRule, page, rule.url, pageUrl);
    case 'prefix':
      return matchPrefix(parsedRule, page, rule.url, pageUrl);
  }
}

/** The bookmark's best (most specific, then longest) matching rule. */
function bestRule(bookmark: ListBookmark, pageUrl: string): UrlRule | null {
  let best: UrlRule | null = null;
  for (const rule of bookmark.urls) {
    if (!matchesRule(rule, pageUrl)) continue;
    if (
      !best ||
      SPECIFICITY[rule.match] > SPECIFICITY[best.match] ||
      (SPECIFICITY[rule.match] === SPECIFICITY[best.match] && rule.url.length > best.url.length)
    ) {
      best = rule;
    }
  }
  return best;
}

/**
 * Active bookmarks matching the page, best candidate first: more specific
 * rule kinds win (exact > prefix > host); within a kind, the longer rule
 * wins. Archived bookmarks never autofill. Each bookmark appears once.
 */
export function matchingBookmarks(bookmarks: ListBookmark[], pageUrl: string): ListBookmark[] {
  return bookmarks
    .filter((b) => b.status === 'active')
    .map((b) => ({ bookmark: b, rule: bestRule(b, pageUrl) }))
    .filter((hit): hit is { bookmark: ListBookmark; rule: UrlRule } => hit.rule !== null)
    .sort((a, b) => {
      const byKind = SPECIFICITY[b.rule.match] - SPECIFICITY[a.rule.match];
      return byKind !== 0 ? byKind : b.rule.url.length - a.rule.url.length;
    })
    .map((hit) => hit.bookmark);
}
