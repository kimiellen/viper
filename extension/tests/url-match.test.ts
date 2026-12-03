import { describe, expect, it } from 'vitest';

import { matchesRule, matchingBookmarks } from '../lib/url-match';
import type { ListBookmark, UrlRule } from '../lib/protocol';

/**
 * URL match matrix (spec story 17; DESIGN.md §4 host|exact|prefix rules).
 * No vipper source survives, so the semantics are the documented reading
 * of the rule kinds: host = hostname equality, exact = whole-URL equality
 * (URL-normalized), prefix = the page URL starts with the rule.
 */
describe('matchesRule', () => {
  const page = 'https://mail.example.com/login?next=%2Fhome#top';

  describe('host', () => {
    it('matches any page on the same hostname', () => {
      const rule: UrlRule = { url: 'https://mail.example.com/signin', match: 'host' };
      expect(matchesRule(rule, page)).toBe(true);
      expect(matchesRule(rule, 'https://mail.example.com/')).toBe(true);
    });

    it('is case-insensitive on the hostname', () => {
      expect(
        matchesRule({ url: 'https://MAIL.example.com/', match: 'host' }, page),
      ).toBe(true);
    });

    it('accepts a bare hostname as the rule', () => {
      expect(matchesRule({ url: 'mail.example.com', match: 'host' }, page)).toBe(true);
    });

    it('does not match a different host, a parent domain, or a subdomain', () => {
      expect(matchesRule({ url: 'https://other.example.com/', match: 'host' }, page)).toBe(
        false,
      );
      expect(matchesRule({ url: 'https://example.com/', match: 'host' }, page)).toBe(false);
      expect(matchesRule({ url: 'https://a.mail.example.com/', match: 'host' }, page)).toBe(
        false,
      );
    });

    it('hostname equality is not substring/suffix: firefoX.com ≠ x.com', () => {
      // 搜索是子串匹配（accounts.firefox.com 含 "x.com" 会被搜出），
      // host 匹配不是：两条规则在两种方向上都不得互相命中
      expect(matchesRule({ url: 'https://accounts.firefox.com/', match: 'host' }, 'https://x.com/')).toBe(false);
      expect(matchesRule({ url: 'https://x.com/', match: 'host' }, 'https://accounts.firefox.com/')).toBe(false);
      expect(matchesRule({ url: 'https://notx.com/', match: 'host' }, 'https://x.com/')).toBe(false);
      expect(matchesRule({ url: 'https://x.com.evil.com/', match: 'host' }, 'https://x.com/')).toBe(false);
    });
  });

  describe('exact', () => {
    it('matches only the identical URL (URL-normalized)', () => {
      const rule: UrlRule = { url: page, match: 'exact' };
      expect(matchesRule(rule, page)).toBe(true);
      expect(matchesRule(rule, 'https://mail.example.com/login')).toBe(false);
      expect(matchesRule(rule, `${page}&x=1`)).toBe(false);
    });

    it('treats parser-level normalization as equal (trailing slash)', () => {
      expect(
        matchesRule({ url: 'https://example.com', match: 'exact' }, 'https://example.com/'),
      ).toBe(true);
    });

    it('falls back to raw string equality for unparseable URLs', () => {
      expect(matchesRule({ url: 'not a url', match: 'exact' }, 'not a url')).toBe(true);
      expect(matchesRule({ url: 'not a url', match: 'exact' }, 'not a url!')).toBe(false);
    });
  });

  describe('prefix', () => {
    const rule: UrlRule = { url: 'https://mail.example.com/app', match: 'prefix' };

    it('matches the rule itself and everything under it', () => {
      expect(matchesRule(rule, 'https://mail.example.com/app')).toBe(true);
      expect(matchesRule(rule, 'https://mail.example.com/app/inbox/42?unread')).toBe(true);
    });

    it('does not match a sibling path or another host', () => {
      expect(matchesRule(rule, 'https://mail.example.com/other')).toBe(false);
      expect(matchesRule(rule, 'https://other.example.com/app/page')).toBe(false);
    });

    it('a host-only prefix rule matches the whole site', () => {
      expect(
        matchesRule(
          { url: 'https://mail.example.com', match: 'prefix' },
          'https://mail.example.com/anything',
        ),
      ).toBe(true);
    });
  });

  it('never matches when the page URL is not a URL at all', () => {
    expect(matchesRule({ url: 'https://example.com/', match: 'host' }, '')).toBe(false);
    expect(matchesRule({ url: 'https://example.com/', match: 'prefix' }, 'about:blank')).toBe(
      false,
    );
  });
});

function bookmark(
  bookmark_id: string,
  title: string,
  urls: UrlRule[],
  status: 'active' | 'archived' = 'active',
): ListBookmark {
  return {
    bookmark_id,
    title,
    remarks: '',
    status,
    tags: [],
    linked_infos: [],
    urls,
    accounts: ['alice'],
    records: [],
    created_at: 1,
    updated_at: 1,
    last_used_at: 1,
  };
}

describe('matchingBookmarks', () => {
  const page = 'https://mail.example.com/app/inbox';

  it('returns active bookmarks with at least one matching rule', () => {
    const hits = matchingBookmarks(
      [
        bookmark('a', 'mail', [{ url: 'https://mail.example.com', match: 'host' }]),
        bookmark('b', 'bank', [{ url: 'https://bank.example.com', match: 'host' }]),
      ],
      page,
    );
    expect(hits.map((b) => b.bookmark_id)).toEqual(['a']);
  });

  it('skips archived bookmarks', () => {
    const hits = matchingBookmarks(
      [bookmark('a', 'old mail', [{ url: 'https://mail.example.com', match: 'host' }], 'archived')],
      page,
    );
    expect(hits).toEqual([]);
  });

  it('ranks the most specific rule first: exact > prefix > host, longer prefix wins', () => {
    const hits = matchingBookmarks(
      [
        bookmark('host', 'host rule', [{ url: 'https://mail.example.com', match: 'host' }]),
        bookmark('prefix', 'prefix rule', [
          { url: 'https://mail.example.com/app', match: 'prefix' },
        ]),
        bookmark('exact', 'exact rule', [{ url: page, match: 'exact' }]),
        bookmark('long-prefix', 'longer prefix rule', [
          { url: 'https://mail.example.com/app/inbox', match: 'prefix' },
        ]),
      ],
      page,
    );
    expect(hits.map((b) => b.bookmark_id)).toEqual(['exact', 'long-prefix', 'prefix', 'host']);
  });

  it('a bookmark matching via several rules appears once', () => {
    const hits = matchingBookmarks(
      [
        bookmark('a', 'mail', [
          { url: 'https://mail.example.com', match: 'host' },
          { url: 'https://mail.example.com/app', match: 'prefix' },
        ]),
      ],
      page,
    );
    expect(hits).toHaveLength(1);
  });

  it('returns an empty list when nothing matches', () => {
    expect(matchingBookmarks([], page)).toEqual([]);
    expect(
      matchingBookmarks(
        [bookmark('a', 'bank', [{ url: 'https://bank.example.com', match: 'host' }])],
        page,
      ),
    ).toEqual([]);
  });
});
