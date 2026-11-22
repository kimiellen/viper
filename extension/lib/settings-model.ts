import type { AuditEntryInfo, ListBookmark } from './protocol';

/**
 * DOM-free view helpers for the wui Settings accordion's B-class
 * sections (tags / linked infos / paired clients / audit log). The
 * entrypoint maps these onto DOM nodes; tests assert them directly.
 */

/** Display form of a client fingerprint: first 12 chars + ellipsis
 *  (the prompt banner's pattern). Short strings pass through. */
export function abbrevFingerprint(fingerprint: string): string {
  return fingerprint.length > 12 ? `${fingerprint.slice(0, 12)}…` : fingerprint;
}

/** How many bookmarks reference a tag. >0 blocks the delete (vipper
 *  `assertNotReferenced` semantics): the UI disables the affordance and
 *  shows this count as the reason. */
export function countTagReferences(bookmarks: ListBookmark[], tagId: string): number {
  return bookmarks.filter((b) => b.tags.some((t) => t.id === tagId)).length;
}

/** Same count for a linked info (its delete is blocked while >0 too). */
export function countLinkedInfoReferences(bookmarks: ListBookmark[], linkId: string): number {
  return bookmarks.filter((b) => b.linked_infos.some((l) => l.id === linkId)).length;
}

/** One audit-log row as the view renders it. */
export interface AuditRow {
  /** `YYYY-MM-DD HH:MM` (local time). */
  time: string;
  /** Abbreviated client fingerprint (`$core` passes through). */
  client: string;
  /** 条目引用 or `$`-prefixed core action. */
  reference: string;
  /** Outcome string, verbatim. */
  result: string;
  /** false on denials/failures (rendered in danger color). */
  ok: boolean;
}

/** Map `read-audit` entries (already newest-first on the wire) to rows. */
export function auditRows(entries: AuditEntryInfo[]): AuditRow[] {
  return entries.map((e) => ({
    time: formatAuditTime(e.time),
    client: abbrevFingerprint(e.client),
    reference: e.reference,
    result: e.result,
    ok: e.result === 'ok' || /^archived:/.test(e.result),
  }));
}

/** `YYYY-MM-DD HH:MM` for epoch milliseconds (audit-log display). */
export function formatAuditTime(epochMs: number): string {
  const d = new Date(epochMs);
  const p = (n: number): string => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`;
}
