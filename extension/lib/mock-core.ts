import type { ListBookmark, Request, Response, VaultState } from './protocol';
import type { MessageChannel } from './client';

/**
 * Protocol mock of the core for contract tests (spec §Testing Decisions —
 * Extension). Implements the same message types and the core's documented
 * semantics:
 *
 * - pairing gate: an unpaired channel gets NOTHING until the out-of-band
 *   approval (here `approveShimOutOfBand`, playing `viper-cli pairing
 *   approve`);
 * - unlock model (manual): create on first run, unlock verifies the
 *   password, lock zeroes keys;
 * - locked state: plaintext metadata stays readable (list), secret
 *   fetches are rejected with a clear `locked` code.
 *
 * This is a test double, not a second implementation of the core: it
 * exists so contract tests can assert externally observable behavior at
 * the message seam.
 */
export class MockCore {
  private state: VaultState;
  private password: string | null = null;
  private bookmarks: Array<{
    bookmark_id: string;
    title: string;
    records: Array<{ name: string; content: string }>;
  }> = [];
  private paired: boolean;
  private nextId = 1;

  constructor(opts: { paired?: boolean; vault?: { password: string } } = {}) {
    this.paired = opts.paired ?? false;
    if (opts.vault) {
      this.state = 'locked';
      this.password = opts.vault.password;
    } else {
      this.state = 'no-vault';
    }
  }

  /** A channel as the shim's approved-`full` identity would see it. */
  channel(): MessageChannel {
    return { call: (request) => Promise.resolve(this.handle(request)) };
  }

  /** The out-of-band deploy step (`viper-cli pairing approve <fp>`). */
  approveShimOutOfBand(): void {
    this.paired = true;
  }

  private handle(request: Request): Response {
    if (!this.paired) {
      if (request.op === 'approve-client') {
        // First-run bootstrap: approval while zero clients are approved.
        this.paired = true;
        return { result: 'ok' };
      }
      return {
        result: 'error',
        code: 'pending',
        message: 'client is pending pairing approval; run `viper-cli pairing approve`',
      };
    }
    switch (request.op) {
      case 'status':
        return { result: 'status', state: this.state };
      case 'create':
        if (this.state !== 'no-vault') {
          return { result: 'error', code: 'vault-exists', message: 'vault already exists' };
        }
        this.password = request.master_password;
        this.state = 'unlocked';
        return { result: 'ok' };
      case 'unlock':
        if (this.state === 'no-vault') {
          return { result: 'error', code: 'no-vault', message: 'no vault exists; create one first' };
        }
        if (this.state === 'unlocked') {
          return { result: 'error', code: 'already-unlocked', message: 'vault is already unlocked' };
        }
        if (request.master_password !== this.password) {
          return { result: 'error', code: 'wrong-password', message: 'wrong master password' };
        }
        this.state = 'unlocked';
        return { result: 'ok' };
      case 'lock':
        if (this.state === 'unlocked') this.state = 'locked';
        return { result: 'ok' };
      case 'list':
        if (this.state === 'no-vault') {
          return { result: 'error', code: 'no-vault', message: 'no vault exists; create one first' };
        }
        // §7.4: plaintext metadata is readable while locked.
        return {
          result: 'list',
          bookmarks: this.bookmarks.map(
            (b): ListBookmark => ({
              bookmark_id: b.bookmark_id,
              title: b.title,
              records: b.records.map((r) => r.name),
            }),
          ),
        };
      case 'put-secret': {
        if (this.state === 'locked') {
          return { result: 'error', code: 'locked', message: 'vault is locked; unlock first' };
        }
        if (this.state !== 'unlocked') {
          return { result: 'error', code: 'no-vault', message: 'no vault exists; create one first' };
        }
        let bookmark = this.bookmarks.find((b) => b.title === request.bookmark_title);
        if (!bookmark) {
          bookmark = {
            bookmark_id: `00000000-0000-4000-8000-${String(this.nextId++).padStart(12, '0')}`,
            title: request.bookmark_title,
            records: [],
          };
          this.bookmarks.push(bookmark);
        }
        if (bookmark.records.some((r) => r.name === request.record_name)) {
          return { result: 'error', code: 'duplicate', message: 'duplicate record name' };
        }
        bookmark.records.push({ name: request.record_name, content: request.content });
        return {
          result: 'put-secret',
          reference: `${bookmark.bookmark_id}/${request.record_name}`,
        };
      }
      case 'get': {
        if (this.state === 'locked') {
          return {
            result: 'error',
            code: 'locked',
            message: `vault is locked; cannot fetch ${request.reference}`,
          };
        }
        if (this.state !== 'unlocked') {
          return { result: 'error', code: 'no-vault', message: 'no vault exists; create one first' };
        }
        const slash = request.reference.indexOf('/');
        const bookmark = this.bookmarks.find(
          (b) => b.bookmark_id === request.reference.slice(0, slash),
        );
        const record = bookmark?.records.find(
          (r) => r.name === request.reference.slice(slash + 1),
        );
        if (!bookmark || !record) {
          return { result: 'error', code: 'not-found', message: 'no such 条目引用' };
        }
        return { result: 'secret', reference: request.reference, content: record.content };
      }
      default:
        return { result: 'error', code: 'invalid-request', message: 'unsupported by the mock' };
    }
  }
}
