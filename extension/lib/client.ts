import type { ListBookmark, Request, Response } from './protocol';

/**
 * The message-level seam between the extension and the core (spec
 * §Testing Decisions — Extension): one request in, one response out. The
 * real implementation runs over the native messaging shim (see
 * `native.ts`); contract tests substitute a protocol mock
 * (`mock-core.ts`).
 */
export interface MessageChannel {
  call(request: Request): Promise<Response>;
}

/**
 * The extension's core client: thin typed wrappers over the wire
 * `Request`/`Response` types. No policy here — all decisions (pairing
 * gate, capability matrix, unlock model) live in the core; the client
 * surfaces the core's responses verbatim.
 */
export class ViperClient {
  constructor(private readonly channel: MessageChannel) {}

  status(): Promise<Response> {
    return this.channel.call({ op: 'status' });
  }

  /** First-run: create the vault with a new master password. */
  create(masterPassword: string): Promise<Response> {
    return this.channel.call({ op: 'create', master_password: masterPassword });
  }

  unlock(masterPassword: string): Promise<Response> {
    return this.channel.call({ op: 'unlock', master_password: masterPassword });
  }

  /** Manual lock (button or chrome.idle 'locked'): keys zeroed in core. */
  lock(): Promise<Response> {
    return this.channel.call({ op: 'lock' });
  }

  putSecret(bookmarkTitle: string, recordName: string, content: string): Promise<Response> {
    return this.channel.call({
      op: 'put-secret',
      bookmark_title: bookmarkTitle,
      record_name: recordName,
      content,
    });
  }

  /** Fetch a record by 条目引用 (`<bookmark-id>/<record-name>`). */
  get(reference: string): Promise<Response> {
    return this.channel.call({ op: 'get', reference });
  }

  /** Plaintext metadata; readable while locked (DESIGN.md §7.4). */
  list(): Promise<Response> {
    return this.channel.call({ op: 'list' });
  }

  /** Manual git sync (ADR-0002): thin wrappers, no policy. */

  gitInit(): Promise<Response> {
    return this.channel.call({ op: 'git-init' });
  }

  gitSetRemote(remote: string): Promise<Response> {
    return this.channel.call({ op: 'git-set-remote', remote });
  }

  gitCommit(message: string): Promise<Response> {
    return this.channel.call({ op: 'git-commit', message });
  }

  gitPull(): Promise<Response> {
    return this.channel.call({ op: 'git-pull' });
  }

  gitPush(): Promise<Response> {
    return this.channel.call({ op: 'git-push' });
  }

  /** Git state driving the settings UI grey logic (spec story 33). */
  gitStatus(): Promise<Response> {
    return this.channel.call({ op: 'git-status' });
  }
}

/** Type guard for `error` responses (the UI branches on `code`). */
export function isError(
  response: Response,
): response is Extract<Response, { result: 'error' }> {
  return response.result === 'error';
}

export type { ListBookmark };
