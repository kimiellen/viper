/**
 * Wire protocol message types (DESIGN.md §3; spec §Implementation
 * Decisions) — hand-mirrored from `crates/viper-vault/src/wire.rs`. Keep
 * the two in sync by hand; message volume is deliberately small (no
 * codegen). serde tag/rename conventions there are the wire format here:
 * `Request` is `{"op": <kebab-case>, ...}`, `Response` is
 * `{"result": <kebab-case>, ...}`.
 *
 * 条目引用 (GLOSSARY): `<bookmark-id>/<record-name>` — anchors on the
 * immutable bookmark id, never the mutable title.
 */

/** Runtime vault state, as reported by `status` (VaultState in wire.rs). */
export type VaultState =
  /** No vault exists yet; awaiting creation (first run). */
  | 'no-vault'
  /** Vault exists, key material zeroed; metadata stays readable. */
  | 'locked'
  /** Vault unlocked; key material lives in core memory only. */
  | 'unlocked'
  /** vault.json failed to parse; read-only error state (iron rule 1). */
  | 'corrupt';

/** Stable machine-readable rejection codes (ErrorCode in wire.rs). */
export type ErrorCode =
  | 'locked'
  | 'no-vault'
  | 'vault-exists'
  | 'already-unlocked'
  | 'wrong-password'
  | 'not-found'
  | 'duplicate'
  | 'invalid-request'
  | 'corrupt'
  | 'disk-write'
  | 'internal'
  | 'pending'
  | 'forbidden';

/** Client → core requests (encrypted inside channel packets). */
export type Request =
  | { op: 'status' }
  /** First-run vault creation; the vault starts unlocked. */
  | { op: 'create'; master_password: string }
  | { op: 'unlock'; master_password: string }
  | { op: 'lock' }
  | { op: 'put-secret'; bookmark_title: string; record_name: string; content: string }
  /** Fetch a record by 条目引用. */
  | { op: 'get'; reference: string }
  /** Enumerate plaintext metadata (`full` capability only). */
  | { op: 'list' }
  | { op: 'approve-client'; fingerprint: string }
  | { op: 'revoke-client'; fingerprint: string }
  /** `git init -b main` in the data dir (spec story 32; `full` only). */
  | { op: 'git-init' }
  /** `git remote add origin <remote>` (settings-page remote address). */
  | { op: 'git-set-remote'; remote: string }
  /** Commit the working tree with the user's message (`git add -A` + `git commit -m`). */
  | { op: 'git-commit'; message: string }
  /** `git pull` / `git push` pass-throughs (ADR-0002: no git logic in viper). */
  | { op: 'git-pull' }
  | { op: 'git-push' }
  /** Git state for the settings UI grey logic (story 33). */
  | { op: 'git-status' };

/** One bookmark in a `list` response: plaintext metadata only. */
export interface ListBookmark {
  bookmark_id: string;
  title: string;
  /** Record names; the 条目引用 is `<bookmark_id>/<record name>`. */
  records: string[];
}

/** Core → client responses (encrypted). */
export type Response =
  | { result: 'ok' }
  | { result: 'status'; state: VaultState }
  | { result: 'put-secret'; reference: string }
  | { result: 'secret'; reference: string; content: string }
  | { result: 'list'; bookmarks: ListBookmark[] }
  /** Git state: repo initialized? remote configured (its URL)? */
  | { result: 'git-status'; initialized: boolean; remote: string | null }
  /** A git operation ran; raw exit code + stdout/stderr, verbatim (ADR-0002). */
  | { result: 'git-output'; command: string; exit_code: number; stdout: string; stderr: string }
  | { result: 'error'; code: ErrorCode; message: string };

/** Handshake frames (plaintext, before the session key exists). */
export type HandshakeFrame =
  /**
   * First frame on every connection: pid (verified by the core against
   * peercred — over the shim it is the shim's pid, announced in
   * `$shim.hello`), long-term X25519 identity pubkey (base64 — over the
   * shim it is the shim's dedicated identity, ADR-0003), display name,
   * and ephemeral X25519 session pubkey (base64).
   */
  | { type: '$peer.hello'; pid: number; identity: string; ephemeral: string; name: string }
  /** Core reply: its own ephemeral X25519 session pubkey (base64). */
  | { type: '$peer.welcome'; ephemeral: string };

/**
 * The shim's startup announcement (the one shim-local frame; everything
 * else is forwarded verbatim). The extension must claim `identity` in
 * `$peer.hello` and use `pid` as the self-reported pid.
 */
export interface ShimHello {
  type: '$shim.hello';
  /** Base64 raw X25519 pubkey of the shim's dedicated identity. */
  identity: string;
  /** The shim's process id (what the core's peercred check observes). */
  pid: number;
}

/** Self-describing ciphertext packet: `{"v":1,"iv":"<b64>","data":"<b64>"}`. */
export interface Packet {
  v: number;
  iv: string;
  data: string;
}

export const PACKET_VERSION = 1;

/** Narrow an unknown frame to a typed response; throws on garbage. */
export function parseResponse(frame: unknown): Response {
  if (typeof frame !== 'object' || frame === null) {
    throw new Error(`bad response frame: ${String(frame)}`);
  }
  const result = (frame as { result?: unknown }).result;
  if (typeof result !== 'string') {
    throw new Error(`response frame without result tag: ${JSON.stringify(frame)}`);
  }
  return frame as Response;
}
