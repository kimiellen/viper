import {
  PACKET_VERSION,
  type HandshakeFrame,
  type Packet,
  type ShimHello,
} from './protocol';

/**
 * Channel crypto (DESIGN.md §3; spec §Implementation Decisions) —
 * hand-mirrored from `crates/viper-vault/src/channel.rs`. The extension
 * terminates the crypto: the shim is a dumb pipe and never sees plaintext
 * frames (only `$shim.hello` is shim-local).
 *
 * Per connection: ephemeral X25519 exchange (`$peer.hello` /
 * `$peer.welcome`) → HKDF-SHA256 (ikm = shared secret, salt = SHA-256 of
 * both session pubkeys sorted and concatenated, info = "viper-v1
 * channel") → AES-GCM-256. The AAD binds {id, session}: the per-direction
 * message counter and the session id against replay/reorder; receivers
 * enforce strictly increasing counters.
 *
 * Over the shim, the `$peer.hello` claims the shim's dedicated identity
 * (announced in `$shim.hello`): the capability matrix (ADR-0003) binds
 * that fingerprint to `full`.
 */

const HKDF_INFO = new TextEncoder().encode('viper-v1 channel');
const IV_LEN = 12;

function subtle(): SubtleCrypto {
  const c = globalThis.crypto;
  if (!c?.subtle) throw new Error('WebCrypto is unavailable in this context');
  return c.subtle;
}

/** Base64 (standard alphabet) helpers that work in service workers and Node. */
export function b64encode(bytes: Uint8Array): string {
  let binary = '';
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary);
}

export function b64decode(text: string): Uint8Array {
  const binary = atob(text);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

export interface EphemeralKeyPair {
  privateKey: CryptoKey;
  /** Raw 32-byte X25519 public key. */
  publicKey: Uint8Array;
}

/** An established encrypted session (mirrors `channel::Session`). */
export class Session {
  private constructor(
    private readonly key: CryptoKey,
    readonly sessionId: Uint8Array,
    private sendId = 0n,
    private recvId = 0n,
  ) {}

  static async generateEphemeral(): Promise<EphemeralKeyPair> {
    const pair = await subtle().generateKey({ name: 'X25519' }, true, ['deriveBits']);
    const publicKey = new Uint8Array(await subtle().exportKey('raw', pair.publicKey));
    if (publicKey.length !== 32) throw new Error('X25519 public key must be 32 bytes');
    return { privateKey: pair.privateKey, publicKey };
  }

  /** Raw X25519 DH: 32-byte shared secret. */
  static async x25519(privateKey: CryptoKey, peerPublicKey: Uint8Array): Promise<Uint8Array> {
    const peer = await subtle().importKey(
      'raw',
      peerPublicKey as BufferSource,
      { name: 'X25519' },
      false,
      [],
    );
    const shared = await subtle().deriveBits({ name: 'X25519', public: peer }, privateKey, 256);
    return new Uint8Array(shared);
  }

  /**
   * Derive the session from the ephemeral exchange. `clientEphemeral` and
   * `serverEphemeral` are the raw pubkeys as they appeared on the wire.
   */
  static async derive(
    sharedSecret: Uint8Array,
    clientEphemeral: Uint8Array,
    serverEphemeral: Uint8Array,
  ): Promise<Session> {
    // salt = SHA-256 of both session pubkeys concatenated in sorted order
    // (lexicographic byte order, mirroring Rust's array sort).
    const [first, second] = lexicographicCompare(clientEphemeral, serverEphemeral) <= 0
      ? [clientEphemeral, serverEphemeral]
      : [serverEphemeral, clientEphemeral];
    const concatenated = new Uint8Array(64);
    concatenated.set(first, 0);
    concatenated.set(second, 32);
    const sessionId = new Uint8Array(await subtle().digest('SHA-256', concatenated));

    const hkdfKey = await subtle().importKey(
      'raw',
      sharedSecret as BufferSource,
      'HKDF',
      false,
      ['deriveBits'],
    );
    const okm = await subtle().deriveBits(
      { name: 'HKDF', hash: 'SHA-256', salt: sessionId, info: HKDF_INFO },
      hkdfKey,
      256,
    );
    const key = await subtle().importKey('raw', okm, { name: 'AES-GCM' }, false, [
      'encrypt',
      'decrypt',
    ]);
    return new Session(key, sessionId, 0n, 0n);
  }

  private aad(id: bigint): Uint8Array {
    const aad = new Uint8Array(40);
    aad.set(this.sessionId, 0);
    new DataView(aad.buffer).setBigUint64(32, id, /* littleEndian */ false);
    return aad;
  }

  /** Encrypt one message into a self-describing packet. */
  async seal(plaintext: Uint8Array): Promise<Packet> {
    const id = this.sendId;
    const iv = globalThis.crypto.getRandomValues(new Uint8Array(IV_LEN));
    const ciphertext = await subtle().encrypt(
      { name: 'AES-GCM', iv: iv as BufferSource, additionalData: this.aad(id) as BufferSource, tagLength: 128 },
      this.key,
      plaintext as BufferSource,
    );
    this.sendId += 1n;
    return { v: PACKET_VERSION, iv: b64encode(iv), data: b64encode(new Uint8Array(ciphertext)) };
  }

  /**
   * Decrypt one packet. Fails loudly on tampering, replay, or reorder
   * (the counter is bound in the AAD; a failed open does not advance it).
   */
  async open(packet: Packet): Promise<Uint8Array> {
    if (packet.v !== PACKET_VERSION) {
      throw new Error(
        `unsupported packet version ${packet.v} (this build understands ${PACKET_VERSION})`,
      );
    }
    const iv = b64decode(packet.iv);
    if (iv.length !== IV_LEN) throw new Error(`packet iv must decode to ${IV_LEN} bytes`);
    const data = b64decode(packet.data);
    let plaintext: ArrayBuffer;
    try {
      plaintext = await subtle().decrypt(
        {
          name: 'AES-GCM',
          iv: iv as BufferSource,
          additionalData: this.aad(this.recvId) as BufferSource,
          tagLength: 128,
        },
        this.key,
        data as BufferSource,
      );
    } catch {
      throw new Error('packet authentication failed');
    }
    this.recvId += 1n;
    return new Uint8Array(plaintext);
  }
}

function lexicographicCompare(a: Uint8Array, b: Uint8Array): number {
  for (let i = 0; i < Math.min(a.length, b.length); i++) {
    const diff = (a[i] as number) - (b[i] as number);
    if (diff !== 0) return diff;
  }
  return a.length - b.length;
}

/**
 * Client side of the handshake (mirrors `channel::client_handshake`):
 * send `$peer.hello` claiming the shim's identity and pid (announced in
 * `$shim.hello`), read `$peer.welcome`, derive the session. `exchange`
 * performs the actual frame round-trip on the transport.
 */
export async function clientHandshakeSession(
  params: Pick<ShimHello, 'identity' | 'pid'> & { name: string },
  exchange: (hello: HandshakeFrame) => Promise<HandshakeFrame>,
): Promise<Session> {
  const ephemeral = await Session.generateEphemeral();
  const welcome = await exchange({
    type: '$peer.hello',
    pid: params.pid,
    identity: params.identity,
    ephemeral: b64encode(ephemeral.publicKey),
    name: params.name,
  });
  if (welcome.type !== '$peer.welcome') {
    throw new Error('expected $peer.welcome as the first server frame');
  }
  const serverEphemeral = b64decode(welcome.ephemeral);
  const shared = await Session.x25519(ephemeral.privateKey, serverEphemeral);
  return Session.derive(shared, ephemeral.publicKey, serverEphemeral);
}
