import { describe, expect, it } from 'vitest';

import { clientHandshakeSession, Session } from '../lib/channel';

/**
 * Channel crypto (DESIGN.md §3; mirrored from
 * crates/viper-vault/src/channel.rs): ephemeral X25519 → HKDF-SHA256
 * (salt = SHA-256 of both session pubkeys, sorted, concatenated; info =
 * "viper-v1 channel") → AES-GCM-256; AAD binds {id, session} against
 * replay/reorder. Interop with the Rust core is covered by the e2e test
 * (tests/e2e.node.test.ts) against the real core binary.
 */

/** Drive both sides of the ephemeral exchange in-process. */
async function connectedPair() {
  const clientEph = await Session.generateEphemeral();
  const serverEph = await Session.generateEphemeral();
  const shared = await Session.x25519(clientEph.privateKey, serverEph.publicKey);
  const client = await Session.derive(shared, clientEph.publicKey, serverEph.publicKey);
  const server = await Session.derive(shared, clientEph.publicKey, serverEph.publicKey);
  return { client, server, clientEph, serverEph };
}

describe('channel session', () => {
  it('both sides derive the same session id and roundtrip messages', async () => {
    const { client, server } = await connectedPair();
    expect(Buffer.from(client.sessionId).equals(Buffer.from(server.sessionId))).toBe(true);

    const packet = await client.seal(new TextEncoder().encode('ping'));
    expect(packet.v).toBe(1);
    expect(new TextDecoder().decode(await server.open(packet))).toBe('ping');

    const back = await server.seal(new TextEncoder().encode('pong'));
    expect(new TextDecoder().decode(await client.open(back))).toBe('pong');
  });

  it('AAD binds {id, session}: replay and reorder fail loudly', async () => {
    const { client, server } = await connectedPair();
    const p0 = await client.seal(new TextEncoder().encode('first'));
    const p1 = await client.seal(new TextEncoder().encode('second'));
    // Out of order: the receiver counter is bound in the AAD.
    await expect(server.open(p1)).rejects.toThrow();
    await expect(server.open(p0)).resolves.toBeDefined();
    await expect(server.open(p1)).resolves.toBeDefined();
    // Replay: packet 0 was already consumed.
    await expect(server.open(p0)).rejects.toThrow();
  });

  it('tampered ciphertext fails authentication', async () => {
    const { client, server } = await connectedPair();
    const packet = await client.seal(new TextEncoder().encode('ping'));
    const raw = Buffer.from(packet.data, 'base64');
    raw[0] = (raw[0] as number) ^ 1;
    await expect(
      server.open({ ...packet, data: raw.toString('base64') }),
    ).rejects.toThrow();
  });

  it('different sessions cannot read each other', async () => {
    const a = await connectedPair();
    const b = await connectedPair();
    const packet = await a.client.seal(new TextEncoder().encode('for a only'));
    await expect(b.server.open(packet)).rejects.toThrow();
  });

  it('bad packet versions are rejected', async () => {
    const { client, server } = await connectedPair();
    const packet = await client.seal(new TextEncoder().encode('ping'));
    await expect(server.open({ ...packet, v: 99 })).rejects.toThrow(/version/i);
  });

  it('clientHandshakeSession mirrors $peer.hello semantics', async () => {
    // The full wire handshake is exercised end-to-end against the real
    // core in tests/e2e.node.test.ts; here we pin the derivation path
    // used by the shim transport (identity/pid claimed from $shim.hello).
    let server: Session | undefined;
    const client = await clientHandshakeSession(
      { pid: 4321, identity: Buffer.from(new Uint8Array(32)).toString('base64'), name: 'test' },
      async (hello) => {
        // "core" side: its own ephemeral, the same DH, $peer.welcome.
        const serverEph = await Session.generateEphemeral();
        const clientEphRaw = new Uint8Array(Buffer.from(hello.ephemeral, 'base64'));
        const shared = await Session.x25519(serverEph.privateKey, clientEphRaw);
        server = await Session.derive(shared, clientEphRaw, serverEph.publicKey);
        return {
          type: '$peer.welcome' as const,
          ephemeral: Buffer.from(serverEph.publicKey).toString('base64'),
        };
      },
    );
    const packet = await client.seal(new TextEncoder().encode('via shim'));
    expect(new TextDecoder().decode(await server!.open(packet))).toBe('via shim');
  });
});
