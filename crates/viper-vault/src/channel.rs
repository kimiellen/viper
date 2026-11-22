//! Channel crypto (DESIGN.md §3; spec §Implementation Decisions).
//!
//! Every client holds a long-term X25519 identity keypair (private key file
//! 0600; its fingerprint is the pairing handle). Per connection:
//!
//! 1. Client sends `$peer.hello` { pid, identity pubkey, ephemeral pubkey }.
//! 2. Core verifies the peer (same UID via peercred — the daemon's job,
//!    not this module's) and replies `$peer.welcome` { ephemeral pubkey }.
//! 3. Both sides derive the session key:
//!    `HKDF-SHA256(ikm = X25519(client_eph, server_eph),
//!                 salt = SHA-256(both session pubkeys, sorted, concatenated),
//!                 info = b"viper-v1 channel")` → AES-GCM-256 key.
//! 4. Every message travels as a self-describing [`Packet`] `{v, iv, data}`
//!    with a fresh random 96-bit IV. The AAD binds `{id, session}` — the
//!    per-direction message counter and the session id (the HKDF salt) —
//!    against replay and reorder; receivers enforce strictly increasing
//!    counters.
//!
//! Framing: each frame on the wire is `u32 LE length` + JSON bytes. This is
//! isomorphic to the native-messaging stdio framing the shim forwards
//! verbatim (DESIGN.md §3).

use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::path::Path;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chacha20poly1305::aead::rand_core::RngCore;
use chacha20poly1305::aead::OsRng;
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::wire::{HandshakeFrame, Packet};

/// Packet format version ([`Packet::v`]).
pub const PACKET_VERSION: u32 = 1;

/// HKDF `info` protocol constant (DESIGN.md §3).
pub const HKDF_INFO: &[u8] = b"viper-v1 channel";

/// AES-GCM nonce length (96-bit).
pub const IV_LEN: usize = 12;

/// Hard cap on a single frame, guarding against unbounded allocation.
pub const MAX_FRAME_LEN: u32 = 1 << 20;

/// Long-term X25519 client identity. The private key never leaves the
/// client; its file is created 0600.
pub struct Identity {
    secret: StaticSecret,
}

impl std::fmt::Debug for Identity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Identity(<redacted>)")
    }
}

impl Identity {
    /// A fresh random identity.
    pub fn generate() -> Self {
        Identity {
            secret: StaticSecret::random_from_rng(OsRng),
        }
    }

    /// Reconstruct an identity from its 32 raw secret bytes (the on-disk
    /// format written by [`Identity::save`]).
    pub fn from_raw(raw: [u8; 32]) -> Self {
        Identity {
            secret: StaticSecret::from(raw),
        }
    }

    /// Load the identity private key from `path`, generating and persisting
    /// a new one (mode 0600, owner-only from creation) if absent.
    pub fn load_or_generate(path: &Path) -> Result<Self> {
        match std::fs::read(path) {
            Ok(bytes) => {
                let raw: [u8; 32] = bytes.try_into().map_err(|_| {
                    Error::Protocol(format!(
                        "identity key {} must be 32 raw bytes",
                        path.display()
                    ))
                })?;
                Ok(Identity {
                    secret: StaticSecret::from(raw),
                })
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let identity = Identity::generate();
                identity.save(path)?;
                Ok(identity)
            }
            Err(e) => Err(Error::Io(e)),
        }
    }

    /// Persist the private key as 32 raw bytes, mode 0600.
    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
        file.write_all(self.secret.as_bytes())?;
        Ok(())
    }

    /// The long-term identity public key.
    pub fn public_key(&self) -> [u8; 32] {
        PublicKey::from(&self.secret).to_bytes()
    }

    /// Client fingerprint (GLOSSARY): hex SHA-256 of the identity pubkey.
    /// This is what pairing approves and `clients.json` binds.
    pub fn fingerprint(&self) -> String {
        hex_lower(&Sha256::digest(self.public_key()))
    }
}

/// An established encrypted session. Counters make the AAD bind
/// `{id, session}` per direction; `open` enforces strictly increasing ids.
pub struct Session {
    cipher: Aes256Gcm,
    session_id: [u8; 32],
    send_id: u64,
    recv_id: u64,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("session_id", &hex_lower(&self.session_id))
            .field("send_id", &self.send_id)
            .field("recv_id", &self.recv_id)
            .finish()
    }
}

impl Session {
    /// Session identifier (the HKDF salt): SHA-256 of both ephemeral
    /// pubkeys concatenated in sorted order.
    pub fn session_id(&self) -> [u8; 32] {
        self.session_id
    }

    fn derive(
        shared_secret: &[u8; 32],
        client_ephemeral: &[u8; 32],
        server_ephemeral: &[u8; 32],
    ) -> Result<Self> {
        // salt = SHA-256 of both session pubkeys concatenated in sorted order.
        let mut sorted = [*client_ephemeral, *server_ephemeral];
        sorted.sort();
        let session_id: [u8; 32] = Sha256::digest(sorted.concat()).into();

        let hkdf = Hkdf::<Sha256>::new(Some(&session_id), shared_secret);
        let mut okm = Zeroizing::new([0u8; 32]);
        hkdf.expand(HKDF_INFO, &mut *okm)
            .map_err(|_| Error::Protocol("HKDF expand failed".to_string()))?;
        let cipher = Aes256Gcm::new_from_slice(&*okm)
            .map_err(|e| Error::Protocol(format!("bad session key: {e}")))?;
        Ok(Session {
            cipher,
            session_id,
            send_id: 0,
            recv_id: 0,
        })
    }

    fn aad(&self, id: u64) -> Vec<u8> {
        let mut aad = Vec::with_capacity(40);
        aad.extend_from_slice(&self.session_id);
        aad.extend_from_slice(&id.to_be_bytes());
        aad
    }

    /// Encrypt one message into a self-describing packet.
    pub fn seal(&mut self, plaintext: &[u8]) -> Result<Packet> {
        let id = self.send_id;
        let mut iv = [0u8; IV_LEN];
        OsRng.fill_bytes(&mut iv);
        let data = self
            .cipher
            .encrypt(
                Nonce::from_slice(&iv),
                Payload {
                    msg: plaintext,
                    aad: &self.aad(id),
                },
            )
            .map_err(|_| Error::Protocol("session encryption failed".to_string()))?;
        self.send_id += 1;
        Ok(Packet {
            v: PACKET_VERSION,
            iv: B64.encode(iv),
            data: B64.encode(data),
        })
    }

    /// Decrypt one packet. Fails loudly on tampering, replay, or reorder
    /// (the counter is bound in the AAD).
    pub fn open(&mut self, packet: &Packet) -> Result<Zeroizing<Vec<u8>>> {
        if packet.v != PACKET_VERSION {
            return Err(Error::Protocol(format!(
                "unsupported packet version {} (this build understands {PACKET_VERSION})",
                packet.v
            )));
        }
        let iv = B64
            .decode(&packet.iv)
            .map_err(|e| Error::Protocol(format!("packet iv is not valid base64: {e}")))?;
        if iv.len() != IV_LEN {
            return Err(Error::Protocol(format!(
                "packet iv must decode to {IV_LEN} bytes"
            )));
        }
        let data = B64
            .decode(&packet.data)
            .map_err(|e| Error::Protocol(format!("packet data is not valid base64: {e}")))?;
        let plaintext = self
            .cipher
            .decrypt(
                Nonce::from_slice(&iv),
                Payload {
                    msg: &data,
                    aad: &self.aad(self.recv_id),
                },
            )
            .map_err(|_| Error::Protocol("packet authentication failed".to_string()))?;
        self.recv_id += 1;
        Ok(Zeroizing::new(plaintext))
    }
}

/// Client side of the handshake: send `$peer.hello` (self-reported pid,
/// identity + ephemeral pubkeys, user-given display name), read
/// `$peer.welcome`, derive the session.
pub fn client_handshake<S: Read + Write>(
    stream: &mut S,
    identity: &Identity,
    pid: u32,
    name: &str,
) -> Result<Session> {
    let ephemeral = StaticSecret::random_from_rng(OsRng);
    let ephemeral_pub = PublicKey::from(&ephemeral).to_bytes();
    let hello = HandshakeFrame::PeerHello {
        pid,
        identity: B64.encode(identity.public_key()),
        ephemeral: B64.encode(ephemeral_pub),
        name: name.to_string(),
    };
    write_json_frame(stream, &hello)?;

    let welcome: HandshakeFrame = read_json_frame(stream)?;
    let HandshakeFrame::PeerWelcome {
        ephemeral: server_eph,
    } = welcome
    else {
        return Err(Error::Protocol(
            "expected $peer.welcome as the first server frame".to_string(),
        ));
    };
    let server_eph = decode_pubkey(&server_eph)?;
    let shared = ephemeral.diffie_hellman(&PublicKey::from(server_eph));
    Session::derive(shared.as_bytes(), &ephemeral_pub, &server_eph)
}

/// What the core learns about a client from `$peer.hello`.
#[derive(Clone, Debug)]
pub struct PeerIntro {
    /// Self-reported pid; the daemon MUST verify it against the
    /// kernel-provided peercred pid before serving requests.
    pub pid: u32,
    /// Long-term identity pubkey.
    pub identity: [u8; 32],
    /// Identity fingerprint (pairing handle).
    pub fingerprint: String,
    /// User-given display name (stored in `clients.json` at registration).
    pub name: String,
}

/// Server side of the handshake: read `$peer.hello`, answer
/// `$peer.welcome`, derive the session. The caller performs the UID/pid
/// verification (peercred) on the returned [`PeerIntro`].
pub fn server_handshake<S: Read + Write>(stream: &mut S) -> Result<(Session, PeerIntro)> {
    let hello: HandshakeFrame = read_json_frame(stream)?;
    let HandshakeFrame::PeerHello {
        pid,
        identity,
        ephemeral,
        name,
    } = hello
    else {
        return Err(Error::Protocol(
            "expected $peer.hello as the first client frame".to_string(),
        ));
    };
    let identity = decode_pubkey(&identity)?;
    let client_eph = decode_pubkey(&ephemeral)?;

    let ephemeral = StaticSecret::random_from_rng(OsRng);
    let ephemeral_pub = PublicKey::from(&ephemeral).to_bytes();
    write_json_frame(
        stream,
        &HandshakeFrame::PeerWelcome {
            ephemeral: B64.encode(ephemeral_pub),
        },
    )?;

    let shared = ephemeral.diffie_hellman(&PublicKey::from(client_eph));
    let session = Session::derive(shared.as_bytes(), &client_eph, &ephemeral_pub)?;
    Ok((
        session,
        PeerIntro {
            pid,
            identity,
            fingerprint: hex_lower(&Sha256::digest(identity)),
            name,
        },
    ))
}

/// Write one length-prefixed JSON frame.
pub fn write_json_frame<W: Write, T: serde::Serialize>(w: &mut W, value: &T) -> Result<()> {
    let bytes = serde_json::to_vec(value).map_err(|e| Error::Serialize(e.to_string()))?;
    write_frame(w, &bytes)
}

/// Read one length-prefixed JSON frame.
pub fn read_json_frame<R: Read, T: serde::de::DeserializeOwned>(r: &mut R) -> Result<T> {
    let bytes = read_frame(r)?;
    serde_json::from_slice(&bytes).map_err(|e| Error::Protocol(format!("bad frame JSON: {e}")))
}

/// Write one frame: `u32 LE length` + payload.
pub fn write_frame<W: Write>(w: &mut W, payload: &[u8]) -> Result<()> {
    let len: u32 = payload
        .len()
        .try_into()
        .map_err(|_| Error::Protocol("frame too large".to_string()))?;
    if len > MAX_FRAME_LEN {
        return Err(Error::Protocol("frame too large".to_string()));
    }
    w.write_all(&len.to_le_bytes())?;
    w.write_all(payload)?;
    w.flush()?;
    Ok(())
}

/// Read one frame; a clean EOF before any bytes is [`Error::Disconnected`].
pub fn read_frame<R: Read>(r: &mut R) -> Result<Vec<u8>> {
    let mut len_buf = [0u8; 4];
    match r.read_exact(&mut len_buf) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
            return Err(Error::Disconnected);
        }
        Err(e) => return Err(Error::Io(e)),
    }
    let len = u32::from_le_bytes(len_buf);
    if len > MAX_FRAME_LEN {
        return Err(Error::Protocol(format!("frame length {len} exceeds cap")));
    }
    let mut buf = vec![0u8; len as usize];
    r.read_exact(&mut buf)?;
    Ok(buf)
}

fn decode_pubkey(b64: &str) -> Result<[u8; 32]> {
    let raw = B64
        .decode(b64)
        .map_err(|e| Error::Protocol(format!("pubkey is not valid base64: {e}")))?;
    raw.try_into()
        .map_err(|_| Error::Protocol("pubkey must decode to 32 bytes".to_string()))
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{Request, Response};

    /// Drive both handshake sides over a connected socket pair; the server
    /// side runs on a thread (blocking IO).
    fn connected_pair() -> (Session, Session) {
        let (mut client_io, mut server_io) = std::os::unix::net::UnixStream::pair().unwrap();
        let server = std::thread::spawn(move || server_handshake(&mut server_io).unwrap().0);
        let client = client_handshake(&mut client_io, &Identity::generate(), 1234, "test").unwrap();
        let server = server.join().unwrap();
        (client, server)
    }

    #[test]
    fn handshake_derives_matching_sessions() {
        let (client, server) = connected_pair();
        assert_eq!(client.session_id(), server.session_id());
    }

    #[test]
    fn seal_open_roundtrip_both_directions() {
        let (mut client, mut server) = connected_pair();
        let p = client.seal(b"ping").unwrap();
        assert_eq!(&*server.open(&p).unwrap(), b"ping");
        let p = server.seal(b"pong").unwrap();
        assert_eq!(&*client.open(&p).unwrap(), b"pong");
    }

    #[test]
    fn tampered_ciphertext_fails() {
        let (mut client, mut server) = connected_pair();
        let mut p = client.seal(b"ping").unwrap();
        let mut raw = B64.decode(&p.data).unwrap();
        raw[0] ^= 1;
        p.data = B64.encode(raw);
        assert!(server.open(&p).is_err());
    }

    #[test]
    fn replayed_packet_fails() {
        // AAD binds the message id: replaying packet 0 after it was
        // consumed must not authenticate.
        let (mut client, mut server) = connected_pair();
        let p = client.seal(b"ping").unwrap();
        server.open(&p).unwrap();
        assert!(server.open(&p).is_err());
    }

    #[test]
    fn reordered_packets_fail() {
        let (mut client, mut server) = connected_pair();
        let p0 = client.seal(b"first").unwrap();
        let p1 = client.seal(b"second").unwrap();
        assert!(server.open(&p1).is_err()); // out of order: expected id 0
                                            // A failed open must not advance the receiver counter.
        assert_eq!(&*server.open(&p0).unwrap(), b"first");
        assert_eq!(&*server.open(&p1).unwrap(), b"second");
    }

    #[test]
    fn different_sessions_cannot_read_each_other() {
        let (mut client_a, _server_a) = connected_pair();
        let (_client_b, mut server_b) = connected_pair();
        let p = client_a.seal(b"for a only").unwrap();
        assert!(server_b.open(&p).is_err());
    }

    #[test]
    fn identity_persists_and_is_owner_only() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cli.identity");
        let a = Identity::load_or_generate(&path).unwrap();
        let b = Identity::load_or_generate(&path).unwrap();
        assert_eq!(a.public_key(), b.public_key());
        assert_eq!(a.fingerprint(), b.fingerprint());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    #[test]
    fn identity_fingerprint_is_stable_hex_sha256() {
        let id = Identity::generate();
        let fp = id.fingerprint();
        assert_eq!(fp.len(), 64);
        assert!(fp.chars().all(|c| c.is_ascii_hexdigit()));
        assert_eq!(fp, id.fingerprint());
    }

    #[test]
    fn json_frames_carry_requests() {
        let (mut a, mut b) = std::os::unix::net::UnixStream::pair().unwrap();
        write_json_frame(
            &mut a,
            &Request::Get {
                reference: "id/name".into(),
                wait_seconds: None,
            },
        )
        .unwrap();
        let req: Request = read_json_frame(&mut b).unwrap();
        assert_eq!(
            req,
            Request::Get {
                reference: "id/name".into(),
                wait_seconds: None,
            }
        );
        write_json_frame(&mut b, &Response::Ok).unwrap();
        let resp: Response = read_json_frame(&mut a).unwrap();
        assert_eq!(resp, Response::Ok);
    }

    #[test]
    fn clean_eof_is_disconnected() {
        let (mut a, b) = std::os::unix::net::UnixStream::pair().unwrap();
        drop(b);
        assert!(matches!(read_frame(&mut a), Err(Error::Disconnected)));
    }
}
