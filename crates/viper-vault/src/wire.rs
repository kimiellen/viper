//! Wire protocol message types (DESIGN.md §3, §11.2; spec §Implementation
//! Decisions).
//!
//! Protocol messages are serde types shared by `viper-core` and all clients
//! (hand-mirrored in TS on the extension side). Two layers:
//!
//! - **Handshake frames** (plaintext, before the session key exists): the
//!   first frame on every connection is `$peer.hello`, where the client
//!   self-reports its pid and sends its long-term X25519 identity pubkey +
//!   an ephemeral X25519 session pubkey. The core replies `$peer.welcome`.
//! - **Requests / responses** (AES-GCM-256 encrypted inside [`channel`]
//!   packets once the session is established).
//!
//! 条目引用 (GLOSSARY): `<bookmark-id>/<record-name>` — [`EntryRef`]. It
//! anchors on the immutable bookmark id, never the mutable title.
//!
//! [`channel`]: crate::channel

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};

/// Self-describing ciphertext packet carried on the wire after the
/// handshake: `{"v":1,"iv":"<b64>","data":"<b64>"}` (DESIGN.md §3).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Packet {
    pub v: u32,
    pub iv: String,
    pub data: String,
}

/// Handshake frames (plaintext). The client speaks first with
/// `$peer.hello`; the core answers `$peer.welcome` or closes the connection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum HandshakeFrame {
    /// First frame on every connection: client self-reports its pid (core
    /// verifies it against the kernel-peercred pid), its long-term X25519
    /// identity pubkey (base64; fingerprint basis for pairing), and an
    /// ephemeral X25519 session pubkey (base64).
    #[serde(rename = "$peer.hello")]
    PeerHello {
        pid: u32,
        identity: String,
        ephemeral: String,
    },
    /// Core reply: its own ephemeral X25519 session pubkey (base64).
    #[serde(rename = "$peer.welcome")]
    PeerWelcome { ephemeral: String },
}

/// Client → core requests (encrypted). `op` tags are kebab-case.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "kebab-case")]
pub enum Request {
    /// Liveness + state probe (locked metadata stays readable; always allowed).
    Status,
    /// First-run vault creation: set the master password (DESIGN.md §7.1).
    /// The vault starts unlocked.
    Create { master_password: String },
    /// Manual unlock with the master password (DESIGN.md §7.1).
    Unlock { master_password: String },
    /// Manual lock: key material is zeroed immediately.
    Lock,
    /// Store a `secret` record. The bookmark is selected by title and
    /// created on first use; the response carries the record's 条目引用.
    /// (Full bookmark CRUD is a later ticket.)
    PutSecret {
        bookmark_title: String,
        record_name: String,
        content: String,
    },
    /// Fetch a record by 条目引用 (`<bookmark-id>/<record-name>`).
    Get { reference: String },
}

/// Core → client responses (encrypted).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "kebab-case")]
pub enum Response {
    /// Request succeeded with no payload (create/unlock/lock).
    Ok,
    /// Current daemon state.
    Status { state: VaultState },
    /// `put-secret` succeeded; the record's 条目引用.
    PutSecret { reference: String },
    /// `get` succeeded; the decrypted content.
    Secret { reference: String, content: String },
    /// The request was rejected or failed.
    Error { code: ErrorCode, message: String },
}

/// Runtime vault state, as reported by [`Response::Status`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum VaultState {
    /// No vault exists yet; awaiting creation (first run).
    NoVault,
    /// Vault exists, key material zeroed; secret fetches are rejected
    /// (queueing semantics arrive with a later ticket).
    Locked,
    /// Vault unlocked; key material lives in core memory only.
    Unlocked,
    /// vault.json failed to parse at startup (iron rule 1, DESIGN.md §6.3):
    /// read-only error state, nothing is ever written over the bad file.
    Corrupt,
}

/// Stable machine-readable rejection codes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ErrorCode {
    /// Vault is locked; secret fetches are rejected (queueing is ticket 07).
    Locked,
    /// No vault exists yet.
    NoVault,
    /// Vault already exists (create refused).
    VaultExists,
    /// Vault already unlocked.
    AlreadyUnlocked,
    /// Master password did not verify.
    WrongPassword,
    /// 条目引用 not found.
    NotFound,
    /// Uniqueness constraint violated (DESIGN.md §4).
    Duplicate,
    /// Malformed request (bad 条目引用, empty fields, …).
    InvalidRequest,
    /// vault.json failed to parse at startup; core is in the read-only
    /// error state (iron rule 1).
    Corrupt,
    /// The in-memory change succeeded but the disk write failed (iron
    /// rule 2: core keeps serving from memory).
    DiskWrite,
    /// Anything else.
    Internal,
}

/// 条目引用 (GLOSSARY): `<bookmark-id>/<record-name>`. The bookmark id is a
/// UUID (never contains `/`); the record name is everything after the first
/// `/`. Never built from the mutable title.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EntryRef {
    pub bookmark_id: String,
    pub record_name: String,
}

impl EntryRef {
    /// Parse `<bookmark-id>/<record-name>`.
    pub fn parse(s: &str) -> Result<Self> {
        let (bookmark_id, record_name) = s.split_once('/').ok_or_else(|| {
            Error::InvalidRequest(format!(
                "条目引用 must be <bookmark-id>/<record-name>, got {s:?}"
            ))
        })?;
        if bookmark_id.is_empty() || record_name.is_empty() {
            return Err(Error::InvalidRequest(format!(
                "条目引用 has an empty part: {s:?}"
            )));
        }
        Ok(EntryRef {
            bookmark_id: bookmark_id.to_string(),
            record_name: record_name.to_string(),
        })
    }
}

impl std::fmt::Display for EntryRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.bookmark_id, self.record_name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entry_ref_roundtrip() {
        let r = EntryRef::parse("4b6f8d2a-1111-4222-8333-444455556666/api-key").unwrap();
        assert_eq!(r.bookmark_id, "4b6f8d2a-1111-4222-8333-444455556666");
        assert_eq!(r.record_name, "api-key");
        assert_eq!(
            r.to_string(),
            "4b6f8d2a-1111-4222-8333-444455556666/api-key"
        );
    }

    #[test]
    fn entry_ref_record_name_may_contain_slashes() {
        let r = EntryRef::parse("id/nested/name").unwrap();
        assert_eq!(r.bookmark_id, "id");
        assert_eq!(r.record_name, "nested/name");
    }

    #[test]
    fn entry_ref_rejects_malformed() {
        assert!(EntryRef::parse("no-slash").is_err());
        assert!(EntryRef::parse("/name").is_err());
        assert!(EntryRef::parse("id/").is_err());
        assert!(EntryRef::parse("").is_err());
    }

    #[test]
    fn request_tags_are_kebab_case() {
        let json = serde_json::to_value(Request::Get {
            reference: "id/name".into(),
        })
        .unwrap();
        assert_eq!(json["op"], "get");
        let json = serde_json::to_value(Request::PutSecret {
            bookmark_title: "t".into(),
            record_name: "n".into(),
            content: "c".into(),
        })
        .unwrap();
        assert_eq!(json["op"], "put-secret");
    }

    #[test]
    fn hello_frame_is_dollar_peer_hello() {
        let json = serde_json::to_value(HandshakeFrame::PeerHello {
            pid: 42,
            identity: "aWQ=".into(),
            ephemeral: "ZXBo".into(),
        })
        .unwrap();
        assert_eq!(json["type"], "$peer.hello");
        assert_eq!(json["pid"], 42);
    }
}
