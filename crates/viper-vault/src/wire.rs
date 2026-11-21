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
    /// identity pubkey (base64; fingerprint basis for pairing), a
    /// user-given display name (stored in `clients.json` at pairing
    /// registration), and an ephemeral X25519 session pubkey (base64).
    #[serde(rename = "$peer.hello")]
    PeerHello {
        pid: u32,
        identity: String,
        ephemeral: String,
        #[serde(default)]
        name: String,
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
    /// Enumerate the vault's plaintext metadata (bookmark ids, titles,
    /// record names). `full` capability only — the capability matrix
    /// (ADR-0003) exists precisely to keep `get-exposed` clients from
    /// enumerating (spec story 21).
    List,
    /// Out-of-band pairing approval (DESIGN.md §3): approve a registered
    /// fingerprint. Privileged local management request — accepted only
    /// from an approved `full` client, or from any local client while no
    /// client is approved yet (first-run bootstrap, when the user runs
    /// `viper-cli pairing approve` before anything is paired). The bound
    /// capability is derived by the core (shim identity → `full`,
    /// anything else → `get-exposed`), never claimed by the caller.
    ApproveClient { fingerprint: String },
    /// Revoke a client: delete its fingerprint from `clients.json`,
    /// effective immediately. Same privilege rule as [`Request::ApproveClient`].
    RevokeClient { fingerprint: String },
    /// Initialize a git repo in the data directory (`git init -b main`;
    /// spec story 32, ADR-0002). Management op: `full` capability only.
    GitInit,
    /// Configure the sync remote (`git remote add origin <remote>`).
    /// Management op: `full` capability only.
    GitSetRemote { remote: String },
    /// Commit the working tree with the user's message (`git add -A` +
    /// `git commit -m <message>`). Thin wrapper, no automation
    /// (ADR-0002). Management op: `full` capability only.
    GitCommit { message: String },
    /// `git pull` pass-through: raw output returned verbatim; divergence
    /// and conflicts are the user's to resolve (ADR-0002). Management
    /// op: `full` capability only.
    GitPull,
    /// `git push` pass-through (same semantics as [`Request::GitPull`]).
    GitPush,
    /// Git state driving the settings UI grey logic (spec story 33):
    /// repo initialized? remote configured?
    GitStatus,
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
    /// `list` succeeded; the vault's plaintext metadata (`full` only).
    List { bookmarks: Vec<ListBookmark> },
    /// Git state for the settings UI (spec story 33): whether the data
    /// directory is a git repo and which remote (if any) is configured.
    GitStatus {
        initialized: bool,
        remote: Option<String>,
    },
    /// A git operation ran; raw exit code + stdout/stderr, verbatim
    /// (ADR-0002: viper interprets nothing, the user resolves everything).
    GitOutput {
        command: String,
        exit_code: i32,
        stdout: String,
        stderr: String,
    },
    /// The request was rejected or failed.
    Error { code: ErrorCode, message: String },
}

/// One bookmark in a [`Response::List`]: plaintext metadata only
/// (DESIGN.md §5 — titles and record names are deliberately plaintext).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ListBookmark {
    pub bookmark_id: String,
    pub title: String,
    /// Record names (the 条目引用 is `<bookmark_id>/<record name>`).
    pub records: Vec<String>,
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
    /// The client's fingerprint is registered but not yet approved
    /// (pairing pending, DESIGN.md §3): it gets NOTHING until the
    /// out-of-band `pairing approve`.
    Pending,
    /// The client is approved but its capability does not cover this
    /// request (capability matrix, ADR-0003: e.g. a `get-exposed` client
    /// attempting `list` or a management operation).
    Forbidden,
}

impl ErrorCode {
    /// Stable kebab-case token (also used as the audit-log result for
    /// denials).
    pub fn as_str(&self) -> &'static str {
        match self {
            ErrorCode::Locked => "locked",
            ErrorCode::NoVault => "no-vault",
            ErrorCode::VaultExists => "vault-exists",
            ErrorCode::AlreadyUnlocked => "already-unlocked",
            ErrorCode::WrongPassword => "wrong-password",
            ErrorCode::NotFound => "not-found",
            ErrorCode::Duplicate => "duplicate",
            ErrorCode::InvalidRequest => "invalid-request",
            ErrorCode::Corrupt => "corrupt",
            ErrorCode::DiskWrite => "disk-write",
            ErrorCode::Internal => "internal",
            ErrorCode::Pending => "pending",
            ErrorCode::Forbidden => "forbidden",
        }
    }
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
    fn git_ops_are_kebab_case() {
        for (request, tag) in [
            (Request::GitInit, "git-init"),
            (
                Request::GitSetRemote {
                    remote: "git@gitea.local:me/vault.git".into(),
                },
                "git-set-remote",
            ),
            (
                Request::GitCommit {
                    message: "sync".into(),
                },
                "git-commit",
            ),
            (Request::GitPull, "git-pull"),
            (Request::GitPush, "git-push"),
            (Request::GitStatus, "git-status"),
        ] {
            let json = serde_json::to_value(&request).unwrap();
            assert_eq!(json["op"], tag);
        }
        let status = serde_json::to_value(Response::GitStatus {
            initialized: true,
            remote: Some("git@gitea.local:me/vault.git".into()),
        })
        .unwrap();
        assert_eq!(status["result"], "git-status");
        assert_eq!(status["initialized"], true);
        let output = serde_json::to_value(Response::GitOutput {
            command: "git push".into(),
            exit_code: 1,
            stdout: String::new(),
            stderr: "rejected".into(),
        })
        .unwrap();
        assert_eq!(output["result"], "git-output");
        assert_eq!(output["exit_code"], 1);
    }

    #[test]
    fn hello_frame_is_dollar_peer_hello() {
        let json = serde_json::to_value(HandshakeFrame::PeerHello {
            pid: 42,
            identity: "aWQ=".into(),
            ephemeral: "ZXBo".into(),
            name: "alice's cli".into(),
        })
        .unwrap();
        assert_eq!(json["type"], "$peer.hello");
        assert_eq!(json["pid"], 42);
        assert_eq!(json["name"], "alice's cli");
    }
}
