//! Error type for the vault seam.

use std::fmt;

/// Errors surfaced by `viper-vault`. Iron rule 1 (DESIGN.md §6.3): a parse
/// failure is a stall, never a silent re-creation — [`Error::Parse`] must be
/// treated as fatal for the write path by callers.
#[derive(Debug)]
pub enum Error {
    /// Argon2id key derivation failed.
    KeyDerivation(String),
    /// XChaCha20-Poly1305 decryption failed (wrong key or tampered ciphertext).
    Decryption,
    /// `$enc` envelope version or encoding not understood.
    UnsupportedEnvelope(String),
    /// vault.json failed to parse (including user-introduced git conflict markers).
    Parse(String),
    /// Deterministic serialization failed.
    Serialize(String),
    /// Disk protocol failure (lock, write, fsync, rename).
    Io(std::io::Error),
    /// Another writer holds the vault lock.
    Locked,
    /// Uniqueness constraint violated (global title / per-bookmark record name).
    Duplicate(String),
    /// Wire protocol violation or channel crypto failure (DESIGN.md §3).
    Protocol(String),
    /// The peer closed the connection cleanly.
    Disconnected,
    /// Malformed request input (bad 条目引用, empty fields, …).
    InvalidRequest(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::KeyDerivation(m) => write!(f, "key derivation failed: {m}"),
            Error::Decryption => write!(f, "decryption failed: wrong key or tampered ciphertext"),
            Error::UnsupportedEnvelope(m) => write!(f, "unsupported $enc envelope: {m}"),
            Error::Parse(m) => write!(f, "vault parse failed: {m}"),
            Error::Serialize(m) => write!(f, "vault serialization failed: {m}"),
            Error::Io(e) => write!(f, "disk protocol error: {e}"),
            Error::Locked => write!(f, "vault is locked by another writer"),
            Error::Duplicate(m) => write!(f, "uniqueness violation: {m}"),
            Error::Protocol(m) => write!(f, "wire protocol error: {m}"),
            Error::Disconnected => write!(f, "peer disconnected"),
            Error::InvalidRequest(m) => write!(f, "invalid request: {m}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e)
    }
}

pub type Result<T> = std::result::Result<T, Error>;
