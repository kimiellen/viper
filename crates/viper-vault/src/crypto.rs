//! Crypto at rest (DESIGN.md §5, ADR-0001).
//!
//! Single-layer KDF: `Argon2id(master password, salt) -> 32-byte key`, no
//! KEK/DEK. Field encryption is XChaCha20-Poly1305 with a random 192-bit
//! nonce per encryption, serialized as a self-describing
//! `{"$enc":"v2","nonce":"<b64>","data":"<b64>"}` envelope.
//!
//! Memory hygiene: the derived key lives in a [`secrecy::SecretBox`] and
//! decrypted values are returned as [`zeroize::Zeroizing`]; both are zeroed
//! on drop (DESIGN.md §5 "内存卫生"). `mlock` is the core daemon's concern,
//! not this crate's.

use argon2::{Algorithm, Argon2, Params, Version};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chacha20poly1305::{
    aead::{rand_core::RngCore, Aead, AeadCore, KeyInit, OsRng},
    XChaCha20Poly1305, XNonce,
};
use secrecy::{ExposeSecret, SecretBox};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::{Error, Result};

/// `$enc` envelope version implemented here (DESIGN.md §5; future
/// algorithm/KEK migrations bump it).
pub const ENVELOPE_VERSION: &str = "v2";

/// Salt length in bytes, stored in `header.kdf.salt` (DESIGN.md §5).
pub const SALT_LEN: usize = 16;

/// XChaCha20-Poly1305 nonce length (192-bit).
pub const NONCE_LEN: usize = 24;

/// Argon2id parameters + salt, mirrored into `header.kdf` on disk.
///
/// Production defaults are the spec values m=64MiB, t=3, p=4 (RFC 9106
/// recommended; DESIGN.md §5). [`KdfParams::for_testing`] is a deliberately
/// lighter, test-only configuration so CI stays fast.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfParams {
    /// Memory cost in KiB.
    pub m: u32,
    /// Time cost (iterations).
    pub t: u32,
    /// Parallelism (lanes).
    pub p: u32,
    /// Base64-encoded 16-byte random salt.
    pub salt: String,
}

impl KdfParams {
    /// Spec production parameters (m=64MiB, t=3, p=4) with a fresh random salt.
    pub fn production() -> Self {
        Self::new(65536, 3, 4)
    }

    /// Lighter, test-only parameters. Never used for production vaults.
    pub fn for_testing() -> Self {
        Self::new(1024, 1, 1)
    }

    fn new(m: u32, t: u32, p: u32) -> Self {
        let mut salt = [0u8; SALT_LEN];
        OsRng.fill_bytes(&mut salt);
        Self::with_salt(m, t, p, salt)
    }

    /// Parameters with an explicit salt (used when reading a vault header).
    pub fn with_salt(m: u32, t: u32, p: u32, salt: [u8; SALT_LEN]) -> Self {
        Self {
            m,
            t,
            p,
            salt: B64.encode(salt),
        }
    }

    /// Same cost parameters with a fresh random salt: every vault
    /// creation gets its own salt (DESIGN.md §5 — per-vault salt), even
    /// when the daemon recreates a vault after `destroy-vault` (ADR-0001
    /// 恢复合同: clear → create → import).
    pub fn with_fresh_salt(&self) -> Self {
        Self::new(self.m, self.t, self.p)
    }

    /// Memory cost in KiB.
    pub fn m_cost_kib(&self) -> u32 {
        self.m
    }

    /// Time cost (iterations).
    pub fn t_cost(&self) -> u32 {
        self.t
    }

    /// Parallelism (lanes).
    pub fn p_cost(&self) -> u32 {
        self.p
    }

    /// Decoded salt bytes.
    pub fn salt_bytes(&self) -> Result<[u8; SALT_LEN]> {
        let raw = B64
            .decode(&self.salt)
            .map_err(|e| Error::Parse(format!("header.kdf.salt is not valid base64: {e}")))?;
        raw.try_into()
            .map_err(|_| Error::Parse(format!("header.kdf.salt must decode to {SALT_LEN} bytes")))
    }
}

/// The 32-byte key derived from the master password. Zeroed on drop; the
/// bytes are only exposed inside this module for the AEAD.
pub struct VaultKey {
    inner: SecretBox<[u8; 32]>,
}

impl std::fmt::Debug for VaultKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("VaultKey(<redacted>)")
    }
}

impl VaultKey {
    /// Borrow the raw key bytes. The pointed-to allocation is heap-stable
    /// for the key's lifetime (needed by the core daemon's `mlock`), but
    /// callers must treat the bytes as secret and never copy or log them.
    pub fn expose_secret(&self) -> &[u8; 32] {
        self.inner.expose_secret()
    }
}

/// `Argon2id(password, params.salt) -> 32-byte key` (ADR-0001: single layer).
pub fn derive_key(password: &[u8], params: &KdfParams) -> Result<VaultKey> {
    let argon_params = Params::new(params.m, params.t, params.p, Some(32))
        .map_err(|e| Error::KeyDerivation(e.to_string()))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);
    let salt = Zeroizing::new(params.salt_bytes()?);
    let mut out = Zeroizing::new([0u8; 32]);
    argon
        .hash_password_into(password, &*salt, &mut *out)
        .map_err(|e| Error::KeyDerivation(e.to_string()))?;
    Ok(VaultKey {
        inner: SecretBox::new(Box::new(*out)),
    })
}

/// Self-describing ciphertext envelope: `{"$enc":"v2","nonce":"<b64>","data":"<b64>"}`.
///
/// Field order is fixed for deterministic serialization (DESIGN.md §6.1).
/// Unmodified fields keep their envelope untouched, so ciphertext is stable
/// across writes (git-diff prerequisite, ADR-0002).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedEnvelope {
    #[serde(rename = "$enc")]
    enc: String,
    nonce: String,
    data: String,
}

impl EncryptedEnvelope {
    /// Envelope version tag (currently always `"v2"`).
    pub fn enc(&self) -> &str {
        &self.enc
    }

    /// Base64 nonce.
    pub fn nonce_b64(&self) -> &str {
        &self.nonce
    }

    /// Base64 ciphertext.
    pub fn data_b64(&self) -> &str {
        &self.data
    }

    /// Decoded nonce length in bytes (24 for XChaCha20-Poly1305).
    pub fn nonce_len(&self) -> Result<usize> {
        Ok(self.nonce_bytes()?.len())
    }

    /// Decoded nonce bytes. Never panics (spec §Testing Decisions):
    /// envelopes are untrusted input when they come from disk, so a
    /// corrupt one is an [`Error::Parse`], surfaced at load time (iron
    /// rule 1) rather than crashing the daemon at first decrypt.
    pub fn nonce_bytes(&self) -> Result<[u8; NONCE_LEN]> {
        let raw = B64
            .decode(&self.nonce)
            .map_err(|e| Error::Parse(format!("envelope nonce is not valid base64: {e}")))?;
        raw.try_into()
            .map_err(|_| Error::Parse(format!("envelope nonce must decode to {NONCE_LEN} bytes")))
    }

    /// Decoded ciphertext bytes; fallible like [`Self::nonce_bytes`].
    pub fn data_bytes(&self) -> Result<Vec<u8>> {
        B64.decode(&self.data)
            .map_err(|e| Error::Parse(format!("envelope data is not valid base64: {e}")))
    }

    /// Structural validation (iron rule 1): the envelope must carry valid
    /// base64 with a 24-byte nonce. [`crate::ser::parse`] runs this on
    /// every envelope at load time so a corrupt vault.json stalls the
    /// core into its read-only error state instead of panicking later.
    pub fn validate(&self) -> Result<()> {
        self.nonce_bytes()?;
        self.data_bytes()?;
        Ok(())
    }

    /// Build an envelope from a version tag, base64 nonce, and raw ciphertext.
    /// The nonce must decode to exactly 24 bytes.
    pub fn from_parts(enc: &str, nonce_b64: &str, data: &[u8]) -> Result<Self> {
        let raw = B64
            .decode(nonce_b64)
            .map_err(|e| Error::Parse(format!("envelope nonce is not valid base64: {e}")))?;
        if raw.len() != NONCE_LEN {
            return Err(Error::Parse(format!(
                "envelope nonce must decode to {NONCE_LEN} bytes"
            )));
        }
        Ok(Self {
            enc: enc.to_string(),
            nonce: nonce_b64.to_string(),
            data: B64.encode(data),
        })
    }

    /// Build an envelope from raw (already decoded) parts.
    pub fn from_raw_parts(enc: String, nonce: [u8; NONCE_LEN], data: Vec<u8>) -> Result<Self> {
        Ok(Self {
            enc,
            nonce: B64.encode(nonce),
            data: B64.encode(data),
        })
    }
}

/// A fresh random 24-byte nonce for [`encrypt_field_with_nonce`] callers
/// that want production-grade randomness through an injected source.
pub fn random_nonce() -> [u8; NONCE_LEN] {
    let nonce = XChaCha20Poly1305::generate_nonce(&mut OsRng);
    let mut nonce_bytes = [0u8; NONCE_LEN];
    nonce_bytes.copy_from_slice(&nonce);
    nonce_bytes
}

/// Encrypt one sensitive field with XChaCha20-Poly1305 and a fresh random nonce.
pub fn encrypt_field(key: &VaultKey, plaintext: &[u8]) -> Result<EncryptedEnvelope> {
    encrypt_field_with_nonce(key, plaintext, random_nonce())
}

/// Encrypt one sensitive field with a caller-supplied nonce.
///
/// Production callers must use [`encrypt_field`] (random nonce). This
/// variant exists for deterministic golden tests and migration tooling
/// where reproducible bytes are required; reusing a nonce for two different
/// plaintexts under the same key breaks XChaCha20-Poly1305, so callers own
/// nonce uniqueness.
pub fn encrypt_field_with_nonce(
    key: &VaultKey,
    plaintext: &[u8],
    nonce_bytes: [u8; NONCE_LEN],
) -> Result<EncryptedEnvelope> {
    let cipher = XChaCha20Poly1305::new_from_slice(key.inner.expose_secret())
        .map_err(|e| Error::KeyDerivation(e.to_string()))?;
    let nonce = XNonce::from_slice(&nonce_bytes);
    let data = cipher
        .encrypt(nonce, plaintext)
        .map_err(|_| Error::KeyDerivation("encryption failed (plaintext too large)".to_string()))?;
    EncryptedEnvelope::from_raw_parts(ENVELOPE_VERSION.to_string(), nonce_bytes, data)
}

/// Decrypt one envelope. Tampered ciphertext/nonce or a wrong key fails with
/// [`Error::Decryption`]; an unknown `$enc` version fails with
/// [`Error::UnsupportedEnvelope`]. The plaintext is zeroed on drop.
pub fn decrypt_field(key: &VaultKey, env: &EncryptedEnvelope) -> Result<Zeroizing<Vec<u8>>> {
    if env.enc != ENVELOPE_VERSION {
        return Err(Error::UnsupportedEnvelope(format!(
            "expected {ENVELOPE_VERSION}, got {:?}",
            env.enc
        )));
    }
    let cipher = XChaCha20Poly1305::new_from_slice(key.inner.expose_secret())
        .map_err(|e| Error::KeyDerivation(e.to_string()))?;
    let nonce_bytes = env.nonce_bytes()?;
    let nonce = XNonce::from_slice(&nonce_bytes);
    let data = Zeroizing::new(env.data_bytes()?);
    let plaintext = cipher
        .decrypt(nonce, &**data)
        .map_err(|_| Error::Decryption)?;
    Ok(Zeroizing::new(plaintext))
}
