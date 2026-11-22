//! Seam 1 (spec §Testing Decisions): crypto behavior via the public API.
//!
//! - Argon2id production defaults are the spec values (m=64MiB, t=3, p=4);
//!   tests derive with a lighter test-only config to stay fast.
//! - encrypt → decrypt is identity; tampered ciphertext or nonce fails loudly.

use viper_vault::crypto::{self, EncryptedEnvelope, KdfParams};
use viper_vault::Error;

fn test_key() -> crypto::VaultKey {
    let params = KdfParams::for_testing();
    crypto::derive_key(b"correct horse battery staple", &params).expect("derive")
}

#[test]
fn production_kdf_params_match_spec() {
    // DESIGN.md §5 / spec: Argon2id m=64MiB (65536 KiB), t=3, p=4 (RFC 9106 recommended).
    let params = KdfParams::production();
    assert_eq!(params.m_cost_kib(), 65536);
    assert_eq!(params.t_cost(), 3);
    assert_eq!(params.p_cost(), 4);
}

#[test]
fn test_kdf_params_are_lighter_than_production() {
    // Test-only config must exist (CI speed) but must not silently be the default.
    let test = KdfParams::for_testing();
    let prod = KdfParams::production();
    assert!(test.m_cost_kib() < prod.m_cost_kib());
}

#[test]
fn same_password_and_salt_derive_same_key() {
    let params = KdfParams::for_testing();
    let k1 = crypto::derive_key(b"hunter2", &params).unwrap();
    let k2 = crypto::derive_key(b"hunter2", &params).unwrap();
    let env = crypto::encrypt_field(&k1, b"top secret").unwrap();
    let back = crypto::decrypt_field(&k2, &env).unwrap();
    assert_eq!(&*back, b"top secret");
}

#[test]
fn different_password_derives_different_key() {
    let params = KdfParams::for_testing();
    let k1 = crypto::derive_key(b"hunter2", &params).unwrap();
    let k2 = crypto::derive_key(b"hunter3", &params).unwrap();
    let env = crypto::encrypt_field(&k1, b"top secret").unwrap();
    assert!(matches!(
        crypto::decrypt_field(&k2, &env),
        Err(Error::Decryption)
    ));
}

#[test]
fn encrypt_decrypt_roundtrip_is_identity() {
    let key = test_key();
    let plaintext = b"-----BEGIN OPENSSH PRIVATE KEY-----\nfake\n-----END OPENSSH PRIVATE KEY-----";
    let env = crypto::encrypt_field(&key, plaintext).unwrap();
    let back = crypto::decrypt_field(&key, &env).unwrap();
    assert_eq!(&*back, plaintext);
}

#[test]
fn envelope_is_self_describing_v2() {
    let key = test_key();
    let env = crypto::encrypt_field(&key, b"x").unwrap();
    assert_eq!(env.enc(), "v2");
    assert_eq!(
        env.nonce_len().unwrap(),
        24,
        "XChaCha20-Poly1305 uses a 192-bit nonce"
    );
}

#[test]
fn nonces_are_random_per_encryption() {
    let key = test_key();
    let a = crypto::encrypt_field(&key, b"same plaintext").unwrap();
    let b = crypto::encrypt_field(&key, b"same plaintext").unwrap();
    assert_ne!(a.nonce_b64(), b.nonce_b64());
    assert_ne!(a.data_b64(), b.data_b64());
}

#[test]
fn tampered_ciphertext_fails_loudly() {
    let key = test_key();
    let env = crypto::encrypt_field(&key, b"attack at dawn").unwrap();
    let mut data = env.data_bytes().unwrap();
    data[0] ^= 0x01;
    let tampered = EncryptedEnvelope::from_parts(env.enc(), env.nonce_b64(), &data).unwrap();
    assert!(matches!(
        crypto::decrypt_field(&key, &tampered),
        Err(Error::Decryption)
    ));
}

#[test]
fn tampered_nonce_fails_loudly() {
    let key = test_key();
    let env = crypto::encrypt_field(&key, b"attack at dawn").unwrap();
    let mut nonce = env.nonce_bytes().unwrap();
    nonce[0] ^= 0x01;
    let tampered =
        EncryptedEnvelope::from_raw_parts(env.enc().to_string(), nonce, env.data_bytes().unwrap()).unwrap();
    assert!(matches!(
        crypto::decrypt_field(&key, &tampered),
        Err(Error::Decryption)
    ));
}

#[test]
fn production_params_end_to_end() {
    // The real spec path (m=64MiB, t=3, p=4): slow on purpose, runs once.
    let (vault, key) =
        viper_vault::model::Vault::create(b"master", KdfParams::production()).unwrap();
    assert_eq!(vault.header.kdf.m, 65536);
    let env = crypto::encrypt_field(&key, b"production secret").unwrap();
    let key2 = vault.unlock(b"master").unwrap();
    assert_eq!(
        &*crypto::decrypt_field(&key2, &env).unwrap(),
        b"production secret"
    );
}

#[test]
fn unknown_envelope_version_is_rejected() {
    let key = test_key();
    let env = crypto::encrypt_field(&key, b"x").unwrap();
    let future =
        EncryptedEnvelope::from_raw_parts("v99".to_string(), env.nonce_bytes().unwrap(), env.data_bytes().unwrap())
            .unwrap();
    assert!(matches!(
        crypto::decrypt_field(&key, &future),
        Err(Error::UnsupportedEnvelope(_))
    ));
}

/// Iron rule 1 (spec §Testing Decisions "no panic"): a syntactically
/// valid `$enc` envelope with corrupt base64 — exactly what a hand-merge
/// or disk corruption leaves in vault.json — must surface as a parse
/// ERROR at every access, never as a panic.
#[test]
fn corrupt_envelope_accessors_error_instead_of_panicking() {
    // Garbage base64 in both fields (deserialized from disk, so the
    // validating constructors never ran).
    let env: EncryptedEnvelope =
        serde_json::from_str(r#"{"$enc":"v2","nonce":"!!!","data":"???"}"#).unwrap();
    assert!(env.nonce_bytes().is_err());
    assert!(env.data_bytes().is_err());
    assert!(env.validate().is_err());
    let key = test_key();
    assert!(matches!(
        crypto::decrypt_field(&key, &env),
        Err(Error::Parse(_))
    ));

    // Valid base64 but the nonce decodes to the wrong length.
    let env: EncryptedEnvelope =
        serde_json::from_str(r#"{"$enc":"v2","nonce":"AAAA","data":"AAAA"}"#).unwrap();
    assert!(env.nonce_bytes().is_err());
    assert!(env.validate().is_err());
    assert!(matches!(
        crypto::decrypt_field(&key, &env),
        Err(Error::Parse(_))
    ));
}
