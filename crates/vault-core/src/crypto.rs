//! Envelope AES-256-GCM cryptography and Argon2id KDF (`ADR-0005`).

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

pub const VAULT_FILE_VERSION: u32 = 1;
pub const DEK_LEN: usize = 32;
pub const NONCE_LEN: usize = 12;
pub const SALT_LEN: usize = 16;

const AAD_DEK_KEYRING: &[u8] = b"vard-vault-dek-keyring-v1";
const AAD_DEK_ARGON2: &[u8] = b"vard-vault-dek-argon2id-v1";
const AAD_PAYLOAD: &[u8] = b"vard-vault-payload-v1";

/// Unlock mode governing how the 256-bit DEK is wrapped in the Vault envelope header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnlockMode {
    Keyring,
    Argon2id,
}

/// Configurable Argon2id cost parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Argon2Params {
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl Default for Argon2Params {
    fn default() -> Self {
        // OWASP-aligned interactive desktop Argon2id defaults (64 MiB, 3 iterations, 1 lane).
        Self {
            m_cost_kib: 65_536,
            t_cost: 3,
            p_cost: 1,
        }
    }
}

impl Argon2Params {
    /// Low-cost real Argon2id parameters for fast deterministic test execution.
    pub fn fast_for_tests() -> Self {
        Self {
            m_cost_kib: 1024,
            t_cost: 1,
            p_cost: 1,
        }
    }
}

/// Serialized Vault envelope header holding DEK wrapping metadata.
///
/// Switching between `Keyring` and `Argon2id` modes replaces ONLY this header, leaving
/// `VaultFile::payload_nonce` and `VaultFile::payload_ciphertext` completely untouched.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum VaultEnvelope {
    Keyring {
        service: String,
        account: String,
        wrapped_dek_nonce_b64: String,
        wrapped_dek_ciphertext_b64: String,
    },
    Argon2id {
        params: Argon2Params,
        salt_b64: String,
        wrapped_dek_nonce_b64: String,
        wrapped_dek_ciphertext_b64: String,
    },
}

impl VaultEnvelope {
    pub fn mode(&self) -> UnlockMode {
        match self {
            Self::Keyring { .. } => UnlockMode::Keyring,
            Self::Argon2id { .. } => UnlockMode::Argon2id,
        }
    }
}

/// On-disk encrypted **Vault** file format (JSON envelope + base64 AES-256-GCM ciphertext).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultFile {
    pub version: u32,
    pub envelope: VaultEnvelope,
    pub payload_nonce_b64: String,
    pub payload_ciphertext_b64: String,
}

pub fn random_key_256() -> Zeroizing<[u8; DEK_LEN]> {
    let mut key = Zeroizing::new([0u8; DEK_LEN]);
    OsRng.fill_bytes(&mut *key);
    key
}

pub fn random_nonce() -> [u8; NONCE_LEN] {
    let mut nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);
    nonce
}

pub fn random_salt() -> [u8; SALT_LEN] {
    let mut salt = [0u8; SALT_LEN];
    OsRng.fill_bytes(&mut salt);
    salt
}

pub fn derive_argon2id_kek(
    password: &str,
    salt: &[u8],
    params: Argon2Params,
) -> Result<Zeroizing<[u8; DEK_LEN]>, String> {
    let argon_params = Params::new(
        params.m_cost_kib,
        params.t_cost,
        params.p_cost,
        Some(DEK_LEN),
    )
    .map_err(|e| format!("invalid Argon2id params: {e}"))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);
    let mut kek = Zeroizing::new([0u8; DEK_LEN]);
    argon2
        .hash_password_into(password.as_bytes(), salt, &mut *kek)
        .map_err(|e| format!("Argon2id key derivation failed: {e}"))?;
    Ok(kek)
}

pub fn wrap_dek_keyring(
    service: String,
    account: String,
    keyring_kek: &[u8; DEK_LEN],
    dek: &[u8; DEK_LEN],
) -> Result<VaultEnvelope, String> {
    let nonce = random_nonce();
    let ciphertext = aead_encrypt(keyring_kek, &nonce, dek, AAD_DEK_KEYRING)?;
    Ok(VaultEnvelope::Keyring {
        service,
        account,
        wrapped_dek_nonce_b64: BASE64.encode(nonce),
        wrapped_dek_ciphertext_b64: BASE64.encode(ciphertext),
    })
}

pub fn unwrap_dek_keyring(
    keyring_kek: &[u8],
    wrapped_nonce_b64: &str,
    wrapped_ciphertext_b64: &str,
) -> Result<Zeroizing<[u8; DEK_LEN]>, String> {
    if keyring_kek.len() != DEK_LEN {
        return Err("keyring KEK has invalid length".to_owned());
    }
    let mut kek = Zeroizing::new([0u8; DEK_LEN]);
    kek.copy_from_slice(keyring_kek);
    let nonce = decode_fixed::<NONCE_LEN>(wrapped_nonce_b64, "wrapped DEK nonce")?;
    let ciphertext = BASE64
        .decode(wrapped_ciphertext_b64)
        .map_err(|e| format!("invalid wrapped DEK base64: {e}"))?;
    let plain = Zeroizing::new(aead_decrypt(&kek, &nonce, &ciphertext, AAD_DEK_KEYRING)?);
    let mut dek = Zeroizing::new([0u8; DEK_LEN]);
    if plain.len() != DEK_LEN {
        return Err("unwrapped DEK length mismatch".to_owned());
    }
    dek.copy_from_slice(&plain);
    Ok(dek)
}

pub fn wrap_dek_argon2id(
    password: &str,
    params: Argon2Params,
    dek: &[u8; DEK_LEN],
) -> Result<VaultEnvelope, String> {
    let salt = random_salt();
    let kek = derive_argon2id_kek(password, &salt, params)?;
    let nonce = random_nonce();
    let ciphertext = aead_encrypt(&kek, &nonce, dek, AAD_DEK_ARGON2)?;
    Ok(VaultEnvelope::Argon2id {
        params,
        salt_b64: BASE64.encode(salt),
        wrapped_dek_nonce_b64: BASE64.encode(nonce),
        wrapped_dek_ciphertext_b64: BASE64.encode(ciphertext),
    })
}

pub fn unwrap_dek_argon2id(
    password: &str,
    params: Argon2Params,
    salt_b64: &str,
    wrapped_nonce_b64: &str,
    wrapped_ciphertext_b64: &str,
) -> Result<Zeroizing<[u8; DEK_LEN]>, String> {
    let salt = BASE64
        .decode(salt_b64)
        .map_err(|e| format!("invalid Argon2id salt base64: {e}"))?;
    let kek = derive_argon2id_kek(password, &salt, params)?;
    let nonce = decode_fixed::<NONCE_LEN>(wrapped_nonce_b64, "wrapped DEK nonce")?;
    let ciphertext = BASE64
        .decode(wrapped_ciphertext_b64)
        .map_err(|e| format!("invalid wrapped DEK base64: {e}"))?;
    let plain = Zeroizing::new(aead_decrypt(&kek, &nonce, &ciphertext, AAD_DEK_ARGON2)?);
    let mut dek = Zeroizing::new([0u8; DEK_LEN]);
    if plain.len() != DEK_LEN {
        return Err("unwrapped DEK length mismatch".to_owned());
    }
    dek.copy_from_slice(&plain);
    Ok(dek)
}

pub fn encrypt_payload(dek: &[u8; DEK_LEN], plaintext: &[u8]) -> Result<(String, String), String> {
    let nonce = random_nonce();
    let ciphertext = aead_encrypt(dek, &nonce, plaintext, AAD_PAYLOAD)?;
    Ok((BASE64.encode(nonce), BASE64.encode(ciphertext)))
}

pub fn decrypt_payload(
    dek: &[u8; DEK_LEN],
    nonce_b64: &str,
    ciphertext_b64: &str,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let nonce = decode_fixed::<NONCE_LEN>(nonce_b64, "payload nonce")?;
    let ciphertext = BASE64
        .decode(ciphertext_b64)
        .map_err(|e| format!("invalid payload ciphertext base64: {e}"))?;
    aead_decrypt(dek, &nonce, &ciphertext, AAD_PAYLOAD).map(Zeroizing::new)
}

fn aead_encrypt(
    key: &[u8; DEK_LEN],
    nonce: &[u8; NONCE_LEN],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, String> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|e| format!("cipher init error: {e}"))?;
    cipher
        .encrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| "AES-256-GCM encryption failed".to_owned())
}

fn aead_decrypt(
    key: &[u8; DEK_LEN],
    nonce: &[u8; NONCE_LEN],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, String> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|e| format!("cipher init error: {e}"))?;
    cipher
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| "AES-256-GCM authentication failed".to_owned())
}

fn decode_fixed<const N: usize>(b64: &str, label: &str) -> Result<[u8; N], String> {
    let bytes = BASE64
        .decode(b64)
        .map_err(|e| format!("invalid {label} base64: {e}"))?;
    bytes
        .try_into()
        .map_err(|_| format!("invalid {label} length (expected {N} bytes)"))
}
