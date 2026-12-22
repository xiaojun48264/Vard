//! Built-in RFC 6238 TOTP (Time-Based One-Time Password) generator and SSH MFA bridge.
//!
//! Supports HMAC-SHA1 (RFC 6238 default), HMAC-SHA256, and HMAC-SHA512 over Base32 or raw
//! shared secrets, with redacting `Debug` and zeroize-on-drop secret storage.

use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use data_encoding::BASE32_NOPAD;
use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use zeroize::{Zeroize, Zeroizing};

use crate::error::SshError;

/// Hash algorithm used by RFC 6238 TOTP.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum TotpAlgorithm {
    #[default]
    Sha1,
    Sha256,
    Sha512,
}

/// Shared TOTP secret key bytes with redacting `Debug` and zeroization on drop.
#[derive(Clone, PartialEq, Eq)]
pub struct TotpSecret {
    bytes: Vec<u8>,
}

impl TotpSecret {
    /// Creates a `TotpSecret` from raw shared-key bytes.
    pub fn from_bytes(bytes: Vec<u8>) -> Self {
        Self { bytes }
    }

    /// Parses a Base32-encoded TOTP secret (case-insensitive; ignores spaces, hyphens, and `=` padding).
    pub fn from_base32(encoded: &str) -> Result<Self, SshError> {
        let normalized = Zeroizing::new(
            encoded
                .chars()
                .filter(|ch| !ch.is_whitespace() && *ch != '-' && *ch != '=')
                .map(|ch| ch.to_ascii_uppercase())
                .collect::<String>(),
        );

        if normalized.is_empty() {
            return Err(SshError::InvalidTotpConfig(
                "TOTP Base32 secret must not be empty".to_owned(),
            ));
        }

        let bytes = BASE32_NOPAD
            .decode(normalized.as_bytes())
            .map_err(|err| SshError::InvalidTotpConfig(format!("invalid Base32 secret: {err}")))?;
        if bytes.is_empty() {
            return Err(SshError::InvalidTotpConfig(
                "decoded TOTP secret must not be empty".to_owned(),
            ));
        }
        Ok(Self { bytes })
    }

    /// Exposes the raw shared-key bytes for HMAC computation.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

impl Drop for TotpSecret {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

impl fmt::Debug for TotpSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TotpSecret(<redacted>)")
    }
}

/// RFC 6238 TOTP configuration (secret, digit count, step period, and HMAC algorithm).
#[derive(Clone, PartialEq, Eq)]
pub struct TotpConfig {
    pub secret: TotpSecret,
    pub digits: u32,
    pub period_secs: u64,
    pub algorithm: TotpAlgorithm,
}

impl TotpConfig {
    /// Standard 6-digit, 30-second HMAC-SHA1 TOTP configuration.
    pub fn new_sha1_6digit(secret: TotpSecret) -> Self {
        Self {
            secret,
            digits: 6,
            period_secs: 30,
            algorithm: TotpAlgorithm::Sha1,
        }
    }

    /// Generates the RFC 6238 TOTP code for the given Unix timestamp (seconds since epoch).
    pub fn generate_at(&self, unix_timestamp_secs: u64) -> Result<String, SshError> {
        if self.secret.as_bytes().is_empty() {
            return Err(SshError::InvalidTotpConfig(
                "TOTP secret must not be empty".to_owned(),
            ));
        }
        if self.period_secs == 0 {
            return Err(SshError::InvalidTotpConfig(
                "TOTP period_secs must be greater than zero".to_owned(),
            ));
        }
        if !(6..=8).contains(&self.digits) {
            return Err(SshError::InvalidTotpConfig(format!(
                "TOTP digits must be between 6 and 8 (got {})",
                self.digits
            )));
        }

        let counter = unix_timestamp_secs / self.period_secs;
        let counter_bytes = counter.to_be_bytes();
        let digest = compute_hmac(self.algorithm, self.secret.as_bytes(), &counter_bytes)?;

        // RFC 4226 §5.4 dynamic truncation.
        let offset = usize::from(digest[digest.len() - 1] & 0x0f);
        let binary = u32::from_be_bytes([
            digest[offset] & 0x7f,
            digest[offset + 1],
            digest[offset + 2],
            digest[offset + 3],
        ]);
        let modulus = 10u32.pow(self.digits);
        let code = binary % modulus;
        let width = self.digits as usize;
        Ok(format!("{code:0width$}"))
    }

    /// Generates the RFC 6238 TOTP code for the current system wall-clock time.
    pub fn generate_now(&self) -> Result<String, SshError> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|err| SshError::InvalidTotpConfig(format!("system clock error: {err}")))?
            .as_secs();
        self.generate_at(now)
    }
}

impl fmt::Debug for TotpConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpConfig")
            .field("secret", &self.secret)
            .field("digits", &self.digits)
            .field("period_secs", &self.period_secs)
            .field("algorithm", &self.algorithm)
            .finish()
    }
}

/// How `ssh-core` satisfies an SSH TOTP verification step.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TotpAuthMode {
    /// Automatically computes the current RFC 6238 code from the configured secret.
    Auto(TotpConfig),
    /// Emits `AuthChallengeKind::Totp` over the `oneshot` handshake bridge for interactive entry.
    Interactive,
}

fn compute_hmac(alg: TotpAlgorithm, key: &[u8], msg: &[u8]) -> Result<Vec<u8>, SshError> {
    match alg {
        TotpAlgorithm::Sha1 => {
            let mut mac = Hmac::<Sha1>::new_from_slice(key)
                .map_err(|err| SshError::InvalidTotpConfig(err.to_string()))?;
            mac.update(msg);
            Ok(mac.finalize().into_bytes().to_vec())
        }
        TotpAlgorithm::Sha256 => {
            let mut mac = Hmac::<Sha256>::new_from_slice(key)
                .map_err(|err| SshError::InvalidTotpConfig(err.to_string()))?;
            mac.update(msg);
            Ok(mac.finalize().into_bytes().to_vec())
        }
        TotpAlgorithm::Sha512 => {
            let mut mac = Hmac::<Sha512>::new_from_slice(key)
                .map_err(|err| SshError::InvalidTotpConfig(err.to_string()))?;
            mac.update(msg);
            Ok(mac.finalize().into_bytes().to_vec())
        }
    }
}
