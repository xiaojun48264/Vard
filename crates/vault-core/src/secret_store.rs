//! `SecretStore` adapter seam isolating OS Keyring access (`ADR-0005`).

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use parking_lot::Mutex;
use thiserror::Error;
use zeroize::Zeroizing;

/// Errors raised by a `SecretStore` backend.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SecretStoreError {
    #[error("OS keyring is unavailable: {0}")]
    Unavailable(String),
    #[error("secret not found for service `{service}` account `{account}`")]
    NotFound { service: String, account: String },
    #[error("secret store backend error: {0}")]
    Backend(String),
}

/// Thin adapter seam over OS credential storage (production: `keyring`; tests: `InMemorySecretStore`).
pub trait SecretStore: Send + Sync {
    fn get_secret(
        &self,
        service: &str,
        account: &str,
    ) -> Result<Zeroizing<Vec<u8>>, SecretStoreError>;
    fn set_secret(
        &self,
        service: &str,
        account: &str,
        secret: &[u8],
    ) -> Result<(), SecretStoreError>;
    fn delete_secret(&self, service: &str, account: &str) -> Result<(), SecretStoreError>;
}

/// Production OS Keyring adapter backed by the `keyring` crate.
#[derive(Debug, Default, Clone, Copy)]
pub struct OsKeyringSecretStore;

impl OsKeyringSecretStore {
    pub fn new() -> Self {
        Self
    }

    fn map_err(err: keyring::Error, service: &str, account: &str) -> SecretStoreError {
        match err {
            keyring::Error::NoEntry => SecretStoreError::NotFound {
                service: service.to_owned(),
                account: account.to_owned(),
            },
            keyring::Error::NoStorageAccess(e) | keyring::Error::PlatformFailure(e) => {
                SecretStoreError::Unavailable(e.to_string())
            }
            other => SecretStoreError::Backend(other.to_string()),
        }
    }
}

impl SecretStore for OsKeyringSecretStore {
    fn get_secret(
        &self,
        service: &str,
        account: &str,
    ) -> Result<Zeroizing<Vec<u8>>, SecretStoreError> {
        let entry = keyring::Entry::new(service, account)
            .map_err(|e| Self::map_err(e, service, account))?;
        let encoded = Zeroizing::new(
            entry
                .get_password()
                .map_err(|e| Self::map_err(e, service, account))?,
        );
        BASE64
            .decode(encoded.as_bytes())
            .map(Zeroizing::new)
            .map_err(|e| SecretStoreError::Backend(format!("corrupt keyring payload: {e}")))
    }

    fn set_secret(
        &self,
        service: &str,
        account: &str,
        secret: &[u8],
    ) -> Result<(), SecretStoreError> {
        let entry = keyring::Entry::new(service, account)
            .map_err(|e| Self::map_err(e, service, account))?;
        let encoded = Zeroizing::new(BASE64.encode(secret));
        entry
            .set_password(&encoded)
            .map_err(|e| Self::map_err(e, service, account))
    }

    fn delete_secret(&self, service: &str, account: &str) -> Result<(), SecretStoreError> {
        let entry = keyring::Entry::new(service, account)
            .map_err(|e| Self::map_err(e, service, account))?;
        match entry.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(Self::map_err(e, service, account)),
        }
    }
}

type SecretEntryMap = HashMap<(String, String), Zeroizing<Vec<u8>>>;

/// Deterministic in-memory `SecretStore` adapter for unit and integration tests (`ADR-0005`).
#[derive(Debug)]
pub struct InMemorySecretStore {
    entries: Mutex<SecretEntryMap>,
    available: AtomicBool,
    unavailable_reason: Mutex<String>,
}

impl Default for InMemorySecretStore {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemorySecretStore {
    pub fn new() -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
            available: AtomicBool::new(true),
            unavailable_reason: Mutex::new("headless environment without OS keyring".to_owned()),
        }
    }

    /// Creates an adapter simulating a headless environment where no OS keyring is accessible.
    pub fn unavailable(reason: impl Into<String>) -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
            available: AtomicBool::new(false),
            unavailable_reason: Mutex::new(reason.into()),
        }
    }

    /// Toggles keyring availability dynamically during tests.
    pub fn set_available(&self, available: bool) {
        self.available.store(available, Ordering::Release);
    }

    fn check_available(&self) -> Result<(), SecretStoreError> {
        if self.available.load(Ordering::Acquire) {
            Ok(())
        } else {
            Err(SecretStoreError::Unavailable(
                self.unavailable_reason.lock().clone(),
            ))
        }
    }
}

impl SecretStore for InMemorySecretStore {
    fn get_secret(
        &self,
        service: &str,
        account: &str,
    ) -> Result<Zeroizing<Vec<u8>>, SecretStoreError> {
        self.check_available()?;
        let guard = self.entries.lock();
        guard
            .get(&(service.to_owned(), account.to_owned()))
            .cloned()
            .ok_or_else(|| SecretStoreError::NotFound {
                service: service.to_owned(),
                account: account.to_owned(),
            })
    }

    fn set_secret(
        &self,
        service: &str,
        account: &str,
        secret: &[u8],
    ) -> Result<(), SecretStoreError> {
        self.check_available()?;
        self.entries.lock().insert(
            (service.to_owned(), account.to_owned()),
            Zeroizing::new(secret.to_vec()),
        );
        Ok(())
    }

    fn delete_secret(&self, service: &str, account: &str) -> Result<(), SecretStoreError> {
        self.check_available()?;
        self.entries
            .lock()
            .remove(&(service.to_owned(), account.to_owned()));
        Ok(())
    }
}
