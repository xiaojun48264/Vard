//! Stateful **Vault** session handling unlock/lock, envelope switching, auto-lock zeroization,
//! encrypted backups, and atomic disk persistence.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use thiserror::Error;
use zeroize::Zeroizing;

use crate::atomic_io::atomic_write_private;
use crate::crypto::{
    Argon2Params, DEK_LEN, UnlockMode, VAULT_FILE_VERSION, VaultEnvelope, VaultFile,
    decrypt_payload, encrypt_payload, random_key_256, unwrap_dek_argon2id, unwrap_dek_keyring,
    wrap_dek_argon2id, wrap_dek_keyring,
};
use crate::model::{DEFAULT_ARGON2_AUTO_LOCK_TIMEOUT_SECS, VaultData};
use crate::secret_store::{SecretStore, SecretStoreError};

pub const DEFAULT_KEYRING_SERVICE: &str = "dev.vard.vault";
pub const DEFAULT_KEYRING_ACCOUNT: &str = "default-vault-kek";

#[derive(Debug, Error)]
pub enum VaultError {
    #[error("凭据库当前已锁定")]
    Locked,
    #[error("主密码错误或密钥信封已损坏")]
    InvalidPassword,
    #[error("系统钥匙串不可用，需要使用主密码降级解锁：{0}")]
    KeyringUnavailable(String),
    #[error("系统钥匙串错误：{0}")]
    SecretStore(#[from] SecretStoreError),
    #[error("加解密处理失败：{0}")]
    Crypto(String),
    #[error("凭据库数据格式错误：{0}")]
    Serialization(String),
    #[error("凭据库文件读写失败：{0}")]
    Io(#[from] std::io::Error),
    #[error("不支持的凭据库版本：{0}")]
    UnsupportedVersion(u32),
    #[error("主密码不能为空")]
    EmptyPassword,
}

impl VaultError {
    /// Returns a Simplified Chinese user-facing message free of raw English OS/JSON details.
    pub fn user_message(&self) -> String {
        match self {
            Self::Locked => "凭据库当前已锁定".to_owned(),
            Self::InvalidPassword => "主密码错误或密钥信封已损坏".to_owned(),
            Self::EmptyPassword => "主密码不能为空".to_owned(),
            Self::UnsupportedVersion(ver) => format!("不支持的凭据库版本（v{ver}）"),
            Self::KeyringUnavailable(_) => "系统钥匙串不可用，请使用主密码降级解锁".to_owned(),
            Self::SecretStore(_) => "系统安全存储访问失败，请检查系统钥匙串权限".to_owned(),
            Self::Crypto(_) => "凭据库加解密处理失败".to_owned(),
            Self::Serialization(_) => "凭据库数据格式无效或已损坏".to_owned(),
            Self::Io(io_err) => match io_err.kind() {
                std::io::ErrorKind::NotFound => "找不到凭据库文件或目标路径".to_owned(),
                std::io::ErrorKind::PermissionDenied => "没有权限读写凭据库文件".to_owned(),
                _ => "凭据库文件读写失败".to_owned(),
            },
        }
    }
}

/// Active unlocked secret material held in memory only while the **Vault** is unlocked.
struct UnlockedMaterial {
    dek: Zeroizing<[u8; DEK_LEN]>,
    data: VaultData,
}

/// Manages an encrypted on-disk **Vault** with envelope key wrapping (`Keyring` / `Argon2id`).
pub struct VaultSession {
    path: PathBuf,
    secret_store: Arc<dyn SecretStore>,
    keyring_service: String,
    keyring_account: String,
    file: VaultFile,
    unlocked: Option<UnlockedMaterial>,
    payload_dirty: bool,
    last_activity_secs: f64,
}

impl VaultSession {
    /// Initializes a brand-new Vault using the default OS Keyring envelope (`ADR-0005`).
    ///
    /// If the OS Keyring is unavailable, returns `Err(VaultError::KeyringUnavailable(_))`
    /// without writing plaintext to disk, allowing callers to fall back to `init_argon2id`.
    pub fn init_default(
        path: impl Into<PathBuf>,
        secret_store: Arc<dyn SecretStore>,
        now_secs: f64,
    ) -> Result<Self, VaultError> {
        let path = path.into();
        let service = DEFAULT_KEYRING_SERVICE.to_owned();
        let account = DEFAULT_KEYRING_ACCOUNT.to_owned();

        let keyring_kek = random_key_256();
        secret_store
            .set_secret(&service, &account, &*keyring_kek)
            .map_err(|e| match e {
                SecretStoreError::Unavailable(reason) => VaultError::KeyringUnavailable(reason),
                other => VaultError::SecretStore(other),
            })?;

        let dek = random_key_256();
        let envelope = wrap_dek_keyring(service.clone(), account.clone(), &keyring_kek, &dek)
            .map_err(VaultError::Crypto)?;

        let data = VaultData::default();
        let (payload_nonce_b64, payload_ciphertext_b64) = encrypt_vault_data(&dek, &data)?;

        let file = VaultFile {
            version: VAULT_FILE_VERSION,
            envelope,
            payload_nonce_b64,
            payload_ciphertext_b64,
        };

        let session = Self {
            path,
            secret_store,
            keyring_service: service,
            keyring_account: account,
            file,
            unlocked: Some(UnlockedMaterial { dek, data }),
            payload_dirty: false,
            last_activity_secs: now_secs,
        };
        session.write_file_atomic()?;
        Ok(session)
    }

    /// Initializes a brand-new Vault directly in `Argon2id` master-password mode
    /// (used for user opt-in or headless environments where OS Keyring is unavailable).
    pub fn init_argon2id(
        path: impl Into<PathBuf>,
        secret_store: Arc<dyn SecretStore>,
        password: &str,
        params: Argon2Params,
        now_secs: f64,
    ) -> Result<Self, VaultError> {
        if password.is_empty() {
            return Err(VaultError::EmptyPassword);
        }
        let path = path.into();
        let dek = random_key_256();
        let envelope = wrap_dek_argon2id(password, params, &dek).map_err(VaultError::Crypto)?;

        let mut data = VaultData::default();
        data.settings.auto_lock_timeout_secs = Some(DEFAULT_ARGON2_AUTO_LOCK_TIMEOUT_SECS);
        let (payload_nonce_b64, payload_ciphertext_b64) = encrypt_vault_data(&dek, &data)?;

        let file = VaultFile {
            version: VAULT_FILE_VERSION,
            envelope,
            payload_nonce_b64,
            payload_ciphertext_b64,
        };

        let session = Self {
            path,
            secret_store,
            keyring_service: DEFAULT_KEYRING_SERVICE.to_owned(),
            keyring_account: DEFAULT_KEYRING_ACCOUNT.to_owned(),
            file,
            unlocked: Some(UnlockedMaterial { dek, data }),
            payload_dirty: false,
            last_activity_secs: now_secs,
        };
        session.write_file_atomic()?;
        Ok(session)
    }

    /// Opens an existing Vault from disk.
    ///
    /// - In `Keyring` mode: unwraps the DEK transparently via `SecretStore` and unlocks immediately.
    /// - In `Argon2id` mode: loads the envelope in a locked state awaiting `unlock_with_password`.
    pub fn open(
        path: impl Into<PathBuf>,
        secret_store: Arc<dyn SecretStore>,
        now_secs: f64,
    ) -> Result<Self, VaultError> {
        let path = path.into();
        let raw = fs::read(&path)?;
        let file: VaultFile = serde_json::from_slice(&raw)
            .map_err(|e| VaultError::Serialization(format!("invalid vault file JSON: {e}")))?;
        if file.version != VAULT_FILE_VERSION {
            return Err(VaultError::UnsupportedVersion(file.version));
        }

        let (service, account) = match &file.envelope {
            VaultEnvelope::Keyring {
                service, account, ..
            } => (service.clone(), account.clone()),
            VaultEnvelope::Argon2id { .. } => (
                DEFAULT_KEYRING_SERVICE.to_owned(),
                DEFAULT_KEYRING_ACCOUNT.to_owned(),
            ),
        };

        let mut session = Self {
            path,
            secret_store,
            keyring_service: service,
            keyring_account: account,
            file,
            unlocked: None,
            payload_dirty: false,
            last_activity_secs: now_secs,
        };

        if session.mode() == UnlockMode::Keyring {
            session.unlock_via_keyring(now_secs)?;
        }

        Ok(session)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn mode(&self) -> UnlockMode {
        self.file.envelope.mode()
    }

    pub fn is_unlocked(&self) -> bool {
        self.unlocked.is_some()
    }

    /// Returns whether an active in-memory DEK is currently resident.
    pub fn has_active_dek(&self) -> bool {
        self.unlocked.is_some()
    }

    /// Returns whether in-memory `VaultData` has been mutated since the last encrypted snapshot.
    pub fn is_payload_dirty(&self) -> bool {
        self.payload_dirty && self.unlocked.is_some()
    }

    pub fn data(&self) -> Result<&VaultData, VaultError> {
        self.unlocked
            .as_ref()
            .map(|u| &u.data)
            .ok_or(VaultError::Locked)
    }

    pub fn data_mut(&mut self) -> Result<&mut VaultData, VaultError> {
        if self.unlocked.is_some() {
            self.payload_dirty = true;
        }
        self.unlocked
            .as_mut()
            .map(|u| &mut u.data)
            .ok_or(VaultError::Locked)
    }

    /// Encrypts the current in-memory `VaultData` into `self.file` without performing disk I/O
    /// or serialization.
    ///
    /// Safe to invoke immediately before [`Self::lock`] while an off-thread envelope switch is in
    /// flight so pre-lock edits are preserved in ciphertext with zero plaintext or DEK retained
    /// after locking.
    pub fn snapshot_encrypted_payload_in_memory(&mut self) -> Result<(), VaultError> {
        let unlocked = self.unlocked.as_ref().ok_or(VaultError::Locked)?;
        let (nonce_b64, ciphertext_b64) = encrypt_vault_data(&unlocked.dek, &unlocked.data)?;
        self.file.payload_nonce_b64 = nonce_b64;
        self.file.payload_ciphertext_b64 = ciphertext_b64;
        self.payload_dirty = false;
        Ok(())
    }

    /// Serializes the current `VaultFile` (committed envelope + already-encrypted payload bytes)
    /// without requiring an active DEK.
    pub fn serialize_current_file(&self) -> Result<Vec<u8>, VaultError> {
        serialize_vault_file(&self.file)
    }

    /// Encrypts the current in-memory `VaultData` into `self.file` and returns the serialized JSON
    /// bytes without performing any disk I/O (suitable for off-thread background persistence).
    pub fn snapshot_encrypted_bytes(&mut self) -> Result<Vec<u8>, VaultError> {
        self.snapshot_encrypted_payload_in_memory()?;
        self.serialize_current_file()
    }

    /// Encrypts current in-memory `VaultData` and atomically writes the Vault file (`0600`).
    pub fn save(&mut self) -> Result<(), VaultError> {
        let bytes = self.snapshot_encrypted_bytes()?;
        atomic_write_private(&self.path, &bytes)?;
        Ok(())
    }

    fn write_file_atomic(&self) -> Result<(), VaultError> {
        let bytes = serialize_vault_file(&self.file)?;
        atomic_write_private(&self.path, &bytes)?;
        Ok(())
    }

    /// Unlocks an OS Keyring-protected **Vault** via `SecretStore`.
    pub fn unlock_via_keyring(&mut self, now_secs: f64) -> Result<(), VaultError> {
        let (service, account, nonce_b64, ct_b64) = match &self.file.envelope {
            VaultEnvelope::Keyring {
                service,
                account,
                wrapped_dek_nonce_b64,
                wrapped_dek_ciphertext_b64,
            } => (
                service.as_str(),
                account.as_str(),
                wrapped_dek_nonce_b64.as_str(),
                wrapped_dek_ciphertext_b64.as_str(),
            ),
            VaultEnvelope::Argon2id { .. } => {
                return Err(VaultError::Crypto(
                    "cannot unlock Argon2id vault via keyring".to_owned(),
                ));
            }
        };

        let keyring_kek = self
            .secret_store
            .get_secret(service, account)
            .map_err(|e| match e {
                SecretStoreError::Unavailable(reason) => VaultError::KeyringUnavailable(reason),
                other => VaultError::SecretStore(other),
            })?;
        let dek =
            unwrap_dek_keyring(&keyring_kek, nonce_b64, ct_b64).map_err(VaultError::Crypto)?;
        let data = decrypt_vault_data(
            &dek,
            &self.file.payload_nonce_b64,
            &self.file.payload_ciphertext_b64,
        )?;
        self.unlocked = Some(UnlockedMaterial { dek, data });
        self.payload_dirty = false;
        self.last_activity_secs = now_secs;
        Ok(())
    }

    /// Returns the raw encrypted payload tuple `(payload_nonce_b64, payload_ciphertext_b64)`.
    /// Useful for verifying header-only envelope rewrites do not touch encrypted records.
    pub fn encrypted_payload_parts(&self) -> (&str, &str) {
        (
            &self.file.payload_nonce_b64,
            &self.file.payload_ciphertext_b64,
        )
    }

    /// Updates last user activity timestamp for auto-lock tracking.
    pub fn record_activity(&mut self, now_secs: f64) {
        self.last_activity_secs = now_secs;
    }

    /// Locks the Vault immediately, dropping and zeroizing the in-memory DEK and decrypted secrets.
    pub fn lock(&mut self) {
        // Dropping `UnlockedMaterial` zeroizes `Zeroizing<[u8; DEK_LEN]>` and `VaultData`.
        self.unlocked = None;
        self.payload_dirty = false;
    }

    /// Returns `true` if the Vault has exceeded its configured idle auto-lock timeout at `now_secs`
    /// without mutating or dropping the DEK (allowing callers to flush dirty encrypted bytes first).
    /// Applies to both OS Keyring and Argon2id unlock modes.
    pub fn should_auto_lock(&self, now_secs: f64) -> bool {
        let Some(timeout_secs) = self
            .unlocked
            .as_ref()
            .and_then(|u| u.data.settings.auto_lock_timeout_secs)
        else {
            return false;
        };
        if timeout_secs == 0 {
            return false;
        }
        (now_secs - self.last_activity_secs) >= timeout_secs as f64
    }

    /// Evaluates idle timeout against `now_secs`; returns `true` if the Vault was auto-locked.
    pub fn check_auto_lock(&mut self, now_secs: f64) -> bool {
        if self.should_auto_lock(now_secs) {
            self.lock();
            true
        } else {
            false
        }
    }

    /// Exports a portable, self-contained Argon2id + AES-256-GCM encrypted backup blob.
    pub fn export_encrypted_backup(
        &self,
        backup_password: &str,
        params: Argon2Params,
    ) -> Result<Vec<u8>, VaultError> {
        let unlocked = self.unlocked.as_ref().ok_or(VaultError::Locked)?;
        Self::export_encrypted_backup_from_data(&unlocked.data, backup_password, params)
    }

    /// Exports a portable, self-contained Argon2id + AES-256-GCM encrypted backup blob from a
    /// cloned `VaultData` snapshot (safe to execute off the UI thread).
    pub fn export_encrypted_backup_from_data(
        data: &VaultData,
        backup_password: &str,
        params: Argon2Params,
    ) -> Result<Vec<u8>, VaultError> {
        if backup_password.is_empty() {
            return Err(VaultError::EmptyPassword);
        }
        let backup_dek = random_key_256();
        let envelope =
            wrap_dek_argon2id(backup_password, params, &backup_dek).map_err(VaultError::Crypto)?;
        let (payload_nonce_b64, payload_ciphertext_b64) = encrypt_vault_data(&backup_dek, data)?;
        let backup_file = VaultFile {
            version: VAULT_FILE_VERSION,
            envelope,
            payload_nonce_b64,
            payload_ciphertext_b64,
        };
        serialize_vault_file(&backup_file)
    }

    /// Decrypts a portable password-encrypted Vault backup without requiring OS Keyring access.
    pub fn import_encrypted_backup(
        bytes: &[u8],
        backup_password: &str,
    ) -> Result<VaultData, VaultError> {
        let file: VaultFile = serde_json::from_slice(bytes)
            .map_err(|_| VaultError::Serialization("备份文件格式无效或已损坏".to_owned()))?;
        if file.version != VAULT_FILE_VERSION {
            return Err(VaultError::UnsupportedVersion(file.version));
        }
        let VaultEnvelope::Argon2id {
            params,
            salt_b64,
            wrapped_dek_nonce_b64,
            wrapped_dek_ciphertext_b64,
        } = &file.envelope
        else {
            return Err(VaultError::Crypto(
                "备份文件格式不受支持，请选择密码加密的便携备份文件".to_owned(),
            ));
        };
        let dek = unwrap_dek_argon2id(
            backup_password,
            *params,
            salt_b64,
            wrapped_dek_nonce_b64,
            wrapped_dek_ciphertext_b64,
        )
        .map_err(|_| VaultError::InvalidPassword)?;
        decrypt_vault_data(&dek, &file.payload_nonce_b64, &file.payload_ciphertext_b64)
            .map_err(|_| VaultError::InvalidPassword)
    }

    /// Unlocks an Argon2id-protected Vault using the master password.
    pub fn unlock_with_password(
        &mut self,
        password: &str,
        now_secs: f64,
    ) -> Result<(), VaultError> {
        let (params, salt_b64, nonce_b64, ct_b64) = match &self.file.envelope {
            VaultEnvelope::Argon2id {
                params,
                salt_b64,
                wrapped_dek_nonce_b64,
                wrapped_dek_ciphertext_b64,
            } => (
                *params,
                salt_b64.as_str(),
                wrapped_dek_nonce_b64.as_str(),
                wrapped_dek_ciphertext_b64.as_str(),
            ),
            VaultEnvelope::Keyring { .. } => {
                return self.unlock_via_keyring(now_secs);
            }
        };

        let dek = unwrap_dek_argon2id(password, params, salt_b64, nonce_b64, ct_b64)
            .map_err(|_| VaultError::InvalidPassword)?;
        let data = decrypt_vault_data(
            &dek,
            &self.file.payload_nonce_b64,
            &self.file.payload_ciphertext_b64,
        )
        .map_err(|_| VaultError::InvalidPassword)?;
        self.unlocked = Some(UnlockedMaterial { dek, data });
        self.payload_dirty = false;
        self.last_activity_secs = now_secs;
        Ok(())
    }

    /// Switches envelope mode to `Argon2id` master password, rewriting ONLY the envelope header
    /// when `VaultData` is already persisted (`ADR-0005`), or re-encrypting dirty in-memory edits
    /// first so disk never receives stale payload ciphertext.
    pub fn switch_to_argon2id(
        &mut self,
        password: &str,
        params: Argon2Params,
    ) -> Result<(), VaultError> {
        if password.is_empty() {
            return Err(VaultError::EmptyPassword);
        }
        let dek = {
            let unlocked = self.unlocked.as_ref().ok_or(VaultError::Locked)?;
            Zeroizing::new(*unlocked.dek)
        };
        let new_envelope = wrap_dek_argon2id(password, params, &dek).map_err(VaultError::Crypto)?;
        let prev_keyring = match &self.file.envelope {
            VaultEnvelope::Keyring {
                service, account, ..
            } => Some((service.clone(), account.clone())),
            VaultEnvelope::Argon2id { .. } => None,
        };

        let old_payload = if self.payload_dirty {
            let unlocked = self.unlocked.as_ref().ok_or(VaultError::Locked)?;
            let (nonce_b64, ciphertext_b64) = encrypt_vault_data(&unlocked.dek, &unlocked.data)?;
            let old_nonce = std::mem::replace(&mut self.file.payload_nonce_b64, nonce_b64);
            let old_ct = std::mem::replace(&mut self.file.payload_ciphertext_b64, ciphertext_b64);
            Some((old_nonce, old_ct))
        } else {
            None
        };

        let old_envelope = std::mem::replace(&mut self.file.envelope, new_envelope);
        if let Err(err) = self.write_file_atomic() {
            self.file.envelope = old_envelope;
            if let Some((old_nonce, old_ct)) = old_payload {
                self.file.payload_nonce_b64 = old_nonce;
                self.file.payload_ciphertext_b64 = old_ct;
            }
            return Err(err);
        }
        self.payload_dirty = false;

        if let Some((service, account)) = prev_keyring {
            let _ = self.secret_store.delete_secret(&service, &account);
        }
        Ok(())
    }

    /// Switches envelope mode back to OS `Keyring`, rewriting ONLY the envelope header when
    /// `VaultData` is already persisted (`ADR-0005`), or re-encrypting dirty in-memory edits
    /// first so disk never receives stale payload ciphertext.
    ///
    /// On disk write failure, rolls back both the in-memory envelope and the OS keyring entry
    /// (restoring any previous keyring secret or deleting the newly inserted one).
    pub fn switch_to_keyring(&mut self) -> Result<(), VaultError> {
        let dek = {
            let unlocked = self.unlocked.as_ref().ok_or(VaultError::Locked)?;
            Zeroizing::new(*unlocked.dek)
        };

        let prev_secret = match self
            .secret_store
            .get_secret(&self.keyring_service, &self.keyring_account)
        {
            Ok(secret) => Some(secret),
            Err(SecretStoreError::NotFound { .. }) => None,
            Err(SecretStoreError::Unavailable(reason)) => {
                return Err(VaultError::KeyringUnavailable(reason));
            }
            Err(other) => return Err(VaultError::SecretStore(other)),
        };

        let keyring_kek = random_key_256();
        self.secret_store
            .set_secret(&self.keyring_service, &self.keyring_account, &*keyring_kek)
            .map_err(|e| match e {
                SecretStoreError::Unavailable(reason) => VaultError::KeyringUnavailable(reason),
                other => VaultError::SecretStore(other),
            })?;

        let rollback_keyring = |store: &Arc<dyn SecretStore>,
                                service: &str,
                                account: &str,
                                prev: Option<&Zeroizing<Vec<u8>>>| {
            if let Some(previous) = prev {
                let _ = store.set_secret(service, account, previous);
            } else {
                let _ = store.delete_secret(service, account);
            }
        };

        let new_envelope = match wrap_dek_keyring(
            self.keyring_service.clone(),
            self.keyring_account.clone(),
            &keyring_kek,
            &dek,
        ) {
            Ok(env) => env,
            Err(err) => {
                rollback_keyring(
                    &self.secret_store,
                    &self.keyring_service,
                    &self.keyring_account,
                    prev_secret.as_ref(),
                );
                return Err(VaultError::Crypto(err));
            }
        };

        let old_payload = if self.payload_dirty {
            let unlocked = self.unlocked.as_ref().ok_or(VaultError::Locked)?;
            match encrypt_vault_data(&unlocked.dek, &unlocked.data) {
                Ok((nonce_b64, ciphertext_b64)) => {
                    let old_nonce = std::mem::replace(&mut self.file.payload_nonce_b64, nonce_b64);
                    let old_ct =
                        std::mem::replace(&mut self.file.payload_ciphertext_b64, ciphertext_b64);
                    Some((old_nonce, old_ct))
                }
                Err(err) => {
                    rollback_keyring(
                        &self.secret_store,
                        &self.keyring_service,
                        &self.keyring_account,
                        prev_secret.as_ref(),
                    );
                    return Err(err);
                }
            }
        } else {
            None
        };

        let old_envelope = std::mem::replace(&mut self.file.envelope, new_envelope);
        if let Err(err) = self.write_file_atomic() {
            self.file.envelope = old_envelope;
            if let Some((old_nonce, old_ct)) = old_payload {
                self.file.payload_nonce_b64 = old_nonce;
                self.file.payload_ciphertext_b64 = old_ct;
            }
            rollback_keyring(
                &self.secret_store,
                &self.keyring_service,
                &self.keyring_account,
                prev_secret.as_ref(),
            );
            return Err(err);
        }
        self.payload_dirty = false;
        Ok(())
    }

    /// Snapshots the latest encrypted payload (re-encrypting in memory if `payload_dirty` is set)
    /// and produces a `Send`-able [`EnvelopeSwitchContext`] so heavy `Argon2id` KDF, OS keyring
    /// IPC, and atomic disk persistence can run completely off the Rune UI thread (Red Line #4).
    pub fn prepare_envelope_switch(&mut self) -> Result<EnvelopeSwitchContext, VaultError> {
        if self.payload_dirty {
            let unlocked = self.unlocked.as_ref().ok_or(VaultError::Locked)?;
            let (nonce_b64, ciphertext_b64) = encrypt_vault_data(&unlocked.dek, &unlocked.data)?;
            self.file.payload_nonce_b64 = nonce_b64;
            self.file.payload_ciphertext_b64 = ciphertext_b64;
            self.payload_dirty = false;
        }
        let dek = {
            let unlocked = self.unlocked.as_ref().ok_or(VaultError::Locked)?;
            Zeroizing::new(*unlocked.dek)
        };
        Ok(EnvelopeSwitchContext {
            path: self.path.clone(),
            secret_store: Arc::clone(&self.secret_store),
            keyring_service: self.keyring_service.clone(),
            keyring_account: self.keyring_account.clone(),
            file: self.file.clone(),
            dek,
        })
    }

    /// Commits a new [`VaultEnvelope`] returned by a completed off-thread [`EnvelopeSwitchContext`]
    /// operation back onto this `VaultSession`.
    pub fn commit_envelope_switch(&mut self, new_envelope: VaultEnvelope) {
        self.file.envelope = new_envelope;
    }
}

/// Self-contained off-thread context for executing `switch_to_argon2id` / `switch_to_keyring`
/// without blocking the Rune GPU UI thread (`Red Line #4`, `ADR-0005`).
pub struct EnvelopeSwitchContext {
    path: PathBuf,
    secret_store: Arc<dyn SecretStore>,
    keyring_service: String,
    keyring_account: String,
    file: VaultFile,
    dek: Zeroizing<[u8; DEK_LEN]>,
}

impl EnvelopeSwitchContext {
    pub fn execute_switch_to_argon2id(
        mut self,
        password: &str,
        params: Argon2Params,
    ) -> Result<VaultEnvelope, VaultError> {
        if password.is_empty() {
            return Err(VaultError::EmptyPassword);
        }
        let new_envelope =
            wrap_dek_argon2id(password, params, &self.dek).map_err(VaultError::Crypto)?;
        let prev_keyring = match &self.file.envelope {
            VaultEnvelope::Keyring {
                service, account, ..
            } => Some((service.clone(), account.clone())),
            VaultEnvelope::Argon2id { .. } => None,
        };
        self.file.envelope = new_envelope.clone();
        let bytes = serialize_vault_file(&self.file)?;
        atomic_write_private(&self.path, &bytes)?;
        if let Some((service, account)) = prev_keyring {
            let _ = self.secret_store.delete_secret(&service, &account);
        }
        Ok(new_envelope)
    }

    pub fn execute_switch_to_keyring(mut self) -> Result<VaultEnvelope, VaultError> {
        let prev_secret = match self
            .secret_store
            .get_secret(&self.keyring_service, &self.keyring_account)
        {
            Ok(secret) => Some(secret),
            Err(SecretStoreError::NotFound { .. }) => None,
            Err(SecretStoreError::Unavailable(reason)) => {
                return Err(VaultError::KeyringUnavailable(reason));
            }
            Err(other) => return Err(VaultError::SecretStore(other)),
        };

        let keyring_kek = random_key_256();
        self.secret_store
            .set_secret(&self.keyring_service, &self.keyring_account, &*keyring_kek)
            .map_err(|e| match e {
                SecretStoreError::Unavailable(reason) => VaultError::KeyringUnavailable(reason),
                other => VaultError::SecretStore(other),
            })?;

        let rollback_keyring = |store: &Arc<dyn SecretStore>,
                                service: &str,
                                account: &str,
                                prev: Option<&Zeroizing<Vec<u8>>>| {
            if let Some(previous) = prev {
                let _ = store.set_secret(service, account, previous);
            } else {
                let _ = store.delete_secret(service, account);
            }
        };

        let new_envelope = match wrap_dek_keyring(
            self.keyring_service.clone(),
            self.keyring_account.clone(),
            &keyring_kek,
            &self.dek,
        ) {
            Ok(env) => env,
            Err(err) => {
                rollback_keyring(
                    &self.secret_store,
                    &self.keyring_service,
                    &self.keyring_account,
                    prev_secret.as_ref(),
                );
                return Err(VaultError::Crypto(err));
            }
        };

        self.file.envelope = new_envelope.clone();
        let bytes = match serialize_vault_file(&self.file) {
            Ok(b) => b,
            Err(err) => {
                rollback_keyring(
                    &self.secret_store,
                    &self.keyring_service,
                    &self.keyring_account,
                    prev_secret.as_ref(),
                );
                return Err(err);
            }
        };
        if let Err(err) = atomic_write_private(&self.path, &bytes) {
            rollback_keyring(
                &self.secret_store,
                &self.keyring_service,
                &self.keyring_account,
                prev_secret.as_ref(),
            );
            return Err(err.into());
        }
        Ok(new_envelope)
    }
}

fn serialize_vault_file(file: &VaultFile) -> Result<Vec<u8>, VaultError> {
    serde_json::to_vec_pretty(file)
        .map_err(|e| VaultError::Serialization(format!("failed to serialize vault file: {e}")))
}

fn encrypt_vault_data(
    dek: &[u8; DEK_LEN],
    data: &VaultData,
) -> Result<(String, String), VaultError> {
    let plaintext = Zeroizing::new(serde_json::to_vec(data).map_err(|e| {
        VaultError::Serialization(format!("failed to serialize vault payload: {e}"))
    })?);
    encrypt_payload(dek, &plaintext).map_err(VaultError::Crypto)
}

fn decrypt_vault_data(
    dek: &[u8; DEK_LEN],
    nonce_b64: &str,
    ciphertext_b64: &str,
) -> Result<VaultData, VaultError> {
    let plaintext = decrypt_payload(dek, nonce_b64, ciphertext_b64).map_err(VaultError::Crypto)?;
    serde_json::from_slice(&plaintext)
        .map_err(|e| VaultError::Serialization(format!("failed to deserialize vault payload: {e}")))
}
