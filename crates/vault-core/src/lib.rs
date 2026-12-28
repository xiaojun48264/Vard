//! Encrypted local **Vault** (AES-256-GCM + OS Keyring / Argon2id envelope) and read-only
//! `~/.ssh/config` import with opt-in managed `~/.ssh/config.d/vard.conf` export.
//!
//! Design invariants:
//! - ADR-0002: Vault is the sole source of truth; `~/.ssh/config` is strictly read-only.
//! - ADR-0005: Default random 256-bit DEK wrapped by OS Keyring secret via `SecretStore` adapter,
//!   with seamless header-only switching to/from `Argon2id` master password and headless fallback.

#![forbid(unsafe_code)]

pub mod atomic_io;
pub mod client_import;
pub mod crypto;
pub mod model;
pub mod secret_store;
pub mod ssh_config;
pub mod sync;
pub mod vault;

pub use app_kernel::HostSource;
pub use atomic_io::atomic_write_private;
pub use client_import::{
    ClientImportApplySummary, ClientImportConflictPolicy, ClientImportReport, ClientImportSource,
    ImportCredentialStatus, ImportedHost, ImportedTunnel, alias_conflicts_with_vault,
    apply_client_import, existing_alias_set, parse_client_import_directory,
    parse_finalshell_directory, parse_xshell_directory,
};
pub use crypto::{Argon2Params, UnlockMode, VaultEnvelope, VaultFile};
pub use model::{
    DEFAULT_ARGON2_AUTO_LOCK_TIMEOUT_SECS, GroupId, HostGroup, SecretString, SnippetId,
    SnippetRecord, TunnelId, TunnelKind, TunnelRecord, VaultAiSettings, VaultData, VaultHostEntry,
    VaultProxyConfig, VaultSettings,
};
pub use secret_store::{InMemorySecretStore, OsKeyringSecretStore, SecretStore, SecretStoreError};
pub use ssh_config::{
    ImportedSshHost, MANAGED_VARD_CONF_HEADER, MANAGED_VARD_CONF_REL_PATH, ManagedExportReport,
    MergedHost, SUGGESTED_INCLUDE_DIRECTIVE, SshConfigDiagnostic, SshConfigImportResult,
    check_ssh_config_includes_vard, export_managed_ssh_config_atomic, import_ssh_config_readonly,
    merge_vault_and_ssh_hosts, render_managed_ssh_config,
};
pub use vault::{
    DEFAULT_KEYRING_ACCOUNT, DEFAULT_KEYRING_SERVICE, EnvelopeSwitchContext, VaultError,
    VaultSession,
};
pub use zeroize::Zeroizing;
