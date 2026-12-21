//! Narrow `VaultHost` seam, read-only **Vault** / **Host** projections, and persistence targets
//! (`ADR-0002`, `ADR-0003`, `ADR-0005`).

use std::fmt;

use crate::{Environment, HostId};

/// Unlock mode governing how the **Vault** DEK is wrapped.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum VaultUnlockMode {
    Keyring,
    Argon2id,
}

/// Observable lock/unlock lifecycle state of the local **Vault**.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VaultLockState {
    Unlocked { mode: VaultUnlockMode },
    Locked { mode: VaultUnlockMode },
    KeyringUnavailableFallbackRequired { reason: String },
}

impl VaultLockState {
    pub fn is_unlocked(&self) -> bool {
        matches!(self, Self::Unlocked { .. })
    }
}

/// Provenance of a merged **Host** entry (`ADR-0002`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HostSource {
    /// Defined exclusively in the encrypted **Vault**.
    Vault,
    /// Imported read-only from `~/.ssh/config`.
    SshConfigReadOnly,
    /// Present in `~/.ssh/config` with **Vault** override fields taking precedence.
    VaultOverridingSshConfig,
}

/// Read-only **Host** summary projection shared across Tier-2 features.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostSummary {
    pub host_id: HostId,
    pub alias: String,
    pub label: String,
    pub hostname: String,
    pub port: u16,
    pub user: Option<String>,
    pub environment: Environment,
    pub jump_chain: Vec<String>,
    pub tags: Vec<String>,
    pub source: HostSource,
}

/// Read-only **Vault** status projection exposed to UI shells and Tier-2 features.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultStatusProjection {
    pub lock_state: VaultLockState,
    pub host_count: usize,
    pub snippet_count: usize,
    pub tunnel_count: usize,
    pub ssh_config_diagnostics: Vec<String>,
    pub managed_export_enabled: bool,
    pub managed_include_configured: bool,
    pub last_error: Option<String>,
}

/// Background persistence targets debounced during Phase 4 (`Persist`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PersistTarget {
    Layout,
    Vault,
    VardSshConfig,
}

/// Secret string wrapper for `AppCommand` payloads that redacts `Debug` output.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct RedactedString(String);

impl RedactedString {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    pub fn expose(&self) -> &str {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn push_str(&mut self, s: &str) {
        self.0.push_str(s);
    }

    pub fn pop(&mut self) -> Option<char> {
        self.0.pop()
    }

    pub fn clear(&mut self) {
        self.0.clear();
    }
}

impl fmt::Debug for RedactedString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RedactedString([REDACTED])")
    }
}

/// Narrow non-generic host interface for **Vault** status and dirty signaling (`ADR-0003`).
pub trait VaultHost {
    fn vault_status(&self) -> VaultStatusProjection;
    fn host_summaries(&self) -> Vec<HostSummary>;
    fn mark_vault_dirty(&mut self);
    fn mark_vard_ssh_config_dirty(&mut self);
}
