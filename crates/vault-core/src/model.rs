//! Canonical **Vault** domain models (`GLOSSARY.md`: Host, Environment, Jump Chain, Snippet, Tunnel).

use std::fmt;

use app_kernel::{Environment, HostAuthMode, HostId};
pub use app_kernel::{GroupId, SnippetId, TunnelId};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Sensitive string wrapper that redacts `Debug` output and zeroizes memory on drop.
#[derive(Clone, PartialEq, Eq, Default, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(transparent)]
pub struct SecretString(String);

impl SecretString {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    pub fn expose(&self) -> &str {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretString([REDACTED])")
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostGroup {
    pub id: GroupId,
    pub name: String,
    pub parent_id: Option<GroupId>,
}

/// Host entry stored in the encrypted **Vault** (primary source of truth per ADR-0002).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultHostEntry {
    #[serde(with = "host_id_serde")]
    pub id: HostId,
    /// OpenSSH `Host` alias / unique key used to correlate overrides with `~/.ssh/config`.
    pub alias: String,
    pub label: Option<String>,
    /// Target hostname or IP. When empty on an override entry, inherits from `~/.ssh/config`.
    pub hostname: String,
    /// Explicit port override; `None` inherits from `~/.ssh/config` or defaults to `22`.
    pub port: Option<u16>,
    pub user: Option<String>,
    #[serde(with = "environment_serde")]
    pub environment: Environment,
    pub group_id: Option<GroupId>,
    #[serde(default)]
    pub tags: Vec<String>,
    /// Ordered list of intermediate bastion **Hosts** (`Jump Chain`).
    pub jump_chain: Option<Vec<String>>,
    /// Explicit preferred authentication mode (`None` infers from password / identity_file / agent).
    #[serde(default)]
    pub auth_mode: Option<HostAuthMode>,
    /// Path to private key identity file (path only; passphrase is stored separately).
    pub identity_file: Option<String>,
    /// Sensitive password (NEVER exported to plaintext SSH config).
    pub password: Option<SecretString>,
    /// Sensitive private key passphrase (NEVER exported to plaintext SSH config).
    pub passphrase: Option<SecretString>,
    /// Sensitive TOTP seed (NEVER exported to plaintext SSH config).
    pub totp_secret: Option<SecretString>,
    pub forward_agent: Option<bool>,
    /// Whether OpenSSH-compatible non-sensitive fields are exported to `config.d/vard.conf`.
    #[serde(default = "default_true")]
    pub export_to_ssh_config: bool,
    /// Per-**Host** strict screen-scraping mode on Alternate Screen (`ADR-0004`).
    #[serde(default)]
    pub strict_danger_guard: bool,
    /// Whether controlled `auto-expect` rules are explicitly bound to this **Host**.
    #[serde(default)]
    pub auto_expect: bool,
    /// Optional remote `tmux` session name to attach/reattach automatically after reconnect.
    #[serde(default)]
    pub auto_tmux_session: Option<String>,
}

impl Zeroize for VaultHostEntry {
    fn zeroize(&mut self) {
        if let Some(pw) = self.password.as_mut() {
            pw.zeroize();
        }
        if let Some(pp) = self.passphrase.as_mut() {
            pp.zeroize();
        }
        if let Some(totp) = self.totp_secret.as_mut() {
            totp.zeroize();
        }
    }
}

/// Reusable parameterized command containing `{{var}}` placeholders (`GLOSSARY.md`: Snippet).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnippetRecord {
    pub id: SnippetId,
    pub name: String,
    pub body: String,
    #[serde(default)]
    pub tags: Vec<String>,
    pub group_id: Option<GroupId>,
}

/// Port-forwarding rule type (`-L`, `-R`, or `-D`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TunnelKind {
    Local {
        bind_addr: String,
        bind_port: u16,
        target_host: String,
        target_port: u16,
    },
    Remote {
        bind_addr: String,
        bind_port: u16,
        target_host: String,
        target_port: u16,
    },
    Dynamic {
        bind_addr: String,
        bind_port: u16,
    },
}

/// Configured port-forwarding rule attached to a **Host** (`GLOSSARY.md`: Tunnel).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelRecord {
    pub id: TunnelId,
    #[serde(with = "host_id_serde")]
    pub host_id: HostId,
    pub name: String,
    pub kind: TunnelKind,
    #[serde(default)]
    pub auto_start: bool,
}

/// Default idle auto-lock timeout (15 minutes) applied automatically when initializing an
/// `Argon2id` master-password **Vault** or switching from OS Keyring to `Argon2id` if unset.
pub const DEFAULT_ARGON2_AUTO_LOCK_TIMEOUT_SECS: u64 = 900;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultSettings {
    /// Optional idle auto-lock timeout in seconds (applies to both OS Keyring and Argon2id modes;
    /// `None` disables idle auto-lock).
    #[serde(default)]
    pub auto_lock_timeout_secs: Option<u64>,
    /// Whether managed export to `~/.ssh/config.d/vard.conf` is enabled.
    #[serde(default)]
    pub managed_ssh_config_export_enabled: bool,
    /// Whether the unified right tool drawer (`SFTP` / `Tunnels` / `Snippets`) stays synchronized
    /// across all workspace **Tabs** instead of being tracked independently per **Tab**.
    #[serde(default)]
    pub sync_right_drawer_across_tabs: bool,
}

/// Full decrypted **Vault** payload persisted inside the AES-256-GCM ciphertext.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultData {
    pub schema_version: u32,
    #[serde(default)]
    pub groups: Vec<HostGroup>,
    #[serde(default)]
    pub hosts: Vec<VaultHostEntry>,
    #[serde(default)]
    pub snippets: Vec<SnippetRecord>,
    #[serde(default)]
    pub tunnels: Vec<TunnelRecord>,
    #[serde(default)]
    pub settings: VaultSettings,
}

impl Default for VaultData {
    fn default() -> Self {
        Self {
            schema_version: 1,
            groups: Vec::new(),
            hosts: Vec::new(),
            snippets: Vec::new(),
            tunnels: Vec::new(),
            settings: VaultSettings::default(),
        }
    }
}

impl Zeroize for VaultData {
    fn zeroize(&mut self) {
        for host in &mut self.hosts {
            host.zeroize();
        }
        self.hosts.clear();
        self.groups.clear();
        self.snippets.clear();
        self.tunnels.clear();
    }
}

impl Drop for VaultData {
    fn drop(&mut self) {
        self.zeroize();
    }
}

fn default_true() -> bool {
    true
}

mod host_id_serde {
    use super::*;

    pub fn serialize<S: Serializer>(id: &HostId, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u64(id.0)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<HostId, D::Error> {
        u64::deserialize(deserializer).map(HostId)
    }
}

mod environment_serde {
    use super::*;

    pub fn serialize<S: Serializer>(env: &Environment, serializer: S) -> Result<S::Ok, S::Error> {
        let s = match env {
            Environment::Dev => "dev",
            Environment::Staging => "staging",
            Environment::Prod => "prod",
        };
        serializer.serialize_str(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Environment, D::Error> {
        let s = String::deserialize(deserializer)?;
        match s.as_str() {
            "dev" => Ok(Environment::Dev),
            "staging" => Ok(Environment::Staging),
            "prod" => Ok(Environment::Prod),
            other => Err(serde::de::Error::custom(format!(
                "unknown Environment variant `{other}`"
            ))),
        }
    }
}
