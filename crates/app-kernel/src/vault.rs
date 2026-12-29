//! Narrow `VaultHost` seam, read-only **Vault** / **Host** projections, and persistence targets
//! (`ADR-0002`, `ADR-0003`, `ADR-0005`).

use std::fmt;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::{
    AppCommand, AppEvent, Environment, GroupId, HostId, PluginSettings, SnippetDraft, SnippetId,
    SnippetSummary, TerminalAppearanceSettings, TunnelDraft, TunnelId, TunnelSpec,
};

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

    /// Returns the effective [`VaultUnlockMode`] represented by this lock state
    /// (`KeyringUnavailableFallbackRequired` maps to [`VaultUnlockMode::Argon2id`]).
    pub fn effective_mode(&self) -> VaultUnlockMode {
        match *self {
            Self::Unlocked { mode } | Self::Locked { mode } => mode,
            Self::KeyringUnavailableFallbackRequired { .. } => VaultUnlockMode::Argon2id,
        }
    }
}

/// Provenance of a merged **Host** entry (`ADR-0002`, `ADR-0006`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum HostSource {
    /// Defined exclusively in the encrypted **Vault**.
    Vault,
    /// Imported read-only from `~/.ssh/config`.
    SshConfigReadOnly,
    /// Present in `~/.ssh/config` with **Vault** override fields taking precedence.
    VaultOverridingSshConfig,
    /// Dynamically discovered read-only **Host** supplied by a trusted `host-provider` plugin.
    PluginProvider {
        provider_id: String,
        provider_name: String,
        group_name: Option<String>,
    },
}

impl HostSource {
    /// Returns `true` when this **Host** originates from a read-only external inventory
    /// (`~/.ssh/config` or a `host-provider` plugin) and must never be mutated or deleted directly.
    pub fn is_read_only(&self) -> bool {
        matches!(self, Self::SshConfigReadOnly | Self::PluginProvider { .. })
    }

    /// Returns `true` when this **Host** was discovered by a `host-provider` plugin.
    pub fn is_plugin_provider(&self) -> bool {
        matches!(self, Self::PluginProvider { .. })
    }
}

/// Read-only hierarchical **Host** group projection shared across Tier-2 features.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostGroupSummary {
    pub id: GroupId,
    pub name: String,
    pub parent_id: Option<GroupId>,
}

/// Preferred SSH authentication method for a **Host** (`ADR-0002`: credentials stay in Vault).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostAuthMode {
    /// Encrypted password saved in Vault (never exported to plaintext `vard.conf`).
    Password,
    /// Prompt interactively for the SSH password on every connection (never stored on disk).
    PasswordPrompt,
    /// Private key file (`-i <path>`) with optional encrypted passphrase in Vault.
    PrivateKey,
    /// OpenSSH FIDO2 / U2F hardware security key (`sk-*` key handle file + native OS WebAuthn/CTAP2).
    Fido2,
    /// System SSH Agent (`SSH_AUTH_SOCK` / Windows OpenSSH Agent / Pageant).
    #[default]
    Agent,
}

/// Outbound transport proxy mode for reaching a **Host** (or first bastion in a **Jump Chain**).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostProxyMode {
    #[default]
    Direct,
    HttpConnect,
    Socks5,
    ProxyCommand,
}

/// Non-sensitive summary of a **Host**'s outbound proxy settings exposed to Tier-2 UI and
/// transport diagnostics (proxy passwords stay strictly inside the encrypted **Vault**).
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct HostProxySummary {
    pub mode: HostProxyMode,
    pub host: Option<String>,
    pub port: Option<u16>,
    pub username: Option<String>,
    pub has_saved_password: bool,
    pub command: Option<String>,
}

impl HostProxySummary {
    pub fn display_label(&self) -> String {
        match self.mode {
            HostProxyMode::Direct => "直连".to_owned(),
            HostProxyMode::HttpConnect => match (self.host.as_deref(), self.port) {
                (Some(h), Some(p)) if !h.is_empty() => format!("HTTP 代理 {h}:{p}"),
                (Some(h), None) if !h.is_empty() => format!("HTTP 代理 {h}"),
                _ => "HTTP 代理".to_owned(),
            },
            HostProxyMode::Socks5 => match (self.host.as_deref(), self.port) {
                (Some(h), Some(p)) if !h.is_empty() => format!("SOCKS5 代理 {h}:{p}"),
                (Some(h), None) if !h.is_empty() => format!("SOCKS5 代理 {h}"),
                _ => "SOCKS5 代理".to_owned(),
            },
            HostProxyMode::ProxyCommand => match self.command.as_deref().map(str::trim) {
                Some(cmd) if !cmd.is_empty() => {
                    let preview: String = cmd.chars().take(28).collect();
                    if cmd.chars().count() > 28 {
                        format!("ProxyCommand ({preview}…)")
                    } else {
                        format!("ProxyCommand ({preview})")
                    }
                }
                _ => "ProxyCommand".to_owned(),
            },
        }
    }
}

/// Lifecycle validity state of a parsed OpenSSH user certificate (`*-cert.pub`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SshCertValidity {
    /// Certificate is currently valid with >= 24h remaining (or `u64::MAX` if no expiry).
    Valid { remaining_secs: u64 },
    /// Certificate is currently valid but expires within 24 hours.
    ExpiringSoon { remaining_secs: u64 },
    /// Certificate `valid_after` timestamp is in the future.
    NotYetValid { starts_in_secs: u64 },
    /// Certificate `valid_before` timestamp has passed.
    Expired { expired_ago_secs: u64 },
}

impl SshCertValidity {
    pub fn is_usable(self) -> bool {
        matches!(self, Self::Valid { .. } | Self::ExpiringSoon { .. })
    }
}

/// Read-only parsed metadata for an OpenSSH user certificate (`*-cert.pub`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SshCertSummary {
    pub path: String,
    pub key_id: String,
    pub serial: u64,
    pub principals: Vec<String>,
    pub valid_after_epoch_secs: u64,
    pub valid_before_epoch_secs: u64,
    pub ca_fingerprint: String,
    pub validity: SshCertValidity,
}

impl SshCertSummary {
    /// Formats a concise Simplified Chinese validity badge for Host Editor & SSH Key Manager.
    pub fn status_badge_label(&self) -> String {
        match self.validity {
            SshCertValidity::Valid { remaining_secs } => {
                if self.valid_before_epoch_secs == u64::MAX {
                    "证书有效 · 永久".to_owned()
                } else {
                    format!(
                        "证书有效 · 剩余 {}",
                        format_cert_duration_zh(remaining_secs)
                    )
                }
            }
            SshCertValidity::ExpiringSoon { remaining_secs } => {
                format!(
                    "证书即将过期 · 剩余 {}",
                    format_cert_duration_zh(remaining_secs)
                )
            }
            SshCertValidity::NotYetValid { .. } => "证书尚未生效".to_owned(),
            SshCertValidity::Expired { .. } => "证书已过期".to_owned(),
        }
    }

    /// Formats an ultra-compact Simplified Chinese badge for the 27px **Pane** header.
    pub fn pane_header_badge_label(&self) -> String {
        match self.validity {
            SshCertValidity::Valid { remaining_secs } => {
                if self.valid_before_epoch_secs == u64::MAX {
                    "证书 · 永久".to_owned()
                } else {
                    format!("证书 · {}", format_cert_duration_zh(remaining_secs))
                }
            }
            SshCertValidity::ExpiringSoon { remaining_secs } => {
                format!("证书即将过期 · {}", format_cert_duration_zh(remaining_secs))
            }
            SshCertValidity::NotYetValid { .. } => "证书未生效".to_owned(),
            SshCertValidity::Expired { .. } => "证书已过期".to_owned(),
        }
    }

    /// Human-readable comma-separated principals list (or wildcard when empty).
    pub fn principals_display(&self) -> String {
        if self.principals.is_empty() {
            "全部用户 (*)".to_owned()
        } else {
            self.principals.join(", ")
        }
    }
}

fn format_cert_duration_zh(secs: u64) -> String {
    if secs >= 86_400 {
        format!("{} 天", secs / 86_400)
    } else if secs >= 3_600 {
        format!("{} 小时", secs / 3_600)
    } else if secs >= 60 {
        format!("{} 分钟", secs / 60)
    } else {
        format!("{} 秒", secs.max(1))
    }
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
    pub group_id: Option<GroupId>,
    pub jump_chain: Vec<String>,
    pub auth_mode: HostAuthMode,
    pub has_saved_password: bool,
    pub has_saved_totp: bool,
    pub identity_file: Option<String>,
    pub certificate_file: Option<String>,
    pub certificate: Option<SshCertSummary>,
    pub fido2_application: Option<String>,
    pub fido2_require_pin: bool,
    pub forward_agent: bool,
    pub export_to_ssh_config: bool,
    pub strict_danger_guard: bool,
    pub auto_expect: bool,
    pub auto_tmux_session: Option<String>,
    pub tmux_control_mode: bool,
    pub proxy: HostProxySummary,
    pub tags: Vec<String>,
    pub source: HostSource,
}

/// Input payload for creating or updating a **Host** strictly inside the encrypted **Vault**.
///
/// Editing an `~/.ssh/config` read-only host passes `host_id: None` with its matching `alias` so
/// the **Vault** creates an override record (`HostSource::VaultOverridingSshConfig`) without ever
/// modifying `~/.ssh/config` (`ADR-0002`, Red Line #7).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostDraft {
    pub host_id: Option<HostId>,
    pub alias: String,
    pub label: Option<String>,
    pub hostname: String,
    pub port: Option<u16>,
    pub user: Option<String>,
    pub environment: Environment,
    pub group_id: Option<GroupId>,
    pub tags: Vec<String>,
    pub jump_chain: Option<Vec<String>>,
    pub auth_mode: HostAuthMode,
    pub identity_file: Option<String>,
    pub certificate_file: Option<String>,
    pub fido2_application: Option<String>,
    pub fido2_require_pin: bool,
    pub password: Option<RedactedString>,
    pub passphrase: Option<RedactedString>,
    /// Optional Base32 TOTP secret to set/replace (`None` or blank preserves existing secret on
    /// edit unless `clear_totp_secret` is `true`).
    pub totp_secret: Option<RedactedString>,
    /// Explicit flag to remove an existing saved TOTP secret on edit.
    pub clear_totp_secret: bool,
    /// Optional SSH Agent forwarding override (`None` inherits/keeps default `false`).
    pub forward_agent: Option<bool>,
    pub export_to_ssh_config: bool,
    pub strict_danger_guard: bool,
    pub auto_expect: bool,
    pub auto_tmux_session: Option<String>,
    /// Opt-in `tmux -CC` control mode mapping remote `tmux` windows/panes into native Vard
    /// **Tabs**/**Panes**.
    pub tmux_control_mode: bool,
    /// Outbound proxy mode (`Direct`, `HttpConnect`, `Socks5`, or `ProxyCommand`).
    pub proxy_mode: HostProxyMode,
    pub proxy_host: Option<String>,
    pub proxy_port: Option<u16>,
    pub proxy_username: Option<String>,
    /// Optional proxy password (`None` or blank preserves existing saved password on edit unless
    /// `clear_proxy_password` is `true` or `proxy_mode` switches to `Direct` / `ProxyCommand`).
    pub proxy_password: Option<RedactedString>,
    pub clear_proxy_password: bool,
    pub proxy_command: Option<String>,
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
    pub auto_lock_timeout_secs: Option<u64>,
    pub sync_right_drawer_across_tabs: bool,
    pub last_error: Option<String>,
}

/// Strategy applied when restoring records from an encrypted **Vault** backup.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum BackupImportMode {
    /// Keep existing local records and append/merge non-duplicate records from the backup.
    #[default]
    Merge,
    /// Replace all current **Vault** records and settings with the backup's contents.
    Replace,
}

/// Read-only projection of a local SSH key for `Settings → Vault 与安全`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SshKeySummary {
    pub name: String,
    pub private_key_path: Option<String>,
    pub public_key_path: String,
    pub algorithm: String,
    pub fingerprint: String,
    pub comment: Option<String>,
    pub public_key_openssh: String,
    pub certificate: Option<SshCertSummary>,
}

/// Read-only projection of a `~/.ssh/known_hosts` entry for `Settings → Vault 与安全`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KnownHostEntrySummary {
    pub line_number: usize,
    pub host_pattern: String,
    pub is_hashed: bool,
    pub marker: Option<String>,
    pub algorithm: String,
    pub fingerprint: String,
    pub comment: Option<String>,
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
        self.0.zeroize();
    }
}

/// Non-secret Vault sync target configuration persisted in `VaultSettings` (never stores
/// passwords, tokens, presigned query URLs, or sync passphrases).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultSyncTargetSettings {
    pub backend: String,
    #[serde(default)]
    pub endpoint: String,
    #[serde(default)]
    pub user: String,
    #[serde(default)]
    pub region: String,
}

impl Drop for RedactedString {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for RedactedString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RedactedString([REDACTED])")
    }
}

/// Default threshold (seconds) for notifying when a background **Tab**'s command finishes.
pub const DEFAULT_COMMAND_ALERT_THRESHOLD_SECS: u64 = 10;

/// Policy mode governing remote terminal OSC 52 clipboard read queries (`OSC 52;c;?`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Osc52ReadMode {
    /// Block silent remote reads of the local OS clipboard (safe default).
    #[default]
    Deny,
    /// Allow remote OSC 52 clipboard read requests for the matching **Environment**.
    Allow,
}

fn default_osc52_write_enabled() -> bool {
    true
}

/// Persisted per-**Environment** OSC 52 clipboard write/read policy stored in `VaultSettings`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Osc52ClipboardPolicy {
    /// Allow remote programs (e.g. `tmux`, Neovim) to copy text to the local OS clipboard.
    #[serde(default = "default_osc52_write_enabled")]
    pub write_enabled: bool,
    /// Policy for remote OSC 52 clipboard read queries on `dev` and `staging` **Hosts**.
    #[serde(default)]
    pub read_policy_non_prod: Osc52ReadMode,
    /// Policy for remote OSC 52 clipboard read queries on `prod` **Hosts** (defaults to `Deny`).
    #[serde(default)]
    pub read_policy_prod: Osc52ReadMode,
}

impl Default for Osc52ClipboardPolicy {
    fn default() -> Self {
        Self {
            write_enabled: true,
            read_policy_non_prod: Osc52ReadMode::Deny,
            read_policy_prod: Osc52ReadMode::Deny,
        }
    }
}

impl Osc52ClipboardPolicy {
    /// Returns `true` when remote OSC 52 clipboard read queries are permitted for `env`.
    pub const fn allows_read(self, env: Environment) -> bool {
        match env {
            Environment::Prod => matches!(self.read_policy_prod, Osc52ReadMode::Allow),
            Environment::Dev | Environment::Staging => {
                matches!(self.read_policy_non_prod, Osc52ReadMode::Allow)
            }
        }
    }
}

/// Saved non-secret transport parameters for a reusable Container Exec or local Serial session
/// persisted encrypted inside the **Vault** (never exported to `~/.ssh/config`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SavedAdjacentTransport {
    Container {
        is_kubernetes: bool,
        target: String,
        #[serde(default)]
        namespace: Option<String>,
        #[serde(default)]
        container: Option<String>,
        command: String,
    },
    Serial {
        port_name: String,
        baud_rate: u32,
        data_bits: u8,
        parity: String,
        stop_bits: u8,
        flow_control: String,
    },
}

/// Reusable saved adjacent terminal configuration (Container Exec or Serial Console) persisted in
/// the encrypted **Vault**.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedAdjacentSession {
    pub id: String,
    pub label: String,
    pub environment: Environment,
    pub transport: SavedAdjacentTransport,
}

/// Narrow non-generic host interface for **Vault** status, **Host**/group CRUD, and dirty
/// signaling (`ADR-0002`, `ADR-0003`).
pub trait VaultHost {
    fn vault_status(&self) -> VaultStatusProjection;
    fn plugin_settings(&self) -> PluginSettings {
        PluginSettings::default()
    }
    fn terminal_appearance(&self) -> TerminalAppearanceSettings {
        TerminalAppearanceSettings::default()
    }
    fn command_alert_threshold_secs(&self) -> u64 {
        DEFAULT_COMMAND_ALERT_THRESHOLD_SECS
    }
    /// Persisted per-**Environment** OSC 52 clipboard policy.
    fn osc52_clipboard_policy(&self) -> Osc52ClipboardPolicy {
        Osc52ClipboardPolicy::default()
    }
    /// Whether completed background long-running commands also emit native OS desktop notifications.
    fn desktop_notify_on_command_finish(&self) -> bool {
        true
    }
    /// Whether newly opened `prod` **Panes** automatically start `.cast` session recording
    /// (opt-in; defaults to `false` so recording is manual by default).
    fn prod_auto_record_sessions(&self) -> bool {
        false
    }
    /// Whether newly opened `prod` **Panes** start read-only locked by default (zero-trust
    /// default-on policy persisted in `VaultSettings`).
    fn prod_read_only_default(&self) -> bool {
        true
    }
    /// Optional configured directory for asciinema v2 `.cast` session recordings.
    fn session_log_dir(&self) -> Option<String> {
        None
    }
    /// Optional per-**Host** auto-recording override (`Some(true)` always auto-record,
    /// `Some(false)` never auto-record, `None` inherit global policy).
    fn host_auto_record_session(&self, _host_id: HostId) -> Option<bool> {
        None
    }
    /// Persisted user keybind overrides overlaid onto `DEFAULT_BINDS`.
    fn keybind_overrides(&self) -> crate::KeybindOverrides {
        crate::KeybindOverrides::new()
    }
    /// Persisted in-app online updater preferences (`auto_check_enabled`, `channel`,
    /// `skipped_version`, optional custom manifest URL and proxy override).
    fn update_settings(&self) -> crate::UpdateSettings {
        crate::UpdateSettings::default()
    }
    /// Persists updated online updater preferences in the **Vault**.
    fn set_update_settings(&mut self, _settings: crate::UpdateSettings) -> Result<(), String> {
        Err("当前宿主不支持修改更新设置".to_owned())
    }
    fn host_summaries(&self) -> Vec<HostSummary>;
    fn group_summaries(&self) -> Vec<HostGroupSummary> {
        Vec::new()
    }
    /// Default starting directory for SSH private-key file pickers (`~/.ssh` when present,
    /// falling back to the user's home directory). Resolved off the UI thread during bootstrap
    /// or reload so UI handlers never perform synchronous filesystem probes.
    fn default_ssh_key_dir(&self) -> Option<PathBuf> {
        None
    }
    /// Returns the live 6-digit RFC 6238 TOTP code and remaining seconds (`1..=30`) for a saved
    /// **Host** without ever exposing the raw TOTP secret key.
    fn totp_preview_for_host(&self, _host_id: HostId) -> Option<(String, u64)> {
        None
    }
    fn upsert_host(&mut self, _draft: HostDraft) -> Result<HostId, String> {
        Err("当前宿主不支持编辑主机配置".to_owned())
    }
    fn delete_host(&mut self, _host_id: HostId) -> Result<bool, String> {
        Err("当前宿主不支持删除主机配置".to_owned())
    }
    fn create_group(
        &mut self,
        _name: String,
        _parent_id: Option<GroupId>,
    ) -> Result<GroupId, String> {
        Err("当前宿主不支持创建主机分组".to_owned())
    }
    fn delete_group(&mut self, _group_id: GroupId) -> Result<bool, String> {
        Err("当前宿主不支持删除主机分组".to_owned())
    }
    fn tunnel_specs(&self) -> Vec<TunnelSpec> {
        Vec::new()
    }
    fn upsert_tunnel(&mut self, _draft: TunnelDraft) -> Result<TunnelId, String> {
        Err("当前宿主不支持编辑隧道配置".to_owned())
    }
    fn delete_tunnel(&mut self, _tunnel_id: TunnelId) -> Result<bool, String> {
        Err("当前宿主不支持删除隧道配置".to_owned())
    }
    fn snippet_summaries(&self) -> Vec<SnippetSummary> {
        Vec::new()
    }
    fn upsert_snippet(&mut self, _draft: SnippetDraft) -> Result<SnippetId, String> {
        Err("当前宿主不支持编辑命令片段".to_owned())
    }
    fn delete_snippet(&mut self, _snippet_id: SnippetId) -> Result<bool, String> {
        Err("当前宿主不支持删除命令片段".to_owned())
    }
    fn workspace_presets(&self) -> Vec<crate::WorkspacePresetRecord> {
        Vec::new()
    }
    fn save_workspace_preset(
        &mut self,
        _preset: crate::WorkspacePresetRecord,
    ) -> Result<crate::WorkspacePresetId, String> {
        Err("当前宿主不支持保存工作区预设".to_owned())
    }
    fn delete_workspace_preset(
        &mut self,
        _preset_id: crate::WorkspacePresetId,
    ) -> Result<bool, String> {
        Err("当前宿主不支持删除工作区预设".to_owned())
    }
    fn saved_adjacent_sessions(&self) -> Vec<SavedAdjacentSession> {
        Vec::new()
    }
    fn save_adjacent_session(&mut self, _session: SavedAdjacentSession) -> Result<(), String> {
        Err("当前宿主不支持保存相邻终端会话".to_owned())
    }
    fn delete_adjacent_session(&mut self, _id: &str) -> Result<bool, String> {
        Err("当前宿主不支持删除相邻终端会话".to_owned())
    }
    fn sync_target_settings(&self) -> Option<VaultSyncTargetSettings> {
        None
    }
    /// Read-only projection of persisted AI provider settings plus whether an encrypted API key
    /// is stored (the key itself is never exposed through this projection).
    fn ai_provider_projection(&self) -> crate::AiProviderProjection {
        crate::AiProviderProjection::default()
    }
    fn set_sync_target_settings(
        &mut self,
        _target: Option<VaultSyncTargetSettings>,
    ) -> Result<(), String> {
        Err("当前宿主不支持修改同步目标设置".to_owned())
    }
    fn mark_vault_dirty(&mut self);
    fn mark_vard_ssh_config_dirty(&mut self);
}

/// Narrow non-generic host interface for `feature-host-explorer` (`ADR-0003`).
pub trait HostExplorerHost: VaultHost {
    fn push_command(&mut self, cmd: AppCommand);
    fn emit_event(&mut self, event: AppEvent);
}
