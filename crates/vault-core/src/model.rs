//! Canonical **Vault** domain models (`GLOSSARY.md`: Host, Environment, Jump Chain, Snippet, Tunnel).

use std::collections::{HashMap, HashSet};
use std::fmt;

use app_kernel::{
    DEFAULT_COMMAND_ALERT_THRESHOLD_SECS, Environment, HostAuthMode, HostId, HostProxyMode,
    HostProxySummary, KeybindOverrides, Osc52ClipboardPolicy, PluginSettings,
    TerminalAppearanceSettings, UpdateSettings,
};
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

/// Outbound proxy configuration persisted encrypted inside the **Vault** (NEVER exported to
/// `config.d/vard.conf`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultProxyConfig {
    #[serde(default)]
    pub mode: HostProxyMode,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<SecretString>,
    #[serde(default)]
    pub command: Option<String>,
}

impl VaultProxyConfig {
    pub fn to_summary(&self) -> HostProxySummary {
        HostProxySummary {
            mode: self.mode,
            host: self.host.clone(),
            port: self.port,
            username: self.username.clone(),
            has_saved_password: self.password.as_ref().is_some_and(|p| !p.is_empty()),
            command: self.command.clone(),
        }
    }
}

impl Zeroize for VaultProxyConfig {
    fn zeroize(&mut self) {
        if let Some(pw) = self.password.as_mut() {
            pw.zeroize();
        }
    }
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
    /// Optional explicit OpenSSH user certificate path (`*-cert.pub`; `None` auto-discovers
    /// `<identity_file>-cert.pub`).
    #[serde(default)]
    pub certificate_file: Option<String>,
    /// Optional FIDO2/U2F OpenSSH application override (e.g. `ssh:prod`; `None` uses key file's default).
    #[serde(default)]
    pub fido2_application: Option<String>,
    /// Whether to require hardware User Verification (PIN / biometric) during FIDO2 signing.
    #[serde(default)]
    pub fido2_require_pin: bool,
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
    /// Opt-in `tmux -CC` control mode mapping remote `tmux` windows/panes into native Vard
    /// **Tabs**/**Panes** (defaults to `false` for normal PTY sessions).
    #[serde(default)]
    pub tmux_control_mode: bool,
    /// Optional per-**Host** outbound proxy (`HTTP CONNECT` / `SOCKS5` / `ProxyCommand`) override.
    /// `None` inherits read-only `ProxyCommand` from `~/.ssh/config` if present.
    #[serde(default)]
    pub proxy: Option<VaultProxyConfig>,
    /// Optional per-**Host** `.cast` session recording override (`None` inherits global policy).
    #[serde(default)]
    pub auto_record_session: Option<bool>,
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
        if let Some(proxy) = self.proxy.as_mut() {
            proxy.zeroize();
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

fn default_command_alert_threshold_secs() -> u64 {
    DEFAULT_COMMAND_ALERT_THRESHOLD_SECS
}

fn default_ai_timeout_secs() -> u64 {
    app_kernel::DEFAULT_AI_TIMEOUT_SECS
}

fn default_true() -> bool {
    true
}

/// Encrypted **Vault** AI provider settings: non-secret connection fields plus the API key stored
/// only inside the encrypted Vault payload (redacted `Debug`, zeroized on drop).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultAiSettings {
    #[serde(default)]
    pub base_url: String,
    #[serde(default)]
    pub model: String,
    #[serde(default = "default_ai_timeout_secs")]
    pub timeout_secs: u64,
    #[serde(default = "default_true")]
    pub include_pane_context: bool,
    #[serde(default)]
    pub api_key: SecretString,
}

impl Default for VaultAiSettings {
    fn default() -> Self {
        Self {
            base_url: String::new(),
            model: String::new(),
            timeout_secs: default_ai_timeout_secs(),
            include_pane_context: true,
            api_key: SecretString::default(),
        }
    }
}

impl VaultAiSettings {
    /// Projects non-secret settings plus whether an API key is stored.
    pub fn projection(&self) -> app_kernel::AiProviderProjection {
        app_kernel::AiProviderProjection {
            settings: self.provider_settings(),
            has_api_key: !self.api_key.is_empty(),
        }
    }

    /// Projects non-secret persisted provider settings.
    pub fn provider_settings(&self) -> app_kernel::AiProviderSettings {
        app_kernel::AiProviderSettings {
            base_url: self.base_url.clone(),
            model: self.model.clone(),
            timeout_secs: self.timeout_secs,
            include_pane_context: self.include_pane_context,
        }
    }
}

impl Zeroize for VaultAiSettings {
    fn zeroize(&mut self) {
        self.api_key.zeroize();
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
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
    /// Persisted per-plugin enablement flags and user-defined rules.
    #[serde(default)]
    pub plugins: PluginSettings,
    /// Persisted terminal typography, cursor shape/blink, and color scheme preset.
    #[serde(default)]
    pub terminal_appearance: TerminalAppearanceSettings,
    /// Minimum command duration (seconds) before a background **Tab** alerts on exit 0.
    #[serde(default = "default_command_alert_threshold_secs")]
    pub command_alert_threshold_secs: u64,
    /// Opt-in automatic `.cast` session recording for newly opened `prod` **Panes**
    /// (defaults to `false`: manual start/stop by default).
    #[serde(default)]
    pub prod_auto_record_sessions: bool,
    /// Whether newly opened `prod` **Panes** start read-only locked by default (zero-trust
    /// default-on; existing **Panes** keep their explicit lock state).
    #[serde(default = "default_true")]
    pub prod_read_only_default: bool,
    /// Optional custom directory for `.cast` session recordings (`None` defaults to
    /// `~/.vard/recordings`).
    #[serde(default)]
    pub session_log_dir: Option<String>,
    /// Validated PTY-safe user keybind overrides overlaid onto `DEFAULT_BINDS`.
    #[serde(default)]
    pub keybind_overrides: KeybindOverrides,
    /// Persisted in-app online updater preferences (channel, auto-check, skipped version, mirror).
    #[serde(default)]
    pub update: UpdateSettings,
    /// Persisted per-**Environment** OSC 52 clipboard write/read policy.
    #[serde(default)]
    pub osc52_clipboard_policy: Osc52ClipboardPolicy,
    /// Whether completed background long-running commands also emit native OS desktop notifications.
    #[serde(default = "default_true")]
    pub desktop_notify_on_command_finish: bool,
    /// Persisted non-secret sync target configuration (never stores credentials or passphrases).
    #[serde(default)]
    pub sync_target: Option<app_kernel::VaultSyncTargetSettings>,
    /// Persisted BYOK / local LLM assistant settings including the encrypted API key.
    #[serde(default)]
    pub ai: VaultAiSettings,
}

impl Default for VaultSettings {
    fn default() -> Self {
        Self {
            auto_lock_timeout_secs: None,
            managed_ssh_config_export_enabled: false,
            sync_right_drawer_across_tabs: false,
            plugins: PluginSettings::default(),
            terminal_appearance: TerminalAppearanceSettings::default(),
            command_alert_threshold_secs: DEFAULT_COMMAND_ALERT_THRESHOLD_SECS,
            prod_auto_record_sessions: false,
            prod_read_only_default: true,
            session_log_dir: None,
            keybind_overrides: KeybindOverrides::new(),
            update: UpdateSettings::default(),
            osc52_clipboard_policy: Osc52ClipboardPolicy::default(),
            desktop_notify_on_command_finish: true,
            sync_target: None,
            ai: VaultAiSettings::default(),
        }
    }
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
    pub workspace_presets: Vec<app_kernel::WorkspacePresetRecord>,
    #[serde(default)]
    pub adjacent_sessions: Vec<app_kernel::SavedAdjacentSession>,
    #[serde(default)]
    pub settings: VaultSettings,
    #[serde(default)]
    pub sync: crate::sync::SyncState,
}

impl Default for VaultData {
    fn default() -> Self {
        Self {
            schema_version: 1,
            groups: Vec::new(),
            hosts: Vec::new(),
            snippets: Vec::new(),
            tunnels: Vec::new(),
            workspace_presets: Vec::new(),
            adjacent_sessions: Vec::new(),
            settings: VaultSettings::default(),
            sync: crate::sync::SyncState::default(),
        }
    }
}

/// Exclusive upper bound for sequential **Vault** `HostId`s (`1 << 62` is reserved for synthetic
/// inline `ProxyJump` hops and `1 << 63` for read-only `~/.ssh/config` hosts).
const VAULT_HOST_ID_LIMIT: u64 = 1u64 << 62;

impl VaultData {
    /// Deterministically merges `incoming` backup records into `self` while preserving existing
    /// local records and [`VaultSettings`].
    ///
    /// - Groups are resolved parent-first, deduplicated by `(name, parent_id)`, and remapped to
    ///   unused [`GroupId`]s on collision.
    /// - Hosts with an existing alias are preserved (not overwritten), while incoming tunnels
    ///   pointing to that alias are remapped to the existing local [`HostId`]. New hosts receive
    ///   unique [`HostId`]s strictly below `1 << 62`.
    /// - Snippets and tunnels skip exact duplicates and remap colliding IDs and foreign keys.
    pub fn merge_from(&mut self, mut incoming: VaultData) {
        let incoming_groups = std::mem::take(&mut incoming.groups);
        let incoming_hosts = std::mem::take(&mut incoming.hosts);
        let incoming_snippets = std::mem::take(&mut incoming.snippets);
        let incoming_tunnels = std::mem::take(&mut incoming.tunnels);
        let incoming_presets = std::mem::take(&mut incoming.workspace_presets);
        let incoming_adjacent = std::mem::take(&mut incoming.adjacent_sessions);

        // 1. Merge groups in parent-first waves so nested hierarchies remap deterministically.
        let mut used_group_ids: HashSet<u64> = self.groups.iter().map(|g| g.id.0).collect();
        let mut next_group_id = self
            .groups
            .iter()
            .map(|g| g.id.0)
            .max()
            .unwrap_or(0)
            .saturating_add(1);
        let mut group_id_map: HashMap<GroupId, GroupId> = HashMap::new();
        let incoming_group_ids: HashSet<GroupId> = incoming_groups.iter().map(|g| g.id).collect();
        let mut pending_groups = incoming_groups;

        while !pending_groups.is_empty() {
            let mut next_pending = Vec::new();
            let mut progressed = false;

            for group in pending_groups {
                let parent_ready = match group.parent_id {
                    None => true,
                    Some(pid) => {
                        group_id_map.contains_key(&pid) || !incoming_group_ids.contains(&pid)
                    }
                };
                if !parent_ready {
                    next_pending.push(group);
                    continue;
                }
                progressed = true;
                let remapped_parent = group
                    .parent_id
                    .and_then(|pid| group_id_map.get(&pid).copied());
                let assigned_id = if let Some(existing) = self
                    .groups
                    .iter()
                    .find(|g| g.name == group.name && g.parent_id == remapped_parent)
                {
                    existing.id
                } else {
                    let id = if group.id.0 > 0 && !used_group_ids.contains(&group.id.0) {
                        group.id
                    } else {
                        while used_group_ids.contains(&next_group_id) || next_group_id == 0 {
                            next_group_id = next_group_id.saturating_add(1);
                        }
                        let allocated = GroupId(next_group_id);
                        next_group_id = next_group_id.saturating_add(1);
                        allocated
                    };
                    used_group_ids.insert(id.0);
                    self.groups.push(HostGroup {
                        id,
                        name: group.name,
                        parent_id: remapped_parent,
                    });
                    id
                };
                group_id_map.insert(group.id, assigned_id);
            }

            if !progressed {
                // Defensive cycle break: detach cyclic parents to root so merge always terminates.
                for group in next_pending {
                    let assigned_id = if let Some(existing) = self
                        .groups
                        .iter()
                        .find(|g| g.name == group.name && g.parent_id.is_none())
                    {
                        existing.id
                    } else {
                        let id = if group.id.0 > 0 && !used_group_ids.contains(&group.id.0) {
                            group.id
                        } else {
                            while used_group_ids.contains(&next_group_id) || next_group_id == 0 {
                                next_group_id = next_group_id.saturating_add(1);
                            }
                            let allocated = GroupId(next_group_id);
                            next_group_id = next_group_id.saturating_add(1);
                            allocated
                        };
                        used_group_ids.insert(id.0);
                        self.groups.push(HostGroup {
                            id,
                            name: group.name,
                            parent_id: None,
                        });
                        id
                    };
                    group_id_map.insert(group.id, assigned_id);
                }
                break;
            }
            pending_groups = next_pending;
        }

        // 2. Merge hosts: preserve existing aliases, remap colliding / out-of-range HostIds < 1<<62.
        let mut used_host_ids: HashSet<u64> = self
            .hosts
            .iter()
            .map(|h| h.id.0)
            .filter(|&id| id < VAULT_HOST_ID_LIMIT)
            .collect();
        let mut next_host_id = used_host_ids
            .iter()
            .copied()
            .max()
            .unwrap_or(0)
            .saturating_add(1);
        let mut existing_aliases: HashMap<String, HostId> =
            self.hosts.iter().map(|h| (h.alias.clone(), h.id)).collect();
        let mut host_id_map: HashMap<HostId, HostId> = HashMap::new();

        for mut host in incoming_hosts {
            let old_id = host.id;
            if let Some(&existing_id) = existing_aliases.get(&host.alias) {
                host_id_map.insert(old_id, existing_id);
                host.zeroize();
                continue;
            }

            host.group_id = host
                .group_id
                .and_then(|gid| group_id_map.get(&gid).copied());

            let new_id = if old_id.0 > 0
                && old_id.0 < VAULT_HOST_ID_LIMIT
                && !used_host_ids.contains(&old_id.0)
            {
                old_id
            } else {
                while used_host_ids.contains(&next_host_id)
                    || next_host_id == 0
                    || next_host_id >= VAULT_HOST_ID_LIMIT
                {
                    next_host_id = next_host_id.wrapping_add(1) % VAULT_HOST_ID_LIMIT;
                    if next_host_id == 0 {
                        next_host_id = 1;
                    }
                }
                let allocated = HostId(next_host_id);
                next_host_id = next_host_id.saturating_add(1);
                allocated
            };

            used_host_ids.insert(new_id.0);
            host_id_map.insert(old_id, new_id);
            existing_aliases.insert(host.alias.clone(), new_id);
            host.id = new_id;
            self.hosts.push(host);
        }

        // 3. Merge snippets: remap group_id & colliding SnippetId, skip exact (name, body) duplicates.
        let mut used_snippet_ids: HashSet<u64> = self.snippets.iter().map(|s| s.id.0).collect();
        let mut next_snippet_id = self
            .snippets
            .iter()
            .map(|s| s.id.0)
            .max()
            .unwrap_or(0)
            .saturating_add(1);

        for mut snippet in incoming_snippets {
            snippet.group_id = snippet
                .group_id
                .and_then(|gid| group_id_map.get(&gid).copied());
            if self
                .snippets
                .iter()
                .any(|s| s.name == snippet.name && s.body == snippet.body)
            {
                continue;
            }
            let new_id = if snippet.id.0 > 0 && !used_snippet_ids.contains(&snippet.id.0) {
                snippet.id
            } else {
                while used_snippet_ids.contains(&next_snippet_id) || next_snippet_id == 0 {
                    next_snippet_id = next_snippet_id.saturating_add(1);
                }
                let allocated = SnippetId(next_snippet_id);
                next_snippet_id = next_snippet_id.saturating_add(1);
                allocated
            };
            used_snippet_ids.insert(new_id.0);
            snippet.id = new_id;
            self.snippets.push(snippet);
        }

        // 4. Merge tunnels: remap host_id & colliding TunnelId, skip exact duplicates.
        let mut used_tunnel_ids: HashSet<u64> = self.tunnels.iter().map(|t| t.id.0).collect();
        let mut next_tunnel_id = self
            .tunnels
            .iter()
            .map(|t| t.id.0)
            .max()
            .unwrap_or(0)
            .saturating_add(1);
        let mut tunnel_id_map: HashMap<TunnelId, TunnelId> = HashMap::new();

        for mut tunnel in incoming_tunnels {
            let old_id = tunnel.id;
            if let Some(&mapped_host) = host_id_map.get(&tunnel.host_id) {
                tunnel.host_id = mapped_host;
            }
            if let Some(existing) = self.tunnels.iter().find(|t| {
                t.host_id == tunnel.host_id && t.name == tunnel.name && t.kind == tunnel.kind
            }) {
                tunnel_id_map.insert(old_id, existing.id);
                continue;
            }
            let new_id = if tunnel.id.0 > 0 && !used_tunnel_ids.contains(&tunnel.id.0) {
                tunnel.id
            } else {
                while used_tunnel_ids.contains(&next_tunnel_id) || next_tunnel_id == 0 {
                    next_tunnel_id = next_tunnel_id.saturating_add(1);
                }
                let allocated = TunnelId(next_tunnel_id);
                next_tunnel_id = next_tunnel_id.saturating_add(1);
                allocated
            };
            used_tunnel_ids.insert(new_id.0);
            tunnel_id_map.insert(old_id, new_id);
            tunnel.id = new_id;
            self.tunnels.push(tunnel);
        }

        // 5. Merge workspace presets: remap host_id & tunnel_id references and colliding IDs.
        let mut used_preset_ids: HashSet<u64> =
            self.workspace_presets.iter().map(|p| p.id.0).collect();
        let mut next_preset_id = self
            .workspace_presets
            .iter()
            .map(|p| p.id.0)
            .max()
            .unwrap_or(0)
            .saturating_add(1);
        for mut preset in incoming_presets {
            preset.root.remap_host_ids(&host_id_map);
            for tid in &mut preset.tunnel_ids {
                if let Some(&mapped) = tunnel_id_map.get(tid) {
                    *tid = mapped;
                }
            }
            if self
                .workspace_presets
                .iter()
                .any(|p| p.name == preset.name && p.root == preset.root)
            {
                continue;
            }
            let new_id = if preset.id.0 > 0 && !used_preset_ids.contains(&preset.id.0) {
                preset.id
            } else {
                while used_preset_ids.contains(&next_preset_id) || next_preset_id == 0 {
                    next_preset_id = next_preset_id.saturating_add(1);
                }
                let allocated = app_kernel::WorkspacePresetId(next_preset_id);
                next_preset_id = next_preset_id.saturating_add(1);
                allocated
            };
            used_preset_ids.insert(new_id.0);
            preset.id = new_id;
            self.workspace_presets.push(preset);
        }

        // 6. Merge saved adjacent (Container / Serial) sessions, deduplicating by ID.
        for session in incoming_adjacent {
            if !self
                .adjacent_sessions
                .iter()
                .any(|existing| existing.id == session.id)
            {
                self.adjacent_sessions.push(session);
            }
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
        for snippet in &mut self.snippets {
            snippet.body.zeroize();
        }
        self.sync = Default::default();
        self.snippets.clear();
        self.tunnels.clear();
        self.workspace_presets.clear();
        self.adjacent_sessions.clear();
        self.settings.ai.zeroize();
    }
}

impl Drop for VaultData {
    fn drop(&mut self) {
        self.zeroize();
    }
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
