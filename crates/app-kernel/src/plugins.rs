//! Persisted plugin configuration, custom rules, built-in rule summaries, and runtime status
//! projections shared across `vault-core`, `plugin-runtime`, and `apps/desktop` (`ADR-0003`, `ADR-0004`).

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use vt_core::Rgb;

use crate::{Environment, HostId, LOCAL_SHELL_HOST_ID};

/// Bit-space prefix (`bits 63 & 62` set) reserved for deterministic read-only `host-provider`
/// plugin [`HostId`]s so they never collide with **Vault** IDs (`< 1<<62`), inline `ProxyJump`
/// hops (`bit 62`), `~/.ssh/config` hosts (`bit 63`), or [`LOCAL_SHELL_HOST_ID`] (`u64::MAX`).
pub const PLUGIN_PROVIDER_HOST_ID_PREFIX: u64 = 3u64 << 62;

/// Computes a deterministic, non-colliding synthetic [`HostId`] for a read-only **Host** supplied
/// by `host-provider` plugin `provider_id`.
pub fn synthetic_plugin_provider_host_id(provider_id: &str, alias: &str) -> HostId {
    const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    const FNV_PRIME: u64 = 0x0100_0000_01b3;
    let mut hash = FNV_OFFSET;
    for chunk in [
        b"vard-host-provider\0".as_slice(),
        provider_id.as_bytes(),
        b"\0".as_slice(),
        alias.as_bytes(),
    ] {
        for &byte in chunk {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(FNV_PRIME);
        }
    }
    let mut id = PLUGIN_PROVIDER_HOST_ID_PREFIX | (hash & ((1u64 << 62) - 1));
    if id == LOCAL_SHELL_HOST_ID.0 {
        id ^= 1;
    }
    HostId(id)
}

/// Returns `true` when `host_id` falls in the synthetic read-only `host-provider` bit-space.
pub const fn is_plugin_provider_host_id(host_id: HostId) -> bool {
    (host_id.0 >> 62) == 3 && host_id.0 != LOCAL_SHELL_HOST_ID.0
}

/// Current supported `plugin.json` schema / runtime API version (`ADR-0006`).
pub const SUPPORTED_PLUGIN_API_VERSION: u32 = 1;
/// Default plugin hook execution priority when omitted from `plugin.json` (lower runs earlier).
pub const DEFAULT_PLUGIN_PRIORITY: i32 = 100;
/// Default entry script filename inside a plugin directory when omitted from `plugin.json`.
pub const DEFAULT_PLUGIN_ENTRY: &str = "index.js";
/// Reserved built-in Tier-1 plugin identifiers that external user plugins may not shadow.
pub const RESERVED_BUILTIN_PLUGIN_IDS: [&str; 3] =
    ["danger-guard", "log-highlighter", "auto-expect"];

/// Supported Tier-1 Psychoscript plugin slots hosted by `plugin-runtime`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PluginKind {
    DangerGuard,
    LogHighlighter,
    AutoExpect,
}

impl PluginKind {
    /// Relative plugin directory name under `plugins/`.
    pub const fn dir_name(self) -> &'static str {
        match self {
            Self::DangerGuard => "danger-guard",
            Self::LogHighlighter => "log-highlighter",
            Self::AutoExpect => "auto-expect",
        }
    }

    /// Resolves a canonical built-in plugin ID to its [`PluginKind`].
    pub fn from_id(id: &str) -> Option<Self> {
        match id {
            "danger-guard" => Some(Self::DangerGuard),
            "log-highlighter" => Some(Self::LogHighlighter),
            "auto-expect" => Some(Self::AutoExpect),
            _ => None,
        }
    }

    /// All built-in Tier-1 plugin kinds watched by `--plugin-hot`.
    pub const ALL: [Self; 3] = [Self::DangerGuard, Self::LogHighlighter, Self::AutoExpect];
}

/// Capabilities declared in `plugin.json` and locked by the user's SHA-256 TOFU trust record
/// (`ADR-0006`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PluginCapability {
    DangerGuard,
    LogHighlighter,
    AutoExpect,
    Commands,
    TerminalHover,
    HostProvider,
}

impl PluginCapability {
    pub const ALL: [Self; 6] = [
        Self::DangerGuard,
        Self::LogHighlighter,
        Self::AutoExpect,
        Self::Commands,
        Self::TerminalHover,
        Self::HostProvider,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DangerGuard => "danger-guard",
            Self::LogHighlighter => "log-highlighter",
            Self::AutoExpect => "auto-expect",
            Self::Commands => "commands",
            Self::TerminalHover => "terminal-hover",
            Self::HostProvider => "host-provider",
        }
    }
}

/// Versioned manifest parsed from `<plugin_dir>/plugin.json` (`ADR-0006`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginManifest {
    pub id: String,
    pub name: String,
    pub version: String,
    #[serde(default = "default_plugin_api_version")]
    pub api_version: u32,
    #[serde(default = "default_plugin_entry")]
    pub entry: String,
    #[serde(default)]
    pub capabilities: Vec<PluginCapability>,
    #[serde(default = "default_plugin_priority")]
    pub priority: i32,
    #[serde(default)]
    pub description: String,
}

/// Validation errors returned by [`validate_plugin_manifest`].
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum PluginManifestValidationError {
    #[error("invalid plugin id `{0}`: must match [a-z0-9][a-z0-9_-]{{0,63}}")]
    InvalidId(String),
    #[error("plugin id `{0}` collides with a reserved built-in plugin")]
    ReservedBuiltinId(String),
    #[error("plugin name must not be empty")]
    EmptyName,
    #[error("plugin version must not be empty")]
    EmptyVersion,
    #[error("unsupported plugin api_version `{found}` (supported: {supported})")]
    UnsupportedApiVersion { found: u32, supported: u32 },
    #[error(
        "invalid plugin entry path `{0}`: must be a safe single filename inside the plugin directory"
    )]
    InvalidEntryPath(String),
    #[error("plugin manifest must declare at least one capability")]
    EmptyCapabilities,
}

/// Returns `true` if `id` matches `[a-z0-9][a-z0-9_-]{0,63}`.
pub fn is_valid_plugin_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return false;
    }
    let first = bytes[0];
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return false;
    }
    bytes
        .iter()
        .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

/// Returns `true` if `id` matches one of the reserved built-in Tier-1 plugin IDs.
pub fn is_reserved_builtin_plugin_id(id: &str) -> bool {
    RESERVED_BUILTIN_PLUGIN_IDS.contains(&id)
}

/// Returns `true` if `entry` is a safe single relative filename without path traversal, directory
/// separators, drive letters, or control characters.
pub fn is_safe_plugin_entry(entry: &str) -> bool {
    if entry.is_empty() || entry.len() > 128 || entry != entry.trim() {
        return false;
    }
    if entry == "."
        || entry == ".."
        || entry.contains("..")
        || entry.contains('/')
        || entry.contains('\\')
        || entry.contains(':')
        || entry.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return false;
    }
    let mut components = Path::new(entry).components();
    matches!(components.next(), Some(Component::Normal(_))) && components.next().is_none()
}

/// Validates a parsed [`PluginManifest`] against `ADR-0006` security and compatibility rules.
///
/// Set `allow_builtin_override = true` ONLY for opt-in `--plugin-hot` / `--plugins-dir` developer
/// directories; external user plugin directories (`~/.vard/plugins/`) must pass `false`.
pub fn validate_plugin_manifest(
    manifest: &PluginManifest,
    allow_builtin_override: bool,
) -> Result<(), PluginManifestValidationError> {
    if !is_valid_plugin_id(&manifest.id) {
        return Err(PluginManifestValidationError::InvalidId(
            manifest.id.clone(),
        ));
    }
    if !allow_builtin_override && is_reserved_builtin_plugin_id(&manifest.id) {
        return Err(PluginManifestValidationError::ReservedBuiltinId(
            manifest.id.clone(),
        ));
    }
    if manifest.name.trim().is_empty() {
        return Err(PluginManifestValidationError::EmptyName);
    }
    if manifest.version.trim().is_empty() {
        return Err(PluginManifestValidationError::EmptyVersion);
    }
    if manifest.api_version != SUPPORTED_PLUGIN_API_VERSION {
        return Err(PluginManifestValidationError::UnsupportedApiVersion {
            found: manifest.api_version,
            supported: SUPPORTED_PLUGIN_API_VERSION,
        });
    }
    if !is_safe_plugin_entry(&manifest.entry) {
        return Err(PluginManifestValidationError::InvalidEntryPath(
            manifest.entry.clone(),
        ));
    }
    if manifest.capabilities.is_empty() {
        return Err(PluginManifestValidationError::EmptyCapabilities);
    }
    Ok(())
}

/// Persisted SHA-256 TOFU trust approval record stored inside [`PluginSettings`] in the **Vault**
/// (`ADR-0006`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginTrustRecord {
    pub approved_sha256: String,
    #[serde(default)]
    pub approved_capabilities: Vec<PluginCapability>,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

/// Lifecycle trust status computed for each discovered plugin (`ADR-0006`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PluginTrustState {
    BuiltIn,
    Trusted,
    PendingTrust,
    ModifiedNeedsReapproval,
    InvalidManifest,
}

/// Read-only summary of one discovered plugin exposed via [`PluginRuntimeStatusProjection`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscoveredPluginSummary {
    pub id: String,
    pub name: String,
    pub version: String,
    pub api_version: u32,
    pub entry: String,
    pub capabilities: Vec<PluginCapability>,
    pub priority: i32,
    pub description: String,
    pub root_dir: PathBuf,
    pub sha256: Option<String>,
    pub trust_state: PluginTrustState,
    pub enabled: bool,
    pub error: Option<String>,
    pub runtime_error: Option<String>,
}

/// Severity level reported by a **Danger Guard** match.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum DangerSeverity {
    Medium,
    #[default]
    High,
    Critical,
}

impl DangerSeverity {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    pub const fn badge_label(self) -> &'static str {
        match self {
            Self::Medium => "MEDIUM",
            Self::High => "HIGH",
            Self::Critical => "CRITICAL",
        }
    }

    pub fn parse(raw: Option<&str>) -> Self {
        match raw.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
            Some("critical") => Self::Critical,
            Some("medium") => Self::Medium,
            _ => Self::High,
        }
    }
}

/// Accessible color preset for user-defined `log-highlighter` keyword rules.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HighlightColorPreset {
    Red,
    #[default]
    Amber,
    Blue,
    Cyan,
    Magenta,
    Green,
}

impl HighlightColorPreset {
    pub const ALL: [Self; 6] = [
        Self::Red,
        Self::Amber,
        Self::Blue,
        Self::Cyan,
        Self::Magenta,
        Self::Green,
    ];

    pub const fn key_suffix(self) -> &'static str {
        match self {
            Self::Red => "red",
            Self::Amber => "amber",
            Self::Blue => "blue",
            Self::Cyan => "cyan",
            Self::Magenta => "magenta",
            Self::Green => "green",
        }
    }

    pub const fn label_zh(self) -> &'static str {
        match self {
            Self::Red => "红",
            Self::Amber => "琥珀",
            Self::Blue => "蓝",
            Self::Cyan => "青",
            Self::Magenta => "粉",
            Self::Green => "绿",
        }
    }

    /// Foreground and optional background RGB highlight tint matching built-in log palette.
    pub const fn rgb_pair(self) -> (Rgb, Option<Rgb>) {
        match self {
            Self::Red => (Rgb::new(248, 113, 113), Some(Rgb::new(127, 29, 29))),
            Self::Amber => (Rgb::new(251, 191, 36), Some(Rgb::new(120, 53, 15))),
            Self::Blue => (Rgb::new(96, 165, 250), None),
            Self::Cyan => (Rgb::new(56, 189, 248), None),
            Self::Magenta => (Rgb::new(244, 114, 182), Some(Rgb::new(131, 24, 67))),
            Self::Green => (Rgb::new(52, 211, 153), None),
        }
    }

    pub const fn swatch_rgb(self) -> (u8, u8, u8) {
        let (fg, _) = self.rgb_pair();
        (fg.r, fg.g, fg.b)
    }
}

/// User-defined regular-expression interception rule for **Danger Guard**.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomDangerRule {
    pub id: String,
    pub pattern: String,
    #[serde(default)]
    pub severity: DangerSeverity,
    #[serde(default)]
    pub reason: String,
}

/// User-defined keyword highlight rule for `log-highlighter`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomLogHighlightRule {
    pub id: String,
    pub keyword: String,
    #[serde(default)]
    pub color: HighlightColorPreset,
    #[serde(default)]
    pub case_sensitive: bool,
    #[serde(default = "default_true")]
    pub bold: bool,
}

/// Persisted plugin enablement flags, custom rules, and SHA-256 TOFU trust records stored inside
/// `VaultSettings` (`ADR-0006`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginSettings {
    #[serde(default = "default_true")]
    pub danger_guard_enabled: bool,
    #[serde(default = "default_true")]
    pub log_highlighter_enabled: bool,
    #[serde(default = "default_true")]
    pub auto_expect_enabled: bool,
    #[serde(default)]
    pub custom_danger_rules: Vec<CustomDangerRule>,
    #[serde(default)]
    pub custom_log_highlight_rules: Vec<CustomLogHighlightRule>,
    #[serde(default)]
    pub trusted_plugins: BTreeMap<String, PluginTrustRecord>,
}

impl Default for PluginSettings {
    fn default() -> Self {
        Self {
            danger_guard_enabled: true,
            log_highlighter_enabled: true,
            auto_expect_enabled: true,
            custom_danger_rules: Vec::new(),
            custom_log_highlight_rules: Vec::new(),
            trusted_plugins: BTreeMap::new(),
        }
    }
}

impl PluginSettings {
    pub const fn is_enabled(&self, kind: PluginKind) -> bool {
        match kind {
            PluginKind::DangerGuard => self.danger_guard_enabled,
            PluginKind::LogHighlighter => self.log_highlighter_enabled,
            PluginKind::AutoExpect => self.auto_expect_enabled,
        }
    }

    pub fn set_enabled(&mut self, kind: PluginKind, enabled: bool) {
        match kind {
            PluginKind::DangerGuard => self.danger_guard_enabled = enabled,
            PluginKind::LogHighlighter => self.log_highlighter_enabled = enabled,
            PluginKind::AutoExpect => self.auto_expect_enabled = enabled,
        }
    }
}

/// Read-only summary of a built-in Tier-1 plugin rule for inspection in Settings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BuiltInRuleSummary {
    pub id: &'static str,
    pub label: &'static str,
    pub pattern_hint: &'static str,
    pub badge: &'static str,
}

/// Validated read-only **Host** entry returned by a trusted `host-provider` plugin (`ADR-0006`).
///
/// Strictly non-sensitive: contains zero **Vault** secrets, passwords, private keys, or TOTP seeds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginHostEntry {
    pub alias: String,
    pub label: String,
    pub hostname: String,
    pub port: u16,
    pub user: Option<String>,
    pub environment: Environment,
    pub group_name: Option<String>,
    pub tags: Vec<String>,
    pub jump_chain: Vec<String>,
}

/// Outcome of refreshing one `host-provider` plugin off the UI thread.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostProviderRefreshResult {
    pub provider_id: String,
    pub provider_name: String,
    pub hosts: Vec<PluginHostEntry>,
    pub error: Option<String>,
    pub refreshed_epoch_secs: u64,
}

/// Read-only diagnostic status summary for one trusted `host-provider` plugin.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostProviderStatusSummary {
    pub provider_id: String,
    pub provider_name: String,
    pub host_count: usize,
    pub last_refreshed_epoch_secs: Option<u64>,
    pub last_error: Option<String>,
    pub refreshing: bool,
}

/// Read-only projection of `plugin-runtime` source, discovery, and hot-reload status for Settings UI.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PluginRuntimeStatusProjection {
    pub plugins_dir: Option<PathBuf>,
    pub user_plugins_dir: Option<PathBuf>,
    pub hot_reload_active: bool,
    pub reload_generation: u64,
    pub last_reload_epoch_secs: Option<u64>,
    pub last_reload_error: Option<String>,
    pub discovered_plugins: Vec<DiscoveredPluginSummary>,
    pub host_providers: Vec<HostProviderStatusSummary>,
}

fn default_true() -> bool {
    true
}

fn default_plugin_api_version() -> u32 {
    SUPPORTED_PLUGIN_API_VERSION
}

fn default_plugin_entry() -> String {
    DEFAULT_PLUGIN_ENTRY.to_owned()
}

fn default_plugin_priority() -> i32 {
    DEFAULT_PLUGIN_PRIORITY
}
