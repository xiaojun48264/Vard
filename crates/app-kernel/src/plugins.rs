//! Persisted plugin configuration, custom rules, built-in rule summaries, and runtime status
//! projections shared across `vault-core`, `plugin-runtime`, and `apps/desktop` (`ADR-0003`, `ADR-0004`).

use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use vt_core::Rgb;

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

    /// All built-in Tier-1 plugin kinds watched by `--plugin-hot`.
    pub const ALL: [Self; 3] = [Self::DangerGuard, Self::LogHighlighter, Self::AutoExpect];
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

/// Persisted plugin enablement flags and custom rules stored inside `VaultSettings`.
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
}

impl Default for PluginSettings {
    fn default() -> Self {
        Self {
            danger_guard_enabled: true,
            log_highlighter_enabled: true,
            auto_expect_enabled: true,
            custom_danger_rules: Vec::new(),
            custom_log_highlight_rules: Vec::new(),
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

/// Read-only projection of `plugin-runtime` source and hot-reload status for Settings UI.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PluginRuntimeStatusProjection {
    pub plugins_dir: Option<PathBuf>,
    pub hot_reload_active: bool,
    pub reload_generation: u64,
    pub last_reload_epoch_secs: Option<u64>,
    pub last_reload_error: Option<String>,
}

fn default_true() -> bool {
    true
}
