//! Danger Guard plugin seam and `ADR-0004` layered hybrid evaluation contract.

use std::collections::BTreeMap;

use app_kernel::{CommandBatchSource, Environment};
use rune_psychoscript::Data;

use crate::PluginError;
use crate::vm::{SyncPluginVm, VmLimits};

/// Bundled default Tier-1 Psychoscript Danger Guard plugin (`plugins/danger-guard/index.js`).
pub const DEFAULT_DANGER_GUARD_JS: &str = include_str!("../../../plugins/danger-guard/index.js");

/// Severity level reported by a **Danger Guard** match.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DangerSeverity {
    Medium,
    High,
    Critical,
}

impl DangerSeverity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    pub fn badge_label(self) -> &'static str {
        match self {
            Self::Medium => "MEDIUM",
            Self::High => "HIGH",
            Self::Critical => "CRITICAL",
        }
    }

    fn parse(raw: Option<&str>) -> Self {
        match raw.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
            Some("critical") => Self::Critical,
            Some("medium") => Self::Medium,
            _ => Self::High,
        }
    }
}

/// Pre-send verdict returned synchronously by **Danger Guard**.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DangerGuardVerdict {
    Allow,
    Block {
        rule_id: String,
        severity: DangerSeverity,
        reason: String,
        matched_text: String,
    },
}

/// Complete per-target-**Pane** evaluation context passed into **Danger Guard** (`ADR-0004`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DangerCheckContext {
    pub command_line: String,
    pub source: CommandBatchSource,
    pub environment: Environment,
    pub is_alt_screen: bool,
    pub osc133_passthrough: bool,
    pub strict_prod_mode: bool,
}

impl DangerCheckContext {
    /// Returns `true` if `ADR-0004` requires inspecting this outgoing command.
    ///
    /// - Paste (`TerminalPaste`) and **Snippet** dispatches (`SnippetSingle`, `SnippetBroadcast`)
    ///   are ALWAYS scanned in all screen modes (including Alternate Screen / `tmux`).
    /// - Enter (`TerminalEnter`) is scanned on Primary Screen (`!is_alt_screen`), and on Alternate
    ///   Screen ONLY when OSC 133 passthrough or per-**Host** strict mode is active.
    pub fn should_inspect(&self) -> bool {
        if self.command_line.trim().is_empty() {
            return false;
        }
        match self.source {
            CommandBatchSource::TerminalPaste
            | CommandBatchSource::SnippetSingle
            | CommandBatchSource::SnippetBroadcast
            | CommandBatchSource::AutoExpect => true,
            CommandBatchSource::TerminalEnter => {
                !self.is_alt_screen || self.osc133_passthrough || self.strict_prod_mode
            }
        }
    }

    fn to_data(&self) -> Data {
        let mut map = BTreeMap::new();
        map.insert(
            "commandLine".to_owned(),
            Data::String(self.command_line.clone()),
        );
        map.insert(
            "source".to_owned(),
            Data::String(source_to_js(self.source).to_owned()),
        );
        map.insert(
            "environment".to_owned(),
            Data::String(env_to_js(self.environment).to_owned()),
        );
        map.insert("isAltScreen".to_owned(), Data::Bool(self.is_alt_screen));
        map.insert(
            "osc133Passthrough".to_owned(),
            Data::Bool(self.osc133_passthrough),
        );
        map.insert(
            "strictProdMode".to_owned(),
            Data::Bool(self.strict_prod_mode),
        );
        Data::Map(map)
    }
}

fn source_to_js(source: CommandBatchSource) -> &'static str {
    match source {
        CommandBatchSource::TerminalEnter => "terminal_enter",
        CommandBatchSource::TerminalPaste => "terminal_paste",
        CommandBatchSource::SnippetSingle => "snippet_single",
        CommandBatchSource::SnippetBroadcast => "snippet_broadcast",
        CommandBatchSource::AutoExpect => "auto_expect",
    }
}

fn env_to_js(env: Environment) -> &'static str {
    match env {
        Environment::Dev => "dev",
        Environment::Staging => "staging",
        Environment::Prod => "prod",
    }
}

/// Loaded **Danger Guard** Psychoscript plugin instance.
#[derive(Debug)]
pub(crate) struct DangerGuardPlugin {
    vm: SyncPluginVm,
}

impl DangerGuardPlugin {
    pub(crate) fn load(source: &str, limits: VmLimits) -> Result<Self, PluginError> {
        let vm = SyncPluginVm::load(
            "plugins/danger-guard/index.js",
            source,
            limits,
            &["checkCommand"],
        )?;
        Ok(Self { vm })
    }

    pub(crate) fn check(
        &mut self,
        ctx: &DangerCheckContext,
    ) -> Result<DangerGuardVerdict, PluginError> {
        if !ctx.should_inspect() {
            return Ok(DangerGuardVerdict::Allow);
        }
        let arg = ctx.to_data();
        let raw = self.vm.call_export_data("checkCommand", &arg)?;
        decode_verdict(&raw)
    }
}

fn decode_verdict(val: &Data) -> Result<DangerGuardVerdict, PluginError> {
    match val {
        Data::Nil | Data::Bool(false) => Ok(DangerGuardVerdict::Allow),
        Data::Map(_) => {
            let action = val
                .get("action")
                .as_str()
                .map(|s| s.trim().to_ascii_lowercase());
            let blocked = matches!(action.as_deref(), Some("block" | "deny"))
                || val.get("blocked").as_bool() == Some(true);
            if !blocked {
                return Ok(DangerGuardVerdict::Allow);
            }
            let rule_id = val
                .get("ruleId")
                .as_str()
                .or_else(|| val.get("rule_id").as_str())
                .unwrap_or("danger-guard-rule")
                .to_owned();
            let severity = DangerSeverity::parse(val.get("severity").as_str());
            let reason = val
                .get("reason")
                .as_str()
                .unwrap_or("High-risk command intercepted by Danger Guard")
                .to_owned();
            let matched_text = val
                .get("matchedText")
                .as_str()
                .or_else(|| val.get("matched_text").as_str())
                .unwrap_or("")
                .to_owned();
            Ok(DangerGuardVerdict::Block {
                rule_id,
                severity,
                reason,
                matched_text,
            })
        }
        other => Err(PluginError::RuntimeError(format!(
            "danger-guard checkCommand returned unexpected value: {other:?}"
        ))),
    }
}
