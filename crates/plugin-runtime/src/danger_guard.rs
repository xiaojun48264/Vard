//! Danger Guard plugin seam and `ADR-0004` layered hybrid evaluation contract.

use std::collections::BTreeMap;

use app_kernel::{
    BuiltInRuleSummary, CommandBatchSource, CustomDangerRule, DangerSeverity, Environment,
};
use regex::{Regex, RegexBuilder};
use rune_psychoscript::Data;

use crate::PluginError;
use crate::vm::{SyncPluginVm, VmLimits};

/// Bundled default Tier-1 Psychoscript Danger Guard plugin (`plugins/danger-guard/index.js`).
pub const DEFAULT_DANGER_GUARD_JS: &str = include_str!("../../../plugins/danger-guard/index.js");

/// Maximum character length permitted for a user-defined Danger Guard regex pattern.
pub const MAX_CUSTOM_DANGER_PATTERN_CHARS: usize = 256;
/// Compiled regex NFA/DFA size cap (256 KiB) preventing catastrophic memory or compile blowups.
const CUSTOM_REGEX_SIZE_LIMIT: usize = 256 * 1024;
const CUSTOM_REGEX_DFA_SIZE_LIMIT: usize = 256 * 1024;

const BUILT_IN_DANGER_RULES: &[BuiltInRuleSummary] = &[
    BuiltInRuleSummary {
        id: "rm-rf-critical",
        label: "强制递归删除根目录、系统目录或通配符",
        pattern_hint: "rm -rf / | /* | ~ | $HOME",
        badge: "CRITICAL",
    },
    BuiltInRuleSummary {
        id: "rm-rf-general",
        label: "强制递归删除目录 (rm -rf / rm -fr)",
        pattern_hint: "rm -rf <path>",
        badge: "HIGH",
    },
    BuiltInRuleSummary {
        id: "system-power",
        label: "主机重启、关机或停机命令",
        pattern_hint: "reboot / shutdown / poweroff / halt",
        badge: "CRITICAL",
    },
    BuiltInRuleSummary {
        id: "disk-format-mkfs",
        label: "磁盘格式化命令 (mkfs)",
        pattern_hint: "mkfs / mkfs.*",
        badge: "CRITICAL",
    },
    BuiltInRuleSummary {
        id: "raw-disk-dd",
        label: "通过 dd 直接写入块设备 (/dev/*)",
        pattern_hint: "dd ... of=/dev/*",
        badge: "CRITICAL",
    },
    BuiltInRuleSummary {
        id: "sql-destructive",
        label: "高危破坏性 SQL 语句",
        pattern_hint: "DROP TABLE / DROP DATABASE / TRUNCATE TABLE",
        badge: "CRITICAL",
    },
    BuiltInRuleSummary {
        id: "k8s-delete-namespace",
        label: "删除 Kubernetes 命名空间",
        pattern_hint: "kubectl delete ns / namespace",
        badge: "CRITICAL",
    },
    BuiltInRuleSummary {
        id: "chmod-777-root",
        label: "对根目录或系统路径递归赋予 777 权限",
        pattern_hint: "chmod -R 777 /",
        badge: "CRITICAL",
    },
    BuiltInRuleSummary {
        id: "fork-bomb",
        label: "Shell Fork 炸弹",
        pattern_hint: ":(){ :|:& };:",
        badge: "CRITICAL",
    },
    BuiltInRuleSummary {
        id: "pipe-to-shell",
        label: "直接通过管道执行远程脚本",
        pattern_hint: "curl | sh / wget | bash",
        badge: "HIGH",
    },
];

/// Returns read-only summaries of the built-in Danger Guard rules for Settings inspection.
pub const fn built_in_danger_guard_rules() -> &'static [BuiltInRuleSummary] {
    BUILT_IN_DANGER_RULES
}

/// Validates and compiles a user-defined Danger Guard regex with strict size limits.
pub fn validate_custom_danger_pattern(pattern: &str) -> Result<Regex, String> {
    let trimmed = pattern.trim();
    if trimmed.is_empty() {
        return Err("规则正则表达式不能为空。".to_owned());
    }
    if trimmed.chars().count() > MAX_CUSTOM_DANGER_PATTERN_CHARS {
        return Err(format!(
            "规则正则表达式不能超过 {MAX_CUSTOM_DANGER_PATTERN_CHARS} 个字符。"
        ));
    }
    RegexBuilder::new(trimmed)
        .size_limit(CUSTOM_REGEX_SIZE_LIMIT)
        .dfa_size_limit(CUSTOM_REGEX_DFA_SIZE_LIMIT)
        .build()
        .map_err(|err| match err {
            regex::Error::CompiledTooBig(_) => {
                "无效的正则表达式：表达式过于复杂，超出安全编译大小限制。".to_owned()
            }
            _ => "无效的正则表达式：语法不正确，请检查括号与转义字符。".to_owned(),
        })
}

#[derive(Debug)]
pub(crate) struct CompiledDangerRule {
    pub(crate) id: String,
    pub(crate) pattern: String,
    pub(crate) regex: Regex,
    pub(crate) severity: DangerSeverity,
    pub(crate) reason: String,
}

pub(crate) fn compile_custom_danger_rules(rules: &[CustomDangerRule]) -> Vec<CompiledDangerRule> {
    rules
        .iter()
        .filter_map(|rule| {
            let regex = validate_custom_danger_pattern(&rule.pattern).ok()?;
            Some(CompiledDangerRule {
                id: rule.id.clone(),
                pattern: rule.pattern.trim().to_owned(),
                regex,
                severity: rule.severity,
                reason: rule.reason.trim().to_owned(),
            })
        })
        .collect()
}

fn strip_prompt_prefix(line: &str, has_osc133: bool) -> &str {
    if has_osc133 {
        return line;
    }
    for (idx, ch) in line.char_indices() {
        if idx > 120 {
            break;
        }
        if matches!(ch, '$' | '#' | '%') {
            let rest = &line[idx + ch.len_utf8()..];
            let trimmed = rest.trim_start_matches([' ', '\t']);
            if trimmed.len() < rest.len() && !trimmed.is_empty() {
                return trimmed;
            }
        }
    }
    line
}

pub(crate) fn check_custom_danger_rules(
    rules: &[CompiledDangerRule],
    ctx: &DangerCheckContext,
) -> Vec<DangerGuardVerdict> {
    let mut blocks = Vec::new();
    if rules.is_empty() || !ctx.should_inspect() {
        return blocks;
    }
    let cleaned = ctx
        .command_line
        .replace("\x1b[200~", "")
        .replace("\x1b[201~", "");
    let mut matched_rule_ids = std::collections::HashSet::new();
    for raw_line in cleaned.split(['\r', '\n']) {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let candidate = if ctx.source == CommandBatchSource::TerminalEnter {
            strip_prompt_prefix(trimmed, ctx.osc133_passthrough)
        } else {
            trimmed
        };
        for rule in rules {
            if matched_rule_ids.contains(&rule.id) {
                continue;
            }
            if let Some(m) = rule.regex.find(candidate) {
                let reason = if rule.reason.is_empty() {
                    format!("命中自定义高危规则（{}）", rule.pattern)
                } else {
                    rule.reason.clone()
                };
                matched_rule_ids.insert(rule.id.clone());
                blocks.push(DangerGuardVerdict::Block {
                    rule_id: rule.id.clone(),
                    severity: rule.severity,
                    reason,
                    matched_text: m.as_str().trim().to_owned(),
                });
            }
        }
    }
    blocks
}

pub(crate) fn aggregate_danger_verdicts(blocks: Vec<DangerGuardVerdict>) -> DangerGuardVerdict {
    let mut active_blocks: Vec<(String, DangerSeverity, String, String)> = blocks
        .into_iter()
        .filter_map(|v| match v {
            DangerGuardVerdict::Block {
                rule_id,
                severity,
                reason,
                matched_text,
            } => Some((rule_id, severity, reason, matched_text)),
            DangerGuardVerdict::Allow => None,
        })
        .collect();

    if active_blocks.is_empty() {
        return DangerGuardVerdict::Allow;
    }
    if active_blocks.len() == 1 {
        let (rule_id, severity, reason, matched_text) = active_blocks.remove(0);
        return DangerGuardVerdict::Block {
            rule_id,
            severity,
            reason,
            matched_text,
        };
    }

    let mut max_severity = DangerSeverity::Medium;
    let mut rule_ids: Vec<String> = Vec::new();
    let mut reasons: Vec<String> = Vec::new();
    let mut matched_texts: Vec<String> = Vec::new();

    for (rule_id, severity, reason, matched_text) in active_blocks {
        if severity > max_severity {
            max_severity = severity;
        }
        let rule_id = rule_id.trim();
        if !rule_id.is_empty() && !rule_ids.iter().any(|existing| existing == rule_id) {
            rule_ids.push(rule_id.to_owned());
        }
        let reason = reason.trim();
        if !reason.is_empty() && !reasons.iter().any(|existing| existing == reason) {
            reasons.push(reason.to_owned());
        }
        let matched_text = matched_text.trim();
        if !matched_text.is_empty()
            && !matched_texts
                .iter()
                .any(|existing| existing == matched_text)
        {
            matched_texts.push(matched_text.to_owned());
        }
    }

    DangerGuardVerdict::Block {
        rule_id: rule_ids.join(", "),
        severity: max_severity,
        reason: reasons.join("; "),
        matched_text: matched_texts.join(", "),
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
            | CommandBatchSource::AutoExpect
            | CommandBatchSource::AiFill
            | CommandBatchSource::SftpTailFollow
            | CommandBatchSource::SftpCd
            | CommandBatchSource::FleetBatch => true,
            CommandBatchSource::TerminalEnter => {
                !self.is_alt_screen || self.osc133_passthrough || self.strict_prod_mode
            }
        }
    }

    pub(crate) fn to_data(&self) -> Data {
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
        CommandBatchSource::AiFill => "ai_fill",
        CommandBatchSource::SftpTailFollow => "sftp_tail_follow",
        CommandBatchSource::SftpCd => "sftp_cd",
        CommandBatchSource::FleetBatch => "fleet_batch",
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
        decode_verdict(&raw, "danger-guard-rule")
    }
}

pub(crate) fn decode_verdict(
    val: &Data,
    default_rule_id: &str,
) -> Result<DangerGuardVerdict, PluginError> {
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
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(default_rule_id)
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
