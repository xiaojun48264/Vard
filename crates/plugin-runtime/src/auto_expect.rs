//! Controlled, stage-gated, rate-limited `auto-expect` Psychoscript plugin (Milestone 4).
//!
//! Enforces `docs/architecture.md` §5 Phase 3 (`React`) & Red Line #6:
//! - Inactive by default on normal logged-in shells that have no explicit **Host** rule binding.
//! - Activates ONLY during interactive bastion/authentication stage (`BastionInteraction`) OR on
//!   a **Host** explicitly enabled by the operator (`BoundHost`).
//! - Runs synchronously with strict bounded step/CPU/heap limits.
//! - Enforces per-`(PaneId, rule_id)` cooldown + sliding-window rate limits to prevent echo loops.
//! - Callers MUST still route every returned response through **Danger Guard** (`ADR-0004`).

use std::collections::{BTreeMap, HashMap, VecDeque};

use app_kernel::{BuiltInRuleSummary, Environment, HostId, PaneId};
use rune_psychoscript::Data;

use crate::PluginError;
use crate::vm::{SyncPluginVm, VmLimits};

/// Bundled default Tier-1 Psychoscript Auto-Expect plugin (`plugins/auto-expect/index.js`).
pub const DEFAULT_AUTO_EXPECT_JS: &str = include_str!("../../../plugins/auto-expect/index.js");

const BUILT_IN_AUTO_EXPECT_RULES: &[BuiltInRuleSummary] = &[
    BuiltInRuleSummary {
        id: "bastion-verification-code",
        label: "自动填入主机已配置的 6 位 TOTP 验证码",
        pattern_hint: "Enter verification / 2FA / OTP code:",
        badge: "TOTP",
    },
    BuiltInRuleSummary {
        id: "bastion-host-menu",
        label: "堡垒机目标主机选择菜单默认选 1",
        pattern_hint: "Select bastion / jump / target host",
        badge: "MENU",
    },
    BuiltInRuleSummary {
        id: "bastion-2fa-method",
        label: "二次验证方式菜单默认选 1",
        pattern_hint: "Choose / Select 2FA / MFA method",
        badge: "2FA",
    },
    BuiltInRuleSummary {
        id: "bastion-press-enter",
        label: "登录提示自动按回车继续",
        pattern_hint: "Press Enter / Return to continue",
        badge: "ENTER",
    },
];

/// Returns read-only summaries of the built-in `auto-expect` rules for Settings inspection.
pub const fn built_in_auto_expect_rules() -> &'static [BuiltInRuleSummary] {
    BUILT_IN_AUTO_EXPECT_RULES
}

/// Safety-gate stage controlling whether `auto-expect` is allowed to evaluate output lines.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AutoExpectStage {
    /// Normal logged-in shell without explicit **Host** binding: `auto-expect` MUST stay silent.
    Inactive,
    /// Connecting / authentication / interactive bastion menu stage.
    BastionInteraction,
    /// **Host** explicitly bound to `auto-expect` rules by the operator.
    BoundHost,
}

impl AutoExpectStage {
    fn as_js_str(self) -> &'static str {
        match self {
            Self::Inactive => "inactive",
            Self::BastionInteraction => "bastion_interaction",
            Self::BoundHost => "bound_host",
        }
    }
}

/// Evaluation context passed synchronously to `auto-expect`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AutoExpectContext {
    pub pane_id: PaneId,
    pub host_id: HostId,
    pub host_label: String,
    pub environment: Environment,
    pub stage: AutoExpectStage,
    pub line: String,
    pub totp_code: Option<String>,
}

impl AutoExpectContext {
    fn to_data_inner(&self, include_totp: bool) -> Data {
        let mut map = BTreeMap::new();
        map.insert("line".to_owned(), Data::String(self.line.clone()));
        map.insert("paneId".to_owned(), Data::Integer(self.pane_id.0 as i64));
        map.insert("hostId".to_owned(), Data::Integer(self.host_id.0 as i64));
        map.insert(
            "hostLabel".to_owned(),
            Data::String(self.host_label.clone()),
        );
        map.insert(
            "environment".to_owned(),
            Data::String(env_to_js(self.environment).to_owned()),
        );
        map.insert(
            "stage".to_owned(),
            Data::String(self.stage.as_js_str().to_owned()),
        );
        map.insert(
            "boundHost".to_owned(),
            Data::Bool(self.stage == AutoExpectStage::BoundHost),
        );
        if include_totp && let Some(code) = &self.totp_code {
            map.insert("totpCode".to_owned(), Data::String(code.clone()));
        }
        Data::Map(map)
    }

    pub(crate) fn to_data(&self) -> Data {
        self.to_data_inner(true)
    }

    /// Credential-free context passed to external `auto-expect` plugins: strictly omits
    /// Vault-derived `totpCode` (`ADR-0006`).
    pub(crate) fn to_external_data(&self) -> Data {
        self.to_data_inner(false)
    }
}

/// Hard Rust-side security guard rejecting OpenSSH unknown host-key TOFU prompts (`yes/no`) before
/// any built-in or external `auto-expect` VM is invoked (Red Line #7, `ADR-0006`).
pub(crate) fn is_openssh_host_key_tofu_prompt(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    lower.contains("are you sure you want to continue connecting")
        || lower.contains("authenticity of host")
        || lower.contains("key fingerprint is")
        || lower.contains("(yes/no")
}

fn env_to_js(env: Environment) -> &'static str {
    match env {
        Environment::Dev => "dev",
        Environment::Staging => "staging",
        Environment::Prod => "prod",
    }
}

/// Anti-echo-loop rate-limit configuration for `auto-expect`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct AutoExpectRateLimitConfig {
    /// Minimum cooldown in seconds between consecutive fires of the same `(PaneId, rule_id)`.
    pub rule_cooldown_secs: f64,
    /// Sliding window length in seconds.
    pub window_secs: f64,
    /// Maximum allowed fires per `(PaneId, rule_id)` inside `window_secs`.
    pub max_fires_per_window: usize,
    /// Maximum total allowed fires across all rules on one **Pane** inside `window_secs`.
    pub max_pane_fires_per_window: usize,
}

impl Default for AutoExpectRateLimitConfig {
    fn default() -> Self {
        Self {
            rule_cooldown_secs: 1.0,
            window_secs: 10.0,
            max_fires_per_window: 3,
            max_pane_fires_per_window: 6,
        }
    }
}

/// Decision returned by [`crate::PluginRuntime::evaluate_auto_expect`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AutoExpectDecision {
    /// Inactive stage or no rule matched.
    NoMatch,
    /// Rule matched and passed rate limiting; caller MUST still pass `response` through **Danger Guard**.
    Send {
        rule_id: String,
        response: String,
        summary: String,
    },
    /// Rule matched, but was suppressed to prevent an echo/retry send loop.
    RateLimited {
        rule_id: String,
        summary: String,
        reason: String,
    },
}

/// Deterministic sliding-window + cooldown rate limiter preventing `auto-expect` echo loops.
#[derive(Debug)]
pub(crate) struct AutoExpectRateLimiter {
    config: AutoExpectRateLimitConfig,
    per_rule: HashMap<(PaneId, String), VecDeque<f64>>,
    per_pane: HashMap<PaneId, VecDeque<f64>>,
}

impl AutoExpectRateLimiter {
    pub(crate) fn new(config: AutoExpectRateLimitConfig) -> Self {
        Self {
            config,
            per_rule: HashMap::new(),
            per_pane: HashMap::new(),
        }
    }

    pub(crate) fn clear_pane(&mut self, pane_id: PaneId) {
        self.per_pane.remove(&pane_id);
        self.per_rule.retain(|(pid, _), _| *pid != pane_id);
    }

    pub(crate) fn check_and_record(
        &mut self,
        pane_id: PaneId,
        rule_id: &str,
        now_secs: f64,
    ) -> Result<(), String> {
        let window = self.config.window_secs.max(0.0);
        let cooldown = self.config.rule_cooldown_secs.max(0.0);
        let max_rule = self.config.max_fires_per_window.max(1);
        let max_pane = self.config.max_pane_fires_per_window.max(1);

        let rule_key = (pane_id, rule_id.to_owned());
        let rule_hist = self.per_rule.entry(rule_key).or_default();
        prune_old(rule_hist, now_secs, window);
        if let Some(&last) = rule_hist.back()
            && (now_secs - last) < cooldown
        {
            return Err(format!(
                "rule `{rule_id}` cooldown active ({cooldown:.1}s minimum interval)"
            ));
        }
        if rule_hist.len() >= max_rule {
            return Err(format!(
                "rule `{rule_id}` exceeded {max_rule} triggers within {window:.0}s window"
            ));
        }

        let pane_hist = self.per_pane.entry(pane_id).or_default();
        prune_old(pane_hist, now_secs, window);
        if pane_hist.len() >= max_pane {
            return Err(format!(
                "pane #{} exceeded {max_pane} auto-expect triggers within {window:.0}s window",
                pane_id.0
            ));
        }

        rule_hist.push_back(now_secs);
        pane_hist.push_back(now_secs);
        Ok(())
    }
}

fn prune_old(hist: &mut VecDeque<f64>, now_secs: f64, window_secs: f64) {
    while let Some(&oldest) = hist.front() {
        if (now_secs - oldest) >= window_secs {
            hist.pop_front();
        } else {
            break;
        }
    }
}

/// Raw JS match outcome prior to rate-limit enforcement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum RawAutoExpectMatch {
    None,
    Send {
        rule_id: String,
        response: String,
        summary: String,
    },
}

/// Loaded `auto-expect` Psychoscript plugin instance.
#[derive(Debug)]
pub(crate) struct AutoExpectPlugin {
    vm: SyncPluginVm,
}

impl AutoExpectPlugin {
    pub(crate) fn load(source: &str, limits: VmLimits) -> Result<Self, PluginError> {
        let vm = SyncPluginVm::load(
            "plugins/auto-expect/index.js",
            source,
            limits,
            &["matchOutputLine"],
        )?;
        Ok(Self { vm })
    }

    pub(crate) fn match_line(
        &mut self,
        ctx: &AutoExpectContext,
    ) -> Result<RawAutoExpectMatch, PluginError> {
        let arg = ctx.to_data();
        let raw = self.vm.call_export_data("matchOutputLine", &arg)?;
        decode_auto_expect(&raw, "auto-expect-rule")
    }
}

pub(crate) fn decode_auto_expect(
    val: &Data,
    default_rule_id: &str,
) -> Result<RawAutoExpectMatch, PluginError> {
    match val {
        Data::Nil | Data::Bool(false) => Ok(RawAutoExpectMatch::None),
        Data::Map(_) => {
            let action = val
                .get("action")
                .as_str()
                .map(|s| s.trim().to_ascii_lowercase());
            if !matches!(action.as_deref(), Some("send" | "reply")) {
                return Ok(RawAutoExpectMatch::None);
            }
            let Some(response) = val.get("response").as_str() else {
                return Ok(RawAutoExpectMatch::None);
            };
            if response.is_empty() {
                return Ok(RawAutoExpectMatch::None);
            }
            let rule_id = val
                .get("ruleId")
                .as_str()
                .or_else(|| val.get("rule_id").as_str())
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(default_rule_id)
                .to_owned();
            let summary = val
                .get("summary")
                .as_str()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("Auto-expect matched interactive prompt")
                .to_owned();
            Ok(RawAutoExpectMatch::Send {
                rule_id,
                response: response.to_owned(),
                summary,
            })
        }
        other => Err(PluginError::RuntimeError(format!(
            "auto-expect matchOutputLine returned unexpected value: {other:?}"
        ))),
    }
}
