//! Shared contracts for the controlled AI ops assistant: provider settings, structured context
//! chips, chat messages, outbound redaction, and fill-only command extraction.
//!
//! Strictly honors Red Line #6: AI-proposed commands are single-line, fill-only values and are
//! never auto-executed. Secrets are redacted before leaving a `prod` **Host** context.

use std::fmt;
use std::sync::OnceLock;

use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::Environment;

/// Default request timeout (seconds) for OpenAI-compatible chat completions.
pub const DEFAULT_AI_TIMEOUT_SECS: u64 = 60;
/// Minimum configurable request timeout (seconds).
pub const MIN_AI_TIMEOUT_SECS: u64 = 5;
/// Maximum configurable request timeout (seconds).
pub const MAX_AI_TIMEOUT_SECS: u64 = 300;

/// Maximum characters of terminal/pane context attached to one outbound request.
pub const MAX_AI_CONTEXT_CHARS: usize = 24_000;
/// Maximum characters of one context chip payload.
pub const MAX_AI_CHIP_CONTENT_CHARS: usize = 4_000;
/// Maximum number of structured context chips kept in the composer.
pub const MAX_AI_CONTEXT_CHIPS: usize = 6;
/// Maximum stored conversation entries (user + assistant) kept in memory.
pub const MAX_AI_CONVERSATION_MESSAGES: usize = 24;
/// Maximum characters sent per conversation message.
pub const MAX_AI_MESSAGE_CHARS: usize = 12_000;
/// Maximum characters accepted from a single streamed assistant response.
pub const MAX_AI_RESPONSE_CHARS: usize = 32_000;
/// Maximum number of proposed commands offered for fill-only insertion per response.
pub const MAX_AI_PROPOSED_COMMANDS: usize = 8;
/// Maximum characters allowed for a single fill-only proposed command.
pub const MAX_AI_COMMAND_CHARS: usize = 512;

fn default_ai_timeout_secs() -> u64 {
    DEFAULT_AI_TIMEOUT_SECS
}

fn default_true() -> bool {
    true
}

/// Non-secret persisted BYOK / local LLM provider settings (`VaultSettings::ai`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiProviderSettings {
    /// OpenAI-compatible base URL (e.g. `http://127.0.0.1:11434/v1` or `https://api.openai.com/v1`).
    #[serde(default)]
    pub base_url: String,
    /// Model name sent in the chat-completions request.
    #[serde(default)]
    pub model: String,
    /// Request timeout in seconds (`MIN_AI_TIMEOUT_SECS..=MAX_AI_TIMEOUT_SECS`).
    #[serde(default = "default_ai_timeout_secs")]
    pub timeout_secs: u64,
    /// Whether the active **Pane** / **Host** context block is attached automatically.
    #[serde(default = "default_true")]
    pub include_pane_context: bool,
}

impl Default for AiProviderSettings {
    fn default() -> Self {
        Self {
            base_url: String::new(),
            model: String::new(),
            timeout_secs: DEFAULT_AI_TIMEOUT_SECS,
            include_pane_context: true,
        }
    }
}

impl AiProviderSettings {
    /// Returns `true` when both service address and model name are present.
    pub fn is_configured(&self) -> bool {
        !self.base_url.trim().is_empty() && !self.model.trim().is_empty()
    }
}

/// Read-only projection exposed to UI shells (`VaultHost::ai_provider_projection`). The API key
/// itself is never exposed through this projection; only whether one is stored.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AiProviderProjection {
    pub settings: AiProviderSettings,
    pub has_api_key: bool,
}

/// Role of a single OpenAI-compatible chat message.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AiChatRole {
    System,
    User,
    Assistant,
}

impl AiChatRole {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::User => "user",
            Self::Assistant => "assistant",
        }
    }
}

/// One bounded chat-completions message.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiChatMessage {
    pub role: AiChatRole,
    pub content: String,
}

impl AiChatMessage {
    pub fn new(role: AiChatRole, content: impl Into<String>) -> Self {
        Self {
            role,
            content: content.into(),
        }
    }

    pub fn system(content: impl Into<String>) -> Self {
        Self::new(AiChatRole::System, content)
    }

    pub fn user(content: impl Into<String>) -> Self {
        Self::new(AiChatRole::User, content)
    }

    pub fn assistant(content: impl Into<String>) -> Self {
        Self::new(AiChatRole::Assistant, content)
    }
}

/// Kind of structured context attachment shown as a removable chip in the AI composer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AiContextChipKind {
    TerminalSelection,
    CommandOutput,
    FailedCommand,
    PaneContext,
}

impl AiContextChipKind {
    pub const fn label(self) -> &'static str {
        match self {
            Self::TerminalSelection => "终端选中",
            Self::CommandOutput => "命令输出",
            Self::FailedCommand => "失败命令",
            Self::PaneContext => "窗格上下文",
        }
    }
}

/// Removable structured context block attached to the AI assistant conversation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AiContextChip {
    pub id: u64,
    pub kind: AiContextChipKind,
    pub title: String,
    pub source_label: String,
    pub environment: Environment,
    pub content: String,
    /// Whether the last outbound request applied `prod` redaction to this chip.
    pub redacted: bool,
}

/// Selection popover inline action mode (`解释` / `修复`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AiSelectionMode {
    Explain,
    Fix,
}

impl AiSelectionMode {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Explain => "解释",
            Self::Fix => "修复",
        }
    }
}

/// Categories of sensitive data redacted from outbound `prod` context.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AiRedactionReport {
    pub ip_count: usize,
    pub token_count: usize,
    pub password_count: usize,
    pub private_key_count: usize,
}

impl AiRedactionReport {
    pub fn total(self) -> usize {
        self.ip_count + self.token_count + self.password_count + self.private_key_count
    }

    pub fn is_redacted(self) -> bool {
        self.total() > 0
    }

    pub fn merge(&mut self, other: Self) {
        self.ip_count += other.ip_count;
        self.token_count += other.token_count;
        self.password_count += other.password_count;
        self.private_key_count += other.private_key_count;
    }
}

/// Result of applying [`redact_sensitive_text`] to an outbound payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedactedText {
    pub text: String,
    pub report: AiRedactionReport,
}

/// Validates and normalizes an OpenAI-compatible base URL.
///
/// HTTPS is required for public hosts; plain HTTP is accepted only for local loopback and private
/// LAN endpoints (such as local Ollama), excluding link-local and cloud metadata addresses.
/// Credentials, query strings, and fragments are rejected.
pub fn validate_ai_base_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Err("请输入 AI 服务地址。".to_owned());
    }
    if trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) || trimmed.contains('\\') {
        return Err("服务地址不能包含空白、反斜杠或控制字符。".to_owned());
    }
    let (scheme, rest) = if let Some(rest) = trimmed.strip_prefix("https://") {
        ("https", rest)
    } else if let Some(rest) = trimmed.strip_prefix("http://") {
        ("http", rest)
    } else {
        return Err("服务地址需以 https:// 开头；本机 Ollama 可使用 http://127.0.0.1。".to_owned());
    };
    if rest.contains('?') || rest.contains('#') {
        return Err("服务地址不能包含查询参数或片段。".to_owned());
    }
    let authority = rest.split('/').next().unwrap_or("");
    if authority.contains('@') {
        return Err("服务地址不能包含账号密码。".to_owned());
    }
    if authority.is_empty() {
        return Err("请输入有效的 AI 服务地址。".to_owned());
    }
    let (host, port_part) = if let Some(stripped) = authority.strip_prefix('[') {
        let Some(end) = stripped.find(']') else {
            return Err("请输入有效的 AI 服务地址。".to_owned());
        };
        let inner = &stripped[..end];
        if inner.is_empty() || inner.parse::<std::net::Ipv6Addr>().is_err() {
            return Err("请输入有效的 AI 服务地址。".to_owned());
        }
        let host = format!("[{inner}]");
        let tail = &stripped[end + 1..];
        let port = tail.strip_prefix(':');
        if tail.is_empty() {
            (host, None)
        } else if let Some(port) = port {
            (host, Some(port))
        } else {
            return Err("请输入有效的 AI 服务地址。".to_owned());
        }
    } else {
        match authority.rsplit_once(':') {
            Some((host, port)) => {
                if host.contains(':') {
                    return Err("请输入有效的 AI 服务地址。".to_owned());
                }
                (host.to_owned(), Some(port))
            }
            None => (authority.to_owned(), None),
        }
    };
    if host.is_empty() {
        return Err("请输入有效的 AI 服务地址。".to_owned());
    }
    if let Some(port) = port_part
        && (port.is_empty()
            || !port.bytes().all(|b| b.is_ascii_digit())
            || port.parse::<u16>().is_err()
            || port.parse::<u16>().is_ok_and(|p| p == 0))
    {
        return Err("请输入有效的端口号。".to_owned());
    }
    if scheme == "http" && !is_loopback_or_private_lan_host(&host) {
        return Err("公网服务地址必须使用 HTTPS（仅本机与局域网私网地址允许 HTTP）。".to_owned());
    }
    Ok(trimmed.to_owned())
}

fn is_loopback_or_private_lan_host(host: &str) -> bool {
    let bare = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    if bare.eq_ignore_ascii_case("localhost")
        || bare.to_ascii_lowercase().ends_with(".local")
        || bare.to_ascii_lowercase().ends_with(".lan")
    {
        return true;
    }
    match bare.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => {
            let [a, b, c, d] = v4.octets();
            let is_cgnat = a == 100 && (64..=127).contains(&b);
            // Exclude IPv4 link-local (169.254.0.0/16) and Alibaba Cloud IMDS (100.100.100.200)
            // so cloud metadata endpoints never receive plain HTTP.
            let is_alibaba_imds = (a, b, c, d) == (100, 100, 100, 200);
            v4.is_loopback() || v4.is_private() || (is_cgnat && !is_alibaba_imds)
        }
        Ok(std::net::IpAddr::V6(v6)) => {
            let first = v6.segments()[0];
            let is_ula = (first & 0xfe00) == 0xfc00;
            // Exclude IPv6 link-local (fe80::/10) and AWS EC2 IPv6 IMDS (fd00:ec2::254).
            let is_aws_imds_v6 =
                v6 == std::net::Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254);
            v6.is_loopback() || (is_ula && !is_aws_imds_v6)
        }
        Err(_) => false,
    }
}

/// Validates and normalizes persisted AI provider settings.
pub fn validate_ai_provider_settings(
    settings: &AiProviderSettings,
) -> Result<AiProviderSettings, String> {
    let base_url = validate_ai_base_url(&settings.base_url)?;
    let model = settings.model.trim();
    if model.is_empty() {
        return Err("请输入模型名称。".to_owned());
    }
    if model.chars().count() > 128 || model.chars().any(|c| c.is_control()) {
        return Err("模型名称过长或包含无效字符。".to_owned());
    }
    if !(MIN_AI_TIMEOUT_SECS..=MAX_AI_TIMEOUT_SECS).contains(&settings.timeout_secs) {
        return Err(format!(
            "超时时间需在 {MIN_AI_TIMEOUT_SECS}–{MAX_AI_TIMEOUT_SECS} 秒之间。"
        ));
    }
    Ok(AiProviderSettings {
        base_url,
        model: model.to_owned(),
        timeout_secs: settings.timeout_secs,
        include_pane_context: settings.include_pane_context,
    })
}

/// Resolves the OpenAI-compatible chat-completions endpoint URL from a base URL.
pub fn ai_chat_completions_url(base_url: &str) -> String {
    let trimmed = base_url.trim().trim_end_matches('/');
    if trimmed.ends_with("/chat/completions") {
        trimmed.to_owned()
    } else {
        format!("{trimmed}/chat/completions")
    }
}

struct RedactionPatterns {
    private_key_block: Regex,
    private_key_begin: Regex,
    url_credentials: Regex,
    bearer: Regex,
    cli_secret_flag: Regex,
    env_assignment: Regex,
    key_assignment: Regex,
    chinese_secret: Regex,
    token_prefixes: Regex,
    ipv4: Regex,
    ipv6: Regex,
}

fn redaction_patterns() -> &'static RedactionPatterns {
    static PATTERNS: OnceLock<RedactionPatterns> = OnceLock::new();
    PATTERNS.get_or_init(|| RedactionPatterns {
        private_key_block: Regex::new(
            r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
        )
        .expect("valid private key block regex"),
        private_key_begin: Regex::new(r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*")
            .expect("valid private key begin regex"),
        url_credentials: Regex::new(r"(?i)\b([a-z][a-z0-9+.-]*://)[^/\s:@]*:[^/\s@]+@")
            .expect("valid url credentials regex"),
        bearer: Regex::new(
            r#"(?i)(\bauthorization["']?[ \t]*[:=][ \t]*)(?:"(?:bearer|basic)[ \t]+((?:\\.|[^"\\\r\n])+)"?|'(?:bearer|basic)[ \t]+((?:\\.|[^'\\\r\n])+)'?|(?:bearer|basic)[ \t]+(\[[^\]\r\n]+\][^\s"',;}\r\n]*|\[[^\]\r\n]+|[^\s"',;}\r\n]+))|\b(bearer[ \t]+)(\[[^\]\r\n]+\][^\s"',;}\r\n]*|\[[^\]\r\n]+|[A-Za-z0-9._~+/=-]{2,})|\b(basic[ \t]+)(\[[^\]\r\n]+\][^\s"',;}\r\n]*|\[[^\]\r\n]+|[A-Za-z0-9._~+/=-]{6,})"#,
        )
        .expect("valid bearer regex"),
        cli_secret_flag: Regex::new(
            r#"(?i)(--[a-z0-9_-]*?(?:password|passwd|passphrase|token|api[_-]?key|apikey|access[_-]?key|private[_-]?key|secret)(?:[ \t]+|=))("(?:\\.|[^"\\\r\n])+"?|'(?:\\.|[^'\\\r\n])+'?|“[^”\r\n]+”?|\[[^\]\r\n]+\][^\s"',;}\r\n]*|\[[^\]\r\n]+|\S+)"#,
        )
        .expect("valid cli secret regex"),
        env_assignment: Regex::new(
            r#"(?i)\b([A-Z0-9_]*(?:PASSWORD|PASSWD|PASSPHRASE|TOKEN|SECRET|API[_-]?KEY|ACCESS[_-]?KEY|PRIVATE[_-]?KEY)[A-Z0-9_]*)=("(?:\\.|[^"\\\r\n])+"?|'(?:\\.|[^'\\\r\n])+'?|“[^”\r\n]+”?|\[[^\]\r\n]+\][^\s"',;}\r\n]*|\[[^\]\r\n]+|[^\s"'“]+)"#,
        )
        .expect("valid env assignment regex"),
        key_assignment: Regex::new(
            r#"(?i)\b([a-z0-9_-]*(?:password|passwd|passphrase|secret|token|api[_-]?key|apikey|access[_-]?key|secret[_-]?key|private[_-]?key|authorization|credential)(?:[_-][a-z0-9_-]+)?|(?:[a-z0-9_-]+[_-])?pwd)\b["']?[ \t]*[:=][ \t]*((?:bearer|basic)[ \t]+)?("(?:\\.|[^"\\\r\n])+"?|'(?:\\.|[^'\\\r\n])+'?|“[^”\r\n]+”?|\[[^\]\r\n]+\][^\s"',;}\r\n]*|\[[^\]\r\n]+|[^\s"',;“}]+)"#,
        )
        .expect("valid key assignment regex"),
        chinese_secret: Regex::new(
            r#"((?:密码|口令|令牌|密钥)[ \t]*[:：=][ \t]*)("(?:\\.|[^"\\\r\n])+"?|'(?:\\.|[^'\\\r\n])+'?|“[^”\r\n]+”?|\[[^\]\r\n]+\][^\s，。；,;“}\r\n]*|\[[^\]\r\n]+|[^\s，。；,;“}]+)"#,
        )
        .expect("valid chinese secret regex"),
        token_prefixes: Regex::new(
            r"(?i)\b(?:sk-[a-z0-9_-]{8,}|(?:ghp|gho|ghu|ghs|ghr)_[a-z0-9]{10,}|akia[0-9a-z]{12,}|xox[baprs]-[a-z0-9-]{8,}|eyj[a-z0-9_-]{8,}\.[a-z0-9_-]{8,}\.[a-z0-9_-]{4,})\b",
        )
        .expect("valid token prefix regex"),
        ipv4: Regex::new(
            r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b",
        )
        .expect("valid ipv4 regex"),
        ipv6: Regex::new(
            r"(?i)(?:[0-9a-f]{0,4}:){2,7}(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)|(?i)(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}",
        )
        .expect("valid ipv6 regex"),
    })
}

/// Redacts IP addresses, tokens, passwords, URL credentials, and private keys from `input`.
///
/// Reusable across the AI assistant (`prod` outbound redaction) and UI diagnostics; returns a
/// report with per-category counts so callers can show a clear redaction indicator.
pub fn redact_sensitive_text(input: &str) -> RedactedText {
    redact_sensitive_text_inner(input, true)
}

/// Redacts private keys, tokens, passwords, and URL credentials while preserving IP addresses
/// (for local operational reports such as Fleet Batch exports).
pub(crate) fn redact_secrets_preserving_ips(input: &str) -> RedactedText {
    redact_sensitive_text_inner(input, false)
}

fn redact_sensitive_text_inner(input: &str, redact_ips: bool) -> RedactedText {
    let patterns = redaction_patterns();
    let mut text = input.to_owned();
    let mut report = AiRedactionReport::default();

    let count_matches = |re: &Regex, haystack: &str| -> usize { re.find_iter(haystack).count() };

    if patterns.private_key_block.is_match(&text) {
        report.private_key_count += count_matches(&patterns.private_key_block, &text);
        text = patterns
            .private_key_block
            .replace_all(&text, "[REDACTED_PRIVATE_KEY]")
            .into_owned();
    }
    if patterns.private_key_begin.is_match(&text) {
        report.private_key_count += count_matches(&patterns.private_key_begin, &text);
        text = patterns
            .private_key_begin
            .replace_all(&text, "[REDACTED_PRIVATE_KEY]")
            .into_owned();
    }

    if patterns.url_credentials.is_match(&text) {
        report.password_count += count_matches(&patterns.url_credentials, &text);
        text = patterns
            .url_credentials
            .replace_all(&text, "${1}[REDACTED]@")
            .into_owned();
    }

    let is_redaction_placeholder = |val: &str| {
        let stripped = val.trim_matches(|c| matches!(c, '"' | '\'' | '“' | '”'));
        matches!(
            stripped,
            "[REDACTED]" | "[REDACTED_TOKEN]" | "[REDACTED_IP]" | "[REDACTED_PRIVATE_KEY]"
        )
    };
    let looks_like_bearer_credential = |val: &str| {
        if val.starts_with('[') {
            return true;
        }
        let has_upper = val.bytes().any(|b| b.is_ascii_uppercase());
        let has_non_alpha = val.bytes().any(|b| !b.is_ascii_alphabetic());
        has_non_alpha || has_upper || val.len() >= 16
    };
    let looks_like_basic_credential = |val: &str| {
        if val.starts_with('[') {
            return true;
        }
        let bytes = val.as_bytes();
        let has_non_alpha = bytes.iter().any(|b| !b.is_ascii_alphabetic());
        // Reject TitleCase English words like `Authentication` or `Header` (only index 0 uppercase).
        let has_internal_upper = bytes.iter().skip(1).any(|b| b.is_ascii_uppercase());
        let has_lower = bytes.iter().any(|b| b.is_ascii_lowercase());
        has_non_alpha || (has_internal_upper && has_lower)
    };

    if patterns.bearer.is_match(&text) {
        let mut hits = 0usize;
        text = patterns
            .bearer
            .replace_all(&text, |caps: &regex::Captures<'_>| {
                let full = caps.get(0).map(|m| m.as_str()).unwrap_or("");
                if let Some(prefix) = caps.get(1) {
                    let val = caps
                        .get(2)
                        .or_else(|| caps.get(3))
                        .or_else(|| caps.get(4))
                        .map(|m| m.as_str())
                        .unwrap_or("");
                    if is_redaction_placeholder(val) {
                        return full.to_owned();
                    }
                    hits += 1;
                    return format!("{}[REDACTED_TOKEN]", prefix.as_str());
                }
                if let (Some(prefix), Some(val)) = (caps.get(5), caps.get(6)) {
                    let v = val.as_str();
                    if is_redaction_placeholder(v) || !looks_like_bearer_credential(v) {
                        return full.to_owned();
                    }
                    hits += 1;
                    return format!("{}[REDACTED_TOKEN]", prefix.as_str());
                }
                if let (Some(prefix), Some(val)) = (caps.get(7), caps.get(8)) {
                    let v = val.as_str();
                    if is_redaction_placeholder(v) || !looks_like_basic_credential(v) {
                        return full.to_owned();
                    }
                    hits += 1;
                    return format!("{}[REDACTED_TOKEN]", prefix.as_str());
                }
                full.to_owned()
            })
            .into_owned();
        report.token_count += hits;
    }

    if patterns.cli_secret_flag.is_match(&text) {
        let mut hits = 0usize;
        text = patterns
            .cli_secret_flag
            .replace_all(&text, |caps: &regex::Captures<'_>| {
                let full = caps.get(0).map(|m| m.as_str()).unwrap_or("");
                let prefix = caps.get(1).map(|m| m.as_str()).unwrap_or("");
                let val = caps.get(2).map(|m| m.as_str()).unwrap_or("");
                if is_redaction_placeholder(val) {
                    return full.to_owned();
                }
                hits += 1;
                format!("{prefix}[REDACTED]")
            })
            .into_owned();
        report.password_count += hits;
    }

    if patterns.env_assignment.is_match(&text) {
        let mut hits = 0usize;
        text = patterns
            .env_assignment
            .replace_all(&text, |caps: &regex::Captures<'_>| {
                let full = caps.get(0).map(|m| m.as_str()).unwrap_or("");
                let key = caps.get(1).map(|m| m.as_str()).unwrap_or("");
                let val = caps.get(2).map(|m| m.as_str()).unwrap_or("");
                if is_redaction_placeholder(val) {
                    return full.to_owned();
                }
                hits += 1;
                format!("{key}=[REDACTED]")
            })
            .into_owned();
        report.password_count += hits;
    }

    if patterns.key_assignment.is_match(&text) {
        let mut hits = 0usize;
        text = patterns
            .key_assignment
            .replace_all(&text, |caps: &regex::Captures<'_>| {
                let full = caps.get(0).map(|m| m.as_str()).unwrap_or("");
                let key = caps.get(1).map(|g| g.as_str()).unwrap_or("");
                let val = caps.get(3).map(|g| g.as_str()).unwrap_or("");
                if matches!(key, "PWD" | "OLDPWD" | "OLD_PWD") || is_redaction_placeholder(val) {
                    return full.to_owned();
                }
                hits += 1;
                format!("{key}=[REDACTED]")
            })
            .into_owned();
        report.password_count += hits;
    }

    if patterns.chinese_secret.is_match(&text) {
        let mut hits = 0usize;
        text = patterns
            .chinese_secret
            .replace_all(&text, |caps: &regex::Captures<'_>| {
                let full = caps.get(0).map(|m| m.as_str()).unwrap_or("");
                let prefix = caps.get(1).map(|m| m.as_str()).unwrap_or("");
                let val = caps.get(2).map(|m| m.as_str()).unwrap_or("");
                if is_redaction_placeholder(val) {
                    return full.to_owned();
                }
                hits += 1;
                format!("{prefix}[REDACTED]")
            })
            .into_owned();
        report.password_count += hits;
    }

    if patterns.token_prefixes.is_match(&text) {
        report.token_count += count_matches(&patterns.token_prefixes, &text);
        text = patterns
            .token_prefixes
            .replace_all(&text, "[REDACTED_TOKEN]")
            .into_owned();
    }

    if redact_ips {
        // Redact IPv6 before IPv4 so IPv4-mapped IPv6 addresses (`::ffff:10.0.0.1`) become a
        // single `[REDACTED_IP]` token, and validate candidates via `Ipv6Addr::parse` so
        // colon-delimited timestamps (`12:34:56:789`) and Rust `::` paths never false-positive.
        if patterns.ipv6.is_match(&text) {
            let source = text.clone();
            let bytes = source.as_bytes();
            let mut hits = 0usize;
            text = patterns
                .ipv6
                .replace_all(&source, |caps: &regex::Captures<'_>| {
                    let Some(m) = caps.get(0) else {
                        return String::new();
                    };
                    let candidate = m.as_str();
                    let prev_word = m
                        .start()
                        .checked_sub(1)
                        .and_then(|i| bytes.get(i))
                        .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_');
                    let next_word = bytes
                        .get(m.end())
                        .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_');
                    if prev_word
                        || next_word
                        || candidate == "::"
                        || candidate.parse::<std::net::Ipv6Addr>().is_err()
                    {
                        return candidate.to_owned();
                    }
                    hits += 1;
                    "[REDACTED_IP]".to_owned()
                })
                .into_owned();
            report.ip_count += hits;
        }
        if patterns.ipv4.is_match(&text) {
            report.ip_count += count_matches(&patterns.ipv4, &text);
            text = patterns
                .ipv4
                .replace_all(&text, "[REDACTED_IP]")
                .into_owned();
        }
    }

    RedactedText { text, report }
}

/// Sanitizes a single AI-proposed command for fill-only insertion.
///
/// Rejects empty input, multi-line/control input, comments, and oversized values so the result
/// can never contain `\r` or `\n` (Red Line #6: fill-only, never auto-execute).
pub fn sanitize_ai_command(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let trimmed = trimmed.strip_prefix("$ ").unwrap_or(trimmed).trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_AI_COMMAND_CHARS
        || trimmed
            .chars()
            .any(|c| c.is_control() || c == '\r' || c == '\n')
        || trimmed.starts_with('#')
        || trimmed.starts_with("//")
    {
        return None;
    }
    Some(trimmed.to_owned())
}

/// Extracts up to [`MAX_AI_PROPOSED_COMMANDS`] single-line fill-only commands from fenced shell
/// code blocks in an assistant markdown response.
pub fn extract_proposed_commands(markdown: &str) -> Vec<String> {
    let mut commands = Vec::new();
    let mut in_block = false;
    let mut block_is_shell = false;
    for line in markdown.lines() {
        let trimmed = line.trim();
        if let Some(lang) = trimmed.strip_prefix("```") {
            if in_block {
                in_block = false;
                block_is_shell = false;
            } else {
                in_block = true;
                let lang = lang.trim().to_ascii_lowercase();
                block_is_shell = lang.is_empty()
                    || matches!(
                        lang.as_str(),
                        "sh" | "bash"
                            | "zsh"
                            | "shell"
                            | "console"
                            | "shellsession"
                            | "powershell"
                            | "ps1"
                            | "cmd"
                            | "bat"
                    );
            }
            continue;
        }
        if !in_block || !block_is_shell {
            continue;
        }
        if let Some(cmd) = sanitize_ai_command(trimmed)
            && !commands.iter().any(|existing| existing == &cmd)
        {
            commands.push(cmd);
            if commands.len() >= MAX_AI_PROPOSED_COMMANDS {
                break;
            }
        }
    }
    commands
}

impl fmt::Display for AiRedactionReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "ip={} token={} password={} private_key={}",
            self.ip_count, self.token_count, self.password_count, self.private_key_count
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_quoted_secrets_containing_spaces() {
        let input = r#"password="my secret pass" API_KEY='foo bar baz' {"password": "another secret value"}"#;
        let redacted = redact_sensitive_text(input);
        assert!(!redacted.text.contains("my secret pass"));
        assert!(!redacted.text.contains("secret pass"));
        assert!(!redacted.text.contains("foo bar baz"));
        assert!(!redacted.text.contains("another secret value"));
        assert!(redacted.report.password_count >= 3);
    }

    #[test]
    fn allows_loopback_and_private_lan_http_while_rejecting_public_http() {
        assert!(validate_ai_base_url("http://127.0.0.1:11434/v1").is_ok());
        assert!(validate_ai_base_url("http://192.168.1.50:11434/v1").is_ok());
        assert!(validate_ai_base_url("http://10.0.0.8:8000/v1").is_ok());
        assert!(validate_ai_base_url("http://100.64.0.12:11434/v1").is_ok());
        assert!(validate_ai_base_url("http://ollama.local:11434/v1").is_ok());
        assert!(validate_ai_base_url("https://api.openai.com/v1").is_ok());
        assert!(validate_ai_base_url("http://api.openai.com/v1").is_err());
        assert!(validate_ai_base_url("http://8.8.8.8:8080/v1").is_err());
    }
}
