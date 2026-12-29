//! Controlled AI Ops Assistant UI state, context/prompt builders, and right-drawer / settings views.
//!
//! Enforces Red Line #6 (fill-only command proposals, never auto-execute) and `prod` outbound
//! auto-redaction. All side effects flow through `TickInput` / `AppCommand`; the HTTP worker runs
//! off the UI thread in [`crate::ai_runtime`].

use std::collections::HashMap;
use std::fmt;

use app_kernel::{
    AiChatMessage, AiContextChip, AiContextChipKind, AiProviderProjection, AiProviderSettings,
    AiRedactionReport, AiSelectionMode, AppCommand, Environment, HostSummary,
    MAX_AI_CHIP_CONTENT_CHARS, MAX_AI_CONTEXT_CHARS, MAX_AI_CONTEXT_CHIPS,
    MAX_AI_CONVERSATION_MESSAGES, MAX_AI_MESSAGE_CHARS, MAX_AI_RESPONSE_CHARS, PaneId, PaneSummary,
    RedactedString, redact_sensitive_text, validate_ai_provider_settings,
};
use app_kit::{EnvironmentTokens, icons};
use feature_terminal_surface::TerminalSurfaceState;
use rune::{El, ScrollSpec, TextEdit, TextStyle, Tx, col, el, icon, row, spacer, text};
use rune_kit::{Spinner, TextArea, TextInput};
use zeroize::Zeroize;

use crate::DesktopApp;
use crate::tick::TickInput;

pub const AI_PANEL_KEY: &str = "vard-ai-assistant-panel";
pub const AI_TOGGLE_BUTTON_KEY: &str = "vard-ai-toggle-btn";
pub const AI_DRAWER_TAB_BTN_KEY: &str = "vard-drawer-tab-ai";
pub const AI_CONTEXT_SUMMARY_KEY: &str = "ai-assistant-context-summary";
pub const AI_CONTEXT_CHIPS_KEY: &str = "ai-assistant-context-chips";
pub const AI_MESSAGES_KEY: &str = "ai-assistant-messages";
pub const AI_MESSAGES_EMPTY_KEY: &str = "ai-assistant-messages-empty";
pub const AI_COMPOSER_KEY: &str = "ai-assistant-composer";
pub const AI_SEND_BTN_KEY: &str = "ai-assistant-send-btn";
pub const AI_CANCEL_BTN_KEY: &str = "ai-assistant-cancel-btn";
pub const AI_CLEAR_BTN_KEY: &str = "ai-assistant-clear-btn";
pub const AI_OPEN_SETTINGS_BTN_KEY: &str = "ai-open-settings-btn";
pub const AI_REDACTION_INDICATOR_KEY: &str = "ai-redaction-indicator";
pub const AI_ERROR_KEY: &str = "ai-assistant-error";
pub const AI_NOTICE_KEY: &str = "ai-assistant-notice";
pub const AI_FILL_HINT_KEY: &str = "ai-fill-hint";

pub const SETTINGS_AI_BODY_KEY: &str = "settings-tab-body-ai-assistant";
pub const SETTINGS_NAV_AI_KEY: &str = "settings-nav-ai-assistant";
pub const SETTINGS_AI_BASE_URL_INPUT_KEY: &str = "settings-ai-base-url-input";
pub const SETTINGS_AI_MODEL_INPUT_KEY: &str = "settings-ai-model-input";
pub const SETTINGS_AI_TIMEOUT_INPUT_KEY: &str = "settings-ai-timeout-input";
pub const SETTINGS_AI_API_KEY_INPUT_KEY: &str = "settings-ai-api-key-input";
pub const SETTINGS_AI_INCLUDE_CONTEXT_TOGGLE_KEY: &str = "settings-ai-include-context-toggle";
pub const SETTINGS_AI_SAVE_BTN_KEY: &str = "settings-ai-save-btn";
pub const SETTINGS_AI_CLEAR_KEY_BTN_KEY: &str = "settings-ai-clear-key-btn";
pub const SETTINGS_AI_ERROR_KEY: &str = "settings-ai-error";
pub const SETTINGS_AI_NOTICE_KEY: &str = "settings-ai-notice";
pub const SETTINGS_AI_KEY_STATUS_KEY: &str = "settings-ai-key-status";

pub fn ai_context_chip_key(id: u64) -> String {
    format!("ai-context-chip-{id}")
}

pub fn ai_context_chip_remove_key(id: u64) -> String {
    format!("ai-context-chip-remove-{id}")
}

pub fn ai_message_key(index: usize) -> String {
    format!("ai-message-{index}")
}

pub fn ai_fill_command_btn_key(message_index: usize, command_index: usize) -> String {
    format!("ai-fill-command-btn-{message_index}-{command_index}")
}

/// Interactive actions dispatched from the right-drawer AI assistant panel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AiAssistantAction {
    Send,
    Cancel,
    RemoveContextChip(u64),
    ClearConversation,
    OpenSettings,
}

/// Role of one stored drawer conversation entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AiConversationRole {
    User,
    Assistant,
}

/// One bounded conversation entry shown in the right-drawer AI assistant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AiConversationEntry {
    pub role: AiConversationRole,
    pub content: String,
    pub streaming: bool,
    pub commands: Vec<String>,
}

impl AiConversationEntry {
    pub fn user(content: impl Into<String>) -> Self {
        Self {
            role: AiConversationRole::User,
            content: content.into(),
            streaming: false,
            commands: Vec::new(),
        }
    }

    pub fn assistant_streaming() -> Self {
        Self {
            role: AiConversationRole::Assistant,
            content: String::new(),
            streaming: true,
            commands: Vec::new(),
        }
    }
}

/// Tracks an in-flight inline selection popover request so streaming chunks reach the right Pane.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InlineRequestTarget {
    pub pane_id: PaneId,
    pub mode: AiSelectionMode,
}

/// Last completed OSC 133 command summary + output attached to pane AI context.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AiLastCommandContext {
    pub command_line: Option<String>,
    pub exit_code: Option<i32>,
    pub duration_ms: u64,
    pub output_lines: usize,
    pub truncated: bool,
    pub output_preview: Option<String>,
    pub output: Option<String>,
    pub failed: bool,
}

/// Structured per-**Pane** / per-**Host** context awareness snapshot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AiPaneContext {
    pub host_label: String,
    pub environment: Environment,
    pub user: Option<String>,
    pub hostname: Option<String>,
    pub port: Option<u16>,
    pub jump_chain: Vec<String>,
    pub cwd: Option<String>,
    pub title: String,
    pub cols: u16,
    pub rows: u16,
    pub is_alt_screen: bool,
    pub current_command_line: Option<String>,
    pub last_command: Option<AiLastCommandContext>,
    pub target_os: String,
    pub client_os: String,
}

/// Right-drawer AI assistant private UI state.
#[derive(Debug)]
pub struct AiAssistantState {
    pub composer_edit: TextEdit,
    pub composer_focused: bool,
    pub messages: Vec<AiConversationEntry>,
    pub context_chips: Vec<AiContextChip>,
    pub next_chip_id: u64,
    pub streaming_request_id: Option<u64>,
    pub error: Option<String>,
    pub notice: Option<String>,
    pub last_redaction: Option<AiRedactionReport>,
    /// Once any request in this conversation carries `prod` context, every subsequent request in
    /// the same conversation is redacted until the conversation is cleared/reset.
    pub prod_context_tainted: bool,
    pub inline_requests: HashMap<u64, InlineRequestTarget>,
    pub last_command_outputs: HashMap<PaneId, String>,
    pub last_output_request: HashMap<PaneId, u64>,
}

impl Default for AiAssistantState {
    fn default() -> Self {
        Self {
            composer_edit: TextEdit::default(),
            composer_focused: false,
            messages: Vec::new(),
            context_chips: Vec::new(),
            next_chip_id: 1,
            streaming_request_id: None,
            error: None,
            notice: None,
            last_redaction: None,
            prod_context_tainted: false,
            inline_requests: HashMap::new(),
            last_command_outputs: HashMap::new(),
            last_output_request: HashMap::new(),
        }
    }
}

impl AiAssistantState {
    pub fn composer_edit(&self) -> &TextEdit {
        &self.composer_edit
    }

    pub fn composer_edit_mut(&mut self) -> &mut TextEdit {
        &mut self.composer_edit
    }

    /// Appends pasted/IME text to the composer (bounded by char count) when the composer owns focus.
    pub fn append_composer_text(&mut self, text: &str) -> bool {
        if !self.composer_focused || text.is_empty() {
            return false;
        }
        let current_chars = self.composer_edit.text.chars().count();
        let remaining_chars = MAX_AI_MESSAGE_CHARS.saturating_sub(current_chars);
        if remaining_chars == 0 {
            return false;
        }
        let piece: String = text.chars().take(remaining_chars).collect();
        let mut next = self.composer_edit.text.clone();
        next.push_str(&piece);
        self.composer_edit.replace_text(&next);
        true
    }

    pub fn is_streaming(&self) -> bool {
        self.streaming_request_id.is_some()
    }

    /// Adds a bounded removable structured context chip (evicting the oldest when full).
    pub fn push_context_chip(
        &mut self,
        kind: AiContextChipKind,
        title: impl Into<String>,
        source_label: impl Into<String>,
        environment: Environment,
        content: impl Into<String>,
    ) -> u64 {
        let content = truncate_chars(content.into().trim(), MAX_AI_CHIP_CONTENT_CHARS);
        while self.context_chips.len() >= MAX_AI_CONTEXT_CHIPS {
            self.context_chips.remove(0);
        }
        let id = self.next_chip_id;
        self.next_chip_id = self.next_chip_id.saturating_add(1);
        self.context_chips.push(AiContextChip {
            id,
            kind,
            title: truncate_chars(title.into().trim(), 120),
            source_label: truncate_chars(source_label.into().trim(), 120),
            environment,
            content,
            redacted: false,
        });
        id
    }

    pub fn remove_context_chip(&mut self, id: u64) -> bool {
        let before = self.context_chips.len();
        self.context_chips.retain(|chip| chip.id != id);
        self.context_chips.len() != before
    }

    pub fn push_user_message(&mut self, prompt: impl Into<String>) -> usize {
        let prompt = prompt.into();
        self.messages.push(AiConversationEntry::user(truncate_chars(
            &prompt,
            MAX_AI_MESSAGE_CHARS,
        )));
        self.trim_conversation();
        self.messages.len().saturating_sub(1)
    }

    pub fn begin_assistant_streaming(&mut self, request_id: u64) -> usize {
        self.messages
            .push(AiConversationEntry::assistant_streaming());
        self.trim_conversation();
        self.streaming_request_id = Some(request_id);
        self.messages.len().saturating_sub(1)
    }

    pub fn append_drawer_delta(&mut self, request_id: u64, text: &str) -> bool {
        if self.streaming_request_id != Some(request_id) {
            return false;
        }
        let Some(entry) = self
            .messages
            .iter_mut()
            .rev()
            .find(|entry| entry.role == AiConversationRole::Assistant && entry.streaming)
        else {
            return false;
        };
        let current_chars = entry.content.chars().count();
        let remaining = MAX_AI_RESPONSE_CHARS.saturating_sub(current_chars);
        if remaining == 0 {
            const TRUNCATED_NOTICE: &str = "\n\n（回复已达到显示长度上限，后续内容已截断）";
            if !entry.content.ends_with(TRUNCATED_NOTICE) {
                entry.content.push_str(TRUNCATED_NOTICE);
                return true;
            }
            return false;
        }
        let end = text
            .char_indices()
            .nth(remaining)
            .map_or(text.len(), |(idx, _)| idx);
        let piece = &text[..end];
        if piece.is_empty() {
            return false;
        }
        entry.content.push_str(piece);
        if end < text.len() {
            const TRUNCATED_NOTICE: &str = "\n\n（回复已达到显示长度上限，后续内容已截断）";
            entry.content.push_str(TRUNCATED_NOTICE);
        }
        true
    }

    pub fn finish_drawer_streaming(&mut self, request_id: u64, truncated: bool) -> bool {
        if self.streaming_request_id != Some(request_id) {
            return false;
        }
        self.streaming_request_id = None;
        if let Some(entry) = self
            .messages
            .iter_mut()
            .rev()
            .find(|entry| entry.role == AiConversationRole::Assistant && entry.streaming)
        {
            entry.streaming = false;
            entry.commands = app_kernel::extract_proposed_commands(&entry.content);
            if truncated {
                const TRUNCATED_NOTICE: &str = "\n\n（回复已达到显示长度上限，后续内容已截断）";
                if !entry.content.ends_with(TRUNCATED_NOTICE) {
                    entry.content.push_str(TRUNCATED_NOTICE);
                }
            }
        }
        true
    }

    pub fn fail_drawer_streaming(&mut self, request_id: u64, message: String) -> bool {
        if self.streaming_request_id != Some(request_id) {
            return false;
        }
        self.streaming_request_id = None;
        if let Some(entry) = self
            .messages
            .iter_mut()
            .rev()
            .find(|entry| entry.role == AiConversationRole::Assistant && entry.streaming)
        {
            entry.streaming = false;
            entry.commands = app_kernel::extract_proposed_commands(&entry.content);
        }
        self.error = Some(message);
        true
    }

    pub fn cancel_drawer_streaming(&mut self, request_id: u64) -> bool {
        if self.streaming_request_id != Some(request_id) {
            return false;
        }
        self.streaming_request_id = None;
        let mut remove_placeholder = false;
        if let Some(entry) = self
            .messages
            .iter_mut()
            .rev()
            .find(|entry| entry.role == AiConversationRole::Assistant && entry.streaming)
        {
            entry.streaming = false;
            if entry.content.trim().is_empty() {
                remove_placeholder = true;
            } else {
                entry.commands = app_kernel::extract_proposed_commands(&entry.content);
            }
        }
        if remove_placeholder {
            self.messages.pop();
        }
        self.notice = Some("已取消生成。".to_owned());
        true
    }

    pub fn clear_conversation(&mut self) {
        self.messages.clear();
        self.context_chips.clear();
        self.error = None;
        self.notice = None;
        self.last_redaction = None;
        self.prod_context_tainted = false;
        self.streaming_request_id = None;
        self.inline_requests.clear();
    }

    fn trim_conversation(&mut self) {
        while self.messages.len() > MAX_AI_CONVERSATION_MESSAGES {
            self.messages.remove(0);
        }
    }

    /// Clears conversation, context chips, composer input, and inline request state on Vault lock.
    pub fn reset_on_vault_lock(&mut self) {
        self.composer_edit.text.zeroize();
        self.composer_edit.replace_text("");
        self.composer_focused = false;
        self.messages.clear();
        self.context_chips.clear();
        self.streaming_request_id = None;
        self.error = None;
        self.notice = None;
        self.last_redaction = None;
        self.prod_context_tainted = false;
        self.inline_requests.clear();
        self.last_command_outputs.clear();
        self.last_output_request.clear();
    }
}

pub(crate) fn truncate_chars(input: &str, max_chars: usize) -> String {
    if input.chars().count() <= max_chars {
        return input.to_owned();
    }
    let mut out: String = input.chars().take(max_chars).collect();
    out.push('…');
    out
}

/// Returns a concise Simplified Chinese label for an operational **Environment**.
pub fn environment_label(environment: Environment) -> &'static str {
    match environment {
        Environment::Dev => "开发",
        Environment::Staging => "预发",
        Environment::Prod => "生产",
    }
}

/// Formats a clear redaction indicator summary for the drawer / popover.
pub fn format_redaction_summary(report: AiRedactionReport) -> String {
    if !report.is_redacted() {
        return "生产环境：发送前自动脱敏 IP / 令牌 / 密码 / 私钥".to_owned();
    }
    format!(
        "生产环境已自动脱敏 {} 处（IP {} · 令牌 {} · 密码 {} · 私钥 {}）",
        report.total(),
        report.ip_count,
        report.token_count,
        report.password_count,
        report.private_key_count
    )
}

/// Infers the target remote/local **Host** OS label from non-blocking metadata (transport type,
/// live `/proc` metrics status, cwd path conventions, terminal title, and Host alias/tags).
pub fn infer_target_os(
    summary: &PaneSummary,
    host_summary: Option<&HostSummary>,
    metrics_status: Option<&app_kernel::MetricsStatus>,
) -> String {
    if summary.is_local_shell() {
        return format!(
            "本机终端 ({}/{})",
            std::env::consts::OS,
            std::env::consts::ARCH
        );
    }
    if summary.host_id == app_kernel::CONTAINER_EXEC_HOST_ID {
        return "容器环境（Linux）".to_owned();
    }
    if summary.host_id == app_kernel::SERIAL_CONSOLE_HOST_ID {
        return "串口终端设备".to_owned();
    }

    let mut hint_haystack = summary.title.to_ascii_lowercase();
    hint_haystack.push(' ');
    hint_haystack.push_str(&summary.host_label.to_ascii_lowercase());
    if let Some(host) = host_summary {
        hint_haystack.push(' ');
        hint_haystack.push_str(&host.alias.to_ascii_lowercase());
        for tag in &host.tags {
            hint_haystack.push(' ');
            hint_haystack.push_str(&tag.to_ascii_lowercase());
        }
    }

    const DISTRO_HINTS: &[(&str, &str)] = &[
        ("ubuntu", "Linux (Ubuntu)"),
        ("debian", "Linux (Debian)"),
        ("alpine", "Linux (Alpine)"),
        ("centos", "Linux (CentOS)"),
        ("rocky", "Linux (Rocky Linux)"),
        ("alma", "Linux (AlmaLinux)"),
        ("fedora", "Linux (Fedora)"),
        ("rhel", "Linux (RHEL)"),
        ("redhat", "Linux (RHEL)"),
        ("freebsd", "FreeBSD"),
        ("openbsd", "OpenBSD"),
        ("macos", "macOS"),
        ("darwin", "macOS"),
        ("windows", "Windows"),
        ("powershell", "Windows"),
        ("cmd.exe", "Windows"),
        ("linux", "Linux"),
    ];
    for (needle, label) in DISTRO_HINTS {
        if hint_haystack.contains(needle) {
            return (*label).to_owned();
        }
    }

    if matches!(metrics_status, Some(app_kernel::MetricsStatus::Active)) {
        return "Linux".to_owned();
    }

    if let Some(cwd) = summary.cwd.as_deref().map(str::trim) {
        let bytes = cwd.as_bytes();
        if bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && matches!(bytes[2], b'\\' | b'/')
        {
            return "Windows".to_owned();
        }
        if cwd.starts_with("/Users/") {
            return "macOS".to_owned();
        }
        if cwd.starts_with('/') {
            return "Linux / Unix".to_owned();
        }
    }

    if matches!(
        metrics_status,
        Some(app_kernel::MetricsStatus::Unsupported { .. })
    ) {
        return "非 Linux 远端主机".to_owned();
    }

    "远端主机（未探测到系统类型）".to_owned()
}

/// Builds structured per-**Pane** / per-**Host** context from live projections.
pub fn build_pane_context(
    summary: &PaneSummary,
    host_summary: Option<&HostSummary>,
    surface: Option<&TerminalSurfaceState>,
    last_output: Option<&str>,
    metrics_status: Option<&app_kernel::MetricsStatus>,
) -> AiPaneContext {
    let snapshot = surface.map(|s| s.snapshot());
    let last_command = snapshot.and_then(|snap| {
        snap.last_command_block.as_ref().map(|block| {
            let output = if block.output_lines > 0 {
                last_output
                    .filter(|text| !text.trim().is_empty())
                    .map(|text| truncate_chars(text.trim(), 8_000))
            } else {
                None
            };
            AiLastCommandContext {
                command_line: block.command_line.clone(),
                exit_code: block.exit_code,
                duration_ms: block.duration_ms,
                output_lines: block.output_lines,
                truncated: block.truncated,
                output_preview: block.preview_line.clone(),
                failed: block.exit_code.is_some_and(|code| code != 0),
                output,
            }
        })
    });
    let target_os = infer_target_os(summary, host_summary, metrics_status);
    AiPaneContext {
        host_label: summary.host_label.clone(),
        environment: summary.environment,
        user: host_summary.and_then(|h| h.user.clone()),
        hostname: host_summary.map(|h| h.hostname.clone()),
        port: host_summary.map(|h| h.port),
        jump_chain: host_summary
            .map(|h| h.jump_chain.clone())
            .unwrap_or_default(),
        cwd: summary.cwd.clone(),
        title: summary.title.clone(),
        cols: snapshot.map_or(80, |s| s.cols),
        rows: snapshot.map_or(24, |s| s.rows),
        is_alt_screen: snapshot.is_some_and(|s| s.is_alt_screen),
        current_command_line: snapshot.and_then(|s| s.current_command_line.clone()),
        last_command,
        target_os,
        client_os: format!("{}/{}", std::env::consts::OS, std::env::consts::ARCH),
    }
}

/// Builds the bounded text context block sent to the AI endpoint.
pub fn build_ai_context_text(
    pane: Option<&AiPaneContext>,
    chips: &[AiContextChip],
    include_pane_context: bool,
) -> String {
    let mut sections: Vec<String> = Vec::new();
    if include_pane_context && let Some(ctx) = pane {
        let mut lines = Vec::new();
        lines.push(format!(
            "主机: {}（{}环境）",
            ctx.host_label,
            environment_label(ctx.environment)
        ));
        match (ctx.user.as_deref(), ctx.hostname.as_deref(), ctx.port) {
            (Some(user), Some(host), Some(port)) => {
                lines.push(format!("连接: {user}@{host}:{port}"));
            }
            (None, Some(host), Some(port)) => lines.push(format!("连接: {host}:{port}")),
            _ => {}
        }
        if !ctx.jump_chain.is_empty() {
            lines.push(format!("跳板链: {}", ctx.jump_chain.join(" → ")));
        }
        if let Some(cwd) = ctx.cwd.as_deref().filter(|s| !s.is_empty()) {
            lines.push(format!("工作目录: {cwd}"));
        }
        if !ctx.title.trim().is_empty() {
            lines.push(format!("终端标题: {}", ctx.title.trim()));
        }
        lines.push(format!(
            "终端尺寸: {}×{}，备用屏幕: {}",
            ctx.cols,
            ctx.rows,
            if ctx.is_alt_screen { "是" } else { "否" }
        ));
        lines.push(format!("目标主机系统: {}", ctx.target_os));
        lines.push(format!("客户端系统: {}", ctx.client_os));
        if let Some(cmd) = ctx
            .current_command_line
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            lines.push(format!("当前命令行: {cmd}"));
        }
        if let Some(last) = ctx.last_command.as_ref() {
            let status = match last.exit_code {
                Some(code) if code != 0 => format!("失败（退出码 {code}）"),
                Some(code) => format!("成功（退出码 {code}）"),
                None => "已完成".to_owned(),
            };
            let cmd = last
                .command_line
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("(未知命令)");
            lines.push(format!(
                "最近命令: {cmd} · {status} · 耗时 {}ms · 输出 {} 行{}",
                last.duration_ms,
                last.output_lines,
                if last.truncated {
                    "（已截断）"
                } else {
                    ""
                }
            ));
            if let Some(output) = last.output.as_deref() {
                lines.push("最近命令输出:".to_owned());
                lines.push("```text".to_owned());
                lines.push(output.to_owned());
                lines.push("```".to_owned());
            } else if let Some(preview) = last.output_preview.as_deref() {
                lines.push(format!("最近命令输出预览: {preview}"));
            }
        }
        sections.push(format!("## 当前窗格上下文\n{}", lines.join("\n")));
    }
    if !chips.is_empty() {
        let mut chip_text = String::new();
        for chip in chips {
            chip_text.push_str(&format!(
                "\n### 上下文附件 · {} · {}（{}）\n{}\n",
                chip.kind.label(),
                chip.title,
                chip.source_label,
                chip.content
            ));
        }
        sections.push(format!("## 用户附加的上下文{}", chip_text));
    }
    let combined = sections.join("\n\n");
    truncate_chars(combined.trim(), MAX_AI_CONTEXT_CHARS)
}

/// Builds the static system prompt for drawer conversations (never injects untrusted terminal
/// output into the `system` role; terminal/chip context travels strictly in the `user` role).
pub fn build_ai_system_prompt() -> String {
    String::from(
        "你是 Vard 终端运维助手。请始终使用简体中文回答，给出准确、简洁的解释或修复建议。\n\
         安全规则：任何命令建议只会由用户点击“填入命令行”后填入终端命令行，绝不会自动执行；不要声称你会执行命令，也不要输出自动执行脚本。\n\
         当需要给出可执行命令时，请使用 ```sh 代码块，每个代码块只包含一条单行命令。",
    )
}

/// Builds the system + user message pair for inline selection popover `解释` / `修复` requests.
///
/// Keeps untrusted terminal output strictly inside the `user` role (never injected into `system`),
/// ensuring compatibility with OpenAI, Claude-compatible gateways, DeepSeek, and Ollama templates.
pub fn build_ai_inline_messages(
    mode: AiSelectionMode,
    context_text: &str,
    selection_text: &str,
) -> Vec<AiChatMessage> {
    let system_prompt = match mode {
        AiSelectionMode::Explain => {
            "你是 Vard 终端运维助手。请始终使用简体中文简洁解释用户选中的终端文本、命令或报错的含义、可能原因与排查要点。任何命令建议都只会填入命令行，绝不会自动执行。"
        }
        AiSelectionMode::Fix => {
            "你是 Vard 终端运维助手。请始终使用简体中文分析用户选中的终端文本、命令或报错并给出修复建议；如需命令，请使用 ```sh 代码块给出单行命令。任何命令建议都只会填入命令行，绝不会自动执行。"
        }
    };
    let mut user_prompt = String::new();
    if !context_text.is_empty() {
        user_prompt.push_str(context_text);
        user_prompt.push_str("\n\n");
    }
    let ask = match mode {
        AiSelectionMode::Explain => "请解释以下终端选中文本：",
        AiSelectionMode::Fix => "请分析以下终端选中文本并给出修复建议：",
    };
    user_prompt.push_str(ask);
    user_prompt.push_str("\n```text\n");
    user_prompt.push_str(&truncate_chars(selection_text, MAX_AI_MESSAGE_CHARS));
    user_prompt.push_str("\n```");
    vec![
        AiChatMessage::system(system_prompt),
        AiChatMessage::user(user_prompt),
    ]
}

/// Builds the bounded drawer conversation messages sent to the OpenAI-compatible endpoint.
///
/// Untrusted terminal/chip context is attached strictly to the `user` message (never `system`).
pub fn build_drawer_chat_messages(
    history: &[AiConversationEntry],
    prompt: &str,
    context_text: &str,
) -> Vec<AiChatMessage> {
    let mut messages = vec![AiChatMessage::system(build_ai_system_prompt())];
    let mut history_msgs: Vec<AiChatMessage> = history
        .iter()
        .filter(|entry| !entry.streaming && !entry.content.trim().is_empty())
        .map(|entry| {
            let role = match entry.role {
                AiConversationRole::User => app_kernel::AiChatRole::User,
                AiConversationRole::Assistant => app_kernel::AiChatRole::Assistant,
            };
            AiChatMessage::new(role, truncate_chars(&entry.content, MAX_AI_MESSAGE_CHARS))
        })
        .collect();
    // Keep history bounded (leave room for system + current prompt).
    let max_history = MAX_AI_CONVERSATION_MESSAGES.saturating_sub(2);
    if history_msgs.len() > max_history {
        history_msgs = history_msgs.split_off(history_msgs.len() - max_history);
    }
    messages.extend(history_msgs);
    let mut user_content = String::new();
    if !context_text.is_empty() {
        user_content.push_str(context_text);
        user_content.push_str("\n\n");
    }
    user_content.push_str(&truncate_chars(prompt, MAX_AI_MESSAGE_CHARS));
    messages.push(AiChatMessage::user(user_content));
    messages
}

/// Applies `prod` auto-redaction to every outbound message content and returns the merged report.
pub fn apply_prod_redaction(messages: &mut [AiChatMessage]) -> AiRedactionReport {
    let mut report = AiRedactionReport::default();
    for message in messages {
        let redacted = redact_sensitive_text(&message.content);
        message.content = redacted.text;
        report.merge(redacted.report);
    }
    report
}

/// Transient Settings → `AI 助手` form state (API key input zeroized/cleared on close/lock/save).
#[derive(Default)]
pub struct AiSettingsFormState {
    pub base_url_edit: TextEdit,
    pub model_edit: TextEdit,
    pub timeout_edit: TextEdit,
    pub api_key_edit: TextEdit,
    pub include_pane_context: bool,
    pub clear_api_key: bool,
    pub hydrated: bool,
    pub validation_error: Option<String>,
    pub notice: Option<String>,
}

impl fmt::Debug for AiSettingsFormState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AiSettingsFormState")
            .field("base_url_edit", &self.base_url_edit)
            .field("model_edit", &self.model_edit)
            .field("timeout_edit", &self.timeout_edit)
            .field("api_key_edit", &"[REDACTED]")
            .field("include_pane_context", &self.include_pane_context)
            .field("clear_api_key", &self.clear_api_key)
            .field("hydrated", &self.hydrated)
            .field("validation_error", &self.validation_error)
            .field("notice", &self.notice)
            .finish()
    }
}

impl Drop for AiSettingsFormState {
    fn drop(&mut self) {
        self.clear_sensitive();
    }
}

impl AiSettingsFormState {
    pub fn clear_api_key_input(&mut self) {
        self.api_key_edit.text.zeroize();
        self.api_key_edit.replace_text("");
    }

    pub fn clear_sensitive(&mut self) {
        self.clear_api_key_input();
    }

    pub fn hydrate(&mut self, projection: &AiProviderProjection) {
        self.base_url_edit
            .replace_text(&projection.settings.base_url);
        self.model_edit.replace_text(&projection.settings.model);
        self.timeout_edit
            .replace_text(projection.settings.timeout_secs.to_string());
        self.include_pane_context = projection.settings.include_pane_context;
        self.clear_api_key = false;
        self.clear_api_key_input();
        self.hydrated = true;
        self.validation_error = None;
        self.notice = None;
    }

    pub fn clear_transient(&mut self) {
        self.clear_sensitive();
        self.clear_api_key = false;
        self.hydrated = false;
        self.validation_error = None;
        self.notice = None;
    }

    pub fn reset_all(&mut self) {
        self.base_url_edit.replace_text("");
        self.model_edit.replace_text("");
        self.timeout_edit.replace_text("");
        self.include_pane_context = true;
        self.clear_transient();
    }

    pub fn validation_error(&self) -> Option<&str> {
        self.validation_error.as_deref()
    }
}

/// Validates the settings form and dispatches `SetAiProviderSettings` (clearing the key input).
pub fn submit_ai_settings(app: &mut DesktopApp, tx: &mut Tx) {
    let form = &mut app.app_state.shell_ui.ai_settings;
    let timeout_raw = form.timeout_edit.text.trim();
    let timeout_secs = match timeout_raw.parse::<u64>() {
        Ok(value) => value,
        Err(_) => {
            form.validation_error = Some("超时时间请输入整数秒（5–300）。".to_owned());
            form.notice = None;
            tx.instant();
            return;
        }
    };
    let candidate = AiProviderSettings {
        base_url: form.base_url_edit.text.clone(),
        model: form.model_edit.text.clone(),
        timeout_secs,
        include_pane_context: form.include_pane_context,
    };
    let validated = match validate_ai_provider_settings(&candidate) {
        Ok(validated) => validated,
        Err(error) => {
            form.validation_error = Some(error);
            form.notice = None;
            tx.instant();
            return;
        }
    };
    let api_key_text = form.api_key_edit.text.trim().to_owned();
    let api_key = if api_key_text.is_empty() {
        None
    } else {
        Some(RedactedString::new(api_key_text))
    };
    let clear_api_key = form.clear_api_key && api_key.is_none();
    form.clear_api_key_input();
    form.clear_api_key = false;
    form.validation_error = None;
    form.notice = None;
    form.hydrated = true;
    form.base_url_edit.replace_text(&validated.base_url);
    form.model_edit.replace_text(&validated.model);
    form.timeout_edit
        .replace_text(validated.timeout_secs.to_string());
    form.include_pane_context = validated.include_pane_context;
    app.dispatch_input(
        TickInput::Command(AppCommand::SetAiProviderSettings {
            base_url: validated.base_url,
            model: validated.model,
            timeout_secs: validated.timeout_secs,
            include_pane_context: validated.include_pane_context,
            api_key,
            clear_api_key,
        }),
        tx,
    );
    tx.instant();
}

/// Builds the Settings → `AI 助手` body (BYOK / local LLM configuration).
pub fn build_ai_settings_tab(
    form: &AiSettingsFormState,
    projection: &AiProviderProjection,
    tokens: &EnvironmentTokens,
    on_save: fn(&mut DesktopApp, &mut Tx),
) -> El {
    let label_style = TextStyle::new(11.0, 500.0);
    let hint_style = TextStyle::new(10.5, 400.0).lh(15.0);
    let input_style = TextStyle::new(12.0, 400.0).lh(18.0);

    let text_field = |key: &'static str,
                      label: &'static str,
                      placeholder: &'static str,
                      edit: &TextEdit,
                      field: fn(&mut DesktopApp) -> &mut TextEdit,
                      secure: bool| {
        let mut input = TextInput::new(edit)
            .label(label)
            .placeholder(placeholder)
            .plain()
            .width(None)
            .height(24.0)
            .text_style(input_style);
        if secure {
            input = input.secure();
        }
        col()
            .w_full()
            .min_w(0.0)
            .gap(4.0)
            .child(text(label).font(label_style).color(tokens.fg_secondary))
            .child(
                row()
                    .key(key)
                    .w_full()
                    .h(30.0)
                    .px(8.0)
                    .items_center()
                    .radius(5.0)
                    .fill(tokens.chrome_bg)
                    .border(1.0, tokens.border_strong)
                    .child(
                        el().key(format!("{key}-control"))
                            .w(0.0)
                            .grow(1.0)
                            .min_w(0.0)
                            .child(
                                input
                                    .on_edit(field)
                                    .on_change(|app: &mut DesktopApp, _tx: &mut Tx| {
                                        let form = &mut app.app_state.shell_ui.ai_settings;
                                        form.validation_error = None;
                                        form.notice = None;
                                    })
                                    .build(&tokens.kit),
                            ),
                    ),
            )
    };

    let mut card = col()
        .key(SETTINGS_AI_BODY_KEY)
        .w_full()
        .min_w(0.0)
        .gap(10.0)
        .px(14.0)
        .py(12.0)
        .radius(8.0)
        .fill(tokens.surface_bg)
        .border(1.0, tokens.border_hairline);

    card = card
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .items_center()
                .child(
                    text("AI 助手（自带密钥 / 本地模型）")
                        .font(TextStyle::new(12.5, 600.0))
                        .color(tokens.terminal_fg)
                        .single_line(),
                )
                .child(spacer())
                .child(
                    el().key(SETTINGS_AI_KEY_STATUS_KEY)
                        .px(6.0)
                        .py(1.5)
                        .radius(4.0)
                        .fill(if projection.has_api_key {
                            tokens.ok_bg
                        } else {
                            tokens.chrome_bg
                        })
                        .child(
                            text(if projection.has_api_key {
                                "已保存访问密钥"
                            } else {
                                "未保存访问密钥"
                            })
                            .font(TextStyle::new(9.5, 600.0))
                            .color(if projection.has_api_key {
                                tokens.ok_fg
                            } else {
                                tokens.fg_muted
                            }),
                        ),
                ),
        )
        .child(
            text("兼容常见大模型对话服务（Ollama / DeepSeek / OpenAI / 兼容网关）。访问密钥加密保存在凭据库中，仅发送到你配置的服务地址。")
                .font(hint_style)
                .color(tokens.fg_muted)
                .w_full()
                .wrap(),
        )
        .child(text_field(
            SETTINGS_AI_BASE_URL_INPUT_KEY,
            "服务地址",
            "http://127.0.0.1:11434/v1 或 https://api.openai.com/v1",
            &form.base_url_edit,
            |app| &mut app.app_state.shell_ui.ai_settings.base_url_edit,
            false,
        ))
        .child(text_field(
            SETTINGS_AI_MODEL_INPUT_KEY,
            "模型名称",
            "例如 qwen2.5:7b / deepseek-chat / gpt-4o-mini",
            &form.model_edit,
            |app| &mut app.app_state.shell_ui.ai_settings.model_edit,
            false,
        ))
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(10.0)
                .child(
                    el().w(140.0).child(text_field(
                        SETTINGS_AI_TIMEOUT_INPUT_KEY,
                        "超时（秒）",
                        "60",
                        &form.timeout_edit,
                        |app| &mut app.app_state.shell_ui.ai_settings.timeout_edit,
                        false,
                    )),
                )
                .child(
                    col()
                        .w(0.0)
                        .grow(1.0)
                        .min_w(0.0)
                        .gap(3.0)
                        .child(
                            text("公网服务地址必须使用 HTTPS；本机或局域网私网地址可使用 HTTP。")
                                .font(hint_style)
                                .color(tokens.fg_muted)
                                .w_full()
                                .wrap(),
                        ),
                ),
        )
        .child(
            col()
                .w_full()
                .min_w(0.0)
                .gap(4.0)
                .child(
                    row()
                        .w_full()
                        .items_center()
                        .child(
                            text("访问密钥（可选，加密保存）")
                                .font(label_style)
                                .color(tokens.fg_secondary),
                        )
                        .child(spacer())
                        .child(
                            el().key(SETTINGS_AI_CLEAR_KEY_BTN_KEY)
                                .role("button")
                                .label("清除已保存的密钥")
                                .h(22.0)
                                .px(8.0)
                                .radius(4.0)
                                .items_center()
                                .justify_center()
                                .fill(tokens.chrome_bg)
                                .border(1.0, tokens.border_hairline)
                                .hover_fill(tokens.hover_bg)
                                .on_press(|app: &mut DesktopApp, tx: &mut Tx| {
                                    let form = &mut app.app_state.shell_ui.ai_settings;
                                    form.clear_api_key_input();
                                    form.clear_api_key = true;
                                    form.validation_error = None;
                                    form.notice = Some("保存后将清除已保存的访问密钥。".to_owned());
                                    tx.instant();
                                })
                                .child(
                                    text("清除已保存的密钥")
                                        .font(TextStyle::new(10.0, 500.0))
                                        .color(tokens.fg_secondary)
                                        .single_line(),
                                ),
                        ),
                )
                .child(
                    row()
                        .key(SETTINGS_AI_API_KEY_INPUT_KEY)
                        .w_full()
                        .h(30.0)
                        .px(8.0)
                        .items_center()
                        .radius(5.0)
                        .fill(tokens.chrome_bg)
                        .border(1.0, tokens.border_strong)
                        .child(
                            el().key(format!("{SETTINGS_AI_API_KEY_INPUT_KEY}-control"))
                                .w(0.0)
                                .grow(1.0)
                                .min_w(0.0)
                                .child(
                                    TextInput::new(&form.api_key_edit)
                                        .label("访问密钥")
                                        .placeholder(if projection.has_api_key {
                                            "已保存（留空保持不变）"
                                        } else {
                                            "输入访问密钥（本地 Ollama 可留空）"
                                        })
                                        .plain()
                                        .secure()
                                        .width(None)
                                        .height(24.0)
                                        .text_style(input_style)
                                        .on_edit(|app: &mut DesktopApp| {
                                            &mut app.app_state.shell_ui.ai_settings.api_key_edit
                                        })
                                        .on_change(|app: &mut DesktopApp, _tx: &mut Tx| {
                                            let form = &mut app.app_state.shell_ui.ai_settings;
                                            form.clear_api_key = false;
                                            form.validation_error = None;
                                            form.notice = None;
                                        })
                                        .build(&tokens.kit),
                                ),
                        ),
                ),
        )
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .px(12.0)
                .py(9.0)
                .gap(10.0)
                .items_center()
                .radius(8.0)
                .fill(tokens.chrome_bg)
                .border(1.0, tokens.border_hairline)
                .child(
                    col()
                        .w(0.0)
                        .grow(1.0)
                        .min_w(0.0)
                        .gap(2.0)
                        .child(
                            text("自动附带当前窗格上下文")
                                .font(TextStyle::new(11.5, 500.0))
                                .color(tokens.terminal_fg),
                        )
                        .child(
                            text("附带主机元数据、环境标识与最近失败命令及输出。生产环境发送前始终自动脱敏。")
                                .font(hint_style)
                                .color(tokens.fg_muted)
                                .w_full()
                                .wrap(),
                        ),
                )
                .child(
                    app_kit::square_switch(form.include_pane_context, tokens)
                        .key(SETTINGS_AI_INCLUDE_CONTEXT_TOGGLE_KEY)
                        .label("自动附带当前窗格上下文")
                        .hide_label()
                        .on_toggle_tx(|app: &mut DesktopApp, tx: &mut Tx| {
                            let form = &mut app.app_state.shell_ui.ai_settings;
                            form.include_pane_context = !form.include_pane_context;
                            form.validation_error = None;
                            form.notice = None;
                            tx.instant();
                        })
                        .build(&tokens.kit),
                ),
        )
        .child(
            el().w_full()
                .px(10.0)
                .py(7.0)
                .radius(6.0)
                .fill(tokens.warn_bg)
                .child(
                    text("生产环境自动脱敏：发送前自动隐藏 IP、令牌、密码与私钥；不会发送凭据库中的任何密钥。")
                        .font(hint_style)
                        .color(tokens.warn_fg)
                        .w_full()
                        .wrap(),
                ),
        );

    if let Some(error) = form.validation_error() {
        card = card.child(
            text(error.to_owned())
                .key(SETTINGS_AI_ERROR_KEY)
                .font(TextStyle::new(11.0, 500.0).lh(15.0))
                .color(tokens.err_fg)
                .w_full()
                .wrap(),
        );
    } else if let Some(notice) = form.notice.as_deref() {
        card = card.child(
            text(notice.to_owned())
                .key(SETTINGS_AI_NOTICE_KEY)
                .font(TextStyle::new(11.0, 500.0).lh(15.0))
                .color(tokens.ok_fg)
                .w_full()
                .wrap(),
        );
    }

    card.child(
        row()
            .w_full()
            .gap(8.0)
            .items_center()
            .child(spacer())
            .child(
                el().key(SETTINGS_AI_SAVE_BTN_KEY)
                    .role("button")
                    .label("保存配置")
                    .h(28.0)
                    .px(12.0)
                    .radius(6.0)
                    .items_center()
                    .justify_center()
                    .fill(tokens.btn_primary_bg)
                    .hover_fill(tokens.hover_bg)
                    .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                        on_save(app, tx);
                    })
                    .child(
                        text("保存配置")
                            .font(TextStyle::new(11.5, 600.0))
                            .color(tokens.btn_primary_fg)
                            .single_line(),
                    ),
            ),
    )
}

/// Builds the dedicated right-drawer `AI 助手` panel.
pub fn build_ai_assistant_panel(app: &DesktopApp, tokens: &EnvironmentTokens) -> El {
    let state = &app.app_state.ai_assistant;
    let provider = &app.app_state.ai_provider;
    let configured = provider.settings.is_configured();

    let focused_pid = app.app_state.focused_pane_id();
    let summary = focused_pid
        .and_then(|pid| app.host.summary_for_pane(pid))
        .or_else(|| app.host.active_summary());
    let surface = focused_pid.and_then(|pid| app.app_state.terminal(pid));
    let env = summary
        .as_ref()
        .map(|s| s.environment)
        .unwrap_or(Environment::Dev);
    let badge = EnvironmentTokens::badge_for(env, tokens.dark);

    let mut panel = col()
        .key(AI_PANEL_KEY)
        .w_full()
        .h_full()
        .min_w(0.0)
        .min_h(0.0)
        .fill(tokens.chrome_bg);

    // ---- Context awareness summary + prod redaction indicator ----
    let host_label = summary
        .as_ref()
        .map(|s| s.host_label.clone())
        .unwrap_or_else(|| "未连接窗格".to_owned());
    let mut context_card = col()
        .key(AI_CONTEXT_SUMMARY_KEY)
        .w_full()
        .min_w(0.0)
        .px(10.0)
        .py(8.0)
        .gap(5.0)
        .fill(tokens.surface_bg);
    context_card = context_card.child(
        row()
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .items_center()
            .child(el().size(7.0, 7.0).radius(3.5).fill(badge.dot))
            .child(
                text(format!("{} · {}环境", host_label, environment_label(env)))
                    .font(TextStyle::new(11.5, 600.0))
                    .color(tokens.terminal_fg)
                    .truncate()
                    .shrink(),
            )
            .child(spacer())
            .child(
                el().px(5.0).py(1.5).radius(4.0).fill(badge.bg).child(
                    text(match env {
                        Environment::Prod => "PROD",
                        Environment::Staging => "STAGING",
                        Environment::Dev => "DEV",
                    })
                    .font(TextStyle::new(9.0, 700.0).mono())
                    .color(badge.fg),
                ),
            ),
    );
    if let Some(s) = summary.as_ref() {
        let mut meta_parts = Vec::new();
        if let Some(cwd) = s.cwd.as_deref().filter(|c| !c.is_empty()) {
            meta_parts.push(format!("目录 {cwd}"));
        }
        if !s.title.trim().is_empty() {
            meta_parts.push(format!("标题 {}", s.title.trim()));
        }
        if let Some(surface) = surface {
            let snap = surface.snapshot();
            meta_parts.push(format!("{}×{}", snap.cols, snap.rows));
            if let Some(block) = snap.last_command_block.as_ref() {
                if block.exit_code.is_some_and(|code| code != 0) {
                    let cmd = block
                        .command_line
                        .as_deref()
                        .map(str::trim)
                        .filter(|c| !c.is_empty())
                        .unwrap_or("最近命令");
                    meta_parts.push(format!(
                        "失败命令 {cmd}（退出码 {}）",
                        block.exit_code.unwrap_or(-1)
                    ));
                } else if block.output_lines > 0 {
                    meta_parts.push(format!("最近命令输出 {} 行", block.output_lines));
                }
            }
        }
        let host_summary = app_kernel::VaultHost::host_summaries(&app.host)
            .into_iter()
            .find(|h| h.host_id == s.host_id);
        let metrics_status = app
            .app_state
            .metrics_bar
            .target()
            .filter(|target| target.host_id == s.host_id)
            .map(|_| app.app_state.metrics_bar.status());
        let target_os = infer_target_os(s, host_summary.as_ref(), metrics_status);
        meta_parts.push(format!("目标系统 {target_os}"));
        context_card = context_card.child(
            text(meta_parts.join(" · "))
                .font(TextStyle::new(10.0, 400.0).lh(14.0))
                .color(tokens.fg_muted)
                .w_full()
                .wrap(),
        );
    }

    let show_redaction =
        env == Environment::Prod || state.prod_context_tainted || state.last_redaction.is_some();
    if show_redaction {
        let indicator_text = state
            .last_redaction
            .map(format_redaction_summary)
            .unwrap_or_else(|| format_redaction_summary(AiRedactionReport::default()));
        context_card = context_card.child(
            el().key(AI_REDACTION_INDICATOR_KEY)
                .w_full()
                .px(8.0)
                .py(5.0)
                .radius(5.0)
                .fill(tokens.warn_bg)
                .border(1.0, tokens.warn_fg.alpha(0.35))
                .child(
                    text(indicator_text)
                        .font(TextStyle::new(10.0, 500.0).lh(14.0))
                        .color(tokens.warn_fg)
                        .w_full()
                        .wrap(),
                ),
        );
    }
    panel = panel.child(context_card);
    panel = panel.child(el().w_full().h(1.0).fill(tokens.border_hairline));

    // ---- Removable structured context chips ----
    if !state.context_chips.is_empty() {
        let mut chips_col = col()
            .key(AI_CONTEXT_CHIPS_KEY)
            .w_full()
            .min_w(0.0)
            .px(10.0)
            .py(7.0)
            .gap(5.0);
        for chip in &state.context_chips {
            let chip_id = chip.id;
            let preview = truncate_chars(&chip.content.replace('\n', " "), 120);
            chips_col = chips_col.child(
                row()
                    .key(ai_context_chip_key(chip.id))
                    .w_full()
                    .min_w(0.0)
                    .gap(6.0)
                    .items_center()
                    .px(7.0)
                    .py(5.0)
                    .radius(5.0)
                    .fill(tokens.surface_bg)
                    .border(1.0, tokens.border_hairline)
                    .child(
                        col()
                            .w(0.0)
                            .grow(1.0)
                            .min_w(0.0)
                            .gap(1.0)
                            .child(
                                text(format!(
                                    "{} · {} · {}",
                                    chip.kind.label(),
                                    chip.title,
                                    chip.source_label
                                ))
                                .font(TextStyle::new(10.0, 600.0))
                                .color(tokens.terminal_fg)
                                .truncate()
                                .shrink(),
                            )
                            .child(
                                text(preview)
                                    .font(TextStyle::new(9.5, 400.0).mono())
                                    .color(tokens.fg_muted)
                                    .truncate()
                                    .shrink(),
                            ),
                    )
                    .child(
                        el().key(ai_context_chip_remove_key(chip.id))
                            .role("button")
                            .label("移除上下文")
                            .size(20.0, 20.0)
                            .radius(4.0)
                            .items_center()
                            .justify_center()
                            .hover_fill(tokens.hover_bg)
                            .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                                app.dispatch_input(
                                    TickInput::AiAssistant(AiAssistantAction::RemoveContextChip(
                                        chip_id,
                                    )),
                                    tx,
                                );
                            })
                            .child(icon(&icons::CLOSE, 10.0).color(tokens.fg_muted)),
                    ),
            );
        }
        panel = panel.child(chips_col);
        panel = panel.child(el().w_full().h(1.0).fill(tokens.border_hairline));
    }

    // ---- Conversation stream ----
    let mut messages_col = col()
        .key(AI_MESSAGES_KEY)
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .min_w(0.0)
        .px(10.0)
        .py(8.0)
        .gap(8.0)
        .scroll(ScrollSpec { stick_bottom: true });
    if state.messages.is_empty() {
        messages_col = messages_col.child(
            col()
                .key(AI_MESSAGES_EMPTY_KEY)
                .w_full()
                .min_w(0.0)
                .gap(5.0)
                .px(4.0)
                .py(12.0)
                .child(
                    text("向 AI 助手提问，或在终端选中文本后点击“引入到右侧助手”。")
                        .font(TextStyle::new(11.0, 500.0).lh(16.0))
                        .color(tokens.fg_secondary)
                        .w_full()
                        .wrap(),
                )
                .child(
                    text("AI 建议的命令仅支持“填入命令行”，绝不会自动执行；生产环境上下文发送前自动脱敏。")
                        .font(TextStyle::new(10.0, 400.0).lh(14.0))
                        .color(tokens.fg_muted)
                        .w_full()
                        .wrap(),
                ),
        );
    }
    for (idx, entry) in state.messages.iter().enumerate() {
        let is_user = entry.role == AiConversationRole::User;
        let mut bubble = col()
            .key(ai_message_key(idx))
            .w_full()
            .min_w(0.0)
            .gap(5.0)
            .px(9.0)
            .py(7.0)
            .radius(7.0)
            .fill(if is_user {
                tokens.active_bg
            } else {
                tokens.surface_bg
            })
            .border(1.0, tokens.border_hairline);
        bubble = bubble.child(
            row()
                .w_full()
                .items_center()
                .gap(6.0)
                .child(
                    text(if is_user { "你" } else { "AI 助手" })
                        .font(TextStyle::new(10.0, 600.0))
                        .color(if is_user {
                            tokens.fg_secondary
                        } else {
                            tokens.accent_border
                        }),
                )
                .child(spacer())
                .child(
                    text(if is_user {
                        "本地"
                    } else {
                        "仅建议，不自动执行"
                    })
                    .font(TextStyle::new(9.0, 400.0))
                    .color(tokens.fg_muted),
                ),
        );
        if entry.content.is_empty() && entry.streaming {
            bubble = bubble.child(
                row()
                    .gap(6.0)
                    .items_center()
                    .child(Spinner::new().size(12.0).build(&tokens.kit))
                    .child(
                        text("正在生成…")
                            .font(TextStyle::new(11.0, 400.0))
                            .color(tokens.fg_muted),
                    ),
            );
        } else {
            bubble = bubble.child(
                text(entry.content.clone())
                    .font(TextStyle::new(11.5, 400.0).lh(17.0))
                    .color(tokens.terminal_fg)
                    .w_full()
                    .wrap(),
            );
        }
        if entry.streaming && !entry.content.is_empty() {
            bubble = bubble.child(
                row()
                    .gap(6.0)
                    .items_center()
                    .child(Spinner::new().size(11.0).build(&tokens.kit))
                    .child(
                        text("正在生成…")
                            .font(TextStyle::new(10.0, 400.0))
                            .color(tokens.fg_muted),
                    ),
            );
        }
        if !entry.commands.is_empty() {
            let mut cmd_col = col()
                .key(format!("ai-message-{idx}-commands"))
                .w_full()
                .min_w(0.0)
                .gap(5.0);
            for (cmd_idx, command) in entry.commands.iter().enumerate() {
                let command_text = command.clone();
                cmd_col = cmd_col.child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(6.0)
                        .items_center()
                        .px(7.0)
                        .py(5.0)
                        .radius(5.0)
                        .fill(tokens.chrome_bg)
                        .border(1.0, tokens.border_hairline)
                        .child(
                            text(command.clone())
                                .font(TextStyle::new(10.5, 400.0).mono())
                                .color(tokens.terminal_fg)
                                .truncate()
                                .shrink(),
                        )
                        .child(spacer())
                        .child(
                            el().key(ai_fill_command_btn_key(idx, cmd_idx))
                                .role("button")
                                .label("填入命令行")
                                .h(22.0)
                                .px(8.0)
                                .radius(4.0)
                                .items_center()
                                .justify_center()
                                .fill(tokens.active_bg)
                                .border(1.0, tokens.border_strong)
                                .hover_fill(tokens.hover_bg)
                                .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                                    app.dispatch_input(
                                        TickInput::Command(AppCommand::AiFillCommand {
                                            pane_id: None,
                                            command: command_text.clone(),
                                        }),
                                        tx,
                                    );
                                })
                                .child(
                                    text("填入命令行")
                                        .font(TextStyle::new(10.5, 600.0))
                                        .color(tokens.terminal_fg)
                                        .single_line(),
                                ),
                        ),
                );
            }
            bubble = bubble.child(cmd_col).child(
                text("仅填入命令行，不会自动执行")
                    .key(format!("{AI_FILL_HINT_KEY}-{idx}"))
                    .font(TextStyle::new(9.5, 400.0))
                    .color(tokens.fg_muted),
            );
        }
        messages_col = messages_col.child(bubble);
    }
    panel = panel.child(messages_col);

    if let Some(error) = state.error.as_deref() {
        panel = panel.child(
            el().key(AI_ERROR_KEY)
                .w_full()
                .px(10.0)
                .py(6.0)
                .fill(tokens.err_bg)
                .child(
                    text(error.to_owned())
                        .font(TextStyle::new(10.5, 500.0).lh(14.5))
                        .color(tokens.err_fg)
                        .w_full()
                        .wrap(),
                ),
        );
    } else if let Some(notice) = state.notice.as_deref() {
        panel = panel.child(
            el().key(AI_NOTICE_KEY)
                .w_full()
                .px(10.0)
                .py(6.0)
                .fill(tokens.ok_bg)
                .child(
                    text(notice.to_owned())
                        .font(TextStyle::new(10.5, 500.0).lh(14.5))
                        .color(tokens.ok_fg)
                        .w_full()
                        .wrap(),
                ),
        );
    }

    if !configured {
        panel = panel.child(
            row()
                .w_full()
                .px(10.0)
                .py(6.0)
                .gap(8.0)
                .items_center()
                .fill(tokens.warn_bg)
                .child(
                    text("尚未配置 AI 服务地址与模型。")
                        .font(TextStyle::new(10.5, 500.0))
                        .color(tokens.warn_fg)
                        .shrink(),
                )
                .child(spacer())
                .child(
                    el().key(AI_OPEN_SETTINGS_BTN_KEY)
                        .role("button")
                        .label("配置 AI 服务")
                        .h(24.0)
                        .px(9.0)
                        .radius(5.0)
                        .items_center()
                        .justify_center()
                        .fill(tokens.active_bg)
                        .border(1.0, tokens.border_strong)
                        .hover_fill(tokens.hover_bg)
                        .on_press(|app: &mut DesktopApp, tx: &mut Tx| {
                            app.dispatch_input(
                                TickInput::AiAssistant(AiAssistantAction::OpenSettings),
                                tx,
                            );
                        })
                        .child(
                            text("配置 AI 服务")
                                .font(TextStyle::new(10.5, 600.0))
                                .color(tokens.terminal_fg)
                                .single_line(),
                        ),
                ),
        );
    }

    // ---- Composer ----
    let composer_input = TextArea::new(state.composer_edit())
        .label("向 AI 助手提问")
        .placeholder("输入问题或指令…（Enter 发送，Shift+Enter 换行）")
        .plain()
        .width(None)
        .rows(2)
        .max_height(84.0)
        .return_inserts_newline(false)
        .on_edit(|app: &mut DesktopApp| app.app_state.ai_assistant.composer_edit_mut())
        .on_change(|app: &mut DesktopApp, _tx: &mut Tx| {
            let state = &mut app.app_state.ai_assistant;
            state.error = None;
        })
        .on_focus_change(|app: &mut DesktopApp, focused: bool, tx: &mut Tx| {
            app.app_state.ai_assistant.composer_focused = focused;
            tx.instant();
        })
        .on_submit(|app: &mut DesktopApp, tx: &mut Tx| {
            app.dispatch_input(TickInput::AiAssistant(AiAssistantAction::Send), tx);
        })
        .build(&tokens.kit);

    let mut composer_actions = row().w_full().gap(6.0).items_center();
    if state.is_streaming() {
        composer_actions = composer_actions.child(
            el().key(AI_CANCEL_BTN_KEY)
                .role("button")
                .label("取消生成")
                .h(26.0)
                .px(10.0)
                .radius(5.0)
                .items_center()
                .justify_center()
                .fill(tokens.active_bg)
                .border(1.0, tokens.border_strong)
                .hover_fill(tokens.hover_bg)
                .on_press(|app: &mut DesktopApp, tx: &mut Tx| {
                    app.dispatch_input(TickInput::AiAssistant(AiAssistantAction::Cancel), tx);
                })
                .child(
                    text("取消")
                        .font(TextStyle::new(11.0, 600.0))
                        .color(tokens.terminal_fg)
                        .single_line(),
                ),
        );
    } else {
        composer_actions = composer_actions.child(
            el().key(AI_SEND_BTN_KEY)
                .role("button")
                .label("发送")
                .h(26.0)
                .px(12.0)
                .radius(5.0)
                .items_center()
                .justify_center()
                .fill(tokens.btn_primary_bg)
                .hover_fill(tokens.hover_bg)
                .on_press(|app: &mut DesktopApp, tx: &mut Tx| {
                    app.dispatch_input(TickInput::AiAssistant(AiAssistantAction::Send), tx);
                })
                .child(
                    text("发送")
                        .font(TextStyle::new(11.0, 600.0))
                        .color(tokens.btn_primary_fg)
                        .single_line(),
                ),
        );
    }
    if !state.messages.is_empty() || !state.context_chips.is_empty() {
        composer_actions = composer_actions.child(
            el().key(AI_CLEAR_BTN_KEY)
                .role("button")
                .label("清空会话")
                .h(26.0)
                .px(9.0)
                .radius(5.0)
                .items_center()
                .justify_center()
                .fill(tokens.chrome_bg)
                .border(1.0, tokens.border_hairline)
                .hover_fill(tokens.hover_bg)
                .on_press(|app: &mut DesktopApp, tx: &mut Tx| {
                    app.dispatch_input(
                        TickInput::AiAssistant(AiAssistantAction::ClearConversation),
                        tx,
                    );
                })
                .child(
                    text("清空会话")
                        .font(TextStyle::new(10.5, 500.0))
                        .color(tokens.fg_secondary)
                        .single_line(),
                ),
        );
    }
    composer_actions = composer_actions.child(spacer()).child(
        text(if env == Environment::Prod {
            "生产环境上下文将自动脱敏"
        } else {
            "仅建议，不自动执行"
        })
        .font(TextStyle::new(9.5, 400.0))
        .color(tokens.fg_muted),
    );

    panel = panel
        .child(el().w_full().h(1.0).fill(tokens.border_hairline))
        .child(
            col()
                .key("ai-assistant-composer-area")
                .w_full()
                .min_w(0.0)
                .px(10.0)
                .py(8.0)
                .gap(6.0)
                .child(
                    el().key(AI_COMPOSER_KEY)
                        .w_full()
                        .min_w(0.0)
                        .radius(6.0)
                        .fill(tokens.surface_bg)
                        .border(1.0, tokens.border_strong)
                        .child(composer_input),
                )
                .child(composer_actions),
        );

    panel
}
