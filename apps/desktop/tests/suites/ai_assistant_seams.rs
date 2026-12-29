use std::collections::VecDeque;
use std::fs;
use std::sync::Arc;
use std::time::{Duration, Instant};

use app_kernel::{
    AiProviderProjection, AiProviderSettings, AiSelectionMode, AppCommand, AppEvent,
    CommandBatchSource, Environment, HostExplorerHost, HostId, HostSummary, MetricsHost,
    MetricsSample, MetricsTarget, Osc52ClipboardPolicy, PaneId, PaneSummary, PtySendResult,
    SelectionExtractPurpose, SftpEvent, SftpHost, SnippetsHost, TabId, TerminalHost, TunnelEvent,
    TunnelHost, VaultHost, VaultLockState, VaultStatusProjection, VaultUnlockMode, WorkspaceHost,
    WorkspaceSummary,
};
use feature_terminal_surface::{
    AI_SELECTION_ATTACH_BTN_KEY, AI_SELECTION_EXPLAIN_BTN_KEY, AI_SELECTION_FIX_BTN_KEY,
    AI_SELECTION_HINT_KEY, AI_SELECTION_POPOVER_BODY_KEY, AI_SELECTION_POPOVER_KEY,
    AI_SELECTION_POPOVER_TITLE_KEY, AI_SELECTION_RESPONSE_KEY, AiSelectionPopoverAction,
};
use rune::{Env, Runtime};
use tempfile::TempDir;
use vard_desktop::ai_assistant::{
    AI_CANCEL_BTN_KEY, AI_COMPOSER_KEY, AI_CONTEXT_CHIPS_KEY, AI_CONTEXT_SUMMARY_KEY,
    AI_DRAWER_TAB_BTN_KEY, AI_MESSAGES_KEY, AI_PANEL_KEY, AI_REDACTION_INDICATOR_KEY,
    AI_SEND_BTN_KEY, AiAssistantAction, SETTINGS_AI_API_KEY_INPUT_KEY,
    SETTINGS_AI_BASE_URL_INPUT_KEY, SETTINGS_AI_INCLUDE_CONTEXT_TOGGLE_KEY,
    SETTINGS_AI_MODEL_INPUT_KEY, SETTINGS_AI_SAVE_BTN_KEY, SETTINGS_AI_TIMEOUT_INPUT_KEY,
    SETTINGS_NAV_AI_KEY, ai_context_chip_key, ai_context_chip_remove_key, ai_fill_command_btn_key,
};
use vard_desktop::ai_runtime::{AiChatEvent, AiChatRequestSpec, AiRequestKind};
use vard_desktop::danger_dialog::DangerDialogAction;
use vard_desktop::headless_scenes::{
    scene_ai_assistant_drawer, scene_ai_prod_redaction, scene_ai_selection_popover,
    scene_ai_selection_popover_light, scene_design_settings_ai, scene_design_settings_ai_light,
};
use vard_desktop::tick::{FrameCtx, TickHost, TickInput, run_tick};
use vard_desktop::ui_overlays::{RightDrawerTab, SettingsTab};
use vard_desktop::vault_runtime::VaultBootstrapConfig;
use vard_desktop::{DesktopApp, on_key, view};
use vault_core::{Argon2Params, InMemorySecretStore, SecretString, VaultAiSettings, VaultSession};
use vt_core::{GridPos, PtyOutbound, RenderSnapshot, VtControl, VtEffectEvent};

use super::ai_mock_server::{MockAiServer, MockBehavior};

const TEST_API_KEY: &str = "sk-vault-secret-key-9876543210";

struct FakeAiHost {
    pane_id: PaneId,
    focused_pane_id: Option<PaneId>,
    summary: PaneSummary,
    provider: AiProviderProjection,
    sent_pty: Vec<(PaneId, Vec<u8>)>,
    sent_controls: Vec<(PaneId, VtControl)>,
    commands: VecDeque<AppCommand>,
    events: Vec<AppEvent>,
    extracts: VecDeque<(PaneId, SelectionExtractPurpose, String)>,
    extract_text: String,
    submitted: Vec<AiChatRequestSpec>,
    next_ai_id: u64,
    ai_events: VecDeque<AiChatEvent>,
    ai_outputs: VecDeque<(PaneId, Option<String>)>,
    ai_last_output_requests: Vec<PaneId>,
    layout_dirty: bool,
}

impl FakeAiHost {
    fn new(environment: Environment) -> Self {
        let pane_id = PaneId(1);
        Self {
            pane_id,
            focused_pane_id: Some(pane_id),
            summary: PaneSummary {
                pane_id,
                tab_id: TabId(1),
                host_id: HostId(1),
                host_label: if environment == Environment::Prod {
                    "prod-db-01".to_owned()
                } else {
                    "dev-app-01".to_owned()
                },
                environment,
                title: "shell".to_owned(),
                cwd: Some("/srv/app".to_owned()),
                connected: true,
            },
            provider: AiProviderProjection {
                settings: AiProviderSettings {
                    base_url: "http://127.0.0.1:11434/v1".to_owned(),
                    model: "qwen2.5:7b".to_owned(),
                    timeout_secs: 30,
                    include_pane_context: true,
                },
                has_api_key: true,
            },
            sent_pty: Vec::new(),
            sent_controls: Vec::new(),
            commands: VecDeque::new(),
            events: Vec::new(),
            extracts: VecDeque::new(),
            extract_text: String::new(),
            submitted: Vec::new(),
            next_ai_id: 1,
            ai_events: VecDeque::new(),
            ai_outputs: VecDeque::new(),
            ai_last_output_requests: Vec::new(),
            layout_dirty: false,
        }
    }

    fn tick(state: &mut vard_desktop::AppState, host: &mut Self, now: f64) {
        run_tick(
            state,
            host,
            &FrameCtx {
                now_secs: now,
                dark: true,
            },
        );
    }

    fn push_input(state: &mut vard_desktop::AppState, host: &mut Self, input: TickInput, now: f64) {
        state.push_input(input);
        Self::tick(state, host, now);
    }
}

impl TerminalHost for FakeAiHost {
    fn take_dirty_snapshot(&mut self, _pane_id: PaneId) -> Option<RenderSnapshot> {
        None
    }

    fn drain_vt_events(&mut self, _pane_id: PaneId) -> Vec<VtEffectEvent> {
        Vec::new()
    }

    fn push_command(&mut self, cmd: AppCommand) {
        self.commands.push_back(cmd);
    }

    fn emit_event(&mut self, event: AppEvent) {
        self.events.push(event);
    }
}

impl WorkspaceHost for FakeAiHost {
    fn workspace_summary(&self) -> WorkspaceSummary {
        WorkspaceSummary {
            active_tab_id: self.summary.tab_id,
            focused_pane_id: self.focused_pane_id,
        }
    }

    fn focused_pane(&self) -> Option<PaneId> {
        self.focused_pane_id
    }

    fn pane_summary(&self, pane_id: PaneId) -> Option<PaneSummary> {
        (pane_id == self.pane_id).then(|| self.summary.clone())
    }

    fn set_focused_pane(&mut self, pane_id: PaneId) {
        self.focused_pane_id = Some(pane_id);
    }

    fn update_pane_title(&mut self, pane_id: PaneId, title: String) {
        if pane_id == self.pane_id {
            self.summary.title = title;
        }
    }

    fn update_pane_cwd(&mut self, pane_id: PaneId, cwd: String) {
        if pane_id == self.pane_id {
            self.summary.cwd = Some(cwd);
        }
    }

    fn mark_layout_dirty(&mut self) {
        self.layout_dirty = true;
    }
}

impl VaultHost for FakeAiHost {
    fn ai_provider_projection(&self) -> AiProviderProjection {
        self.provider.clone()
    }

    fn osc52_clipboard_policy(&self) -> Osc52ClipboardPolicy {
        Osc52ClipboardPolicy::default()
    }

    fn vault_status(&self) -> VaultStatusProjection {
        VaultStatusProjection {
            lock_state: VaultLockState::Unlocked {
                mode: VaultUnlockMode::Keyring,
            },
            host_count: 1,
            snippet_count: 0,
            tunnel_count: 0,
            ssh_config_diagnostics: Vec::new(),
            managed_export_enabled: false,
            managed_include_configured: false,
            auto_lock_timeout_secs: None,
            sync_right_drawer_across_tabs: false,
            last_error: None,
        }
    }

    fn host_summaries(&self) -> Vec<HostSummary> {
        Vec::new()
    }

    fn mark_vault_dirty(&mut self) {}

    fn mark_vard_ssh_config_dirty(&mut self) {}
}

impl HostExplorerHost for FakeAiHost {
    fn push_command(&mut self, cmd: AppCommand) {
        self.commands.push_back(cmd);
    }

    fn emit_event(&mut self, event: AppEvent) {
        self.events.push(event);
    }
}

impl SftpHost for FakeAiHost {
    fn drain_sftp_events(&mut self) -> Vec<SftpEvent> {
        Vec::new()
    }

    fn push_sftp_command(&mut self, cmd: AppCommand) {
        self.commands.push_back(cmd);
    }

    fn emit_sftp_event(&mut self, event: AppEvent) {
        self.events.push(event);
    }
}

impl MetricsHost for FakeAiHost {
    fn drain_metrics_samples(&mut self) -> Vec<MetricsSample> {
        Vec::new()
    }

    fn focused_metrics_target(&self) -> Option<MetricsTarget> {
        None
    }

    fn queue_metrics_command(&mut self, cmd: AppCommand) {
        self.commands.push_back(cmd);
    }

    fn emit_metrics_event(&mut self, event: AppEvent) {
        self.events.push(event);
    }
}

impl TunnelHost for FakeAiHost {
    fn drain_tunnel_events(&mut self) -> Vec<TunnelEvent> {
        Vec::new()
    }

    fn focused_tunnel_host(&self) -> Option<(HostId, String)> {
        None
    }

    fn push_tunnel_command(&mut self, cmd: AppCommand) {
        self.commands.push_back(cmd);
    }

    fn emit_tunnel_event(&mut self, event: AppEvent) {
        self.events.push(event);
    }
}

impl SnippetsHost for FakeAiHost {
    fn snippet_pane_summaries(&self) -> Vec<PaneSummary> {
        vec![self.summary.clone()]
    }

    fn snippet_focused_pane(&self) -> Option<PaneId> {
        Some(self.pane_id)
    }

    fn queue_snippet_command(&mut self, cmd: AppCommand) {
        self.commands.push_back(cmd);
    }

    fn emit_snippet_event(&mut self, event: AppEvent) {
        self.events.push(event);
    }
}

impl TickHost for FakeAiHost {
    fn send_vt_control(&mut self, pane_id: PaneId, ctrl: VtControl) -> bool {
        self.sent_controls.push((pane_id, ctrl));
        true
    }

    fn try_send_pty(&mut self, pane_id: PaneId, outbound: PtyOutbound) -> PtySendResult {
        if let PtyOutbound::Bytes(bytes) = outbound {
            self.sent_pty.push((pane_id, bytes.to_vec()));
        }
        PtySendResult::Sent
    }

    fn request_copy_selection(&mut self, _pane_id: PaneId, _start: GridPos, _end: GridPos) -> bool {
        true
    }

    fn drain_completed_copies(&mut self) -> Vec<(PaneId, String)> {
        Vec::new()
    }

    fn request_extract_selection(
        &mut self,
        pane_id: PaneId,
        _start: GridPos,
        _end: GridPos,
        purpose: SelectionExtractPurpose,
    ) -> bool {
        self.extracts
            .push_back((pane_id, purpose, self.extract_text.clone()));
        true
    }

    fn drain_completed_extracts(&mut self) -> Vec<(PaneId, SelectionExtractPurpose, String)> {
        self.extracts.drain(..).collect()
    }

    fn request_ai_last_command_output(&mut self, pane_id: PaneId) -> bool {
        self.ai_last_output_requests.push(pane_id);
        false
    }

    fn drain_ai_last_command_outputs(&mut self) -> Vec<(PaneId, Option<String>)> {
        self.ai_outputs.drain(..).collect()
    }

    fn submit_ai_chat(&mut self, spec: AiChatRequestSpec) -> Result<u64, String> {
        self.submitted.push(spec);
        let id = self.next_ai_id;
        self.next_ai_id += 1;
        Ok(id)
    }

    fn cancel_ai_chat(&mut self, request_id: u64) -> bool {
        self.ai_events
            .push_back(AiChatEvent::Cancelled { request_id });
        true
    }

    fn cancel_all_ai_chat(&mut self) {}

    fn drain_ai_events(&mut self) -> Vec<AiChatEvent> {
        self.ai_events.drain(..).collect()
    }

    fn pop_command(&mut self) -> Option<AppCommand> {
        self.commands.pop_front()
    }

    fn take_layout_dirty(&mut self) -> bool {
        std::mem::take(&mut self.layout_dirty)
    }

    fn schedule_async_persist(&mut self) {}

    fn handle_vault_command(&mut self, _cmd: AppCommand, _now_secs: f64) -> bool {
        false
    }
}

#[test]
fn ai_fill_command_is_fill_only_never_appends_enter_and_respects_danger_guard_and_lock() {
    let mut state = vard_desktop::AppState::new(PaneId(1));
    let mut host = FakeAiHost::new(Environment::Dev);
    FakeAiHost::tick(&mut state, &mut host, 0.0);

    // Low-risk command: exact bytes only, never a trailing Enter/newline.
    FakeAiHost::push_input(
        &mut state,
        &mut host,
        TickInput::Command(AppCommand::AiFillCommand {
            pane_id: None,
            command: "ls -la".to_owned(),
        }),
        0.1,
    );
    assert_eq!(host.sent_pty.len(), 1);
    assert_eq!(host.sent_pty[0].1, b"ls -la");
    assert!(!host.sent_pty[0].1.contains(&b'\r'));
    assert!(!host.sent_pty[0].1.contains(&b'\n'));
    assert!(!state.danger_dialog.is_open());
    assert!(
        host.events.iter().any(|event| matches!(
            event,
            AppEvent::CommandBatchDispatched {
                source: CommandBatchSource::AiFill,
                ..
            }
        )),
        "AI fill must flow through the central Danger Guard batch path"
    );

    // Multi-line payloads are rejected outright (zero PTY bytes).
    host.sent_pty.clear();
    FakeAiHost::push_input(
        &mut state,
        &mut host,
        TickInput::Command(AppCommand::AiFillCommand {
            pane_id: None,
            command: "echo ok\nrm -rf /".to_owned(),
        }),
        0.2,
    );
    assert!(host.sent_pty.is_empty());
    assert!(state.ai_assistant.error.is_some());

    // High-risk command: Danger Guard blocks with zero bytes until explicit confirmation, and the
    // confirmed payload still has no Enter.
    host.sent_pty.clear();
    FakeAiHost::push_input(
        &mut state,
        &mut host,
        TickInput::Command(AppCommand::AiFillCommand {
            pane_id: None,
            command: "rm -rf /".to_owned(),
        }),
        0.3,
    );
    assert!(
        state.danger_dialog.is_open(),
        "high-risk AI command must open Danger Guard"
    );
    assert!(
        host.sent_pty.is_empty(),
        "blocked AI command must transmit zero bytes"
    );

    // Cancel transmits nothing.
    FakeAiHost::push_input(
        &mut state,
        &mut host,
        TickInput::DangerDialog(DangerDialogAction::Cancel),
        0.4,
    );
    assert!(!state.danger_dialog.is_open());
    assert!(host.sent_pty.is_empty());

    // Trigger again and explicitly confirm: only the exact single-line command is filled.
    FakeAiHost::push_input(
        &mut state,
        &mut host,
        TickInput::Command(AppCommand::AiFillCommand {
            pane_id: None,
            command: "rm -rf /".to_owned(),
        }),
        0.5,
    );
    assert!(state.danger_dialog.is_open());
    assert!(host.sent_pty.is_empty());
    FakeAiHost::push_input(
        &mut state,
        &mut host,
        TickInput::DangerDialog(DangerDialogAction::ConfirmExecute),
        0.6,
    );
    assert_eq!(host.sent_pty.len(), 1);
    assert_eq!(host.sent_pty[0].1, b"rm -rf /");
    assert!(!host.sent_pty[0].1.contains(&b'\r'));
    assert!(!host.sent_pty[0].1.contains(&b'\n'));

    // Read-only locked Pane refuses fill-only insertion with zero bytes.
    host.sent_pty.clear();
    state.set_pane_read_only_lock(PaneId(1), true);
    FakeAiHost::push_input(
        &mut state,
        &mut host,
        TickInput::Command(AppCommand::AiFillCommand {
            pane_id: None,
            command: "uptime".to_owned(),
        }),
        0.7,
    );
    assert!(host.sent_pty.is_empty());
    assert!(
        state
            .ai_assistant
            .error
            .as_deref()
            .is_some_and(|err| err.contains("只读锁定"))
    );
}

#[test]
fn selection_popover_attach_and_inline_explain_flow_through_tick_state() {
    let mut state = vard_desktop::AppState::new(PaneId(1));
    let mut host = FakeAiHost::new(Environment::Dev);
    FakeAiHost::tick(&mut state, &mut host, 0.0);

    // Selection popover state is visible when a completed selection exists.
    state
        .terminal_mut(PaneId(1))
        .expect("pane")
        .set_selection_for_scene(GridPos { row: 1, col: 0 }, GridPos { row: 1, col: 12 });
    assert!(state.terminal(PaneId(1)).unwrap().ai_popover_visible());

    // 「引入到右侧助手」 attaches selected text as a structured context chip and opens AI drawer.
    host.extract_text = "ERROR connection refused 10.10.1.10".to_owned();
    FakeAiHost::push_input(
        &mut state,
        &mut host,
        TickInput::AiSelectionAction {
            pane_id: PaneId(1),
            action: AiSelectionPopoverAction::AttachToAssistant,
        },
        0.1,
    );
    // First tick emits ExtractSelection; FakeHost queues the completion; second tick ingests it.
    FakeAiHost::tick(&mut state, &mut host, 0.2);
    assert_eq!(
        state.shell_ui.right_drawer_tab,
        Some(RightDrawerTab::AiAssistant)
    );
    assert_eq!(state.ai_assistant.context_chips.len(), 1);
    let chip = &state.ai_assistant.context_chips[0];
    assert_eq!(chip.content, "ERROR connection refused 10.10.1.10");
    assert_eq!(chip.kind, app_kernel::AiContextChipKind::TerminalSelection);
    assert_eq!(chip.environment, Environment::Dev);
    assert!(!state.terminal(PaneId(1)).unwrap().ai_popover_visible());

    // 「解释」 triggers an inline request and streams into the selection popover.
    state
        .terminal_mut(PaneId(1))
        .expect("pane")
        .set_selection_for_scene(GridPos { row: 2, col: 0 }, GridPos { row: 2, col: 10 });
    host.extract_text = "echo hello".to_owned();
    FakeAiHost::push_input(
        &mut state,
        &mut host,
        TickInput::AiSelectionAction {
            pane_id: PaneId(1),
            action: AiSelectionPopoverAction::Explain,
        },
        0.3,
    );
    FakeAiHost::tick(&mut state, &mut host, 0.4);
    assert_eq!(state.ai_assistant.inline_requests.len(), 1);
    let request_id = *state.ai_assistant.inline_requests.keys().next().unwrap();
    let spec = host.submitted.last().expect("inline request submitted");
    assert_eq!(
        spec.kind,
        AiRequestKind::Inline {
            pane_id: PaneId(1),
            mode: AiSelectionMode::Explain
        }
    );
    assert_eq!(spec.messages.len(), 2);
    assert_eq!(spec.messages[0].role, app_kernel::AiChatRole::System);
    assert!(!spec.messages[0].content.contains("echo hello"));
    assert_eq!(spec.messages[1].role, app_kernel::AiChatRole::User);
    assert!(spec.messages[1].content.contains("echo hello"));

    // Triggering a second inline action on the same Pane cancels/replaces the prior request so
    // stale deltas from the old request never corrupt the active popover.
    let stale_id = request_id;
    FakeAiHost::push_input(
        &mut state,
        &mut host,
        TickInput::AiSelectionAction {
            pane_id: PaneId(1),
            action: AiSelectionPopoverAction::Fix,
        },
        0.42,
    );
    FakeAiHost::tick(&mut state, &mut host, 0.44);
    assert_eq!(state.ai_assistant.inline_requests.len(), 1);
    let request_id = *state.ai_assistant.inline_requests.keys().next().unwrap();
    assert_ne!(request_id, stale_id);
    host.ai_events.push_back(AiChatEvent::Delta {
        request_id: stale_id,
        text: "STALE_DELTA_MUST_BE_IGNORED".to_owned(),
    });
    FakeAiHost::tick(&mut state, &mut host, 0.45);
    let surface = state.terminal(PaneId(1)).unwrap();
    assert_eq!(
        surface.ai_popover_state().active_mode,
        Some(AiSelectionMode::Fix)
    );
    assert!(surface.ai_popover_state().loading);
    assert!(
        !surface
            .ai_popover_state()
            .response
            .contains("STALE_DELTA_MUST_BE_IGNORED")
    );

    host.ai_events.push_back(AiChatEvent::Delta {
        request_id,
        text: "这是回显命令的解释。".to_owned(),
    });
    host.ai_events.push_back(AiChatEvent::Done {
        request_id,
        redaction: app_kernel::AiRedactionReport::default(),
        truncated: false,
    });
    FakeAiHost::tick(&mut state, &mut host, 0.5);
    let surface = state.terminal(PaneId(1)).unwrap();
    assert_eq!(surface.ai_popover_state().response, "这是回显命令的解释。");
    assert!(surface.ai_popover_state().done);
    assert!(state.ai_assistant.inline_requests.is_empty());
}

#[test]
fn drawer_send_redacts_prod_context_and_streams_commands_without_auto_execution() {
    let mut state = vard_desktop::AppState::new(PaneId(1));
    let mut host = FakeAiHost::new(Environment::Prod);
    FakeAiHost::tick(&mut state, &mut host, 0.0);
    FakeAiHost::push_input(
        &mut state,
        &mut host,
        TickInput::Command(AppCommand::ToggleAiAssistantPanel),
        0.05,
    );
    assert_eq!(
        state.shell_ui.right_drawer_tab,
        Some(RightDrawerTab::AiAssistant)
    );

    state.ai_assistant.push_context_chip(
        app_kernel::AiContextChipKind::TerminalSelection,
        "终端选中文本",
        "prod-db-01",
        Environment::Prod,
        "psql postgres://ops:dbpass123@10.20.30.40:5432/app failed token sk-live-0123456789abcdef",
    );
    state.ai_assistant.composer_edit.replace_text(
        "请分析 10.20.30.40 的失败，password=TopSecret123\n-----BEGIN OPENSSH PRIVATE KEY-----\nAAAAsecretbody\n-----END OPENSSH PRIVATE KEY-----",
    );
    FakeAiHost::push_input(
        &mut state,
        &mut host,
        TickInput::AiAssistant(AiAssistantAction::Send),
        0.1,
    );
    let spec = host.submitted.last().expect("drawer request submitted");
    assert_eq!(spec.kind, AiRequestKind::Drawer);
    assert_eq!(spec.messages[0].role, app_kernel::AiChatRole::System);
    assert!(
        !spec.messages[0].content.contains("prod-db-01")
            && !spec.messages[0].content.contains("psql"),
        "untrusted terminal/chip context must never be injected into system role: {}",
        spec.messages[0].content
    );
    assert!(
        spec.messages.last().is_some_and(
            |m| m.role == app_kernel::AiChatRole::User && m.content.contains("prod-db-01")
        ),
        "terminal/chip context must travel inside the user message"
    );
    assert!(spec.redaction.is_redacted());
    assert!(spec.redaction.ip_count >= 1);
    assert!(spec.redaction.password_count >= 1);
    assert!(spec.redaction.token_count >= 1);
    assert!(spec.redaction.private_key_count >= 1);
    let outbound = spec
        .messages
        .iter()
        .map(|message| message.content.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    for secret in [
        "10.20.30.40",
        "TopSecret123",
        "dbpass123",
        "sk-live-0123456789abcdef",
        "AAAAsecretbody",
    ] {
        assert!(
            !outbound.contains(secret),
            "prod outbound payload leaked `{secret}`: {outbound}"
        );
    }
    assert!(outbound.contains("[REDACTED_IP]"));
    assert!(outbound.contains("[REDACTED_TOKEN]"));
    assert!(outbound.contains("[REDACTED_PRIVATE_KEY]"));
    assert!(
        state
            .ai_assistant
            .last_redaction
            .is_some_and(|r| r.is_redacted())
    );
    assert!(state.ai_assistant.is_streaming());
    assert!(state.ai_assistant.composer_edit.text.is_empty());
    // No PTY bytes were transmitted by sending a prompt.
    assert!(host.sent_pty.is_empty());

    let request_id = state.ai_assistant.streaming_request_id.unwrap();
    host.ai_events.push_back(AiChatEvent::Delta {
        request_id,
        text: "建议先检查服务状态：\n```sh\nsudo systemctl restart api\n```".to_owned(),
    });
    host.ai_events.push_back(AiChatEvent::Done {
        request_id,
        redaction: spec.redaction,
        truncated: false,
    });
    FakeAiHost::tick(&mut state, &mut host, 0.2);
    assert!(!state.ai_assistant.is_streaming());
    let last = state.ai_assistant.messages.last().unwrap();
    assert!(!last.streaming);
    assert_eq!(last.commands, vec!["sudo systemctl restart api".to_owned()]);
    // Streaming a proposed command never writes to the PTY.
    assert!(host.sent_pty.is_empty());

    // Cancellation: start another request then cancel; no partial message remains.
    state.ai_assistant.composer_edit.replace_text("再来一次");
    FakeAiHost::push_input(
        &mut state,
        &mut host,
        TickInput::AiAssistant(AiAssistantAction::Send),
        0.3,
    );
    assert!(state.ai_assistant.is_streaming());
    FakeAiHost::push_input(
        &mut state,
        &mut host,
        TickInput::AiAssistant(AiAssistantAction::Cancel),
        0.4,
    );
    // The host queues the Cancelled event during React; Ingest drains it on the next tick.
    FakeAiHost::tick(&mut state, &mut host, 0.45);
    assert!(!state.ai_assistant.is_streaming());
    assert!(
        state
            .ai_assistant
            .notice
            .as_deref()
            .is_some_and(|n| n.contains("取消"))
    );
}

fn build_vault_runtime_with_ai(
    base_url: &str,
    environment: Environment,
) -> (TempDir, VaultBootstrapConfig, Runtime<DesktopApp>) {
    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("home");
    fs::create_dir_all(home_dir.join(".ssh")).expect("create .ssh");
    let vault_path = tmp.path().join("vault.vard");
    let secret_store = Arc::new(InMemorySecretStore::new());
    {
        let mut session =
            VaultSession::init_default(&vault_path, secret_store.clone(), 0.0).expect("init vault");
        session.data_mut().expect("unlocked").settings.ai = VaultAiSettings {
            base_url: base_url.to_owned(),
            model: "qwen2.5:7b".to_owned(),
            timeout_secs: 30,
            include_pane_context: true,
            api_key: SecretString::new(TEST_API_KEY),
        };
        session.save().expect("save vault");
    }
    let cfg = VaultBootstrapConfig {
        vault_path,
        home_dir,
        secret_store,
        argon2_params: Argon2Params::fast_for_tests(),
    };
    let app = DesktopApp::new_with_vault(cfg.clone());
    let mut rt = Runtime::new(app, view, (1140.0, 740.0), Env::new(true, 1.0));
    rt.on_key = Some(on_key);
    rt.frame(0.0);
    rt.settle_all();
    let _ = environment;
    (tmp, cfg, rt)
}

fn wait_until_unlocked_and_ai_ready(rt: &mut Runtime<DesktopApp>, base_url: &str) {
    let deadline = Instant::now() + Duration::from_secs(4);
    let mut t = 0.0;
    loop {
        t += 0.05;
        rt.update(|app, _tx| {
            app.step_tick_for_test(t);
        });
        rt.frame(t);
        rt.settle_all();
        let ready = rt.state.app_state.vault_status.lock_state.is_unlocked()
            && rt.state.app_state.ai_provider.settings.base_url == base_url
            && rt.state.app_state.ai_provider.has_api_key;
        if ready {
            return;
        }
        if Instant::now() >= deadline {
            panic!("vault/AI settings did not become ready");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn end_to_end_mock_server_streaming_and_prod_redaction_payload_with_vault_key() {
    let server = MockAiServer::start(MockBehavior::Stream {
        chunks: vec![
            (20, "已收到脱敏后的生产环境上下文。\n".to_owned()),
            (
                20,
                "建议执行：\n```sh\nsudo systemctl restart api\n```".to_owned(),
            ),
        ],
        done: true,
    });
    let (_tmp, _cfg, mut rt) = build_vault_runtime_with_ai(server.base_url(), Environment::Prod);
    wait_until_unlocked_and_ai_ready(&mut rt, server.base_url());

    rt.update(|app, _tx| {
        app.host
            .set_pane_host_profile_for_test(PaneId(1), "prod-db-01", Environment::Prod);
        app.app_state.set_pane_read_only_lock(PaneId(1), false);
        app.app_state.ai_assistant.push_context_chip(
            app_kernel::AiContextChipKind::TerminalSelection,
            "终端选中文本",
            "prod-db-01",
            Environment::Prod,
            "ERROR 10.20.30.40:5432 refused password=TopSecret123",
        );
        app.app_state
            .ai_assistant
            .composer_edit
            .replace_text("请分析 10.20.30.40 的失败并给出修复命令");
        app.app_state
            .push_input(TickInput::Command(AppCommand::ToggleAiAssistantPanel));
        app.step_tick_for_test(1.0);
        app.app_state
            .push_input(TickInput::AiAssistant(AiAssistantAction::Send));
        app.step_tick_for_test(1.05);
    });
    rt.frame(1.1);
    rt.settle_all();

    let deadline = Instant::now() + Duration::from_secs(4);
    let mut t = 1.1;
    loop {
        t += 0.05;
        rt.update(|app, _tx| {
            app.step_tick_for_test(t);
        });
        rt.frame(t);
        rt.settle_all();
        let done = rt
            .state
            .app_state
            .ai_assistant
            .messages
            .last()
            .is_some_and(|entry| !entry.streaming && !entry.content.is_empty());
        if done {
            break;
        }
        assert!(
            rt.state.app_state.ai_assistant.error.is_none(),
            "AI request failed: {:?}",
            rt.state.app_state.ai_assistant.error
        );
        if Instant::now() >= deadline {
            panic!(
                "AI stream did not complete; messages={:?}",
                rt.state.app_state.ai_assistant.messages
            );
        }
        std::thread::sleep(Duration::from_millis(15));
    }

    let messages = &rt.state.app_state.ai_assistant.messages;
    let last = messages.last().expect("assistant message");
    assert!(!last.streaming);
    assert!(last.content.contains("已收到脱敏后的生产环境上下文"));
    assert_eq!(last.commands, vec!["sudo systemctl restart api".to_owned()]);
    let report = rt
        .state
        .app_state
        .ai_assistant
        .last_redaction
        .expect("prod redaction report recorded");
    assert!(report.is_redacted());
    assert!(report.ip_count >= 1);
    assert!(report.password_count >= 1);

    // No PTY bytes were transmitted automatically by streaming the proposed command.
    assert_eq!(rt.state.app_state.ai_assistant.streaming_request_id, None);

    let captured = server.wait_for_requests(1, Duration::from_secs(2));
    let request = &captured[0];
    assert_eq!(request.path, "/v1/chat/completions");
    assert_eq!(
        request.header("authorization"),
        Some(format!("Bearer {TEST_API_KEY}").as_str())
    );
    assert!(
        !request.body.contains(TEST_API_KEY),
        "API key must never appear in request body"
    );
    for secret in ["10.20.30.40", "TopSecret123", "-----BEGIN"] {
        assert!(
            !request.body.contains(secret),
            "prod outbound HTTP body leaked `{secret}`: {}",
            request.body
        );
    }
    assert!(request.body.contains("[REDACTED_IP]"));
    assert!(request.body.contains("[REDACTED]"));
    // The active Pane/Host context is included (host label + failed command awareness).
    assert!(request.body.contains("prod-db-01"));
    assert!(request.body.contains("生产环境"));
}

#[test]
fn selection_popover_renders_explain_fix_and_attach_actions_in_rune_tree() {
    let mut app = DesktopApp::new_loopback();
    scene_ai_selection_popover(&mut app);
    let env = Env::new(true, 1.0);
    let mut rt = Runtime::new(app, view, (1140.0, 740.0), env);
    rt.frame(0.0);
    rt.settle_all();
    // Apply pending layout origin/resize inputs from the first frame, then repaint.
    rt.update(|app, _tx| {
        app.step_tick_for_test(0.1);
    });
    rt.frame(0.15);
    rt.settle_all();
    assert!(
        rt.state
            .app_state
            .terminal(PaneId(1))
            .is_some_and(|surface| surface.ai_popover_visible()),
        "scene must keep the terminal selection popover visible"
    );
    for key in [
        AI_SELECTION_POPOVER_BODY_KEY,
        AI_SELECTION_EXPLAIN_BTN_KEY,
        AI_SELECTION_FIX_BTN_KEY,
        AI_SELECTION_ATTACH_BTN_KEY,
    ] {
        assert!(
            rt.presented(key).is_some(),
            "terminal selection popover must render key `{key}`"
        );
    }
    let _ = AI_SELECTION_POPOVER_KEY;
}

type SceneCase = (fn(&mut DesktopApp), bool);

fn settle_ai_scene(scene: fn(&mut DesktopApp), dark: bool) -> Runtime<DesktopApp> {
    let mut app = DesktopApp::new_loopback();
    scene(&mut app);
    let mut rt = Runtime::new(app, view, (1140.0, 740.0), Env::new(true, 1.0));
    rt.frame(0.0);
    rt.settle_all();
    // The first layout pass reports pane geometry through `on_layout`; run a few
    // tick/frame cycles so the selection popover repaints against the settled viewport rect.
    for step in 0..3 {
        let tick_t = 0.1 + f64::from(step) * 0.05;
        rt.update(|app, _tx| {
            app.step_tick_with_dark_for_test(tick_t, dark);
        });
        rt.frame(tick_t + 0.05);
        rt.settle_all();
    }
    rt
}

#[test]
fn settings_ai_inputs_are_vertically_centered_in_dark_and_light_themes() {
    let scenes: [SceneCase; 2] = [
        (scene_design_settings_ai, true),
        (scene_design_settings_ai_light, false),
    ];
    for (scene, dark) in scenes {
        let rt = settle_ai_scene(scene, dark);
        assert_eq!(
            rt.state.app_state.active_tokens.dark, dark,
            "settings scene must render in the expected theme"
        );
        for key in [
            SETTINGS_AI_BASE_URL_INPUT_KEY,
            SETTINGS_AI_MODEL_INPUT_KEY,
            SETTINGS_AI_TIMEOUT_INPUT_KEY,
            SETTINGS_AI_API_KEY_INPUT_KEY,
        ] {
            let outer = rt
                .presented(key)
                .unwrap_or_else(|| panic!("missing AI settings field `{key}` (dark={dark})"))
                .0;
            let control_key = format!("{key}-control");
            let control = rt
                .presented(&control_key)
                .unwrap_or_else(|| panic!("missing AI settings control `{control_key}`"))
                .0;
            assert!(
                (outer[3] - 30.0).abs() <= 0.5,
                "`{key}` outer field height must stay 30px, got {}",
                outer[3]
            );
            assert!(
                (control[3] - 24.0).abs() <= 0.5,
                "`{control_key}` TextInput height must stay 24px, got {}",
                control[3]
            );
            let outer_center = outer[1] + outer[3] * 0.5;
            let control_center = control[1] + control[3] * 0.5;
            assert!(
                (outer_center - control_center).abs() <= 0.5,
                "`{key}` text must be vertically centered: outer={outer:?}, control={control:?}"
            );
            assert!(
                control[1] >= outer[1] + 2.5
                    && control[1] + control[3] <= outer[1] + outer[3] - 2.5,
                "`{key}` control must sit inside the field with symmetric breathing room: outer={outer:?}, control={control:?}"
            );
            assert!(
                control[0] >= outer[0] + 7.5
                    && control[0] + control[2] <= outer[0] + outer[2] - 7.5,
                "`{key}` control must preserve horizontal padding: outer={outer:?}, control={control:?}"
            );
        }
    }
}

#[test]
fn selection_popover_redesign_geometry_and_theme_polish_in_dark_and_light() {
    let scenes: [SceneCase; 2] = [
        (scene_ai_selection_popover, true),
        (scene_ai_selection_popover_light, false),
    ];
    for (scene, dark) in scenes {
        let rt = settle_ai_scene(scene, dark);
        let tokens = app_kit::EnvironmentTokens::for_environment(Environment::Dev, dark);
        assert_eq!(rt.state.app_state.active_tokens.dark, dark);

        let card = rt
            .presented(AI_SELECTION_POPOVER_KEY)
            .expect("selection popover card")
            .0;
        let body = rt
            .presented(AI_SELECTION_POPOVER_BODY_KEY)
            .expect("selection popover body")
            .0;
        assert!(
            (card[2] - 360.0).abs() <= 1.0,
            "popover card should keep a readable 360px width, got {card:?}"
        );
        assert!(
            body[0] >= 0.0
                && body[1] >= 0.0
                && body[0] + body[2] <= 1140.5
                && body[1] + body[3] <= 740.5,
            "popover must stay inside the viewport: {body:?}"
        );
        assert!(
            card[0] >= 400.0 && card[1] >= 150.0 && card[1] <= 210.0,
            "popover should hang close below the selected terminal row: dark={dark}, card={card:?}"
        );

        let title = rt
            .presented(AI_SELECTION_POPOVER_TITLE_KEY)
            .expect("popover title")
            .0;
        assert!(
            title[0] >= body[0] + 12.0 && title[1] >= body[1] + 10.0,
            "popover header should preserve inner padding: body={body:?}, title={title:?}"
        );

        let modes_key = "terminal-ai-selection-modes";
        let modes = rt.presented(modes_key).expect("mode segmented control").0;
        let attach = rt
            .presented(AI_SELECTION_ATTACH_BTN_KEY)
            .expect("attach button")
            .0;
        let explain = rt
            .presented(AI_SELECTION_EXPLAIN_BTN_KEY)
            .expect("explain button")
            .0;
        let fix = rt
            .presented(AI_SELECTION_FIX_BTN_KEY)
            .expect("fix button")
            .0;
        assert!(
            (modes[0] - (body[0] + 12.0)).abs() <= 0.5,
            "actions row should align to 12px body inset: body={body:?}, modes={modes:?}"
        );
        assert!(
            (modes[1] + modes[3] * 0.5 - (attach[1] + attach[3] * 0.5)).abs() <= 0.5,
            "mode switch and attach button must share a vertical center: modes={modes:?}, attach={attach:?}"
        );
        assert!(
            modes[3] <= 30.5 && attach[3] <= 30.5 && (attach[3] - 30.0).abs() <= 0.5,
            "popover action controls should use the compact 30px row height: modes={modes:?}, attach={attach:?}"
        );
        assert!(
            (explain[2] - fix[2]).abs() <= 1.0
                && (explain[1] + explain[3] * 0.5 - (modes[1] + modes[3] * 0.5)).abs() <= 0.5
                && (fix[1] + fix[3] * 0.5 - (modes[1] + modes[3] * 0.5)).abs() <= 0.5,
            "explain/fix tabs must be equal and centered inside the segmented control: explain={explain:?}, fix={fix:?}, modes={modes:?}"
        );
        for rect in [modes, attach, explain, fix, title] {
            assert!(
                rect[0] >= body[0] && rect[0] + rect[2] <= body[0] + body[2] + 0.5,
                "popover control overflowed horizontally: rect={rect:?}, body={body:?}"
            );
        }

        let response = rt
            .presented(AI_SELECTION_RESPONSE_KEY)
            .expect("response card")
            .0;
        let commands = rt
            .presented("terminal-ai-selection-commands")
            .expect("command row")
            .0;
        let fill_button = rt
            .presented("terminal-ai-selection-fill-0")
            .expect("fill command button")
            .0;
        let hint = rt
            .presented(AI_SELECTION_HINT_KEY)
            .expect("fill-only hint")
            .0;
        assert!(
            response[1] >= modes[1] + modes[3] + 4.0
                && response[1] + response[3] <= commands[1]
                && commands[1] + commands[3] <= hint[1]
                && hint[1] + hint[3] <= body[1] + body[3] + 0.5,
            "popover sections must stack without overlap or clipping: response={response:?}, commands={commands:?}, hint={hint:?}, body={body:?}"
        );
        assert!(
            fill_button[0] + fill_button[2] <= commands[0] + commands[2] + 0.5
                && fill_button[1] + fill_button[3] <= commands[1] + commands[3] + 0.5,
            "fill command button must stay inside its command row: button={fill_button:?}, commands={commands:?}"
        );

        let elements = rt.elements();
        let card_el = elements
            .iter()
            .find(|el| el.key.as_deref() == Some(AI_SELECTION_POPOVER_KEY))
            .expect("presented popover card element");
        assert_eq!(
            card_el.fill, tokens.elevated_bg,
            "popover surface must use elevated_bg in dark={dark}"
        );
        assert!(
            card_el.radius >= 5.5,
            "popover surface should keep soft rounded corners, got {}",
            card_el.radius
        );
        let title_el = elements
            .iter()
            .find(|el| el.key.as_deref() == Some(AI_SELECTION_POPOVER_TITLE_KEY))
            .expect("presented popover title element");
        assert_eq!(
            title_el.text_color,
            Some(tokens.terminal_fg),
            "popover title must use primary terminal text color in dark={dark}"
        );
        let response_el = elements
            .iter()
            .find(|el| el.role == "text" && el.path.contains(AI_SELECTION_RESPONSE_KEY))
            .expect("presented popover response text");
        assert_eq!(
            response_el.text_color,
            Some(tokens.terminal_fg),
            "response text must stay readable in dark={dark}"
        );
        assert!(!response_el.text_cut, "response text must not be truncated");
        let hint_el = elements
            .iter()
            .find(|el| el.role == "text" && el.path.contains(AI_SELECTION_HINT_KEY))
            .expect("presented fill-only hint");
        assert_eq!(
            hint_el.text_color,
            Some(tokens.fg_muted),
            "hint must stay a muted secondary label in dark={dark}"
        );
        let response_col_el = elements
            .iter()
            .find(|el| el.key.as_deref() == Some(AI_SELECTION_RESPONSE_KEY))
            .expect("presented response card element");
        assert_eq!(
            response_col_el.fill, tokens.chrome_bg,
            "response card should sit on chrome_bg inside the elevated popover"
        );
    }
}

#[test]
fn ai_drawer_and_prod_redaction_scenes_render_expected_keys() {
    let mut app = DesktopApp::new_loopback();
    scene_ai_assistant_drawer(&mut app);
    let env = Env::new(true, 1.0);
    let mut rt = Runtime::new(app, view, (1140.0, 740.0), env);
    rt.frame(0.0);
    rt.settle_all();
    rt.frame(0.1);
    rt.settle_all();
    for key in [
        AI_PANEL_KEY,
        AI_CONTEXT_SUMMARY_KEY,
        AI_CONTEXT_CHIPS_KEY,
        AI_MESSAGES_KEY,
        AI_COMPOSER_KEY,
        AI_SEND_BTN_KEY,
        AI_DRAWER_TAB_BTN_KEY,
        &ai_context_chip_key(1),
        &ai_context_chip_remove_key(1),
        &ai_fill_command_btn_key(1, 0),
    ] {
        assert!(
            rt.presented(key).is_some(),
            "AI drawer must render key `{key}`"
        );
    }

    let mut app = DesktopApp::new_loopback();
    scene_ai_prod_redaction(&mut app);
    let env = Env::new(true, 1.0);
    let mut rt = Runtime::new(app, view, (1140.0, 740.0), env);
    rt.frame(0.0);
    rt.settle_all();
    rt.frame(0.1);
    rt.settle_all();
    assert!(
        rt.presented(AI_REDACTION_INDICATOR_KEY).is_some(),
        "prod AI drawer must render a clear redaction indicator"
    );
    assert!(
        rt.presented(&ai_fill_command_btn_key(1, 0)).is_some(),
        "AI command proposal must render a fill-only button"
    );
    assert!(rt.presented(AI_CANCEL_BTN_KEY).is_none());
}

#[test]
fn settings_ai_tab_renders_and_saves_encrypted_provider_configuration() {
    let server = MockAiServer::start(MockBehavior::Json {
        content: "ok".to_owned(),
    });
    let (_tmp, cfg, mut rt) = build_vault_runtime_with_ai(server.base_url(), Environment::Dev);
    wait_until_unlocked_and_ai_ready(&mut rt, server.base_url());

    rt.update(|app, _tx| {
        app.app_state.shell_ui.settings_open = true;
        app.app_state.shell_ui.settings_tab = SettingsTab::AiAssistant;
        app.app_state.shell_ui.ai_settings.hydrated = false;
        app.step_tick_for_test(1.0);
    });
    let mut t = 1.0;
    rt.frame(t);
    rt.settle_all();
    for key in [
        SETTINGS_NAV_AI_KEY,
        SETTINGS_AI_BASE_URL_INPUT_KEY,
        SETTINGS_AI_MODEL_INPUT_KEY,
        SETTINGS_AI_TIMEOUT_INPUT_KEY,
        SETTINGS_AI_API_KEY_INPUT_KEY,
        SETTINGS_AI_INCLUDE_CONTEXT_TOGGLE_KEY,
        SETTINGS_AI_SAVE_BTN_KEY,
    ] {
        assert!(
            rt.presented(key).is_some(),
            "Settings → AI 助手 must render key `{key}`"
        );
    }

    // Update settings form and save: projection updates and the key input is cleared.
    let new_base = server.base_url().to_owned();
    rt.update(|app, tx| {
        let form = &mut app.app_state.shell_ui.ai_settings;
        form.base_url_edit.replace_text(&new_base);
        form.model_edit.replace_text("deepseek-chat");
        form.timeout_edit.replace_text("45");
        form.api_key_edit.replace_text("sk-new-secret-key-abcdef");
        form.include_pane_context = false;
        app.step_tick_for_test(1.1);
        vard_desktop::ai_assistant::submit_ai_settings(app, tx);
    });
    t += 0.05;
    rt.frame(t);
    rt.settle_all();
    rt.update(|app, _tx| {
        app.step_tick_for_test(t + 0.05);
    });
    t += 0.05;
    rt.frame(t);
    rt.settle_all();

    let projection = &rt.state.app_state.ai_provider;
    assert_eq!(projection.settings.base_url, server.base_url());
    assert_eq!(projection.settings.model, "deepseek-chat");
    assert_eq!(projection.settings.timeout_secs, 45);
    assert!(!projection.settings.include_pane_context);
    assert!(projection.has_api_key);
    assert!(
        rt.state
            .app_state
            .shell_ui
            .ai_settings
            .api_key_edit
            .text
            .is_empty(),
        "API key input must be cleared immediately after save"
    );
    assert!(
        rt.state
            .app_state
            .shell_ui
            .ai_settings
            .notice
            .as_deref()
            .is_some_and(|notice| notice.contains("已保存"))
    );
    // The real vault file on disk never contains the plaintext API key.
    let raw = fs::read_to_string(&cfg.vault_path).expect("read vault");
    assert!(!raw.contains("sk-new-secret-key-abcdef"));
    assert!(!raw.contains(TEST_API_KEY));
}

#[test]
fn ai_drawer_tab_respects_per_tab_right_drawer_memory() {
    let app = DesktopApp::new_loopback();
    let mut rt = Runtime::new(app, view, (1140.0, 740.0), Env::new(true, 1.0));
    rt.on_key = Some(on_key);
    rt.frame(0.0);
    rt.settle_all();
    let tab_a = rt.state.app_state.active_tab_id();
    rt.update(|app, _tx| {
        app.app_state
            .push_input(TickInput::Command(AppCommand::ToggleAiAssistantPanel));
        app.step_tick_for_test(0.1);
    });
    assert_eq!(
        rt.state.app_state.shell_ui.right_drawer_tab,
        Some(RightDrawerTab::AiAssistant)
    );
    rt.update(|app, _tx| {
        app.app_state
            .push_input(TickInput::Command(AppCommand::CreateTab {
                title: Some("Tab B".to_owned()),
            }));
        app.step_tick_for_test(0.2);
    });
    let tab_b = rt.state.app_state.active_tab_id();
    assert_ne!(tab_a, tab_b);
    assert_eq!(rt.state.app_state.shell_ui.right_drawer_tab, None);
    rt.update(|app, _tx| {
        app.app_state
            .push_input(TickInput::Command(AppCommand::SwitchTab(tab_a)));
        app.step_tick_for_test(0.3);
    });
    assert_eq!(
        rt.state.app_state.shell_ui.right_drawer_tab,
        Some(RightDrawerTab::AiAssistant)
    );
}

#[test]
fn prod_conversation_taint_redacts_later_dev_followup_history() {
    let mut state = vard_desktop::AppState::new(PaneId(1));
    let mut host = FakeAiHost::new(Environment::Prod);
    FakeAiHost::tick(&mut state, &mut host, 0.0);
    FakeAiHost::push_input(
        &mut state,
        &mut host,
        TickInput::Command(AppCommand::ToggleAiAssistantPanel),
        0.05,
    );
    state
        .ai_assistant
        .composer_edit
        .replace_text("服务器 password=TopSecret123 连接失败");
    FakeAiHost::push_input(
        &mut state,
        &mut host,
        TickInput::AiAssistant(AiAssistantAction::Send),
        0.1,
    );
    let first_id = state
        .ai_assistant
        .streaming_request_id
        .expect("prod request streaming");
    host.ai_events.push_back(AiChatEvent::Done {
        request_id: first_id,
        redaction: app_kernel::AiRedactionReport::default(),
        truncated: false,
    });
    FakeAiHost::tick(&mut state, &mut host, 0.15);
    assert!(state.ai_assistant.prod_context_tainted);

    // Switch to a Dev Pane and send a follow-up; prior prod history must still be redacted.
    host.summary.environment = Environment::Dev;
    host.summary.host_label = "dev-app-01".to_owned();
    FakeAiHost::tick(&mut state, &mut host, 0.2);
    state.ai_assistant.composer_edit.replace_text("继续排查");
    FakeAiHost::push_input(
        &mut state,
        &mut host,
        TickInput::AiAssistant(AiAssistantAction::Send),
        0.25,
    );
    let spec = host.submitted.last().expect("follow-up request submitted");
    assert!(spec.redaction.password_count >= 1);
    let payload = spec
        .messages
        .iter()
        .map(|message| message.content.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        !payload.contains("TopSecret123"),
        "prod history leaked on dev follow-up: {payload}"
    );
}

#[test]
fn ai_fill_never_overwrites_active_danger_dialog_and_counts_chinese_chars_accurately() {
    let mut state = vard_desktop::AppState::new(PaneId(1));
    let mut host = FakeAiHost::new(Environment::Dev);
    FakeAiHost::tick(&mut state, &mut host, 0.0);

    // 1. Trigger an active Danger Guard dialog first.
    FakeAiHost::push_input(
        &mut state,
        &mut host,
        TickInput::Command(AppCommand::AiFillCommand {
            pane_id: None,
            command: "rm -rf /".to_owned(),
        }),
        0.1,
    );
    assert!(state.danger_dialog.is_open());
    let first_cmd = state
        .danger_dialog
        .active()
        .expect("active danger dialog")
        .command_preview
        .clone();
    assert!(first_cmd.contains("rm -rf /"));

    // 2. Attempting a second AI fill while Danger Guard is already open must NOT overwrite the
    //    existing dialog and must NOT display a false "已填入命令行" success notice.
    FakeAiHost::push_input(
        &mut state,
        &mut host,
        TickInput::Command(AppCommand::AiFillCommand {
            pane_id: None,
            command: "dd if=/dev/zero of=/dev/sda".to_owned(),
        }),
        0.2,
    );
    assert_eq!(
        state
            .danger_dialog
            .active()
            .expect("original danger dialog preserved")
            .command_preview,
        first_cmd,
        "existing Danger Guard dialog must never be silently overwritten"
    );
    assert!(
        state.ai_assistant.error.is_some(),
        "AI fill while danger dialog is open must set an explicit error"
    );
    assert!(
        state.ai_assistant.notice.is_none(),
        "AI fill while danger dialog is open must never claim command was filled"
    );

    // 3. Drawer delta streaming counts UTF-8 characters (not bytes) so Chinese text is not cut
    //    short at 1/3 capacity.
    let req_id = 777;
    state.ai_assistant.push_user_message("测试中文");
    state.ai_assistant.begin_assistant_streaming(req_id);
    let chinese = "中".repeat(12_000);
    assert!(state.ai_assistant.append_drawer_delta(req_id, &chinese));
    let assistant_msg = state
        .ai_assistant
        .messages
        .last()
        .expect("assistant streaming message");
    assert_eq!(
        assistant_msg.content.chars().count(),
        12_000,
        "Chinese streaming delta must count characters rather than UTF-8 bytes"
    );

    // 4. `Done { truncated: true }` surfaces explicit truncation notice in drawer AND inline popover.
    host.ai_events.push_back(AiChatEvent::Done {
        request_id: req_id,
        redaction: app_kernel::AiRedactionReport::default(),
        truncated: true,
    });
    let _ = run_tick(
        &mut state,
        &mut host,
        &FrameCtx {
            now_secs: 0.3,
            dark: true,
        },
    );
    let done_msg = state.ai_assistant.messages.last().expect("done message");
    assert!(!done_msg.streaming);
    assert!(
        done_msg.content.contains("已截断"),
        "drawer Done {{ truncated: true }} must surface explicit Chinese truncation notice"
    );

    let inline_req = 778;
    state.ai_assistant.inline_requests.insert(
        inline_req,
        vard_desktop::ai_assistant::InlineRequestTarget {
            pane_id: PaneId(1),
            mode: AiSelectionMode::Explain,
        },
    );
    state
        .terminal_mut(PaneId(1))
        .expect("pane 1")
        .ai_popover_begin_request(AiSelectionMode::Explain);
    host.ai_events.push_back(AiChatEvent::Delta {
        request_id: inline_req,
        text: "partial explanation".to_owned(),
    });
    host.ai_events.push_back(AiChatEvent::Done {
        request_id: inline_req,
        redaction: app_kernel::AiRedactionReport::default(),
        truncated: true,
    });
    let _ = run_tick(
        &mut state,
        &mut host,
        &FrameCtx {
            now_secs: 0.4,
            dark: true,
        },
    );
    let popover = state
        .terminal(PaneId(1))
        .expect("pane 1")
        .ai_popover_state();
    assert!(!popover.loading);
    assert!(popover.done);
    assert!(
        popover.truncated,
        "inline popover Done {{ truncated: true }} must mark popover.truncated = true"
    );

    // 5. Remote Host OS inference + OSC 133 `last_command_outputs` cleared on 0-line command.
    let remote_summary = PaneSummary {
        pane_id: PaneId(1),
        tab_id: TabId(1),
        host_id: HostId(10),
        host_label: "ubuntu-api-01".to_owned(),
        environment: Environment::Prod,
        title: "ubuntu@api-01: /srv/app".to_owned(),
        cwd: Some("/srv/app".to_owned()),
        connected: true,
    };
    let pane_ctx = vard_desktop::ai_assistant::build_pane_context(
        &remote_summary,
        None,
        None,
        Some("stale output"),
        Some(&app_kernel::MetricsStatus::Active),
    );
    assert_eq!(pane_ctx.target_os, "Linux (Ubuntu)");
    let ctx_text = vard_desktop::ai_assistant::build_ai_context_text(Some(&pane_ctx), &[], true);
    assert!(ctx_text.contains("目标主机系统: Linux (Ubuntu)"));

    state
        .ai_assistant
        .last_command_outputs
        .insert(PaneId(1), "previous-command-A-output".to_owned());
    // When Pane 1 has no output_lines > 0 (e.g. a 0-line command B finished), `reconcile_ai_context`
    // must clear stale `last_command_outputs` so command B never inherits command A's output.
    FakeAiHost::push_input(
        &mut state,
        &mut host,
        TickInput::Command(AppCommand::ToggleAiAssistantPanel),
        0.5,
    );
    let _ = run_tick(
        &mut state,
        &mut host,
        &FrameCtx {
            now_secs: 0.6,
            dark: true,
        },
    );
    assert!(
        !state
            .ai_assistant
            .last_command_outputs
            .contains_key(&PaneId(1)),
        "stale last_command_outputs must be evicted when current command has 0 output lines"
    );
}
