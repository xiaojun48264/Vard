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
    AI_SELECTION_POPOVER_BODY_KEY, AI_SELECTION_POPOVER_KEY, AiSelectionPopoverAction,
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
    assert!(spec.messages[0].content.contains("echo hello"));
    let surface = state.terminal(PaneId(1)).unwrap();
    assert_eq!(
        surface.ai_popover_state().active_mode,
        Some(AiSelectionMode::Explain)
    );
    assert!(surface.ai_popover_state().loading);

    host.ai_events.push_back(AiChatEvent::Delta {
        request_id,
        text: "这是回显命令的解释。".to_owned(),
    });
    host.ai_events.push_back(AiChatEvent::Done {
        request_id,
        redaction: app_kernel::AiRedactionReport::default(),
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
