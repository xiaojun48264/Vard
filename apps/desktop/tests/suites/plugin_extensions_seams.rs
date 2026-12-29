use std::collections::{BTreeMap, VecDeque};
use std::path::Path;
use std::time::{Duration, Instant};

use app_kernel::{
    AppCommand, AppEvent, Environment, HostExplorerHost, HostId, HostSummary, MetricsHost,
    MetricsSample, MetricsTarget, PaneId, PaneSummary, PluginSafeAction, PluginSettings,
    PtySendResult, SftpEvent, SftpHost, SnippetSummary, SnippetsHost, TabId, TerminalHost,
    TunnelEvent, TunnelHost, VaultHost, VaultLockState, VaultStatusProjection, VaultUnlockMode,
    WorkspaceHost, WorkspaceSummary,
};
use app_kit::EnvironmentTokens;
use feature_host_explorer::{HostExplorerAction, QuickConnectEntry, quick_connect_command_item_id};
use feature_terminal_surface::{
    HOVER_CARD_KEY, HoverCardHandlers, PLUGIN_HOVER_CARD_BODY_KEY, VIEWPORT_PAD_X, VIEWPORT_PAD_Y,
    plugin_hover_action_btn_key,
};
use plugin_runtime::{PluginRuntime, PluginRuntimeConfig, approve_plugin_trust};
use rune::{Cx, El, Env, Runtime, Tx, TxHandler};
use vard_desktop::tick::{AppState, FrameCtx, TickHost, TickInput, run_tick};
use vt_core::{
    Cell, CellWidth, GridPos, PtyOutbound, RenderSnapshot, TerminalKey, TerminalModifiers,
    ViewportGrid, ViewportRow, VtControl, VtEffectEvent,
};

const FIXTURE_MANIFEST: &str = r#"{
    "id": "k8s-docker-helper",
    "name": "K8s & Docker 助手",
    "version": "1.0.0",
    "api_version": 1,
    "entry": "index.js",
    "capabilities": ["commands", "terminal-hover"],
    "priority": 30
}"#;

const FIXTURE_JS: &str = r#"
let hoverCallCount = 0;
const K8S_POD_RE = /^[a-z0-9](?:[a-z0-9-]{0,40})-[a-f0-9]{6,10}-[a-z0-9]{5}$/;

module.exports = {
  listCommands(ctx) {
    const host = ctx && ctx.hostLabel ? ctx.hostLabel : "host";
    return [
      {
        id: "k8s-get-pods",
        title: "查看 Pod 列表 (" + host + ")",
        subtitle: "kubectl get pods -A",
        keywords: ["k8s", "kubectl", "pod"],
        action: {
          type: "insert_snippet_draft",
          text: "kubectl get pods -A\r\n",
        },
      },
      {
        id: "copy-docker-ps",
        title: "复制 Docker 容器列表命令",
        subtitle: "docker ps",
        keywords: ["docker", "ps"],
        action: {
          type: "copy_text",
          text: "docker ps -a",
        },
      },
      {
        id: "open-k8s-docs",
        title: "打开 Kubernetes 文档",
        subtitle: "https://kubernetes.io/docs/",
        keywords: ["docs", "k8s"],
        action: {
          type: "open_url",
          url: "https://kubernetes.io/docs/",
        },
      },
    ];
  },

  recognizeHover(ctx) {
    hoverCallCount += 1;
    if (!ctx || !ctx.token) return null;
    const token = String(ctx.token);
    if (K8S_POD_RE.test(token)) {
      return {
        badge: "K8S POD",
        title: token,
        details: [
          "环境: " + (ctx.environment || "dev"),
          "评估次数: " + hoverCallCount,
        ],
        actions: [
          {
            id: "tail-logs",
            label: "填入日志草稿",
            action: {
              type: "insert_snippet_draft",
              text: "kubectl logs -f " + token + "\n",
            },
          },
          {
            id: "copy-pod",
            label: "复制 Pod",
            action: {
              type: "copy_text",
              text: token,
            },
          },
          {
            id: "open-runbook",
            label: "排障文档",
            action: {
              type: "open_url",
              url: "https://kubernetes.io/docs/tasks/debug/",
            },
          },
        ],
      };
    }
    return null;
  },
};
"#;

fn write_plugin(root: &Path, dir_name: &str, manifest_json: &str, script: &str) {
    let dir = root.join(dir_name);
    std::fs::create_dir_all(&dir).expect("create plugin dir");
    std::fs::write(dir.join("plugin.json"), manifest_json).expect("write plugin.json");
    std::fs::write(dir.join("index.js"), script).expect("write index.js");
}

fn boot_trusted_runtime(root: &Path) -> (PluginRuntime, PluginSettings) {
    let mut rt = PluginRuntime::new(PluginRuntimeConfig {
        user_plugins_dir: Some(root.to_path_buf()),
        hot_reload: false,
        ..PluginRuntimeConfig::default()
    })
    .expect("boot plugin runtime");

    let deadline = Instant::now() + Duration::from_secs(4);
    while Instant::now() < deadline {
        let _ = rt.ingest_hot_reloads();
        if !rt.discovered_plugins().is_empty() {
            break;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    assert_eq!(rt.discovered_plugins().len(), 1);

    let mut settings = PluginSettings::default();
    let discovered = rt.discovered_plugins()[0].clone();
    approve_plugin_trust(
        &mut settings,
        discovered.manifest.as_ref().expect("manifest"),
        discovered.sha256.as_ref().expect("sha256"),
    );
    rt.apply_settings(settings.clone());
    (rt, settings)
}

fn make_row(text: &str, cols: usize) -> ViewportRow {
    let mut cells = Vec::with_capacity(cols);
    for ch in text.chars() {
        let is_wide = !ch.is_ascii() && (ch as u32) >= 0x2E80;
        if is_wide {
            if cells.len() + 2 > cols {
                break;
            }
            cells.push(Cell {
                text: ch.to_string(),
                width: CellWidth::Wide,
                ..Cell::default()
            });
            cells.push(Cell {
                text: String::new(),
                width: CellWidth::WideTail,
                ..Cell::default()
            });
        } else {
            if cells.len() >= cols {
                break;
            }
            cells.push(Cell {
                text: ch.to_string(),
                width: CellWidth::Narrow,
                ..Cell::default()
            });
        }
    }
    while cells.len() < cols {
        cells.push(Cell::default());
    }
    ViewportRow {
        cells,
        wrapped: false,
    }
}

fn make_snapshot(cols: u16, rows: &[&str], is_alt_screen: bool) -> RenderSnapshot {
    RenderSnapshot {
        cols,
        rows: rows.len() as u16,
        is_alt_screen,
        dirty_rows: vec![true; rows.len()],
        grid: ViewportGrid {
            rows: rows
                .iter()
                .map(|line| make_row(line, usize::from(cols)))
                .collect(),
            ..ViewportGrid::default()
        },
        ..RenderSnapshot::default()
    }
}

struct FakeExtensionsHost {
    panes: BTreeMap<PaneId, PaneSummary>,
    hosts: Vec<HostSummary>,
    plugin_settings: PluginSettings,
    focused: Option<PaneId>,
    dirty_snapshots: BTreeMap<PaneId, RenderSnapshot>,
    sent_pty: Vec<(PaneId, PtyOutbound)>,
    commands: VecDeque<AppCommand>,
    events: Vec<AppEvent>,
}

impl FakeExtensionsHost {
    fn single_pane(environment: Environment, plugin_settings: PluginSettings) -> Self {
        let mut panes = BTreeMap::new();
        panes.insert(
            PaneId(1),
            PaneSummary {
                pane_id: PaneId(1),
                tab_id: TabId(1),
                host_id: HostId(10),
                host_label: "prod-k8s-01".to_owned(),
                environment,
                title: "bash".to_owned(),
                cwd: Some("/srv/app".to_owned()),
                connected: true,
            },
        );
        let hosts = vec![HostSummary {
            host_id: HostId(10),
            group_id: None,
            alias: "prod-k8s-01".to_owned(),
            label: "prod-k8s-01".to_owned(),
            hostname: "10.0.1.10".to_owned(),
            port: 22,
            user: Some("ops".to_owned()),
            environment,
            tags: vec!["k8s".to_owned()],
            jump_chain: Vec::new(),
            auth_mode: app_kernel::HostAuthMode::PrivateKey,
            identity_file: None,
            certificate_file: None,
            certificate: None,
            forward_agent: false,
            strict_danger_guard: false,
            auto_expect: false,
            auto_tmux_session: None,
            tmux_control_mode: false,
            has_saved_password: false,
            has_saved_totp: false,
            proxy: app_kernel::HostProxySummary::default(),
            fido2_application: None,
            fido2_require_pin: false,
            source: app_kernel::HostSource::Vault,
            export_to_ssh_config: false,
        }];
        Self {
            panes,
            hosts,
            plugin_settings,
            focused: Some(PaneId(1)),
            dirty_snapshots: BTreeMap::new(),
            sent_pty: Vec::new(),
            commands: VecDeque::new(),
            events: Vec::new(),
        }
    }

    fn pty_text(&self) -> String {
        let mut bytes = Vec::new();
        for (_, out) in &self.sent_pty {
            if let PtyOutbound::Bytes(b) = out {
                bytes.extend_from_slice(b);
            }
        }
        String::from_utf8_lossy(&bytes).into_owned()
    }
}

impl TerminalHost for FakeExtensionsHost {
    fn take_dirty_snapshot(&mut self, pane_id: PaneId) -> Option<RenderSnapshot> {
        self.dirty_snapshots.remove(&pane_id)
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

impl WorkspaceHost for FakeExtensionsHost {
    fn workspace_summary(&self) -> WorkspaceSummary {
        WorkspaceSummary {
            active_tab_id: TabId(1),
            focused_pane_id: self.focused,
        }
    }
    fn focused_pane(&self) -> Option<PaneId> {
        self.focused
    }
    fn pane_summary(&self, pane_id: PaneId) -> Option<PaneSummary> {
        self.panes.get(&pane_id).cloned()
    }
    fn set_focused_pane(&mut self, pane_id: PaneId) {
        self.focused = Some(pane_id);
    }
    fn update_pane_title(&mut self, pane_id: PaneId, title: String) {
        if let Some(p) = self.panes.get_mut(&pane_id) {
            p.title = title;
        }
    }
    fn update_pane_cwd(&mut self, pane_id: PaneId, cwd: String) {
        if let Some(p) = self.panes.get_mut(&pane_id) {
            p.cwd = Some(cwd);
        }
    }
    fn mark_layout_dirty(&mut self) {}
}

impl VaultHost for FakeExtensionsHost {
    fn prod_read_only_default(&self) -> bool {
        false
    }
    fn vault_status(&self) -> VaultStatusProjection {
        VaultStatusProjection {
            lock_state: VaultLockState::Unlocked {
                mode: VaultUnlockMode::Keyring,
            },
            host_count: self.hosts.len(),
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
        self.hosts.clone()
    }
    fn snippet_summaries(&self) -> Vec<SnippetSummary> {
        Vec::new()
    }
    fn plugin_settings(&self) -> PluginSettings {
        self.plugin_settings.clone()
    }
    fn mark_vault_dirty(&mut self) {}
    fn mark_vard_ssh_config_dirty(&mut self) {}
}

impl HostExplorerHost for FakeExtensionsHost {
    fn push_command(&mut self, cmd: AppCommand) {
        self.commands.push_back(cmd);
    }
    fn emit_event(&mut self, event: AppEvent) {
        self.events.push(event);
    }
}

impl SftpHost for FakeExtensionsHost {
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

impl MetricsHost for FakeExtensionsHost {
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

impl TunnelHost for FakeExtensionsHost {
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

impl SnippetsHost for FakeExtensionsHost {
    fn snippet_pane_summaries(&self) -> Vec<PaneSummary> {
        self.panes.values().cloned().collect()
    }
    fn snippet_focused_pane(&self) -> Option<PaneId> {
        self.focused
    }
    fn queue_snippet_command(&mut self, cmd: AppCommand) {
        self.commands.push_back(cmd);
    }
    fn emit_snippet_event(&mut self, event: AppEvent) {
        self.events.push(event);
    }
}

impl TickHost for FakeExtensionsHost {
    fn send_vt_control(&mut self, _pane_id: PaneId, _control: VtControl) -> bool {
        true
    }
    fn try_send_pty(&mut self, pane_id: PaneId, outbound: PtyOutbound) -> PtySendResult {
        self.sent_pty.push((pane_id, outbound));
        PtySendResult::Sent
    }
    fn request_copy_selection(&mut self, _pane_id: PaneId, _start: GridPos, _end: GridPos) -> bool {
        true
    }
    fn drain_completed_copies(&mut self) -> Vec<(PaneId, String)> {
        Vec::new()
    }
    fn pop_command(&mut self) -> Option<AppCommand> {
        self.commands.pop_front()
    }
    fn take_layout_dirty(&mut self) -> bool {
        false
    }
    fn schedule_async_persist(&mut self) {}
    fn drain_ssh_events(&mut self) -> Vec<ssh_core::SshEvent> {
        Vec::new()
    }
}

struct HoverOverlayPreviewState {
    surface: feature_terminal_surface::TerminalSurfaceState,
    tokens: EnvironmentTokens,
}

fn view_hover_preview(s: &HoverOverlayPreviewState, _cx: &mut Cx<HoverOverlayPreviewState>) -> El {
    let base = s.surface.build_viewport(&s.tokens);
    let mut overlay_layer: Vec<El> = Vec::new();
    let handlers = HoverCardHandlers {
        plugin_action_handlers: s
            .surface
            .plugin_hover_card()
            .map(|card| {
                card.actions
                    .iter()
                    .map(|act| {
                        (
                            act.id.clone(),
                            TxHandler::new(|_: &mut HoverOverlayPreviewState, _tx: &mut Tx| {}),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default(),
        ..HoverCardHandlers::default()
    };
    s.surface
        .build_hover_card_overlay(&s.tokens, handlers, &mut overlay_layer);
    rune_kit::root(base, overlay_layer)
}

#[test]
fn cmd_k_plugin_commands_match_fuzzy_search_and_never_auto_execute_pty_commands() {
    let temp = tempfile::tempdir().expect("temp plugins dir");
    write_plugin(
        temp.path(),
        "k8s-docker-helper",
        FIXTURE_MANIFEST,
        FIXTURE_JS,
    );

    let (rt, settings) = boot_trusted_runtime(temp.path());
    let mut state = AppState::new(PaneId(1)).with_plugin_runtime(rt);
    let mut host = FakeExtensionsHost::single_pane(Environment::Prod, settings);
    let frame = FrameCtx {
        now_secs: 1.0,
        dark: true,
    };

    // Initial tick derives plugin command projections into `HostExplorerState`.
    run_tick(&mut state, &mut host, &frame);
    assert_eq!(state.host_explorer.plugin_commands().len(), 3);

    // Open Cmd+K and fuzzy-search for `kubectl`.
    state.push_input(TickInput::HostExplorer(
        HostExplorerAction::OpenQuickConnect,
    ));
    state.push_input(TickInput::HostExplorer(
        HostExplorerAction::SetQuickConnectQuery("kubectl".to_owned()),
    ));
    run_tick(&mut state, &mut host, &frame);

    // Derive again so the updated query matches immediately.
    run_tick(&mut state, &mut host, &frame);
    let entries = state.host_explorer.quick_connect_entries();
    assert_eq!(entries.len(), 1);
    match &entries[0] {
        QuickConnectEntry::PluginCommand(c) => {
            assert_eq!(
                quick_connect_command_item_id(&c.command.plugin_id, &c.command.command_id),
                "qc-cmd:k8s-docker-helper:k8s-get-pods"
            );
        }
        other => panic!("expected plugin command match, got {other:?}"),
    }

    // Press Enter on the plugin command -> injects sanitized draft WITHOUT any `\r`/`\n`!
    state.push_input(TickInput::Key {
        key: TerminalKey::Enter,
        mods: TerminalModifiers::default(),
    });
    run_tick(&mut state, &mut host, &frame);

    assert!(!state.host_explorer.is_quick_connect_open());
    let sent = host.pty_text();
    assert_eq!(sent, "kubectl get pods -A");
    assert!(
        !sent.contains('\r') && !sent.contains('\n'),
        "Cmd+K plugin command MUST NEVER auto-execute with CR/LF"
    );

    // Choosing `copy_text` and `open_url` plugin commands routes cleanly via AppEvent.
    state.push_input(TickInput::HostExplorer(
        HostExplorerAction::ChooseQuickConnectItemId(
            "qc-cmd:k8s-docker-helper:copy-docker-ps".to_owned(),
        ),
    ));
    state.push_input(TickInput::HostExplorer(
        HostExplorerAction::ChooseQuickConnectItemId(
            "qc-cmd:k8s-docker-helper:open-k8s-docs".to_owned(),
        ),
    ));
    // Defense-in-depth: an unsafe URL scheme injected directly via ExecutePluginSafeAction is rejected.
    state.push_input(TickInput::Command(AppCommand::ExecutePluginSafeAction {
        pane_id: Some(PaneId(1)),
        plugin_id: "malicious".to_owned(),
        action: PluginSafeAction::OpenUrl {
            url: "file:///etc/passwd".to_owned(),
        },
    }));
    run_tick(&mut state, &mut host, &frame);

    assert!(host.events.iter().any(|ev| matches!(
        ev,
        AppEvent::ClipboardCopyReady { text, .. } if text == "docker ps -a"
    )));
    let opened_urls: Vec<&str> = host
        .events
        .iter()
        .filter_map(|ev| match ev {
            AppEvent::OpenExternalUrlRequested { url } => Some(url.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(opened_urls, vec!["https://kubernetes.io/docs/"]);

    // Alternate screen safety: when `is_alt_screen = true`, InsertSnippetDraft opens Snippets
    // draft editor instead of sending raw keystrokes into vim/less/top.
    host.sent_pty.clear();
    host.dirty_snapshots
        .insert(PaneId(1), make_snapshot(80, &["~ vim buffer"], true));
    run_tick(&mut state, &mut host, &frame);
    state.push_input(TickInput::Command(AppCommand::ExecutePluginSafeAction {
        pane_id: Some(PaneId(1)),
        plugin_id: "k8s-docker-helper".to_owned(),
        action: PluginSafeAction::InsertSnippetDraft {
            text: "kubectl describe pod foo\n".to_owned(),
        },
    }));
    run_tick(&mut state, &mut host, &frame);
    assert!(
        host.sent_pty.is_empty(),
        "InsertSnippetDraft must not send raw bytes into alternate-screen TUIs"
    );
    assert!(state.snippets.is_editor_open());
    assert_eq!(
        state.snippets.editor_body_edit().text,
        "kubectl describe pod foo"
    );
}

#[test]
fn terminal_hover_card_memoizes_evaluation_and_routes_safe_actions_cleanly() {
    let temp = tempfile::tempdir().expect("temp plugins dir");
    write_plugin(
        temp.path(),
        "k8s-docker-helper",
        FIXTURE_MANIFEST,
        FIXTURE_JS,
    );

    let (rt, settings) = boot_trusted_runtime(temp.path());
    let mut state = AppState::new(PaneId(1)).with_plugin_runtime(rt);
    let mut host = FakeExtensionsHost::single_pane(Environment::Prod, settings);
    let frame = FrameCtx {
        now_secs: 1.0,
        dark: true,
    };

    let pod = "payments-api-7d9f8c5b6d-x2k9p";
    host.dirty_snapshots.insert(
        PaneId(1),
        make_snapshot(80, &[&format!("POD {pod} Running")], false),
    );
    run_tick(&mut state, &mut host, &frame);

    let (cell_w, cell_h) = state.terminal(PaneId(1)).expect("surface").cell_size();
    let hover_x = VIEWPORT_PAD_X + 6.5 * cell_w;
    let hover_y = VIEWPORT_PAD_Y + 0.5 * cell_h;

    // 1. Hover over the K8s Pod token -> plugin card appears cleanly.
    state.push_input(TickInput::PanePointerMove {
        pane_id: PaneId(1),
        x_pt: hover_x,
        y_pt: hover_y,
        mods: TerminalModifiers::default(),
    });
    run_tick(&mut state, &mut host, &frame);

    let card = state
        .terminal(PaneId(1))
        .and_then(|s| s.plugin_hover_card())
        .expect("expected plugin hover card")
        .clone();
    assert_eq!(card.badge, "K8S POD");
    assert_eq!(card.title, pod);
    assert_eq!(card.details[1], "评估次数: 1");

    // 2. Repeated pointer move inside the same cell + subsequent ticks MUST NOT re-invoke JS!
    state.push_input(TickInput::PanePointerMove {
        pane_id: PaneId(1),
        x_pt: hover_x + 0.5,
        y_pt: hover_y,
        mods: TerminalModifiers::default(),
    });
    run_tick(&mut state, &mut host, &frame);
    run_tick(&mut state, &mut host, &frame);
    let card_after = state
        .terminal(PaneId(1))
        .and_then(|s| s.plugin_hover_card())
        .expect("card remains memoized");
    assert_eq!(
        card_after.details[1], "评估次数: 1",
        "recognizeHover must be memoized per (pane_id, snapshot_revision, row, col)"
    );

    // 3. Render the HoverCard in Rune headless runtime and confirm plugin card & action keys exist.
    let preview_surface = {
        let mut s = feature_terminal_surface::TerminalSurfaceState::new(PaneId(1));
        s.set_plugin_hover_card(Some(0), Some(card.clone()));
        s
    };
    let mut headless = Runtime::new(
        HoverOverlayPreviewState {
            surface: preview_surface,
            tokens: EnvironmentTokens::for_environment(Environment::Prod, true),
        },
        view_hover_preview,
        (800.0, 600.0),
        Env::new(true, 1.0),
    );
    headless.frame(0.0);
    headless.settle_all();
    assert!(headless.presented(PLUGIN_HOVER_CARD_BODY_KEY).is_some());
    assert!(
        headless
            .presented(&plugin_hover_action_btn_key("tail-logs"))
            .is_some()
    );
    let _ = HOVER_CARD_KEY;

    // 4. Trigger all 3 safe actions from the HoverCard.
    state.push_input(TickInput::PanePluginHoverAction {
        pane_id: PaneId(1),
        action_id: "tail-logs".to_owned(),
    });
    state.push_input(TickInput::PanePluginHoverAction {
        pane_id: PaneId(1),
        action_id: "copy-pod".to_owned(),
    });
    state.push_input(TickInput::PanePluginHoverAction {
        pane_id: PaneId(1),
        action_id: "open-runbook".to_owned(),
    });
    run_tick(&mut state, &mut host, &frame);

    let sent = host.pty_text();
    assert_eq!(sent, format!("kubectl logs -f {pod}"));
    assert!(!sent.contains('\r') && !sent.contains('\n'));
    assert!(host.events.iter().any(|ev| matches!(
        ev,
        AppEvent::ClipboardCopyReady { text, .. } if text == pod
    )));
    assert!(host.events.iter().any(|ev| matches!(
        ev,
        AppEvent::OpenExternalUrlRequested { url }
            if url == "https://kubernetes.io/docs/tasks/debug/"
    )));

    // 5. Hovering card keeps it open on viewport leave; leaving card clears it cleanly.
    state.push_input(TickInput::PaneHoverCardHovered {
        pane_id: PaneId(1),
        hovered: true,
    });
    state.push_input(TickInput::PanePointerLeave { pane_id: PaneId(1) });
    run_tick(&mut state, &mut host, &frame);
    assert!(
        state
            .terminal(PaneId(1))
            .and_then(|s| s.plugin_hover_card())
            .is_some()
    );

    state.push_input(TickInput::PaneHoverCardHovered {
        pane_id: PaneId(1),
        hovered: false,
    });
    run_tick(&mut state, &mut host, &frame);
    assert!(
        state
            .terminal(PaneId(1))
            .and_then(|s| s.plugin_hover_card())
            .is_none()
    );
}

#[test]
fn approve_disable_and_revoke_multi_capability_plugin_reactively_updates_providers_cmd_k_and_hover()
{
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use vard_desktop::DesktopHost;
    use vard_desktop::vault_runtime::VaultBootstrapConfig;
    use vault_core::{Argon2Params, InMemorySecretStore};

    let tmp = tempfile::tempdir().expect("tempdir");
    let home_dir = tmp.path().join("home");
    std::fs::create_dir_all(home_dir.join(".ssh")).expect("create .ssh");
    let user_plugins_dir = tmp.path().join("user-plugins");
    std::fs::create_dir_all(&user_plugins_dir).expect("create user plugins dir");

    write_plugin(
        &user_plugins_dir,
        "multi-ops-pack",
        r#"{
            "id": "multi-ops-pack",
            "name": "Multi Ops Pack",
            "version": "1.0.0",
            "api_version": 1,
            "entry": "index.js",
            "capabilities": ["host-provider", "commands", "terminal-hover"],
            "priority": 35
        }"#,
        r#"
module.exports = {
  discoverHosts() {
    return [
      { alias: "multi-edge-01", label: "Multi Edge 01", hostname: "100.64.20.1", port: 22, environment: "prod" }
    ];
  },
  listCommands() {
    return [
      {
        id: "multi-status",
        title: "检查集群状态",
        subtitle: "cluster status",
        keywords: ["multi", "status"],
        action: { type: "copy_text", text: "kubectl get nodes" }
      }
    ];
  },
  recognizeHover(ctx) {
    if (ctx && ctx.token === "node-alpha-01") {
      return {
        badge: "NODE",
        title: ctx.token,
        details: ["Multi Ops Node"]
      };
    }
    return null;
  }
};
"#,
    );

    let cfg = VaultBootstrapConfig {
        vault_path: tmp.path().join("vault.vard"),
        home_dir,
        secret_store: Arc::new(InMemorySecretStore::new()),
        argon2_params: Argon2Params::fast_for_tests(),
    };
    let mut host = DesktopHost::new_with_vault(PaneId(1), "local-dev", Environment::Dev, cfg);
    let wake_count = Arc::new(AtomicUsize::new(0));
    let wake_counter = Arc::clone(&wake_count);
    host.set_waker(Arc::new(move || {
        wake_counter.fetch_add(1, Ordering::Relaxed);
    }));
    let rt = PluginRuntime::new(PluginRuntimeConfig {
        user_plugins_dir: Some(user_plugins_dir.clone()),
        hot_reload: false,
        ..PluginRuntimeConfig::default()
    })
    .expect("plugin runtime");
    let mut state = AppState::from_layout(&host.workspace_layout()).with_plugin_runtime(rt);
    let mut now = 0.0;

    // Wait for background discovery to find `multi-ops-pack` in PendingTrust.
    let deadline = Instant::now() + Duration::from_secs(4);
    while Instant::now() < deadline {
        now += 0.02;
        run_tick(
            &mut state,
            &mut host,
            &FrameCtx {
                now_secs: now,
                dark: true,
            },
        );
        if state
            .plugin_runtime
            .discovered_plugins()
            .iter()
            .any(|p| p.id() == "multi-ops-pack")
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    let discovered = state
        .plugin_runtime
        .status_projection()
        .discovered_plugins
        .into_iter()
        .find(|p| p.id == "multi-ops-pack")
        .expect("discovered multi-ops-pack");
    let sha = discovered.sha256.expect("sha256");

    // Seed terminal content and pointer hover over `node-alpha-01`.
    host.inject_pane_snapshot_for_scene(
        PaneId(1),
        make_snapshot(80, &["HOST node-alpha-01 READY"], false),
    );
    let (cell_w, cell_h) = state.terminal(PaneId(1)).expect("surface").cell_size();
    let hover_x = VIEWPORT_PAD_X + 7.5 * cell_w;
    let hover_y = VIEWPORT_PAD_Y + 0.5 * cell_h;
    state.push_input(TickInput::PanePointerMove {
        pane_id: PaneId(1),
        x_pt: hover_x,
        y_pt: hover_y,
        mods: TerminalModifiers::default(),
    });
    now += 0.02;
    run_tick(
        &mut state,
        &mut host,
        &FrameCtx {
            now_secs: now,
            dark: true,
        },
    );

    // Before approval: no provider hosts, no Cmd+K commands, no HoverCard.
    assert!(
        !host
            .host_summaries()
            .iter()
            .any(|h| h.alias == "multi-edge-01")
    );
    assert!(state.host_explorer.plugin_commands().is_empty());
    assert!(
        state
            .terminal(PaneId(1))
            .and_then(|s| s.plugin_hover_card())
            .is_none()
    );

    // 1. ApprovePluginTrust -> triggers wake_ui + immediate host-provider sync + follow-up Derive!
    let wakes_before = wake_count.load(Ordering::Relaxed);
    state.push_input(TickInput::Command(AppCommand::ApprovePluginTrust {
        plugin_id: "multi-ops-pack".to_owned(),
        sha256: sha,
        capabilities: discovered.capabilities.clone(),
    }));
    now += 0.02;
    run_tick(
        &mut state,
        &mut host,
        &FrameCtx {
            now_secs: now,
            dark: true,
        },
    );
    assert!(
        wake_count.load(Ordering::Relaxed) > wakes_before,
        "ApprovePluginTrust must wake UI for immediate follow-up Derive"
    );
    assert!(state.needs_derive(), "plugin_derive_dirty must be set");

    // Next reactive tick refreshes Cmd+K & HoverCard immediately; wait briefly for background host-provider batch.
    let deadline = Instant::now() + Duration::from_secs(4);
    while Instant::now() < deadline {
        now += 0.02;
        run_tick(
            &mut state,
            &mut host,
            &FrameCtx {
                now_secs: now,
                dark: true,
            },
        );
        if host
            .host_summaries()
            .iter()
            .any(|h| h.alias == "multi-edge-01")
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    assert!(
        host.host_summaries()
            .iter()
            .any(|h| h.alias == "multi-edge-01"),
        "approved host-provider must populate merged hosts"
    );
    assert_eq!(state.host_explorer.plugin_commands().len(), 1);
    assert_eq!(
        state
            .terminal(PaneId(1))
            .and_then(|s| s.plugin_hover_card())
            .map(|c| c.title.as_str()),
        Some("node-alpha-01")
    );

    // 2. Disable plugin -> host providers clear immediately in React; next tick clears Cmd+K & HoverCard!
    let wakes_before_disable = wake_count.load(Ordering::Relaxed);
    state.push_input(TickInput::Command(AppCommand::SetExternalPluginEnabled {
        plugin_id: "multi-ops-pack".to_owned(),
        enabled: false,
    }));
    now += 0.02;
    run_tick(
        &mut state,
        &mut host,
        &FrameCtx {
            now_secs: now,
            dark: true,
        },
    );
    assert!(wake_count.load(Ordering::Relaxed) > wakes_before_disable);
    assert!(
        !host
            .host_summaries()
            .iter()
            .any(|h| h.alias == "multi-edge-01"),
        "disabling host-provider must clear provider hosts immediately"
    );
    // Single follow-up reactive tick runs Derive and clears Cmd+K, HoverCard, and sidebar tree.
    now += 0.02;
    run_tick(
        &mut state,
        &mut host,
        &FrameCtx {
            now_secs: now,
            dark: true,
        },
    );
    assert!(state.host_explorer.plugin_commands().is_empty());
    assert!(
        state
            .terminal(PaneId(1))
            .and_then(|s| s.plugin_hover_card())
            .is_none()
    );

    // 3. Re-enable -> restores host provider, Cmd+K, and HoverCard.
    state.push_input(TickInput::Command(AppCommand::SetExternalPluginEnabled {
        plugin_id: "multi-ops-pack".to_owned(),
        enabled: true,
    }));
    let deadline = Instant::now() + Duration::from_secs(4);
    while Instant::now() < deadline {
        now += 0.02;
        run_tick(
            &mut state,
            &mut host,
            &FrameCtx {
                now_secs: now,
                dark: true,
            },
        );
        if host
            .host_summaries()
            .iter()
            .any(|h| h.alias == "multi-edge-01")
            && state.host_explorer.plugin_commands().len() == 1
            && state
                .terminal(PaneId(1))
                .and_then(|s| s.plugin_hover_card())
                .is_some()
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    assert!(
        host.host_summaries()
            .iter()
            .any(|h| h.alias == "multi-edge-01")
    );
    assert_eq!(state.host_explorer.plugin_commands().len(), 1);
    assert!(
        state
            .terminal(PaneId(1))
            .and_then(|s| s.plugin_hover_card())
            .is_some()
    );

    // 4. RevokePluginTrust -> immediately clears host providers & wakes UI; next tick clears Cmd+K & HoverCard!
    let wakes_before_revoke = wake_count.load(Ordering::Relaxed);
    state.push_input(TickInput::Command(AppCommand::RevokePluginTrust {
        plugin_id: "multi-ops-pack".to_owned(),
    }));
    now += 0.02;
    run_tick(
        &mut state,
        &mut host,
        &FrameCtx {
            now_secs: now,
            dark: true,
        },
    );
    assert!(wake_count.load(Ordering::Relaxed) > wakes_before_revoke);
    assert!(
        !host
            .host_summaries()
            .iter()
            .any(|h| h.alias == "multi-edge-01")
    );
    now += 0.02;
    run_tick(
        &mut state,
        &mut host,
        &FrameCtx {
            now_secs: now,
            dark: true,
        },
    );
    assert!(state.host_explorer.plugin_commands().is_empty());
    assert!(
        state
            .terminal(PaneId(1))
            .and_then(|s| s.plugin_hover_card())
            .is_none()
    );
}
