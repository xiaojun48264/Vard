use std::collections::BTreeMap;

use app_kernel::{
    AppCommand, AppEvent, CommandBatchSource, Environment, HostId, HostSummary, PaneId,
    PaneSummary, SnippetDraft, SnippetId, SnippetSummary, SnippetsHost, TabId, VaultHost,
    VaultLockState, VaultStatusProjection, VaultUnlockMode,
};
use bytes::Bytes;
use feature_snippets::{
    ParsedTemplate, SnippetsAction, SnippetsState, parse_template, render_template,
};
use vt_core::{TerminalKey, TerminalModifiers};

struct FakeSnippetsHost {
    snippets: Vec<SnippetSummary>,
    next_snippet_id: u64,
    panes: Vec<PaneSummary>,
    focused_pane: Option<PaneId>,
    vault_dirty_count: usize,
    commands: Vec<AppCommand>,
    events: Vec<AppEvent>,
}

impl FakeSnippetsHost {
    fn new() -> Self {
        Self {
            snippets: vec![
                SnippetSummary {
                    id: SnippetId(1),
                    name: "Tail Service Logs".to_owned(),
                    body: "journalctl -u {{service}} -n {{lines=50}} && echo done:{{service}}"
                        .to_owned(),
                    tags: vec!["ops".to_owned(), "logs".to_owned()],
                    group_id: None,
                },
                SnippetSummary {
                    id: SnippetId(2),
                    name: "Disk Usage".to_owned(),
                    body: "df -h {{path=/var}}".to_owned(),
                    tags: vec!["disk".to_owned()],
                    group_id: None,
                },
            ],
            next_snippet_id: 3,
            panes: vec![
                PaneSummary {
                    pane_id: PaneId(1),
                    tab_id: TabId(1),
                    host_id: HostId(10),
                    host_label: "dev-api-01".to_owned(),
                    environment: Environment::Dev,
                    title: "bash".to_owned(),
                    cwd: Some("/srv/app".to_owned()),
                    connected: true,
                },
                PaneSummary {
                    pane_id: PaneId(2),
                    tab_id: TabId(1),
                    host_id: HostId(20),
                    host_label: "prod-web-01".to_owned(),
                    environment: Environment::Prod,
                    title: "bash".to_owned(),
                    cwd: Some("/var/www".to_owned()),
                    connected: true,
                },
                PaneSummary {
                    pane_id: PaneId(3),
                    tab_id: TabId(2),
                    host_id: HostId(21),
                    host_label: "prod-web-02".to_owned(),
                    environment: Environment::Prod,
                    title: "bash".to_owned(),
                    cwd: Some("/var/www".to_owned()),
                    connected: true,
                },
            ],
            focused_pane: Some(PaneId(1)),
            vault_dirty_count: 0,
            commands: Vec::new(),
            events: Vec::new(),
        }
    }
}

impl VaultHost for FakeSnippetsHost {
    fn vault_status(&self) -> VaultStatusProjection {
        VaultStatusProjection {
            lock_state: VaultLockState::Unlocked {
                mode: VaultUnlockMode::Keyring,
            },
            host_count: 3,
            snippet_count: self.snippets.len(),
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

    fn snippet_summaries(&self) -> Vec<SnippetSummary> {
        self.snippets.clone()
    }

    fn upsert_snippet(&mut self, draft: SnippetDraft) -> Result<SnippetId, String> {
        let name = draft.name.trim().to_owned();
        if name.is_empty() {
            return Err("Snippet name cannot be empty".to_owned());
        }
        if draft.body.trim().is_empty() {
            return Err("Snippet command body cannot be empty".to_owned());
        }
        if let Some(id) = draft.id
            && let Some(existing) = self.snippets.iter_mut().find(|s| s.id == id)
        {
            existing.name = name;
            existing.body = draft.body;
            existing.tags = draft.tags;
            existing.group_id = draft.group_id;
            return Ok(id);
        }
        let id = SnippetId(self.next_snippet_id);
        self.next_snippet_id += 1;
        self.snippets.push(SnippetSummary {
            id,
            name,
            body: draft.body,
            tags: draft.tags,
            group_id: draft.group_id,
        });
        Ok(id)
    }

    fn delete_snippet(&mut self, snippet_id: SnippetId) -> Result<bool, String> {
        let before = self.snippets.len();
        self.snippets.retain(|s| s.id != snippet_id);
        Ok(self.snippets.len() != before)
    }

    fn mark_vault_dirty(&mut self) {
        self.vault_dirty_count += 1;
    }

    fn mark_vard_ssh_config_dirty(&mut self) {}
}

impl SnippetsHost for FakeSnippetsHost {
    fn snippet_pane_summaries(&self) -> Vec<PaneSummary> {
        self.panes.clone()
    }

    fn snippet_focused_pane(&self) -> Option<PaneId> {
        self.focused_pane
    }

    fn queue_snippet_command(&mut self, cmd: AppCommand) {
        self.commands.push(cmd);
    }

    fn emit_snippet_event(&mut self, event: AppEvent) {
        self.events.push(event);
    }
}

#[test]
fn parses_placeholders_repeated_vars_defaults_and_preserves_malformed_braces() {
    let body = "systemctl restart {{svc}} && journalctl -u {{ svc }} -n {{lines=100}} --grep {{unclosed {{}} echo {1..5} }} {{a{{inner}}";
    let parsed: ParsedTemplate = parse_template(body);

    let var_names: Vec<&str> = parsed.variables.iter().map(|v| v.name.as_str()).collect();
    assert_eq!(var_names, vec!["svc", "lines", "inner"]);
    assert_eq!(parsed.variables[0].default_value.as_deref(), None);
    assert_eq!(parsed.variables[1].default_value.as_deref(), Some("100"));
    assert_eq!(parsed.variables[2].default_value.as_deref(), None);

    assert_eq!(parsed.occurrences.len(), 4);
    assert_eq!(parsed.occurrences[0].name, "svc");
    assert_eq!(parsed.occurrences[0].var_index, 0);
    assert_eq!(&body[parsed.occurrences[0].range.clone()], "{{svc}}");
    assert_eq!(parsed.occurrences[1].name, "svc");
    assert_eq!(parsed.occurrences[1].var_index, 0);
    assert_eq!(&body[parsed.occurrences[1].range.clone()], "{{ svc }}");
    assert_eq!(parsed.occurrences[2].name, "lines");
    assert_eq!(parsed.occurrences[2].var_index, 1);
    assert_eq!(parsed.occurrences[3].name, "inner");
    assert_eq!(parsed.occurrences[3].var_index, 2);

    let mut values = BTreeMap::new();
    values.insert("svc".to_owned(), "nginx".to_owned());
    values.insert("inner".to_owned(), "ok".to_owned());
    let rendered = render_template(body, &values);
    assert_eq!(
        rendered,
        "systemctl restart nginx && journalctl -u nginx -n 100 --grep {{unclosed {{}} echo {1..5} }} {{aok"
    );

    values.insert("lines".to_owned(), String::new());
    let rendered_empty = render_template(body, &values);
    assert_eq!(
        rendered_empty,
        "systemctl restart nginx && journalctl -u nginx -n  --grep {{unclosed {{}} echo {1..5} }} {{aok"
    );
}

#[test]
fn tab_and_shift_tab_cycle_distinct_variable_pills_and_sync_mark_pills() {
    let mut state = SnippetsState::new();
    state.set_preview_body_for_test(
        "kubectl -n {{ns}} logs deploy/{{app}} -l app={{app}} --tail={{tail=50}}",
    );

    assert_eq!(state.distinct_variable_names(), vec!["ns", "app", "tail"]);
    assert_eq!(state.active_variable_name(), Some("ns"));

    let pills: Vec<&str> = state
        .preview_text_edit()
        .pills()
        .map(|(_, id)| id)
        .collect();
    assert_eq!(pills, vec!["ns", "app", "app", "tail"]);

    state.set_active_variable_value("prod");
    assert!(state.cycle_variable_pill(false));
    assert_eq!(state.active_variable_name(), Some("app"));
    state.set_active_variable_value("api");

    assert!(state.cycle_variable_pill(false));
    assert_eq!(state.active_variable_name(), Some("tail"));
    assert_eq!(state.var_value_edit().text, "50");

    assert!(state.cycle_variable_pill(false));
    assert_eq!(state.active_variable_name(), Some("ns"));
    assert_eq!(state.var_value_edit().text, "prod");

    assert!(state.cycle_variable_pill(true));
    assert_eq!(state.active_variable_name(), Some("tail"));

    state.set_append_newline(false);
    assert_eq!(
        state.render_command_payload(),
        "kubectl -n prod logs deploy/api -l app=api --tail=50"
    );
    state.set_append_newline(true);
    assert_eq!(
        state.render_command_payload(),
        "kubectl -n prod logs deploy/api -l app=api --tail=50\n"
    );
}

#[test]
fn single_pane_and_multi_pane_broadcast_emit_canonical_send_command_batch() {
    let mut host = FakeSnippetsHost::new();
    let mut state = SnippetsState::new();
    state.open_panel();
    assert!(state.derive(&host));

    // Selecting snippet and filling variables via keyboard NEVER auto-dispatches (Red Line #6).
    state.react_action(SnippetsAction::SelectSnippet(SnippetId(1)), &mut host);
    assert_eq!(state.active_variable_name(), Some("service"));
    assert!(state.react_key(
        &TerminalKey::Text("nginx".to_owned()),
        TerminalModifiers::default(),
        &mut host,
    ));
    assert!(state.react_key(&TerminalKey::Tab, TerminalModifiers::default(), &mut host,));
    assert_eq!(state.active_variable_name(), Some("lines"));
    // Replace default "50" with "200" using Backspace + typing.
    state.react_key(
        &TerminalKey::Backspace,
        TerminalModifiers::default(),
        &mut host,
    );
    state.react_key(
        &TerminalKey::Backspace,
        TerminalModifiers::default(),
        &mut host,
    );
    state.react_paste("200", &mut host);
    assert!(
        host.commands.is_empty(),
        "filling snippet variables must never auto-dispatch commands"
    );

    // Explicit Single-Pane dispatch emits SendCommandBatch with SnippetSingle targeting focused Pane.
    assert!(state.react_action(SnippetsAction::DispatchSingle, &mut host));
    assert_eq!(
        host.commands,
        vec![AppCommand::SendCommandBatch {
            targets: vec![PaneId(1)],
            payload: Bytes::from_static(b"journalctl -u nginx -n 200 && echo done:nginx\n"),
            source: CommandBatchSource::SnippetSingle,
        }]
    );
    host.commands.clear();

    // Select multiple target Panes (including prod Panes) and trigger explicit Broadcast dispatch.
    state.react_action(SnippetsAction::ClearTargetPanes, &mut host);
    state.react_action(SnippetsAction::ToggleTargetPane(PaneId(2)), &mut host);
    state.react_action(SnippetsAction::ToggleTargetPane(PaneId(3)), &mut host);
    assert_eq!(state.selected_target_panes(), vec![PaneId(2), PaneId(3)]);

    assert!(state.react_action(SnippetsAction::DispatchBroadcast, &mut host));
    assert_eq!(
        host.commands,
        vec![AppCommand::SendCommandBatch {
            targets: vec![PaneId(2), PaneId(3)],
            payload: Bytes::from_static(b"journalctl -u nginx -n 200 && echo done:nginx\n"),
            source: CommandBatchSource::SnippetBroadcast,
        }]
    );
}

#[test]
fn snippet_crud_flows_through_snippets_host_and_marks_vault_dirty() {
    let mut host = FakeSnippetsHost::new();
    let mut state = SnippetsState::new();
    state.derive(&host);
    assert_eq!(state.snippets().len(), 2);

    // Invalid empty name/body must fail validation without touching Vault or marking dirty.
    state.react_action(SnippetsAction::OpenNewEditor, &mut host);
    state.react_action(SnippetsAction::SaveEditor, &mut host);
    assert!(state.editor_error().is_some());
    assert_eq!(host.vault_dirty_count, 0);
    assert_eq!(host.snippets.len(), 2);

    // Create a new snippet via explicit SaveDraft / editor save -> marks vault_dirty & emits SnippetSaved.
    assert!(state.react_action(
        SnippetsAction::SaveDraft(SnippetDraft {
            id: None,
            name: "Restart Worker".to_owned(),
            body: "sudo systemctl restart {{unit}}".to_owned(),
            tags: vec!["systemd".to_owned(), "prod".to_owned()],
            group_id: None,
        }),
        &mut host,
    ));
    assert_eq!(host.vault_dirty_count, 1);
    assert_eq!(host.snippets.len(), 3);
    assert_eq!(state.selected_snippet_id(), Some(SnippetId(3)));
    assert_eq!(
        host.events.last(),
        Some(&AppEvent::SnippetSaved {
            snippet_id: SnippetId(3)
        })
    );

    // Edit existing snippet -> updates in place, marks vault_dirty, refreshes parsed variable pills.
    assert!(state.react_action(
        SnippetsAction::SaveDraft(SnippetDraft {
            id: Some(SnippetId(3)),
            name: "Restart Worker Safely".to_owned(),
            body: "sudo systemctl reload-or-restart {{unit}} && systemctl status {{unit}} --no-pager"
                .to_owned(),
            tags: vec!["systemd".to_owned()],
            group_id: None,
        }),
        &mut host,
    ));
    assert_eq!(host.vault_dirty_count, 2);
    assert_eq!(host.snippets.len(), 3);
    assert_eq!(host.snippets[2].name, "Restart Worker Safely");
    assert_eq!(state.distinct_variable_names(), vec!["unit"]);

    // Delete snippet -> removes from Vault, marks vault_dirty, emits SnippetDeleted.
    assert!(state.react_action(SnippetsAction::DeleteSnippet(SnippetId(3)), &mut host));
    assert_eq!(host.vault_dirty_count, 3);
    assert_eq!(host.snippets.len(), 2);
    assert_eq!(
        host.events.last(),
        Some(&AppEvent::SnippetDeleted {
            snippet_id: SnippetId(3)
        })
    );
}

#[test]
fn derive_prunes_closed_panes_from_broadcast_selection() {
    let mut host = FakeSnippetsHost::new();
    let mut state = SnippetsState::new();
    state.derive(&host);
    state.react_action(SnippetsAction::SelectAllTargetPanes, &mut host);
    assert_eq!(
        state.selected_target_panes(),
        vec![PaneId(1), PaneId(2), PaneId(3)]
    );

    // Close PaneId(2) on host and run derive -> PaneId(2) is cleanly pruned.
    host.panes.retain(|p| p.pane_id != PaneId(2));
    assert!(state.derive(&host));
    assert_eq!(state.selected_target_panes(), vec![PaneId(1), PaneId(3)]);
}

#[test]
fn parses_and_renders_placeholders_with_utf8_surrounding_text() {
    let body = "echo '部署 {{env=prod}} 服务: {{svc}} 完成' && echo {{svc}}";
    let parsed = parse_template(body);
    let names: Vec<&str> = parsed.variables.iter().map(|v| v.name.as_str()).collect();
    assert_eq!(names, vec!["env", "svc"]);
    assert_eq!(parsed.occurrences.len(), 3);

    let mut values = BTreeMap::new();
    values.insert("svc".to_owned(), "订单API".to_owned());
    assert_eq!(
        render_template(body, &values),
        "echo '部署 prod 服务: 订单API 完成' && echo 订单API"
    );
}

#[test]
fn headless_snippets_panel_renders_pills_prod_badges_and_crud_editor_within_bounds() {
    use app_kit::EnvironmentTokens;
    use feature_snippets::{
        SNIPPETS_BROADCAST_BTN_KEY, SNIPPETS_EDITOR_BODY_AREA_KEY, SNIPPETS_EDITOR_CANCEL_BTN_KEY,
        SNIPPETS_EDITOR_NAME_INPUT_KEY, SNIPPETS_EDITOR_PANEL_KEY, SNIPPETS_EDITOR_SAVE_BTN_KEY,
        SNIPPETS_EDITOR_TAGS_INPUT_KEY, SNIPPETS_LIST_KEY, SNIPPETS_NEW_BTN_KEY,
        SNIPPETS_PANEL_KEY, SNIPPETS_PREVIEW_AREA_KEY, SNIPPETS_SEND_SINGLE_BTN_KEY,
        SNIPPETS_TARGETS_ROW_KEY, SNIPPETS_VAR_INPUT_KEY, SNIPPETS_VAR_PILLS_ROW_KEY,
        build_snippets_panel, snippet_target_pane_key, snippet_target_prod_badge_key,
        snippet_var_pill_key,
    };
    use rune::{Cx, El, Env, Runtime, Tx};

    struct PanelHarness {
        state: SnippetsState,
        host: FakeSnippetsHost,
        tokens: EnvironmentTokens,
    }

    fn view(app: &PanelHarness, _cx: &mut Cx<PanelHarness>) -> El {
        build_snippets_panel(
            app,
            &app.tokens,
            |s: &PanelHarness| &s.state,
            |s: &mut PanelHarness| &mut s.state,
            |s: &mut PanelHarness, action: SnippetsAction, _tx: &mut Tx| {
                s.state.react_action(action, &mut s.host);
            },
        )
    }

    let win_w = 360.0;
    let win_h = 560.0;
    let host = FakeSnippetsHost::new();
    let mut state = SnippetsState::new();
    state.open_panel();
    state.derive(&host);

    let harness = PanelHarness {
        state,
        host,
        tokens: EnvironmentTokens::for_environment(Environment::Dev, true),
    };

    let mut rt = Runtime::new(harness, view, (win_w, win_h), Env::new(true, 1.0));
    let mut t = 0.0;
    rt.frame(t);

    let assert_bounds = |rt: &Runtime<PanelHarness>, key: &str| {
        let rect = rt
            .presented(key)
            .unwrap_or_else(|| panic!("expected `{key}` in presented tree"))
            .0;
        assert!(
            rect[0] >= -0.5
                && rect[1] >= -0.5
                && rect[0] + rect[2] <= win_w + 0.5
                && rect[1] + rect[3] <= win_h + 0.5,
            "`{key}` overflowed panel bounds: rect={rect:?}, win=({win_w}, {win_h})"
        );
        assert!(rect[2] > 0.0 && rect[3] > 0.0, "`{key}` non-positive size");
    };

    for key in [
        SNIPPETS_PANEL_KEY,
        SNIPPETS_NEW_BTN_KEY,
        SNIPPETS_LIST_KEY,
        SNIPPETS_PREVIEW_AREA_KEY,
        SNIPPETS_VAR_PILLS_ROW_KEY,
        SNIPPETS_VAR_INPUT_KEY,
        SNIPPETS_TARGETS_ROW_KEY,
        SNIPPETS_SEND_SINGLE_BTN_KEY,
        SNIPPETS_BROADCAST_BTN_KEY,
    ] {
        assert_bounds(&rt, key);
    }
    // Prod Panes (2 and 3) display explicit PROD badges; Dev Pane (1) does not.
    assert_bounds(&rt, &snippet_target_prod_badge_key(PaneId(2)));
    assert_bounds(&rt, &snippet_target_prod_badge_key(PaneId(3)));
    assert!(
        rt.presented(&snippet_target_prod_badge_key(PaneId(1)))
            .is_none()
    );

    // Click variable pill `lines` -> active variable switches from `service` to `lines`.
    let (px, py) = rt
        .find(&snippet_var_pill_key("lines"))
        .expect("lines pill button");
    rt.pointer_move(px, py);
    rt.pointer_down(px, py);
    rt.pointer_up(px, py);
    t += 1.0 / 60.0;
    rt.frame(t);
    assert_eq!(rt.state.state.active_variable_name(), Some("lines"));

    // Select Pane 2 & Pane 3 and click Broadcast button -> emits SendCommandBatch(SnippetBroadcast).
    for pid in [PaneId(2), PaneId(3)] {
        let (tx, ty) = rt
            .find(&snippet_target_pane_key(pid))
            .expect("target pane chip");
        rt.pointer_move(tx, ty);
        rt.pointer_down(tx, ty);
        rt.pointer_up(tx, ty);
        t += 1.0 / 60.0;
        rt.frame(t);
    }
    let (bx, by) = rt.find(SNIPPETS_BROADCAST_BTN_KEY).expect("broadcast btn");
    rt.pointer_move(bx, by);
    rt.pointer_down(bx, by);
    rt.pointer_up(bx, by);
    t += 1.0 / 60.0;
    rt.frame(t);

    assert_eq!(rt.state.host.commands.len(), 1);
    assert!(matches!(
        &rt.state.host.commands[0],
        AppCommand::SendCommandBatch {
            targets,
            source: CommandBatchSource::SnippetBroadcast,
            ..
        } if targets == &vec![PaneId(2), PaneId(3)]
    ));

    // Click `+ New` -> opens CRUD editor with real rune-kit TextInput & TextArea within bounds.
    let (nx, ny) = rt.find(SNIPPETS_NEW_BTN_KEY).expect("new snippet btn");
    rt.pointer_move(nx, ny);
    rt.pointer_down(nx, ny);
    rt.pointer_up(nx, ny);
    t += 1.0 / 60.0;
    rt.frame(t);

    assert!(rt.state.state.is_editor_open());
    for key in [
        SNIPPETS_EDITOR_PANEL_KEY,
        SNIPPETS_EDITOR_NAME_INPUT_KEY,
        SNIPPETS_EDITOR_TAGS_INPUT_KEY,
        SNIPPETS_EDITOR_BODY_AREA_KEY,
        SNIPPETS_EDITOR_SAVE_BTN_KEY,
        SNIPPETS_EDITOR_CANCEL_BTN_KEY,
    ] {
        assert_bounds(&rt, key);
    }
}
