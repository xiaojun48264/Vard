use app_kernel::{
    AppCommand, AppEvent, Environment, HostId, HostSource, HostSummary, TunnelDraft, TunnelEvent,
    TunnelHost, TunnelId, TunnelKind, TunnelSpec, TunnelStatus, TunnelTrafficSnapshot, VaultHost,
    VaultLockState, VaultStatusProjection, VaultUnlockMode,
};
use feature_port_forward::{
    PortForwardAction, PortForwardState, TunnelFormField, format_bytes_compact,
};
use vt_core::{TerminalKey, TerminalModifiers};

struct FakeTunnelHost {
    hosts: Vec<HostSummary>,
    focused_host: Option<(HostId, String)>,
    tunnels: Vec<TunnelSpec>,
    next_id: u64,
    queued_events: Vec<TunnelEvent>,
    commands: Vec<AppCommand>,
    emitted_events: Vec<AppEvent>,
    vault_dirty_count: usize,
}

impl FakeTunnelHost {
    fn with_two_hosts() -> Self {
        Self {
            hosts: vec![
                HostSummary {
                    host_id: HostId(10),
                    alias: "prod-db".to_owned(),
                    label: "prod-db".to_owned(),
                    hostname: "10.0.1.10".to_owned(),
                    port: 22,
                    user: Some("ops".to_owned()),
                    environment: Environment::Prod,
                    group_id: None,
                    jump_chain: Vec::new(),
                    auth_mode: app_kernel::HostAuthMode::Agent,
                    has_saved_password: false,
                    has_saved_totp: false,
                    identity_file: None,
                    certificate_file: None,
                    certificate: None,
                    fido2_application: None,
                    fido2_require_pin: false,
                    forward_agent: false,
                    export_to_ssh_config: true,
                    strict_danger_guard: false,
                    auto_expect: false,
                    auto_tmux_session: None,
                    tmux_control_mode: false,
                    proxy: app_kernel::HostProxySummary::default(),
                    tags: Vec::new(),
                    source: HostSource::Vault,
                },
                HostSummary {
                    host_id: HostId(20),
                    alias: "dev-box".to_owned(),
                    label: "dev-box".to_owned(),
                    hostname: "10.0.2.20".to_owned(),
                    port: 22,
                    user: Some("dev".to_owned()),
                    environment: Environment::Dev,
                    group_id: None,
                    jump_chain: Vec::new(),
                    auth_mode: app_kernel::HostAuthMode::Agent,
                    has_saved_password: false,
                    has_saved_totp: false,
                    identity_file: None,
                    certificate_file: None,
                    certificate: None,
                    fido2_application: None,
                    fido2_require_pin: false,
                    forward_agent: false,
                    export_to_ssh_config: true,
                    strict_danger_guard: false,
                    auto_expect: false,
                    auto_tmux_session: None,
                    tmux_control_mode: false,
                    proxy: app_kernel::HostProxySummary::default(),
                    tags: Vec::new(),
                    source: HostSource::Vault,
                },
            ],
            focused_host: Some((HostId(10), "prod-db".to_owned())),
            tunnels: vec![TunnelSpec::local(
                TunnelId(1),
                HostId(10),
                "Postgres Primary",
                "127.0.0.1",
                5432,
                "127.0.0.1",
                5432,
                false,
            )],
            next_id: 2,
            queued_events: Vec::new(),
            commands: Vec::new(),
            emitted_events: Vec::new(),
            vault_dirty_count: 0,
        }
    }
}

impl VaultHost for FakeTunnelHost {
    fn vault_status(&self) -> VaultStatusProjection {
        VaultStatusProjection {
            lock_state: VaultLockState::Unlocked {
                mode: VaultUnlockMode::Keyring,
            },
            host_count: self.hosts.len(),
            snippet_count: 0,
            tunnel_count: self.tunnels.len(),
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

    fn tunnel_specs(&self) -> Vec<TunnelSpec> {
        self.tunnels.clone()
    }

    fn upsert_tunnel(&mut self, draft: TunnelDraft) -> Result<TunnelId, String> {
        draft.validate()?;
        if let Some(id) = draft.id {
            let spec = draft.into_spec(id);
            if let Some(existing) = self.tunnels.iter_mut().find(|t| t.id == id) {
                *existing = spec;
            } else {
                self.tunnels.push(spec);
            }
            Ok(id)
        } else {
            let id = TunnelId(self.next_id);
            self.next_id += 1;
            self.tunnels.push(draft.into_spec(id));
            Ok(id)
        }
    }

    fn delete_tunnel(&mut self, tunnel_id: TunnelId) -> Result<bool, String> {
        let before = self.tunnels.len();
        self.tunnels.retain(|t| t.id != tunnel_id);
        Ok(self.tunnels.len() != before)
    }

    fn mark_vault_dirty(&mut self) {
        self.vault_dirty_count += 1;
    }

    fn mark_vard_ssh_config_dirty(&mut self) {}
}

impl TunnelHost for FakeTunnelHost {
    fn drain_tunnel_events(&mut self) -> Vec<TunnelEvent> {
        std::mem::take(&mut self.queued_events)
    }

    fn focused_tunnel_host(&self) -> Option<(HostId, String)> {
        self.focused_host.clone()
    }

    fn push_tunnel_command(&mut self, cmd: AppCommand) {
        self.commands.push(cmd);
    }

    fn emit_tunnel_event(&mut self, event: AppEvent) {
        self.emitted_events.push(event);
    }
}

#[test]
fn card_toggle_emits_start_and_stop_commands_via_narrow_tunnel_host() {
    let mut host = FakeTunnelHost::with_two_hosts();
    let mut state = PortForwardState::new();
    assert!(state.derive(&mut host));

    // Initially Stopped -> Toggle emits TunnelStart.
    assert!(state.react_action(PortForwardAction::ToggleTunnel(TunnelId(1)), &mut host));
    assert_eq!(
        host.commands,
        vec![AppCommand::TunnelStart {
            tunnel_id: TunnelId(1)
        }]
    );
    host.commands.clear();

    // Simulate runtime transitioning tunnel to Active via Ingest.
    host.queued_events.push(TunnelEvent::StatusChanged {
        tunnel_id: TunnelId(1),
        host_id: HostId(10),
        status: TunnelStatus::Active,
        effective_bind_port: Some(5432),
    });
    assert!(state.ingest(&mut host));
    assert_eq!(state.status(TunnelId(1)), TunnelStatus::Active);

    // Now Active -> Toggle emits TunnelStop.
    assert!(state.react_action(PortForwardAction::ToggleTunnel(TunnelId(1)), &mut host));
    assert_eq!(
        host.commands,
        vec![AppCommand::TunnelStop {
            tunnel_id: TunnelId(1)
        }]
    );
}

#[test]
fn crud_persists_through_vault_host_marks_vault_dirty_and_stops_deleted_tunnel() {
    let mut host = FakeTunnelHost::with_two_hosts();
    let mut state = PortForwardState::new();
    state.derive(&mut host);

    // Create a -D SOCKS5 tunnel through the form + keyboard entry seam.
    state.react_action(PortForwardAction::OpenCreateForm, &mut host);
    assert!(state.is_form_open());
    state.react_action(
        PortForwardAction::SetFormKind(TunnelKind::Dynamic),
        &mut host,
    );
    state.react_action(
        PortForwardAction::FocusFormField(TunnelFormField::Name),
        &mut host,
    );
    for ch in "Office SOCKS".chars() {
        state.react_key(
            &TerminalKey::Text(ch.to_string()),
            TerminalModifiers::NONE,
            &mut host,
        );
    }
    state.react_action(
        PortForwardAction::FocusFormField(TunnelFormField::BindPort),
        &mut host,
    );
    for _ in 0..8 {
        state.react_key(&TerminalKey::Backspace, TerminalModifiers::NONE, &mut host);
    }
    for ch in "1080".chars() {
        state.react_key(
            &TerminalKey::Text(ch.to_string()),
            TerminalModifiers::NONE,
            &mut host,
        );
    }
    state.react_action(PortForwardAction::ToggleFormAutoStart, &mut host);
    state.react_action(PortForwardAction::SubmitForm, &mut host);

    assert!(!state.is_form_open());
    assert_eq!(host.vault_dirty_count, 1);
    assert_eq!(host.tunnels.len(), 2);
    let created_id = {
        let created = &host.tunnels[1];
        assert_eq!(created.kind, TunnelKind::Dynamic);
        assert_eq!(created.bind_port, 1080);
        assert!(created.auto_start);
        created.id
    };
    assert!(host.emitted_events.iter().any(|e| matches!(
        e,
        AppEvent::TunnelSaved {
            tunnel_id,
            host_id: HostId(10)
        } if *tunnel_id == created_id
    )));

    // Edit existing tunnel via SaveDraft -> marks vault_dirty again.
    let mut edit_draft = TunnelDraft {
        id: Some(TunnelId(1)),
        host_id: HostId(10),
        name: "Postgres Read Replica".to_owned(),
        kind: TunnelKind::Local,
        bind_addr: "127.0.0.1".to_owned(),
        bind_port: 15432,
        target_host: Some("10.0.1.50".to_owned()),
        target_port: Some(5432),
        auto_start: true,
    };
    state.react_action(PortForwardAction::SaveDraft(edit_draft.clone()), &mut host);
    assert_eq!(host.vault_dirty_count, 2);
    assert_eq!(host.tunnels[0].name, "Postgres Read Replica");
    assert_eq!(host.tunnels[0].bind_port, 15432);

    // Invalid draft rejected without dirtying Vault.
    edit_draft.name = "   ".to_owned();
    state.react_action(PortForwardAction::SaveDraft(edit_draft), &mut host);
    assert_eq!(host.vault_dirty_count, 2);
    assert!(
        host.emitted_events
            .iter()
            .any(|e| matches!(e, AppEvent::TunnelValidationFailed { .. }))
    );

    // Delete tunnel -> marks vault_dirty AND emits TunnelStop so any live port is released.
    host.commands.clear();
    state.react_action(PortForwardAction::DeleteTunnel(created_id), &mut host);
    assert_eq!(host.vault_dirty_count, 3);
    assert_eq!(host.tunnels.len(), 1);
    assert_eq!(
        host.commands,
        vec![AppCommand::TunnelStop {
            tunnel_id: created_id
        }]
    );
    assert!(
        host.emitted_events.iter().any(
            |e| matches!(e, AppEvent::TunnelDeleted { tunnel_id } if *tunnel_id == created_id)
        )
    );
}

#[test]
fn ingest_updates_live_traffic_status_and_card_projections_with_host_filter() {
    let mut host = FakeTunnelHost::with_two_hosts();
    host.tunnels.push(TunnelSpec::remote(
        TunnelId(2),
        HostId(20),
        "Dev Callback",
        "0.0.0.0",
        9000,
        "127.0.0.1",
        3000,
        false,
    ));

    let mut state = PortForwardState::new();
    state.derive(&mut host);
    assert_eq!(state.cards().len(), 2);

    host.queued_events.push(TunnelEvent::StatusChanged {
        tunnel_id: TunnelId(1),
        host_id: HostId(10),
        status: TunnelStatus::Active,
        effective_bind_port: Some(5432),
    });
    host.queued_events.push(TunnelEvent::TrafficUpdated {
        tunnel_id: TunnelId(1),
        host_id: HostId(10),
        traffic: TunnelTrafficSnapshot {
            bytes_tx: 2048,
            bytes_rx: 8192,
            active_connections: 3,
        },
    });
    host.queued_events.push(TunnelEvent::StatusChanged {
        tunnel_id: TunnelId(2),
        host_id: HostId(20),
        status: TunnelStatus::Error("port 9000 in use".to_owned()),
        effective_bind_port: None,
    });

    assert!(state.ingest(&mut host));

    let card1 = state.card(TunnelId(1)).expect("card 1");
    assert_eq!(card1.host_label, "prod-db");
    assert_eq!(card1.status, TunnelStatus::Active);
    assert_eq!(card1.traffic.bytes_tx, 2048);
    assert_eq!(card1.traffic.bytes_rx, 8192);
    assert_eq!(card1.traffic.active_connections, 3);

    let card2 = state.card(TunnelId(2)).expect("card 2");
    assert_eq!(card2.host_label, "dev-box");
    assert_eq!(
        card2.status,
        TunnelStatus::Error("port 9000 in use".to_owned())
    );

    // Filter to focused host (HostId(10)) -> shows only card 1.
    state.react_action(PortForwardAction::ToggleHostFilter, &mut host);
    assert!(state.filter_focused_host_only());
    let filtered = state.cards();
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].spec.id, TunnelId(1));

    assert_eq!(format_bytes_compact(512), "512 B");
    assert_eq!(format_bytes_compact(2048), "2.0 KiB");
    assert_eq!(format_bytes_compact(3 * 1024 * 1024), "3.0 MiB");
}

#[test]
fn form_consumes_paste_and_ime_only_when_open_preserving_lossless_terminal_input() {
    let mut host = FakeTunnelHost::with_two_hosts();
    let mut state = PortForwardState::new();
    state.derive(&mut host);

    // Panel open, form closed -> keys, paste, and IME MUST NOT be intercepted (Red Line #5).
    state.set_panel_open(true);
    assert!(!state.react_key(
        &TerminalKey::Text("c".to_owned()),
        TerminalModifiers {
            ctrl: true,
            ..TerminalModifiers::NONE
        },
        &mut host,
    ));
    assert!(!state.react_paste("hello"));
    assert!(!state.react_ime_commit("world"));

    // Open form -> paste and IME populate the active field (filtering non-digits on port fields).
    state.react_action(PortForwardAction::OpenCreateForm, &mut host);
    assert!(state.react_paste("Staging DB\n"));
    assert_eq!(state.editor().name, "Staging DB");

    state.react_action(
        PortForwardAction::FocusFormField(TunnelFormField::BindPort),
        &mut host,
    );
    state.react_action(
        PortForwardAction::FocusFormField(TunnelFormField::TargetPort),
        &mut host,
    );
    for _ in 0..4 {
        state.react_key(&TerminalKey::Backspace, TerminalModifiers::NONE, &mut host);
    }
    assert!(state.react_ime_commit("54ab32"));
    assert_eq!(state.editor().target_port, "5432");
}

#[test]
fn flow_preview_local_port_conflict_and_copy_endpoint_seams() {
    let mut host = FakeTunnelHost::with_two_hosts();
    host.tunnels.push(TunnelSpec::dynamic(
        TunnelId(2),
        HostId(10),
        "Cluster SOCKS5",
        "127.0.0.1",
        1080,
        false,
    ));

    let mut state = PortForwardState::new();
    state.derive(&mut host);

    // 1. Directional flow preview & mode hint for -L / -R / -D.
    state.react_action(PortForwardAction::OpenCreateForm, &mut host);
    assert!(
        state
            .editor()
            .flow_preview()
            .contains("本机 127.0.0.1:8080")
    );
    assert!(state.editor().flow_preview().contains("远端 127.0.0.1:80"));
    assert!(state.editor().mode_hint().contains("本地转发"));

    state.react_action(
        PortForwardAction::SetFormKind(TunnelKind::Remote),
        &mut host,
    );
    assert!(
        state
            .editor()
            .flow_preview()
            .contains("远端 127.0.0.1:8080")
    );
    assert!(state.editor().flow_preview().contains("本机 127.0.0.1:80"));
    assert!(state.editor().mode_hint().contains("远程转发"));

    state.react_action(
        PortForwardAction::SetFormKind(TunnelKind::Dynamic),
        &mut host,
    );
    assert!(
        state
            .editor()
            .flow_preview()
            .contains("本机 SOCKS5 127.0.0.1:8080")
    );
    assert!(state.editor().mode_hint().contains("动态代理"));

    // 2. Local bind-port conflict pre-check (matches 1080 on Dynamic, ignores Remote, ignores self).
    state.editor_mut().bind_port = "1080".to_owned();
    let warn = state
        .editor_local_port_conflict()
        .expect("conflict warning for duplicate local port 1080");
    assert!(warn.contains("1080"));
    assert!(warn.contains("Cluster SOCKS5"));

    // Wildcard bind address also conflicts with 127.0.0.1:1080.
    state.editor_mut().bind_addr = "0.0.0.0".to_owned();
    assert!(state.editor_local_port_conflict().is_some());

    // Remote tunnel binds on server, so local port 1080 must NOT trigger a local conflict warning.
    state.react_action(
        PortForwardAction::SetFormKind(TunnelKind::Remote),
        &mut host,
    );
    assert!(state.editor_local_port_conflict().is_none());

    // Editing the existing tunnel itself must NOT self-conflict.
    state.react_action(PortForwardAction::OpenEditForm(TunnelId(2)), &mut host);
    assert!(state.editor_local_port_conflict().is_none());

    // 3. CopyTunnelEndpoint emits AppCommand::CopyText with socks5:// for -D and host:port for -L.
    host.commands.clear();
    assert!(state.react_action(
        PortForwardAction::CopyTunnelEndpoint(TunnelId(2)),
        &mut host
    ));
    assert_eq!(state.copied_tunnel_id(), Some(TunnelId(2)));
    assert_eq!(
        host.commands,
        vec![AppCommand::CopyText {
            pane_id: app_kernel::PaneId(0),
            text: "socks5://127.0.0.1:1080".to_owned(),
        }]
    );

    host.commands.clear();
    assert!(state.react_action(
        PortForwardAction::CopyTunnelEndpoint(TunnelId(1)),
        &mut host
    ));
    assert_eq!(state.copied_tunnel_id(), Some(TunnelId(1)));
    assert_eq!(
        host.commands,
        vec![AppCommand::CopyText {
            pane_id: app_kernel::PaneId(0),
            text: "127.0.0.1:5432".to_owned(),
        }]
    );
}

#[test]
fn tunnel_command_preview_quotes_metacharacters_and_wraps_only_valid_ipv6() {
    use feature_port_forward::HostSshTarget;

    let mut host = FakeTunnelHost::with_two_hosts();
    let mut state = PortForwardState::new();
    state.derive(&mut host);
    state.react_action(PortForwardAction::OpenCreateForm, &mut host);

    let target = HostSshTarget {
        hostname: "bastion.prod.internal".to_owned(),
        user: Some("ops".to_owned()),
        port: 2222,
    };

    // Valid IPv6 addresses are wrapped in brackets and single-quoted so zsh/bash never globs '['.
    let form = state.editor_mut();
    form.kind = TunnelKind::Local;
    form.bind_addr = "::1".to_owned();
    form.bind_port = "8080".to_owned();
    form.target_host = "fe80::1".to_owned();
    form.target_port = "5432".to_owned();
    assert_eq!(
        form.tunnel_command_preview(Some(&target)),
        "ssh -N -p 2222 -L '[::1]:8080:[fe80::1]:5432' -- ops@bastion.prod.internal"
    );

    // Wildcard bind address and shell metacharacters in target_host are safely single-quoted.
    form.bind_addr = "*".to_owned();
    form.target_host = "db;id".to_owned();
    assert_eq!(
        form.tunnel_command_preview(Some(&target)),
        "ssh -N -p 2222 -L '*:8080:db;id:5432' -- ops@bastion.prod.internal"
    );

    // Missing ports use '?' and are shell-quoted so POSIX '?' never globs.
    form.bind_addr = "127.0.0.1".to_owned();
    form.bind_port.clear();
    form.target_host = "10.0.0.1".to_owned();
    form.target_port = "80".to_owned();
    assert_eq!(
        form.tunnel_command_preview(Some(&target)),
        "ssh -N -p 2222 -L '127.0.0.1:?:10.0.0.1:80' -- ops@bastion.prod.internal"
    );

    // Malformed bracketed IPv6 or arbitrary colon strings are NOT double-bracketed.
    form.bind_addr = "[::1".to_owned();
    form.bind_port = "8080".to_owned();
    form.target_host = "foo:bar".to_owned();
    let preview = form.tunnel_command_preview(Some(&target));
    assert!(!preview.contains("[[::1]"));
    assert!(!preview.contains("[foo:bar]"));

    // IPv6 copyable_endpoint wraps both plain IPv6 and zone-scoped IPv6 in brackets.
    let ipv6_socks = TunnelSpec::dynamic(TunnelId(9), HostId(10), "v6", "::1", 1080, false);
    assert_eq!(ipv6_socks.copyable_endpoint(None), "socks5://[::1]:1080");
    let ipv6_zone =
        TunnelSpec::dynamic(TunnelId(10), HostId(10), "v6z", "fe80::1%eth0", 1080, false);
    assert_eq!(
        ipv6_zone.copyable_endpoint(None),
        "socks5://[fe80::1%eth0]:1080"
    );

    // Blurring the open form stops it from hijacking terminal paste while preserving form state.
    assert!(state.captures_input());
    state.blur_form();
    assert!(state.is_form_open());
    assert!(!state.captures_input());
    assert!(!state.react_paste("should-go-to-terminal"));
}

#[test]
fn react_paste_and_ime_commit_sync_text_edit_buffers_for_sync_form_from_edits() {
    let mut host = FakeTunnelHost::with_two_hosts();
    let mut state = PortForwardState::new();
    state.derive(&mut host);
    state.set_panel_open(true);
    state.react_action(PortForwardAction::OpenCreateForm, &mut host);
    state.react_action(
        PortForwardAction::FocusFormField(TunnelFormField::Name),
        &mut host,
    );

    assert!(state.react_paste("db-"));
    assert!(state.react_ime_commit("隧道"));
    assert_eq!(
        state.editor().edit_for(TunnelFormField::Name).text,
        "db-隧道"
    );

    // Subsequent SyncFormFromEdits must preserve pasted/IME text instead of overwriting it.
    state.react_action(PortForwardAction::SyncFormFromEdits, &mut host);
    assert_eq!(state.editor().name, "db-隧道");
}
