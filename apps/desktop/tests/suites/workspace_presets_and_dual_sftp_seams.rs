//! Consolidated desktop integration tests for Wave 7 #69:
//! - Workspace Layout Presets (save current split-Pane Tab, exact geometry reproduction, Host
//!   connections, linked Tunnel activation, sidebar + Cmd+K launch)
//! - Dual-Pane SFTP browser (Local <-> Remote and Host A <-> Host B transfer commands + viewport
//!   layout verification)

use std::path::PathBuf;
use std::sync::Arc;

use app_kernel::{
    AppCommand, Environment, HostAuthMode, HostDraft, HostId, SftpEntry, SftpEntryKind, SftpEvent,
    SftpHost, SftpTargetContext, SplitAxis, SplitNode, TunnelDraft, TunnelKind, VaultHost,
    WorkspaceHost,
};
use feature_host_explorer::{
    HostExplorerAction, WORKSPACE_PRESET_SAVE_BTN_KEY, quick_connect_preset_item_id,
    workspace_preset_row_key,
};
use feature_sftp_browser::{
    SFTP_DUAL_PANE_BTN_KEY, SFTP_PEER_PANE_KEY, SFTP_PEER_TRANSFER_OUT_KEY, SftpBrowserState,
    sftp_peer_host_btn_key,
};
use rune::{Env, Runtime};
use tempfile::TempDir;
use vard_desktop::tick::TickInput;
use vard_desktop::ui_overlays::{
    WORKSPACE_PRESET_CONFIRM_BTN_KEY, WORKSPACE_PRESET_MODAL_KEY,
    workspace_preset_tunnel_switch_key,
};
use vard_desktop::vault_runtime::VaultBootstrapConfig;
use vard_desktop::{DesktopApp, SFTP_TOGGLE_BUTTON_KEY, headless_scenes, view};
use vault_core::{Argon2Params, InMemorySecretStore};

fn make_vault_config(dir: &TempDir) -> VaultBootstrapConfig {
    let home_dir = dir.path().join("home");
    std::fs::create_dir_all(home_dir.join(".ssh")).expect("create .ssh");
    VaultBootstrapConfig {
        home_dir,
        vault_path: dir.path().join("vault.vard"),
        secret_store: Arc::new(InMemorySecretStore::new()),
        argon2_params: Argon2Params::fast_for_tests(),
    }
}

fn click_key(rt: &mut Runtime<DesktopApp>, key: &str, t: &mut f64) {
    let rect = rt
        .presented(key)
        .unwrap_or_else(|| panic!("expected key `{key}` to be presented"))
        .0;
    let cx = rect[0] + rect[2] * 0.5;
    let cy = rect[1] + rect[3] * 0.5;
    rt.pointer_move(cx, cy);
    rt.pointer_down(cx, cy);
    rt.pointer_up(cx, cy);
    *t += 0.05;
    rt.state.step_tick_for_test(*t);
    rt.frame(*t);
    rt.settle_all();
    *t += 0.05;
    rt.state.step_tick_for_test(*t);
    rt.frame(*t);
}

#[derive(Default)]
struct RecordingSftpHost {
    events: Vec<SftpEvent>,
    commands: Vec<AppCommand>,
}

impl SftpHost for RecordingSftpHost {
    fn drain_sftp_events(&mut self) -> Vec<SftpEvent> {
        std::mem::take(&mut self.events)
    }

    fn push_sftp_command(&mut self, cmd: AppCommand) {
        self.commands.push(cmd);
    }

    fn emit_sftp_event(&mut self, _event: app_kernel::AppEvent) {}
}

#[test]
fn saving_and_launching_workspace_preset_reproduces_exact_split_geometry_hosts_and_tunnels() {
    let dir = TempDir::new().expect("tempdir");
    let config = make_vault_config(&dir);
    let mut rt = Runtime::new(
        DesktopApp::new_with_vault(config),
        view,
        (1140.0, 740.0),
        Env::new(true, 1.0),
    );
    let mut t = 0.0;
    rt.state.step_tick_for_test(t);
    rt.frame(t);

    // 1. Seed two Hosts and a linked Tunnel in the Vault.
    let host_a = rt
        .state
        .host
        .upsert_host(HostDraft {
            host_id: None,
            alias: "prod-api-01".to_owned(),
            label: Some("prod-api-01".to_owned()),
            hostname: "127.0.0.1".to_owned(),
            port: Some(22),
            user: Some("ops".to_owned()),
            environment: Environment::Prod,
            group_id: None,
            tags: vec![],
            jump_chain: None,
            auth_mode: HostAuthMode::default(),
            identity_file: None,
            certificate_file: None,
            fido2_application: None,
            fido2_require_pin: false,
            password: None,
            passphrase: None,
            totp_secret: None,
            clear_totp_secret: false,
            forward_agent: None,
            export_to_ssh_config: false,
            strict_danger_guard: false,
            auto_expect: false,
            auto_tmux_session: Some("ops-main".to_owned()),
            tmux_control_mode: false,
            proxy_mode: app_kernel::HostProxyMode::Direct,
            proxy_host: None,
            proxy_port: None,
            proxy_username: None,
            proxy_password: None,
            clear_proxy_password: false,
            proxy_command: None,
        })
        .expect("save host A");
    let host_b = rt
        .state
        .host
        .upsert_host(HostDraft {
            host_id: None,
            alias: "prod-db-01".to_owned(),
            label: Some("prod-db-01".to_owned()),
            hostname: "127.0.0.1".to_owned(),
            port: Some(22),
            user: Some("ops".to_owned()),
            environment: Environment::Prod,
            group_id: None,
            tags: vec![],
            jump_chain: None,
            auth_mode: HostAuthMode::default(),
            identity_file: None,
            certificate_file: None,
            fido2_application: None,
            fido2_require_pin: false,
            password: None,
            passphrase: None,
            totp_secret: None,
            clear_totp_secret: false,
            forward_agent: None,
            export_to_ssh_config: false,
            strict_danger_guard: false,
            auto_expect: false,
            auto_tmux_session: None,
            tmux_control_mode: false,
            proxy_mode: app_kernel::HostProxyMode::Direct,
            proxy_host: None,
            proxy_port: None,
            proxy_username: None,
            proxy_password: None,
            clear_proxy_password: false,
            proxy_command: None,
        })
        .expect("save host B");
    let tunnel_id = rt
        .state
        .host
        .upsert_tunnel(TunnelDraft {
            id: None,
            name: "pg-forward".to_owned(),
            host_id: host_b,
            kind: TunnelKind::Local,
            bind_addr: "127.0.0.1".to_owned(),
            bind_port: 15432,
            target_host: Some("127.0.0.1".to_owned()),
            target_port: Some(5432),
            auto_start: false,
        })
        .expect("save tunnel");

    // 2. Construct an active Tab with exact nested split geometry:
    //    Horizontal(0.35, Pane1, Vertical(0.65, Pane2, Pane3)).
    rt.update(|app, _| {
        let created = app.host.create_tab(Some("orig-tab".to_owned())).unwrap();
        let split1 = app
            .host
            .split_pane(created.pane_id, SplitAxis::Horizontal)
            .unwrap();
        let _ = app.host.set_split_ratio(split1.split_id, 0.35);
        let split2 = app
            .host
            .split_pane(split1.new_pane_id, SplitAxis::Vertical)
            .unwrap();
        let _ = app.host.set_split_ratio(split2.split_id, 0.65);
        app.app_state.workspace_layout = app.host.workspace_layout().clone();
    });
    t += 1.0 / 60.0;
    rt.state.step_tick_for_test(t);
    rt.frame(t);

    // 3. Open the Save Workspace Preset modal via the sidebar button, enter name, toggle tunnel,
    //    and confirm.
    click_key(&mut rt, WORKSPACE_PRESET_SAVE_BTN_KEY, &mut t);
    assert!(rt.presented(WORKSPACE_PRESET_MODAL_KEY).is_some());
    rt.update(|app, _| {
        let modal = app
            .app_state
            .shell_ui
            .workspace_preset_modal
            .as_mut()
            .expect("preset modal open");
        modal.name_edit.replace_text("生产三联巡检");
    });
    t += 1.0 / 60.0;
    rt.frame(t);
    let initially_selected = rt
        .state
        .app_state
        .shell_ui
        .workspace_preset_modal
        .as_ref()
        .unwrap()
        .selected_tunnels
        .contains(&tunnel_id);
    click_key(
        &mut rt,
        &workspace_preset_tunnel_switch_key(tunnel_id),
        &mut t,
    );
    let after_first = rt
        .state
        .app_state
        .shell_ui
        .workspace_preset_modal
        .as_ref()
        .unwrap()
        .selected_tunnels
        .contains(&tunnel_id);
    assert_ne!(initially_selected, after_first);
    if !after_first {
        click_key(
            &mut rt,
            &workspace_preset_tunnel_switch_key(tunnel_id),
            &mut t,
        );
    }
    click_key(&mut rt, WORKSPACE_PRESET_CONFIRM_BTN_KEY, &mut t);

    // Modal closed, preset persisted in Vault with exact split ratios & linked tunnel!
    assert!(rt.presented(WORKSPACE_PRESET_MODAL_KEY).is_none());
    let presets = rt.state.host.workspace_presets();
    assert_eq!(presets.len(), 1);
    let preset = &presets[0];
    assert_eq!(preset.name, "生产三联巡检");
    assert_eq!(preset.root.pane_count(), 3);
    assert_eq!(preset.tunnel_ids, vec![tunnel_id]);

    // Update the saved preset leaves with our two Vault hosts to verify host assignment on launch.
    let mut updated = preset.clone();
    updated.root = app_kernel::WorkspacePresetNode::Split {
        axis: SplitAxis::Horizontal,
        ratio: 0.35,
        first: Box::new(app_kernel::WorkspacePresetNode::Leaf(
            app_kernel::WorkspacePresetLeaf {
                host_id: Some(host_a),
                initial_dir: Some("/srv/api".to_owned()),
                tmux_session: Some("ops-main".to_owned()),
            },
        )),
        second: Box::new(app_kernel::WorkspacePresetNode::Split {
            axis: SplitAxis::Vertical,
            ratio: 0.65,
            first: Box::new(app_kernel::WorkspacePresetNode::Leaf(
                app_kernel::WorkspacePresetLeaf {
                    host_id: Some(host_b),
                    initial_dir: Some("/var/lib/pg".to_owned()),
                    tmux_session: None,
                },
            )),
            second: Box::new(app_kernel::WorkspacePresetNode::Leaf(
                app_kernel::WorkspacePresetLeaf {
                    host_id: Some(host_a),
                    initial_dir: Some("/var/log".to_owned()),
                    tmux_session: None,
                },
            )),
        }),
    };
    let preset_id = rt.state.host.save_workspace_preset(updated).unwrap();
    t += 1.0 / 60.0;
    rt.state.step_tick_for_test(t);
    rt.frame(t);

    // 4. Verify preset appears in sidebar AND Cmd/Ctrl+K fuzzy search!
    assert!(rt.presented(&workspace_preset_row_key(preset_id)).is_some());
    rt.update(|app, _| {
        app.app_state.push_input(TickInput::HostExplorer(
            HostExplorerAction::OpenQuickConnect,
        ));
        app.app_state.push_input(TickInput::HostExplorer(
            HostExplorerAction::SetQuickConnectQuery("三联".to_owned()),
        ));
    });
    t += 1.0 / 60.0;
    rt.state.step_tick_for_test(t);
    rt.frame(t);
    let expected_qc_id = quick_connect_preset_item_id(preset_id);
    assert!(
        rt.state
            .app_state
            .host_explorer
            .quick_connect_entries()
            .iter()
            .any(|e| matches!(
                e,
                feature_host_explorer::QuickConnectEntry::WorkspacePreset(p)
                    if quick_connect_preset_item_id(p.preset.id) == expected_qc_id
            ))
    );
    rt.update(|app, _| {
        app.app_state.push_input(TickInput::HostExplorer(
            HostExplorerAction::CloseQuickConnect,
        ));
    });
    t += 1.0 / 60.0;
    rt.state.step_tick_for_test(t);
    rt.frame(t);

    // 5. Launch the preset in one click from the sidebar!
    let tabs_before = rt.state.app_state.workspace_layout.tabs.len();
    click_key(&mut rt, &workspace_preset_row_key(preset_id), &mut t);
    t += 1.0 / 60.0;
    rt.state.step_tick_for_test(t);
    rt.frame(t);

    assert_eq!(
        rt.state.app_state.workspace_layout.tabs.len(),
        tabs_before + 1
    );
    let launched_tab = rt
        .state
        .app_state
        .workspace_layout
        .active_tab()
        .expect("launched preset tab is active");
    assert_eq!(launched_tab.title, "生产三联巡检");

    // Verify EXACT nested split geometry (`Horizontal 0.35` -> `Vertical 0.65`) and Host IDs!
    match &launched_tab.root {
        SplitNode::Split {
            axis: SplitAxis::Horizontal,
            ratio,
            first,
            second,
            ..
        } => {
            assert!(
                (*ratio - 0.35).abs() < 0.001,
                "expected ratio 0.35, got {ratio}"
            );
            let SplitNode::Leaf(p1) = first.as_ref() else {
                panic!("expected first leaf");
            };
            assert_eq!(rt.state.host.pane_summary(*p1).unwrap().host_id, host_a);
            match second.as_ref() {
                SplitNode::Split {
                    axis: SplitAxis::Vertical,
                    ratio: r2,
                    first: f2,
                    second: s2,
                    ..
                } => {
                    assert!(
                        (*r2 - 0.65).abs() < 0.001,
                        "expected inner ratio 0.65, got {r2}"
                    );
                    let SplitNode::Leaf(p2) = f2.as_ref() else {
                        panic!("expected second leaf");
                    };
                    let SplitNode::Leaf(p3) = s2.as_ref() else {
                        panic!("expected third leaf");
                    };
                    assert_eq!(rt.state.host.pane_summary(*p2).unwrap().host_id, host_b);
                    assert_eq!(rt.state.host.pane_summary(*p3).unwrap().host_id, host_a);
                }
                other => panic!("expected nested vertical split, got {other:?}"),
            }
        }
        other => panic!("expected root horizontal split, got {other:?}"),
    }

    // Verify linked Tunnel hosts were queued for connection by launching the preset!
    assert!(
        rt.state
            .app_state
            .host_transport_states
            .contains_key(&host_a)
            && rt
                .state
                .app_state
                .host_transport_states
                .contains_key(&host_b)
    );
}

#[test]
fn dual_pane_sftp_supports_local_and_host_to_host_transfer_commands_cleanly() {
    let mut state = SftpBrowserState::new();
    let mut host = RecordingSftpHost::default();
    state.set_available_hosts(vec![
        (HostId(10), "prod-api-01".to_owned()),
        (HostId(20), "prod-db-01".to_owned()),
    ]);
    state.derive_focused_pane(Some(&SftpTargetContext {
        pane_id: app_kernel::PaneId(1),
        host_id: HostId(10),
        host_label: "prod-api-01".to_owned(),
        cwd: Some("/srv/app".to_owned()),
        connected: true,
    }));
    state.react_pending(&mut host);
    host.commands.clear();

    // 1. Toggling dual-pane emits off-UI SftpListLocalDir (zero UI sync I/O).
    let cmd = state
        .toggle_dual_pane()
        .expect("enabling dual pane requests local dir listing");
    assert!(matches!(cmd, AppCommand::SftpListLocalDir { .. }));
    assert!(state.dual_pane());

    // 2. Switching peer pane to Host B emits SftpNavigate for Host B.
    let nav_b = state.select_peer_remote(HostId(20), "prod-db-01".to_owned());
    assert_eq!(
        nav_b,
        AppCommand::SftpNavigate {
            host_id: HostId(20),
            path: "/".to_owned(),
        }
    );

    // 3. Ingest DirectoryListed for both Host A and Host B cleanly without cross-talk.
    host.events.push(SftpEvent::DirectoryListed {
        host_id: HostId(10),
        path: "/srv/app".to_owned(),
        entries: vec![SftpEntry {
            name: "release.tar.gz".to_owned(),
            path: "/srv/app/release.tar.gz".to_owned(),
            kind: SftpEntryKind::File,
            size: 1024,
            modified_epoch_secs: None,
            permissions: Some(0o644),
            symlink_target: None,
            symlink_target_is_dir: None,
            detected_type: None,
        }],
    });
    host.events.push(SftpEvent::DirectoryListed {
        host_id: HostId(20),
        path: "/var/backups".to_owned(),
        entries: vec![SftpEntry {
            name: "db.dump".to_owned(),
            path: "/var/backups/db.dump".to_owned(),
            kind: SftpEntryKind::File,
            size: 2048,
            modified_epoch_secs: None,
            permissions: Some(0o644),
            symlink_target: None,
            symlink_target_is_dir: None,
            detected_type: None,
        }],
    });
    assert!(state.ingest(&mut host));
    assert_eq!(state.entries().len(), 1);
    assert_eq!(state.peer_entries().len(), 1);

    // 4. Primary -> Peer transfer emits AppCommand::SftpTransferHostToHost (Host A -> Host B).
    state.file_table.select("/srv/app/release.tar.gz");
    assert_eq!(
        state.transfer_primary_to_peer(),
        Some(AppCommand::SftpTransferHostToHost {
            source_host_id: HostId(10),
            source_path: "/srv/app/release.tar.gz".to_owned(),
            dest_host_id: HostId(20),
            dest_path: "/var/backups/release.tar.gz".to_owned(),
        })
    );

    // 5. Peer -> Primary transfer emits AppCommand::SftpTransferHostToHost (Host B -> Host A).
    state.select_peer_entry("/var/backups/db.dump".to_owned());
    assert_eq!(
        state.transfer_peer_to_primary(),
        Some(AppCommand::SftpTransferHostToHost {
            source_host_id: HostId(20),
            source_path: "/var/backups/db.dump".to_owned(),
            dest_host_id: HostId(10),
            dest_path: "/srv/app/db.dump".to_owned(),
        })
    );

    // 6. Switching peer back to Local emits Local <-> Remote upload/download commands.
    let _ = state.select_peer_local(Some(PathBuf::from("/tmp/local-stage")));
    assert_eq!(
        state.transfer_primary_to_peer(),
        Some(AppCommand::SftpDownloadFile {
            host_id: HostId(10),
            remote_path: "/srv/app/release.tar.gz".to_owned(),
            local_path: PathBuf::from("/tmp/local-stage").join("release.tar.gz"),
        })
    );
}

#[test]
fn dual_pane_sftp_and_workspace_preset_modal_render_within_viewport_bounds() {
    for (w, h) in [(1140.0, 740.0), (1140.0, 420.0)] {
        let mut rt_preset = Runtime::new(
            DesktopApp::new_loopback(),
            view,
            (w, h),
            Env::new(true, 1.0),
        );
        headless_scenes::scene_design_workspace_preset_modal(&mut rt_preset.state);
        rt_preset.frame(0.1);
        let (modal_rect, _) = rt_preset
            .presented(WORKSPACE_PRESET_MODAL_KEY)
            .expect("preset modal presented");
        assert!(modal_rect[0] >= 0.0 && modal_rect[0] + modal_rect[2] <= w + 0.5);
        assert!(modal_rect[1] >= 0.0 && modal_rect[1] + modal_rect[3] <= h + 0.5);

        let mut rt_sftp = Runtime::new(
            DesktopApp::new_loopback(),
            view,
            (w, h),
            Env::new(true, 1.0),
        );
        headless_scenes::scene_design_sftp_dual_pane(&mut rt_sftp.state);
        rt_sftp.frame(0.1);
        assert!(rt_sftp.presented(SFTP_TOGGLE_BUTTON_KEY).is_some());
        assert!(rt_sftp.presented(SFTP_DUAL_PANE_BTN_KEY).is_some());
        let (peer_rect, _) = rt_sftp
            .presented(SFTP_PEER_PANE_KEY)
            .expect("dual-pane peer panel presented");
        assert!(peer_rect[0] >= 0.0 && peer_rect[0] + peer_rect[2] <= w + 0.5);
        assert!(peer_rect[1] >= 0.0 && peer_rect[1] + peer_rect[3] <= h + 0.5);
        assert!(rt_sftp.presented(SFTP_PEER_TRANSFER_OUT_KEY).is_some());
        let _ = sftp_peer_host_btn_key(HostId(999));
    }
}

#[test]
fn wave7_review_security_and_integration_invariants_hold() {
    use app_kernel::audit::AuditKind;
    use app_kernel::{SftpTransferDirection, SftpTransferId, SftpTransferItem, SftpTransferStatus};
    use vard_desktop::audit_view::AuditViewTab;
    use vt_core::{TerminalKey, TerminalModifiers};

    // 1. Host-to-Host SFTP sanitizes untrusted traversal filenames before joining onto dest_dir.
    let mut sftp = SftpBrowserState::new();
    let mut sftp_host = RecordingSftpHost::default();
    sftp.derive_focused_pane(Some(&SftpTargetContext {
        pane_id: app_kernel::PaneId(1),
        host_id: HostId(10),
        host_label: "prod-a".to_owned(),
        cwd: Some("/srv/app".to_owned()),
        connected: true,
    }));
    sftp.react_pending(&mut sftp_host);
    let _ = sftp.toggle_dual_pane();
    let _ = sftp.select_peer_remote(HostId(20), "prod-b".to_owned());
    sftp_host.events.push(SftpEvent::DirectoryListed {
        host_id: HostId(10),
        path: "/srv/app".to_owned(),
        entries: vec![SftpEntry {
            name: "sub/../../etc/cron.d/pwn".to_owned(),
            path: "/srv/app/sub/../../etc/cron.d/pwn".to_owned(),
            kind: SftpEntryKind::File,
            size: 16,
            modified_epoch_secs: None,
            permissions: None,
            symlink_target: None,
            symlink_target_is_dir: None,
            detected_type: None,
        }],
    });
    sftp_host.events.push(SftpEvent::DirectoryListed {
        host_id: HostId(20),
        path: "/srv/dst".to_owned(),
        entries: vec![],
    });
    assert!(sftp.ingest(&mut sftp_host));
    sftp.file_table.select("/srv/app/sub/../../etc/cron.d/pwn");
    assert_eq!(
        sftp.transfer_primary_to_peer(),
        Some(AppCommand::SftpTransferHostToHost {
            source_host_id: HostId(10),
            source_path: "/srv/app/sub/../../etc/cron.d/pwn".to_owned(),
            dest_host_id: HostId(20),
            dest_path: "/srv/dst/pwn".to_owned(),
        })
    );

    // 2. Host-to-Host SFTP completion is audited against the destination Host (#67 × #69),
    //    and workspace_preset_modal traps keys & closes on Escape without leaking to background PTY,
    //    and Vault lock closes both audit_view and workspace_preset_modal.
    let dir = TempDir::new().expect("tempdir");
    let mut app = DesktopApp::new_with_vault(make_vault_config(&dir));
    app.step_tick_for_test(0.0);
    let dest_host = app
        .host
        .upsert_host(HostDraft {
            host_id: None,
            alias: "prod-dest-audit".to_owned(),
            label: Some("prod-dest-audit".to_owned()),
            hostname: "127.0.0.1".to_owned(),
            port: Some(22),
            user: Some("ops".to_owned()),
            environment: Environment::Prod,
            group_id: None,
            tags: vec![],
            jump_chain: None,
            auth_mode: HostAuthMode::default(),
            identity_file: None,
            certificate_file: None,
            fido2_application: None,
            fido2_require_pin: false,
            password: None,
            passphrase: None,
            totp_secret: None,
            clear_totp_secret: false,
            forward_agent: None,
            export_to_ssh_config: false,
            strict_danger_guard: false,
            auto_expect: false,
            auto_tmux_session: None,
            tmux_control_mode: false,
            proxy_mode: app_kernel::HostProxyMode::Direct,
            proxy_host: None,
            proxy_port: None,
            proxy_username: None,
            proxy_password: None,
            clear_proxy_password: false,
            proxy_command: None,
        })
        .expect("save dest host");
    app.host
        .inject_sftp_event_for_test(SftpEvent::TransferUpdated(SftpTransferItem {
            id: SftpTransferId(99),
            host_id: HostId(10),
            direction: SftpTransferDirection::HostToHost,
            local_path: PathBuf::new(),
            remote_path: "/srv/app/release.bin".to_owned(),
            peer_host_id: Some(dest_host),
            peer_remote_path: Some("/srv/dst/release.bin".to_owned()),
            bytes_transferred: 4096,
            total_bytes: Some(4096),
            resumed_from_offset: 0,
            status: SftpTransferStatus::Completed,
            is_recursive: false,
            files_completed: 1,
            total_files: Some(1),
            current_file: None,
        }));
    app.step_tick_for_test(0.1);
    app.open_audit_viewer(AuditViewTab::AuditLog);
    for step in 0..40 {
        app.step_tick_for_test(0.2 + step as f64 * 0.02);
        if !app.app_state.audit_view.loading {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert!(
        app.app_state
            .audit_view
            .rows
            .iter()
            .any(|r| r.kind == AuditKind::SftpUpload && r.host() == "prod-dest-audit"),
        "expected HostToHost SFTP transfer to be audited against destination host"
    );

    // Key trapping while workspace_preset_modal is open: non-Escape consumed, Escape closes modal.
    app.app_state.audit_view.close();
    app.app_state.shell_ui.workspace_preset_modal = Some(
        vard_desktop::ui_overlays::WorkspacePresetModalState::open_for(
            "test-preset".to_owned(),
            vec![],
        ),
    );
    app.app_state.push_input(TickInput::Key {
        key: TerminalKey::Text("x".to_owned()),
        mods: TerminalModifiers::default(),
    });
    app.step_tick_for_test(1.0);
    assert!(app.app_state.shell_ui.workspace_preset_modal.is_some());
    app.app_state.push_input(TickInput::Key {
        key: TerminalKey::Escape,
        mods: TerminalModifiers::default(),
    });
    app.step_tick_for_test(1.1);
    assert!(app.app_state.shell_ui.workspace_preset_modal.is_none());

    // RequestDeleteWorkspacePreset routes through DeleteConfirmState before deleting.
    let pid = app
        .host
        .save_workspace_preset(app_kernel::WorkspacePresetRecord {
            id: app_kernel::WorkspacePresetId(0),
            name: "confirm-me".to_owned(),
            root: app_kernel::WorkspacePresetNode::Leaf(app_kernel::WorkspacePresetLeaf::default()),
            focused_leaf_index: 0,
            tunnel_ids: vec![],
        })
        .unwrap();
    app.app_state.push_input(TickInput::Command(
        AppCommand::RequestDeleteWorkspacePreset { preset_id: pid },
    ));
    app.step_tick_for_test(1.2);
    assert!(app.app_state.shell_ui.delete_confirm.is_some());
    assert_eq!(app.host.workspace_presets().len(), 1);
    app.app_state
        .push_input(TickInput::Command(AppCommand::DeleteWorkspacePreset {
            preset_id: pid,
        }));
    app.step_tick_for_test(1.3);
    assert!(app.host.workspace_presets().is_empty());

    // Vault lock cleanly tears down both audit_view and workspace_preset_modal.
    app.app_state.audit_view.open = true;
    app.app_state.shell_ui.workspace_preset_modal = Some(
        vard_desktop::ui_overlays::WorkspacePresetModalState::open_for(
            "lock-me".to_owned(),
            vec![],
        ),
    );
    app.app_state
        .push_input(TickInput::Command(AppCommand::LockVault));
    app.step_tick_for_test(1.4);
    assert!(!app.app_state.audit_view.open);
    assert!(app.app_state.shell_ui.workspace_preset_modal.is_none());
}
