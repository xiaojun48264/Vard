use std::fs;
use std::sync::Arc;

use app_kernel::{AppCommand, Environment, HostId, OpenHostTarget, TabId};
use rune::{Env, Runtime};
use tempfile::TempDir;
use vard_desktop::tick::TickInput;
use vard_desktop::ui_overlays::{RightDrawerTab, SETTINGS_SYNC_RIGHT_DRAWER_TOGGLE_KEY};
use vard_desktop::vault_runtime::VaultBootstrapConfig;
use vard_desktop::{
    DesktopApp, RIGHT_DRAWER_CLOSE_BTN_KEY, RIGHT_DRAWER_KEY, SETTINGS_TRIGGER_BUTTON_KEY,
    SFTP_TOGGLE_BUTTON_KEY, SNIPPETS_TOGGLE_BUTTON_KEY, TUNNELS_TOGGLE_BUTTON_KEY, on_key, view,
};
use vault_core::{Argon2Params, InMemorySecretStore, VaultHostEntry, VaultSession};

fn build_seeded_runtime(
    win_w: f32,
    win_h: f32,
) -> (TempDir, VaultBootstrapConfig, Runtime<DesktopApp>) {
    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("home");
    fs::create_dir_all(home_dir.join(".ssh")).expect("create .ssh");

    let vault_path = tmp.path().join("vault.vard");
    let secret_store = Arc::new(InMemorySecretStore::new());
    {
        let mut session =
            VaultSession::init_default(&vault_path, secret_store.clone(), 0.0).expect("init vault");
        session
            .data_mut()
            .expect("unlocked")
            .hosts
            .push(VaultHostEntry {
                id: HostId(1),
                alias: "dev-box-01".to_owned(),
                label: Some("Dev Box 01".to_owned()),
                hostname: "127.0.0.1".to_owned(),
                // Use an unbound port so a developer's local/WSL2 sshd on :22 never pops a real TOFU modal.
                port: Some(1),
                user: Some("dev".to_owned()),
                environment: Environment::Dev,
                group_id: None,
                tags: Vec::new(),
                jump_chain: None,
                auth_mode: None,
                identity_file: None,
                certificate_file: None,
                fido2_application: None,
                fido2_require_pin: false,
                password: None,
                passphrase: None,
                totp_secret: None,
                forward_agent: None,
                export_to_ssh_config: false,
                strict_danger_guard: false,
                auto_expect: false,
                auto_tmux_session: None,
                tmux_control_mode: false,
                proxy: None,
                auto_record_session: None,
            });
        session.save().expect("save vault");
    }

    let cfg = VaultBootstrapConfig {
        vault_path,
        home_dir,
        secret_store,
        argon2_params: Argon2Params::fast_for_tests(),
    };

    let rt = build_runtime_from_config(cfg.clone(), win_w, win_h);
    (tmp, cfg, rt)
}

fn build_runtime_from_config(
    cfg: VaultBootstrapConfig,
    win_w: f32,
    win_h: f32,
) -> Runtime<DesktopApp> {
    let mut rt = Runtime::new(
        DesktopApp::new_with_vault(cfg),
        view,
        (win_w, win_h),
        Env::new(true, 1.0),
    );
    rt.on_key = Some(on_key);
    rt.update(|app, _tx| {
        app.step_tick_for_test(0.0);
    });
    rt.frame(0.0);
    rt.settle_all();
    rt
}

fn click_and_settle(rt: &mut Runtime<DesktopApp>, key: &str, t: &mut f64) {
    let rect = rt
        .presented(key)
        .unwrap_or_else(|| panic!("expected key `{key}` to be presented"))
        .0;
    let cx = rect[0] + rect[2] * 0.5;
    let cy = rect[1] + rect[3] * 0.5;
    *t += 0.05;
    rt.pointer_move(cx, cy);
    rt.pointer_down(cx, cy);
    rt.pointer_up(cx, cy);
    rt.frame(*t);
    rt.update(|app, _tx| {
        app.step_tick_for_test(*t);
    });
    *t += 0.05;
    rt.frame(*t);
    rt.settle_all();
    *t += 0.05;
    rt.frame(*t);
}

fn send_command_and_settle(rt: &mut Runtime<DesktopApp>, cmd: AppCommand, t: &mut f64) {
    *t += 0.05;
    rt.update(|app, _tx| {
        app.app_state.push_input(TickInput::Command(cmd));
        app.step_tick_for_test(*t);
    });
    rt.frame(*t);
    rt.settle_all();
    *t += 0.05;
    rt.frame(*t);
}

#[test]
fn per_tab_right_drawer_isolates_tabs_shares_width_and_close_button_works() {
    let (_tmp, _cfg, mut rt) = build_seeded_runtime(1360.0, 752.0);
    let mut t = 0.1;

    let tab_a = rt.state.app_state.active_tab_id();
    assert_eq!(rt.state.app_state.shell_ui.right_drawer_tab, None);
    assert!(!rt.state.app_state.sftp_inspector.is_open());

    // Create Tab B, then switch back to Tab A.
    send_command_and_settle(
        &mut rt,
        AppCommand::CreateTab {
            title: Some("Tab B".to_owned()),
        },
        &mut t,
    );
    let tab_b = rt.state.app_state.active_tab_id();
    assert_ne!(tab_a, tab_b);
    send_command_and_settle(&mut rt, AppCommand::SwitchTab(tab_a), &mut t);
    assert_eq!(rt.state.app_state.active_tab_id(), tab_a);

    // Open SFTP on Tab A via top-bar button and set a custom shared drawer width.
    click_and_settle(&mut rt, SFTP_TOGGLE_BUTTON_KEY, &mut t);
    assert_eq!(
        rt.state.app_state.shell_ui.right_drawer_tab,
        Some(RightDrawerTab::Sftp)
    );
    assert!(rt.state.app_state.sftp.panel_open());
    assert!(rt.state.app_state.sftp_inspector.is_open());
    assert!(rt.presented(RIGHT_DRAWER_KEY).is_some());

    rt.update(|app, _tx| {
        app.app_state.sftp_inspector.set_width(440.0);
    });
    t += 0.05;
    rt.frame(t);

    // Switch to Tab B -> drawer must collapse because Tab B has no drawer open.
    send_command_and_settle(&mut rt, AppCommand::SwitchTab(tab_b), &mut t);
    assert_eq!(rt.state.app_state.shell_ui.right_drawer_tab, None);
    assert!(!rt.state.app_state.sftp.panel_open());
    assert!(!rt.state.app_state.sftp_inspector.is_open());

    // Open Tunnels on Tab B -> global drawer width must remain 440.0.
    click_and_settle(&mut rt, TUNNELS_TOGGLE_BUTTON_KEY, &mut t);
    assert_eq!(
        rt.state.app_state.shell_ui.right_drawer_tab,
        Some(RightDrawerTab::Tunnels)
    );
    assert!(rt.state.app_state.port_forward.is_panel_open());
    assert!(!rt.state.app_state.sftp.panel_open());
    assert!(rt.state.app_state.sftp_inspector.is_open());
    assert!(
        (rt.state.app_state.sftp_inspector.width() - 440.0).abs() < 1.0,
        "drawer width must be shared globally across Tabs"
    );

    // Create Tab C while Tab B has Tunnels open -> Tab C must start collapsed.
    send_command_and_settle(
        &mut rt,
        AppCommand::CreateTab {
            title: Some("Tab C".to_owned()),
        },
        &mut t,
    );
    let tab_c = rt.state.app_state.active_tab_id();
    assert_ne!(tab_c, tab_a);
    assert_ne!(tab_c, tab_b);
    assert_eq!(rt.state.app_state.shell_ui.right_drawer_tab, None);
    assert!(!rt.state.app_state.port_forward.is_panel_open());
    assert!(!rt.state.app_state.sftp_inspector.is_open());

    // Switch A -> B -> C and verify each Tab restores its independent drawer state & shared width.
    send_command_and_settle(&mut rt, AppCommand::SwitchTab(tab_a), &mut t);
    assert_eq!(
        rt.state.app_state.shell_ui.right_drawer_tab,
        Some(RightDrawerTab::Sftp)
    );
    assert!(rt.state.app_state.sftp.panel_open());
    assert!(rt.state.app_state.sftp_inspector.is_open());
    assert!((rt.state.app_state.sftp_inspector.width() - 440.0).abs() < 1.0);

    send_command_and_settle(&mut rt, AppCommand::SwitchTab(tab_b), &mut t);
    assert_eq!(
        rt.state.app_state.shell_ui.right_drawer_tab,
        Some(RightDrawerTab::Tunnels)
    );
    assert!(rt.state.app_state.port_forward.is_panel_open());
    assert!(rt.state.app_state.sftp_inspector.is_open());
    assert!((rt.state.app_state.sftp_inspector.width() - 440.0).abs() < 1.0);

    send_command_and_settle(&mut rt, AppCommand::SwitchTab(tab_c), &mut t);
    assert_eq!(rt.state.app_state.shell_ui.right_drawer_tab, None);
    assert!(!rt.state.app_state.sftp_inspector.is_open());

    // Open Snippets on Tab C, then switch back to Tab A and click the drawer close button (`X`).
    click_and_settle(&mut rt, SNIPPETS_TOGGLE_BUTTON_KEY, &mut t);
    assert_eq!(
        rt.state.app_state.shell_ui.right_drawer_tab,
        Some(RightDrawerTab::Snippets)
    );
    assert!(rt.state.app_state.snippets.panel_open());

    send_command_and_settle(&mut rt, AppCommand::SwitchTab(tab_a), &mut t);
    assert_eq!(
        rt.state.app_state.shell_ui.right_drawer_tab,
        Some(RightDrawerTab::Sftp)
    );
    click_and_settle(&mut rt, RIGHT_DRAWER_CLOSE_BTN_KEY, &mut t);
    assert_eq!(
        rt.state.app_state.shell_ui.right_drawer_tab, None,
        "clicking right-drawer close button must close drawer instead of re-opening it"
    );
    assert!(!rt.state.app_state.sftp.panel_open());
    assert!(!rt.state.app_state.sftp_inspector.is_open());

    // Closing Tab B must clean up its stored drawer state and leave Tab C intact.
    send_command_and_settle(&mut rt, AppCommand::SwitchTab(tab_b), &mut t);
    assert_eq!(
        rt.state.app_state.shell_ui.right_drawer_tab,
        Some(RightDrawerTab::Tunnels)
    );
    send_command_and_settle(&mut rt, AppCommand::CloseTab(tab_b), &mut t);
    assert!(
        !rt.state
            .app_state
            .shell_ui
            .per_tab_right_drawer
            .contains_key(&tab_b),
        "closing a Tab must discard its stored per-Tab right-drawer state"
    );
    // Switch to Tab C -> still has Snippets; Tab A -> still closed.
    send_command_and_settle(&mut rt, AppCommand::SwitchTab(tab_c), &mut t);
    assert_eq!(
        rt.state.app_state.shell_ui.right_drawer_tab,
        Some(RightDrawerTab::Snippets)
    );
    send_command_and_settle(&mut rt, AppCommand::SwitchTab(tab_a), &mut t);
    assert_eq!(rt.state.app_state.shell_ui.right_drawer_tab, None);
    assert!(!rt.state.app_state.sftp_inspector.is_open());
}

#[test]
fn opening_host_in_new_tab_starts_right_drawer_collapsed_while_split_preserves_drawer() {
    let (_tmp, _cfg, mut rt) = build_seeded_runtime(1360.0, 752.0);
    let mut t = 0.1;

    let tab_a: TabId = rt.state.app_state.active_tab_id();
    click_and_settle(&mut rt, SFTP_TOGGLE_BUTTON_KEY, &mut t);
    assert_eq!(
        rt.state.app_state.shell_ui.right_drawer_tab,
        Some(RightDrawerTab::Sftp)
    );

    // Splitting inside Tab A preserves Tab A's open SFTP drawer.
    send_command_and_settle(
        &mut rt,
        AppCommand::OpenHostPane {
            host_id: HostId(1),
            target: OpenHostTarget::CurrentTabSplit,
        },
        &mut t,
    );
    assert_eq!(rt.state.app_state.active_tab_id(), tab_a);
    assert_eq!(
        rt.state.app_state.shell_ui.right_drawer_tab,
        Some(RightDrawerTab::Sftp)
    );

    // Opening a Host in a NewTab starts with the right drawer collapsed.
    send_command_and_settle(
        &mut rt,
        AppCommand::OpenHostPane {
            host_id: HostId(1),
            target: OpenHostTarget::NewTab,
        },
        &mut t,
    );
    let tab_new = rt.state.app_state.active_tab_id();
    assert_ne!(tab_new, tab_a);
    assert_eq!(rt.state.app_state.shell_ui.right_drawer_tab, None);
    assert!(!rt.state.app_state.sftp_inspector.is_open());

    // Returning to Tab A restores SFTP.
    send_command_and_settle(&mut rt, AppCommand::SwitchTab(tab_a), &mut t);
    assert_eq!(
        rt.state.app_state.shell_ui.right_drawer_tab,
        Some(RightDrawerTab::Sftp)
    );
    assert!(rt.state.app_state.sftp_inspector.is_open());
}

#[test]
fn settings_sync_right_drawer_toggle_propagates_diverges_and_persists_across_restart() {
    let (_tmp, cfg, mut rt) = build_seeded_runtime(1360.0, 752.0);
    let mut t = 0.1;

    assert!(
        !rt.state
            .app_state
            .vault_status
            .sync_right_drawer_across_tabs,
        "cross-Tab right drawer sync must default to false"
    );

    let tab_a = rt.state.app_state.active_tab_id();
    send_command_and_settle(
        &mut rt,
        AppCommand::CreateTab {
            title: Some("Tab B".to_owned()),
        },
        &mut t,
    );
    let tab_b = rt.state.app_state.active_tab_id();
    send_command_and_settle(&mut rt, AppCommand::SwitchTab(tab_a), &mut t);

    // Open SFTP on Tab A; confirm Tab B is collapsed when sync is off.
    click_and_settle(&mut rt, SFTP_TOGGLE_BUTTON_KEY, &mut t);
    assert_eq!(
        rt.state.app_state.shell_ui.right_drawer_tab,
        Some(RightDrawerTab::Sftp)
    );

    // Open Settings -> Appearance and enable "右侧面板跨标签同步".
    click_and_settle(&mut rt, SETTINGS_TRIGGER_BUTTON_KEY, &mut t);
    assert!(
        rt.presented(SETTINGS_SYNC_RIGHT_DRAWER_TOGGLE_KEY)
            .is_some(),
        "Settings -> Appearance must render the right-drawer sync toggle"
    );
    click_and_settle(&mut rt, SETTINGS_SYNC_RIGHT_DRAWER_TOGGLE_KEY, &mut t);
    assert!(
        rt.state
            .app_state
            .vault_status
            .sync_right_drawer_across_tabs,
        "clicking toggle must enable sync_right_drawer_across_tabs"
    );
    rt.update(|app, _tx| {
        app.app_state.shell_ui.settings_open = false;
    });
    t += 0.05;
    rt.frame(t);
    rt.settle_all();

    // Switching to Tab B must immediately keep Tab A's active SFTP drawer open globally.
    send_command_and_settle(&mut rt, AppCommand::SwitchTab(tab_b), &mut t);
    assert_eq!(
        rt.state.app_state.shell_ui.right_drawer_tab,
        Some(RightDrawerTab::Sftp)
    );
    assert!(rt.state.app_state.sftp.panel_open());
    assert!(rt.state.app_state.sftp_inspector.is_open());

    // Switching Tab B to Tunnels must propagate to Tab A and to newly created Tab C.
    click_and_settle(&mut rt, TUNNELS_TOGGLE_BUTTON_KEY, &mut t);
    assert_eq!(
        rt.state.app_state.shell_ui.right_drawer_tab,
        Some(RightDrawerTab::Tunnels)
    );
    send_command_and_settle(&mut rt, AppCommand::SwitchTab(tab_a), &mut t);
    assert_eq!(
        rt.state.app_state.shell_ui.right_drawer_tab,
        Some(RightDrawerTab::Tunnels)
    );
    send_command_and_settle(
        &mut rt,
        AppCommand::CreateTab {
            title: Some("Tab C".to_owned()),
        },
        &mut t,
    );
    let tab_c = rt.state.app_state.active_tab_id();
    assert_eq!(
        rt.state.app_state.shell_ui.right_drawer_tab,
        Some(RightDrawerTab::Tunnels)
    );

    // Disable sync via Settings -> Appearance: existing Tabs start from current state (Tunnels)
    // and diverge independently thereafter.
    click_and_settle(&mut rt, SETTINGS_TRIGGER_BUTTON_KEY, &mut t);
    click_and_settle(&mut rt, SETTINGS_SYNC_RIGHT_DRAWER_TOGGLE_KEY, &mut t);
    assert!(
        !rt.state
            .app_state
            .vault_status
            .sync_right_drawer_across_tabs
    );
    rt.update(|app, _tx| {
        app.app_state.shell_ui.settings_open = false;
    });
    t += 0.05;
    rt.frame(t);
    rt.settle_all();

    assert_eq!(
        rt.state.app_state.shell_ui.right_drawer_tab,
        Some(RightDrawerTab::Tunnels)
    );
    send_command_and_settle(&mut rt, AppCommand::SwitchTab(tab_a), &mut t);
    assert_eq!(
        rt.state.app_state.shell_ui.right_drawer_tab,
        Some(RightDrawerTab::Tunnels)
    );
    // Close drawer on Tab A -> Tab C must retain Tunnels independently.
    click_and_settle(&mut rt, RIGHT_DRAWER_CLOSE_BTN_KEY, &mut t);
    assert_eq!(rt.state.app_state.shell_ui.right_drawer_tab, None);
    send_command_and_settle(&mut rt, AppCommand::SwitchTab(tab_c), &mut t);
    assert_eq!(
        rt.state.app_state.shell_ui.right_drawer_tab,
        Some(RightDrawerTab::Tunnels)
    );

    // Creating a new Tab D while sync is OFF starts collapsed.
    send_command_and_settle(
        &mut rt,
        AppCommand::CreateTab {
            title: Some("Tab D".to_owned()),
        },
        &mut t,
    );
    assert_eq!(rt.state.app_state.shell_ui.right_drawer_tab, None);

    // Re-enable sync, allow Phase 4 debounced Vault persist (0.5s) to flush to disk, and restart.
    click_and_settle(&mut rt, SETTINGS_TRIGGER_BUTTON_KEY, &mut t);
    click_and_settle(&mut rt, SETTINGS_SYNC_RIGHT_DRAWER_TOGGLE_KEY, &mut t);
    assert!(
        rt.state
            .app_state
            .vault_status
            .sync_right_drawer_across_tabs
    );

    // Advance past 0.5s debounce and let background PersistWorker complete atomic write.
    t += 1.0;
    rt.update(|app, _tx| {
        app.step_tick_for_test(t);
    });
    for _ in 0..40 {
        std::thread::sleep(std::time::Duration::from_millis(25));
        t += 0.05;
        rt.update(|app, _tx| {
            app.step_tick_for_test(t);
        });
        if let Ok(reopened) = VaultSession::open(&cfg.vault_path, cfg.secret_store.clone(), t)
            && reopened
                .data()
                .is_ok_and(|d| d.settings.sync_right_drawer_across_tabs)
        {
            break;
        }
    }
    drop(rt);

    // Fresh DesktopApp boot with the persisted Vault must restore sync = true.
    let mut rt2 = build_runtime_from_config(cfg, 1360.0, 752.0);
    let mut t2 = 0.1;
    assert!(
        rt2.state
            .app_state
            .vault_status
            .sync_right_drawer_across_tabs,
        "persisted sync_right_drawer_across_tabs = true must be restored across restart"
    );

    click_and_settle(&mut rt2, SFTP_TOGGLE_BUTTON_KEY, &mut t2);
    assert_eq!(
        rt2.state.app_state.shell_ui.right_drawer_tab,
        Some(RightDrawerTab::Sftp)
    );
    send_command_and_settle(
        &mut rt2,
        AppCommand::CreateTab {
            title: Some("Tab 2".to_owned()),
        },
        &mut t2,
    );
    assert_eq!(
        rt2.state.app_state.shell_ui.right_drawer_tab,
        Some(RightDrawerTab::Sftp),
        "with persisted sync enabled, newly created Tab must keep active drawer open"
    );
}
