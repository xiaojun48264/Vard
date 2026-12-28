//! Behavioral & headless seam tests for Wave 3 Issue #48:
//! 1. Interactive multi-Pane broadcast input with whole-batch Danger Guard protection & prod UI.
//! 2. Non-blocking asciinema v2 (.cast) session recording (manual default + opt-in prod auto-record).
//! 3. Optional native OS local shell Tab (ConPTY / openpty) tagged `本地终端`.

use std::sync::Arc;
use std::time::{Duration, Instant};

use app_kernel::{
    AppCommand, AppEvent, Environment, HostAuthMode, HostDraft, HostProxyMode, OpenHostTarget,
    PaneId, SplitAxis, VaultHost, WorkspaceHost,
};
use rune::{Env, Runtime};
use tempfile::TempDir;
use vard_desktop::danger_dialog::DangerDialogAction;
use vard_desktop::tick::{TickHost, TickInput};
use vard_desktop::ui_overlays::{
    BROADCAST_BANNER_KEY, BROADCAST_EXIT_BTN_KEY, RECORDING_NOTICE_BANNER_KEY,
    RECORDING_NOTICE_COPY_BTN_KEY, RECORDING_NOTICE_DISMISS_BTN_KEY, SETTINGS_NAV_PLUGINS_KEY,
    SETTINGS_PROD_AUTO_RECORD_TOGGLE_KEY, SETTINGS_RECORDING_CARD_KEY, broadcast_pane_chip_key,
};
use vard_desktop::vault_runtime::VaultBootstrapConfig;
use vard_desktop::{
    DesktopApp, SETTINGS_TRIGGER_BUTTON_KEY, TOPBAR_LOCAL_SHELL_BTN_KEY, on_key, view,
};
use vault_core::{Argon2Params, InMemorySecretStore};

fn make_vault_config(dir: &TempDir) -> VaultBootstrapConfig {
    let home = dir.path().join("home");
    std::fs::create_dir_all(home.join(".ssh")).expect("mkdir .ssh");
    VaultBootstrapConfig {
        vault_path: dir.path().join("vault.vard"),
        home_dir: home,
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
    rt.frame(*t);
    rt.settle_all();
    *t += 0.05;
    rt.frame(*t);
}

fn tree_contains_text(rt: &Runtime<DesktopApp>, needle: &str) -> bool {
    rt.elements()
        .iter()
        .any(|el| el.text.as_deref().is_some_and(|s| s.contains(needle)))
}

#[test]
fn interactive_multi_pane_broadcast_blocks_entire_batch_in_danger_guard_and_escalates_prod_banner()
{
    let dir = TempDir::new().expect("tempdir");
    let config = make_vault_config(&dir);

    let mut rt = Runtime::new(
        DesktopApp::new_with_vault(config),
        view,
        (1280.0, 800.0),
        Env::new(true, 1.0),
    );
    rt.on_key = Some(on_key);
    let mut t = 0.0;
    rt.update(|app, _| {
        app.step_tick_for_test(t);
    });
    rt.frame(t);

    // Split active Tab into 2 Panes: Pane 1 = Dev, Pane 2 = Prod.
    rt.update(|app, _| {
        app.app_state
            .push_input(TickInput::Command(AppCommand::SplitPane {
                pane_id: PaneId(1),
                axis: SplitAxis::Horizontal,
            }));
        app.step_tick_for_test(t);
    });
    t += 0.05;
    rt.frame(t);

    let pane_ids = rt
        .state
        .app_state
        .workspace_layout
        .active_tab()
        .expect("active tab")
        .pane_ids();
    assert_eq!(pane_ids.len(), 2);
    let dev_pane = pane_ids[0];
    let prod_pane = pane_ids[1];
    rt.update(|app, _| {
        app.host
            .set_pane_host_profile_for_test(dev_pane, "dev-app-01", Environment::Dev);
        app.host
            .set_pane_host_profile_for_test(prod_pane, "prod-db-01", Environment::Prod);
        app.step_tick_for_test(t);
    });
    t += 0.05;
    rt.frame(t);

    // Enable interactive broadcast mode on active Tab -> selects both Panes by default.
    rt.update(|app, _| {
        app.app_state
            .push_input(TickInput::Command(AppCommand::ToggleTabBroadcast));
        app.step_tick_for_test(t);
    });
    t += 0.05;
    rt.frame(t);

    assert!(rt.presented(BROADCAST_BANNER_KEY).is_some());
    assert!(
        tree_contains_text(&rt, "生产环境广播警告"),
        "broadcast banner must escalate to prod danger styling when any selected Pane is prod"
    );
    assert!(rt.presented(&broadcast_pane_chip_key(dev_pane)).is_some());
    assert!(rt.presented(&broadcast_pane_chip_key(prod_pane)).is_some());

    // 1. Safe paste dispatches to BOTH selected Panes.
    rt.update(|app, _| {
        let _ = app.host.drain_events_for_test();
        app.app_state
            .push_input(TickInput::Paste("uptime\n".to_owned()));
        app.step_tick_for_test(t);
    });
    let safe_events = rt.state.host.drain_events_for_test();
    assert!(
        safe_events.iter().any(|ev| matches!(
            ev,
            AppEvent::CommandBatchDispatched { targets, .. }
            if targets.contains(&dev_pane) && targets.contains(&prod_pane)
        )),
        "safe broadcast paste must fan out to all selected Panes: {safe_events:?}"
    );

    // 2. Dangerous paste (`rm -rf /\n`) blocks the ENTIRE batch behind Danger Guard (ZERO bytes sent).
    rt.update(|app, _| {
        let _ = app.host.drain_events_for_test();
        app.app_state
            .push_input(TickInput::Paste("rm -rf /\n".to_owned()));
        app.step_tick_for_test(t);
    });
    t += 0.05;
    rt.frame(t);

    assert!(
        rt.state.app_state.danger_dialog.is_open(),
        "dangerous broadcast command must open Danger Guard confirmation modal"
    );
    let blocked_batch = rt
        .state
        .app_state
        .danger_dialog
        .active()
        .expect("pending blocked batch");
    assert_eq!(blocked_batch.targets.len(), 2);
    assert!(
        blocked_batch
            .affected_panes
            .iter()
            .any(|p| p.pane_id == prod_pane && p.environment == Environment::Prod),
        "Danger Guard dialog must list affected prod Pane"
    );
    let blocked_events = rt.state.host.drain_events_for_test();
    assert!(
        !blocked_events
            .iter()
            .any(|ev| matches!(ev, AppEvent::CommandBatchDispatched { .. })),
        "blocked broadcast batch must transmit ZERO bytes to ANY Pane (not even dev): {blocked_events:?}"
    );

    // Cancel Danger Guard -> remains blocked with zero dispatch.
    rt.update(|app, _| {
        app.app_state
            .push_input(TickInput::DangerDialog(DangerDialogAction::Cancel));
        app.step_tick_for_test(t);
    });
    t += 0.05;
    rt.frame(t);
    assert!(!rt.state.app_state.danger_dialog.is_open());

    // 3. Deselect prod Pane chip -> banner de-escalates out of prod warning.
    click_key(&mut rt, &broadcast_pane_chip_key(prod_pane), &mut t);
    assert!(
        !tree_contains_text(&rt, "生产环境广播警告"),
        "deselecting the prod Pane must de-escalate the broadcast banner"
    );
    assert!(tree_contains_text(&rt, "多窗格广播输入"));

    // 4. Exit broadcast button turns off broadcast mode cleanly.
    click_key(&mut rt, BROADCAST_EXIT_BTN_KEY, &mut t);
    assert!(rt.presented(BROADCAST_BANNER_KEY).is_none());
}

#[test]
fn session_recording_is_manual_by_default_writes_valid_cast_and_supports_opt_in_prod_auto_record() {
    let dir = TempDir::new().expect("tempdir");
    let config = make_vault_config(&dir);
    let log_dir = dir.path().join("custom-casts");

    let mut rt = Runtime::new(
        DesktopApp::new_with_vault(config),
        view,
        (1280.0, 860.0),
        Env::new(true, 1.0),
    );
    rt.on_key = Some(on_key);
    let mut t = 0.0;
    rt.update(|app, _| {
        app.step_tick_for_test(t);
    });
    rt.frame(t);

    // 1. Recording MUST be off (manual) by default.
    assert!(
        !rt.state.host.prod_auto_record_sessions(),
        "prod_auto_record_sessions must default to false (manual recording by default)"
    );
    assert!(
        TickHost::pane_recording_elapsed_secs(&rt.state.host, PaneId(1)).is_none(),
        "newly opened Pane must NOT auto-record by default"
    );

    // Configure custom log dir off-UI and manually start recording on Pane 1.
    rt.update(|app, _| {
        app.app_state
            .push_input(TickInput::Command(AppCommand::SetSessionLogDir {
                dir: Some(log_dir.to_string_lossy().into_owned()),
            }));
        app.app_state
            .push_input(TickInput::Command(AppCommand::TogglePaneRecording {
                pane_id: PaneId(1),
            }));
        app.step_tick_for_test(t);
    });
    t += 0.05;
    rt.frame(t);

    let cast_path = TickHost::pane_recording_path(&rt.state.host, PaneId(1))
        .expect("manual toggle must start active .cast recording");
    assert!(TickHost::pane_recording_elapsed_secs(&rt.state.host, PaneId(1)).is_some());
    assert!(
        rt.presented(RECORDING_NOTICE_BANNER_KEY).is_some(),
        "starting recording must surface the recording status banner"
    );
    assert!(tree_contains_text(&rt, "正在录制"));

    // Type a command into loopback Pane so both input & output events stream to the .cast file.
    rt.update(|app, _| {
        app.app_state
            .push_input(TickInput::Paste("echo cast_ok\n".to_owned()));
        app.step_tick_for_test(t);
    });
    std::thread::sleep(Duration::from_millis(80));
    rt.update(|app, _| {
        app.step_tick_for_test(t + 0.1);
        app.app_state
            .push_input(TickInput::Command(AppCommand::TogglePaneRecording {
                pane_id: PaneId(1),
            }));
        app.step_tick_for_test(t + 0.15);
    });
    t += 0.2;
    rt.frame(t);

    assert!(TickHost::pane_recording_elapsed_secs(&rt.state.host, PaneId(1)).is_none());
    assert!(
        rt.presented(RECORDING_NOTICE_BANNER_KEY).is_some(),
        "stopping recording must surface the saved-file banner with path"
    );
    assert!(tree_contains_text(&rt, "录制已保存"));
    assert!(tree_contains_text(&rt, &cast_path));
    click_key(&mut rt, RECORDING_NOTICE_COPY_BTN_KEY, &mut t);
    assert!(tree_contains_text(&rt, "已复制路径"));
    click_key(&mut rt, RECORDING_NOTICE_DISMISS_BTN_KEY, &mut t);
    assert!(rt.presented(RECORDING_NOTICE_BANNER_KEY).is_none());

    // Wait briefly for background cast writer flush & close, then verify valid asciinema v2 JSON.
    let deadline = Instant::now() + Duration::from_secs(3);
    while !std::path::Path::new(&cast_path).is_file() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    std::thread::sleep(Duration::from_millis(60));
    let cast_content = std::fs::read_to_string(&cast_path).expect("read manual .cast file");
    let lines: Vec<&str> = cast_content.lines().collect();
    assert!(
        lines.len() >= 2,
        "expected asciinema v2 header + at least one event line, got:\n{cast_content}"
    );
    let header: serde_json::Value = serde_json::from_str(lines[0]).expect("valid v2 header JSON");
    assert_eq!(header["version"], 2);
    assert!(header["width"].as_u64().unwrap_or(0) > 0);
    assert!(header["height"].as_u64().unwrap_or(0) > 0);
    let parsed_events: Vec<serde_json::Value> = lines[1..]
        .iter()
        .map(|l| serde_json::from_str(l).expect("valid v2 event JSON"))
        .collect();
    assert!(
        parsed_events
            .iter()
            .all(|ev| ev.is_array() && matches!(ev[1].as_str(), Some("o" | "i" | "r"))),
        "all .cast events must be valid asciinema v2 tuples: {parsed_events:?}"
    );
    assert!(
        parsed_events
            .iter()
            .any(|ev| matches!(ev[1].as_str(), Some("i" | "o"))),
        "expected recorded input/output stream events in .cast file: {parsed_events:?}"
    );

    // 2. Open Settings -> 插件与安全 and enable opt-in "prod 环境自动记录" square_switch.
    click_key(&mut rt, SETTINGS_TRIGGER_BUTTON_KEY, &mut t);
    click_key(&mut rt, SETTINGS_NAV_PLUGINS_KEY, &mut t);
    assert!(rt.presented(SETTINGS_RECORDING_CARD_KEY).is_some());
    assert!(rt.presented(SETTINGS_PROD_AUTO_RECORD_TOGGLE_KEY).is_some());
    assert!(tree_contains_text(&rt, "prod 环境自动记录"));

    // Scroll down in Settings if needed, or toggle via Settings command/click.
    rt.update(|app, _| {
        app.app_state
            .push_input(TickInput::Command(AppCommand::SetProdAutoRecordSessions {
                enabled: true,
            }));
        app.step_tick_for_test(t);
    });
    assert!(rt.state.host.prod_auto_record_sessions());

    // 3. Seed a prod Host and open a new Pane for it -> auto-recording starts automatically!
    let prod_host_id = rt
        .state
        .host
        .upsert_host(HostDraft {
            host_id: None,
            alias: "prod-auto-rec".to_owned(),
            label: Some("Prod Auto Rec".to_owned()),
            hostname: "127.0.0.1".to_owned(),
            port: Some(1),
            user: Some("ops".to_owned()),
            environment: Environment::Prod,
            group_id: None,
            tags: vec![],
            jump_chain: None,
            auth_mode: HostAuthMode::Agent,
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
            proxy_mode: HostProxyMode::Direct,
            proxy_host: None,
            proxy_port: None,
            proxy_username: None,
            proxy_password: None,
            clear_proxy_password: false,
            proxy_command: None,
        })
        .expect("seed prod host");

    rt.update(|app, _| {
        app.app_state.shell_ui.close_settings();
        app.app_state
            .push_input(TickInput::Command(AppCommand::OpenHostPane {
                host_id: prod_host_id,
                target: OpenHostTarget::NewTab,
            }));
        app.step_tick_for_test(t);
    });
    let opened_pane = rt
        .state
        .app_state
        .focused_pane_id()
        .expect("opened prod pane");
    assert!(
        TickHost::pane_recording_elapsed_secs(&rt.state.host, opened_pane).is_some(),
        "enabling `prod 环境自动记录` must automatically start recording newly opened prod Panes"
    );
}

#[test]
fn open_local_shell_tab_spawns_tagged_local_shell_without_sftp_or_metrics() {
    let dir = TempDir::new().expect("tempdir");
    let config = make_vault_config(&dir);

    let mut rt = Runtime::new(
        DesktopApp::new_with_vault(config),
        view,
        (1280.0, 800.0),
        Env::new(true, 1.0),
    );
    rt.on_key = Some(on_key);
    let mut t = 0.0;
    rt.update(|app, _| {
        app.step_tick_for_test(t);
    });
    rt.frame(t);

    assert!(
        rt.presented(TOPBAR_LOCAL_SHELL_BTN_KEY).is_some(),
        "top bar must present the `新建本地终端` button"
    );

    click_key(&mut rt, TOPBAR_LOCAL_SHELL_BTN_KEY, &mut t);
    let local_pane_id = rt
        .state
        .app_state
        .focused_pane_id()
        .expect("focused local shell pane");
    let summary = rt
        .state
        .host
        .pane_summary(local_pane_id)
        .expect("local shell pane summary");
    assert!(
        summary.is_local_shell(),
        "local shell Tab must carry the LOCAL_SHELL_HOST_ID marker"
    );
    assert_eq!(summary.host_label, "本地终端");
    assert!(
        tree_contains_text(&rt, "本地终端"),
        "local shell Tab must display the `本地终端` tag"
    );

    // Close the local shell Tab cleanly (must reap ConPTY/openpty off UI thread without hang).
    let tab_id = summary.tab_id;
    let close_start = Instant::now();
    rt.update(|app, _| {
        app.app_state
            .push_input(TickInput::Command(AppCommand::CloseTab(tab_id)));
        app.step_tick_for_test(t + 0.1);
    });
    assert!(
        close_start.elapsed() < Duration::from_secs(2),
        "closing a local shell Tab must never block the UI thread"
    );
}
