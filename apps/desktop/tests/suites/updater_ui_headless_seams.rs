use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use app_kernel::{
    AppCommand, AppEvent, Environment, HostId, PaneId, SftpTransferDirection, SftpTransferId,
    SftpTransferItem, SftpTransferStatus, UpdateChannel, UpdateKind, UpdatePhase, UpdateSettings,
};
use rune::{Env, Key, KeyEvent, Mods, Runtime};
use tempfile::TempDir;
use vard_desktop::headless_scenes::{
    scene_design_settings_update_available, scene_design_settings_update_ready,
    scene_design_update_restart_confirm,
};
use vard_desktop::tick::TickInput;
use vard_desktop::ui_overlays::{
    SETTINGS_MODAL_KEY, SETTINGS_NAV_ABOUT_UPDATE_KEY, SETTINGS_NAV_INDICATOR_KEY,
    SETTINGS_UPDATE_AUTO_CHECK_TOGGLE_KEY, SETTINGS_UPDATE_CHANNEL_BETA_BTN_KEY,
    SETTINGS_UPDATE_CHANNEL_INDICATOR_KEY, SETTINGS_UPDATE_CHANNEL_STABLE_BTN_KEY,
    SETTINGS_UPDATE_CHECK_BTN_KEY, SETTINGS_UPDATE_CLEAR_SKIPPED_BTN_KEY,
    SETTINGS_UPDATE_DOWNLOAD_BTN_KEY, SETTINGS_UPDATE_ERROR_BANNER_KEY,
    SETTINGS_UPDATE_INSTALLER_BTN_KEY, SETTINGS_UPDATE_LAST_CHECKED_KEY,
    SETTINGS_UPDATE_NOTES_CARD_KEY, SETTINGS_UPDATE_NOTES_SCROLL_KEY,
    SETTINGS_UPDATE_PROGRESS_BAR_KEY, SETTINGS_UPDATE_PROGRESS_CARD_KEY,
    SETTINGS_UPDATE_RESTART_BTN_KEY, SETTINGS_UPDATE_ROLLBACK_BANNER_KEY,
    SETTINGS_UPDATE_SKIP_BTN_KEY, SETTINGS_UPDATE_STATUS_BADGE_KEY, SETTINGS_UPDATE_VERSION_KEY,
    SettingsTab, UPDATE_RESTART_CONFIRM_CANCEL_BTN_KEY, UPDATE_RESTART_CONFIRM_MODAL_KEY,
    UPDATE_RESTART_CONFIRM_OK_BTN_KEY,
};
use vard_desktop::vault_runtime::VaultBootstrapConfig;
use vard_desktop::{
    DEFAULT_WINDOW_SIZE, DesktopApp, SETTINGS_TRIGGER_BUTTON_KEY, TOPBAR_UPDATE_BADGE_KEY, on_key,
    on_key_capture, poll, resolve_relaunch_executable, should_show_topbar_update_badge, view,
};
use vault_core::{Argon2Params, InMemorySecretStore, VaultSession};

fn build_runtime_with_vault(
    win_w: f32,
    win_h: f32,
) -> (
    TempDir,
    PathBuf,
    Arc<InMemorySecretStore>,
    Runtime<DesktopApp>,
) {
    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("home");
    fs::create_dir_all(home_dir.join(".ssh")).expect("create .ssh");
    let vault_path = tmp.path().join("vault.vard");
    let secret_store = Arc::new(InMemorySecretStore::new());
    let cfg = VaultBootstrapConfig {
        vault_path: vault_path.clone(),
        home_dir,
        secret_store: secret_store.clone(),
        argon2_params: Argon2Params::fast_for_tests(),
    };
    let mut rt = Runtime::new(
        DesktopApp::new_with_vault(cfg),
        view,
        (win_w, win_h),
        Env::new(true, 1.0),
    );
    rt.on_key = Some(on_key);
    rt.hooks.on_key_capture = Some(on_key_capture);
    rt.update(|app, _tx| {
        app.step_tick_for_test(0.0);
    });
    rt.frame(0.0);
    (tmp, vault_path, secret_store, rt)
}

fn settle_frames(rt: &mut Runtime<DesktopApp>, start_t: f64) -> f64 {
    let mut t = start_t + 0.05;
    rt.frame(t);
    rt.settle_all();
    t += 0.05;
    rt.frame(t);
    t
}

fn click_key(rt: &mut Runtime<DesktopApp>, key: &str, t: &mut f64) {
    let rect = rt
        .presented(key)
        .unwrap_or_else(|| panic!("expected clickable key `{key}` in presented tree"))
        .0;
    let cx = rect[0] + rect[2] * 0.5;
    let cy = rect[1] + rect[3] * 0.5;
    rt.pointer_move(cx, cy);
    rt.pointer_down(cx, cy);
    rt.pointer_up(cx, cy);
    *t = settle_frames(rt, *t);
}

fn assert_rect_inside_viewport(
    rt: &Runtime<DesktopApp>,
    key: &str,
    win_w: f32,
    win_h: f32,
) -> [f32; 4] {
    let rect = rt
        .presented(key)
        .unwrap_or_else(|| panic!("expected key `{key}` in presented tree"))
        .0;
    assert!(
        rect[2] > 0.0 && rect[3] > 0.0,
        "key `{key}` must have positive bounds, got {rect:?}"
    );
    assert!(
        rect[0] >= -1.0
            && rect[1] >= -1.0
            && rect[0] + rect[2] <= win_w + 1.0
            && rect[1] + rect[3] <= win_h + 1.0,
        "key `{key}` bounds {rect:?} must stay inside viewport {win_w}x{win_h}"
    );
    rect
}

#[test]
fn topbar_update_badge_visibility_opens_about_update_and_never_steals_terminal_focus() {
    let (_tmp, _vault_path, _store, mut rt) =
        build_runtime_with_vault(DEFAULT_WINDOW_SIZE.0, DEFAULT_WINDOW_SIZE.1);

    // 1. Hidden when Idle.
    assert!(
        rt.presented(TOPBAR_UPDATE_BADGE_KEY).is_none(),
        "top-bar badge must stay hidden when UpdatePhase::Idle"
    );

    // Click terminal viewport so Rune gives it keyboard focus before the update badge appears.
    let vp_key = feature_terminal_surface::pane_viewport_key(PaneId(1));
    let mut t = 0.05;
    click_key(&mut rt, &vp_key, &mut t);
    assert!(
        rt.elements()
            .iter()
            .any(|el| el.key.as_deref() == Some(vp_key.as_str()) && el.focused),
        "terminal viewport must own Rune keyboard focus before update arrives"
    );

    // 2. Appears when a non-skipped Available update arrives WITHOUT stealing terminal focus.
    rt.update(|app, _tx| {
        app.app_state.update_status.phase = UpdatePhase::Available;
        app.app_state.update_status.available_version = Some("0.2.0".to_owned());
        app.app_state.update_status.update_kind = Some(UpdateKind::ThinRuntime);
        app.step_tick_for_test(t);
    });
    t = settle_frames(&mut rt, t);

    let badge_rect = assert_rect_inside_viewport(
        &rt,
        TOPBAR_UPDATE_BADGE_KEY,
        DEFAULT_WINDOW_SIZE.0,
        DEFAULT_WINDOW_SIZE.1,
    );
    assert!(
        !rt.state.app_state.has_blocking_modal(),
        "top-bar badge must not open a blocking modal"
    );
    assert_eq!(rt.state.app_state.focused_pane_id(), Some(PaneId(1)));
    assert!(
        rt.elements()
            .iter()
            .any(|el| el.key.as_deref() == Some(vp_key.as_str()) && el.focused),
        "top-bar update badge appearing must NEVER steal Rune keyboard focus from active terminal Pane"
    );
    assert!(
        rt.state
            .app_state
            .focused_terminal()
            .is_some_and(|surface| surface.focused()),
        "active terminal Pane must remain focused when update badge appears"
    );

    // Red Line #5: typing Space, Tab, and a command + Enter still reaches the terminal PTY
    // losslessly without triggering the top-bar badge or opening Settings.
    for key in [Key::Text(" ".into()), Key::Tab] {
        let key_dbg = format!("{key:?}");
        rt.key(KeyEvent {
            key,
            mods: Mods::NONE,
        });
        t += 1.0 / 60.0;
        rt.frame(t);
        assert!(
            rt.state.app_state.last_key_handled(),
            "terminal must still handle key {key_dbg} losslessly while update badge is shown"
        );
        assert!(
            !rt.state.app_state.shell_ui.settings_open,
            "typing into terminal must never activate the top-bar update badge"
        );
    }
    for ch in "hi".chars() {
        rt.key(KeyEvent {
            key: Key::Text(ch.to_string()),
            mods: Mods::NONE,
        });
    }
    rt.key(KeyEvent {
        key: Key::Enter,
        mods: Mods::NONE,
    });
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut saw_echo = false;
    while Instant::now() < deadline {
        rt.state.step_tick_for_test(t);
        rt.frame(t);
        t += 1.0 / 60.0;
        if rt
            .state
            .app_state
            .focused_terminal()
            .expect("focused terminal")
            .snapshot()
            .grid
            .plain_text()
            .contains("hi")
        {
            saw_echo = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(
        saw_echo,
        "terminal PTY must receive typed command while update badge is visible"
    );

    // 3. Skipping the available version immediately hides the badge.
    assert!(should_show_topbar_update_badge(
        &rt.state.app_state.update_status,
        &rt.state.app_state.update_settings
    ));
    rt.update(|app, _tx| {
        app.app_state
            .push_input(TickInput::Command(AppCommand::SkipUpdateVersion {
                version: "0.2.0".to_owned(),
            }));
        app.step_tick_for_test(0.2);
    });
    t = settle_frames(&mut rt, t);
    assert!(
        rt.presented(TOPBAR_UPDATE_BADGE_KEY).is_none(),
        "top-bar badge must hide once version is skipped"
    );

    // 4. Staged ReadyToRestart update displays the badge; clicking it opens Settings -> 关于与更新.
    rt.update(|app, _tx| {
        app.app_state.update_status.phase = UpdatePhase::ReadyToRestart;
        app.app_state.update_status.staged_version = Some("0.2.0".to_owned());
        app.app_state.update_status.available_version = Some("0.2.0".to_owned());
        app.step_tick_for_test(0.3);
    });
    t = settle_frames(&mut rt, t);
    let ready_badge = assert_rect_inside_viewport(
        &rt,
        TOPBAR_UPDATE_BADGE_KEY,
        DEFAULT_WINDOW_SIZE.0,
        DEFAULT_WINDOW_SIZE.1,
    );
    assert_eq!(badge_rect[1].round(), ready_badge[1].round());

    click_key(&mut rt, TOPBAR_UPDATE_BADGE_KEY, &mut t);
    assert!(rt.state.app_state.shell_ui.settings_open);
    assert_eq!(
        rt.state.app_state.shell_ui.settings_tab,
        SettingsTab::AboutUpdate
    );
    assert_rect_inside_viewport(
        &rt,
        SETTINGS_MODAL_KEY,
        DEFAULT_WINDOW_SIZE.0,
        DEFAULT_WINDOW_SIZE.1,
    );
    assert_rect_inside_viewport(
        &rt,
        SETTINGS_UPDATE_RESTART_BTN_KEY,
        DEFAULT_WINDOW_SIZE.0,
        DEFAULT_WINDOW_SIZE.1,
    );

    // 5. Pressing Esc closes Settings cleanly and restores terminal focus.
    rt.key(KeyEvent {
        key: Key::Escape,
        mods: Mods::NONE,
    });
    let _ = settle_frames(&mut rt, t);
    assert!(!rt.state.app_state.shell_ui.settings_open);
    assert!(!rt.state.app_state.has_blocking_modal());
    assert_eq!(rt.state.app_state.focused_pane_id(), Some(PaneId(1)));
}

#[test]
fn settings_about_update_controls_dispatch_expected_commands_and_render_states() {
    let (_tmp, _vault_path, _store, mut rt) =
        build_runtime_with_vault(DEFAULT_WINDOW_SIZE.0, DEFAULT_WINDOW_SIZE.1);

    let mut t = 0.05;
    // Open Settings via gear trigger -> starts on Appearance (nav index 0).
    click_key(&mut rt, SETTINGS_TRIGGER_BUTTON_KEY, &mut t);
    let nav_y_appearance = rt
        .presented(SETTINGS_NAV_INDICATOR_KEY)
        .expect("nav indicator on Appearance")
        .0[1];

    // Switch to 5th tab: 关于与更新 (nav index 4).
    click_key(&mut rt, SETTINGS_NAV_ABOUT_UPDATE_KEY, &mut t);
    assert_eq!(
        rt.state.app_state.shell_ui.settings_tab,
        SettingsTab::AboutUpdate
    );
    let nav_y_about = rt
        .presented(SETTINGS_NAV_INDICATOR_KEY)
        .expect("nav indicator on AboutUpdate")
        .0[1];
    assert!(
        nav_y_about > nav_y_appearance + 100.0,
        "sliding indicator must move down to index 4: appearance={nav_y_appearance}, about={nav_y_about}"
    );

    // Core version, status badge, last-checked text, and check button exist.
    assert_rect_inside_viewport(
        &rt,
        SETTINGS_UPDATE_VERSION_KEY,
        DEFAULT_WINDOW_SIZE.0,
        DEFAULT_WINDOW_SIZE.1,
    );
    assert_rect_inside_viewport(
        &rt,
        SETTINGS_UPDATE_STATUS_BADGE_KEY,
        DEFAULT_WINDOW_SIZE.0,
        DEFAULT_WINDOW_SIZE.1,
    );
    assert_rect_inside_viewport(
        &rt,
        SETTINGS_UPDATE_LAST_CHECKED_KEY,
        DEFAULT_WINDOW_SIZE.0,
        DEFAULT_WINDOW_SIZE.1,
    );
    assert_rect_inside_viewport(
        &rt,
        SETTINGS_UPDATE_CHECK_BTN_KEY,
        DEFAULT_WINDOW_SIZE.0,
        DEFAULT_WINDOW_SIZE.1,
    );

    // Channel segmented control switches Stable -> Beta and slides indicator right.
    let ind_x_stable = rt
        .presented(SETTINGS_UPDATE_CHANNEL_INDICATOR_KEY)
        .expect("channel indicator on Stable")
        .0[0];
    assert_eq!(
        rt.state.app_state.update_settings.channel,
        UpdateChannel::Stable
    );
    click_key(&mut rt, SETTINGS_UPDATE_CHANNEL_BETA_BTN_KEY, &mut t);
    assert_eq!(
        rt.state.app_state.update_settings.channel,
        UpdateChannel::Beta
    );
    let ind_x_beta = rt
        .presented(SETTINGS_UPDATE_CHANNEL_INDICATOR_KEY)
        .expect("channel indicator on Beta")
        .0[0];
    assert!(
        ind_x_beta > ind_x_stable + 10.0,
        "channel sliding indicator must move right: stable={ind_x_stable}, beta={ind_x_beta}"
    );

    // Switch back to Stable.
    click_key(&mut rt, SETTINGS_UPDATE_CHANNEL_STABLE_BTN_KEY, &mut t);
    assert_eq!(
        rt.state.app_state.update_settings.channel,
        UpdateChannel::Stable
    );

    // Auto-check toggle uses app_kit::square_switch and toggles UpdateSettings.auto_check_enabled.
    assert!(rt.state.app_state.update_settings.auto_check_enabled);
    click_key(&mut rt, SETTINGS_UPDATE_AUTO_CHECK_TOGGLE_KEY, &mut t);
    assert!(!rt.state.app_state.update_settings.auto_check_enabled);
    click_key(&mut rt, SETTINGS_UPDATE_AUTO_CHECK_TOGGLE_KEY, &mut t);
    assert!(rt.state.app_state.update_settings.auto_check_enabled);

    // Available state: renders release notes scroll box, Download & Skip buttons; Skip persists.
    rt.update(|app, _tx| {
        app.app_state.update_status.phase = UpdatePhase::Available;
        app.app_state.update_status.available_version = Some("0.2.0".to_owned());
        app.app_state.update_status.update_kind = Some(UpdateKind::ThinRuntime);
        app.app_state.update_status.published_at = Some("2026-04-01T12:00:00Z".to_owned());
        app.app_state.update_status.release_notes_md =
            Some("## 更新内容\n- 增强终端渲染\n- 支持应用内安全更新".to_owned());
    });
    t = settle_frames(&mut rt, t);
    assert_rect_inside_viewport(
        &rt,
        SETTINGS_UPDATE_DOWNLOAD_BTN_KEY,
        DEFAULT_WINDOW_SIZE.0,
        DEFAULT_WINDOW_SIZE.1,
    );
    assert_rect_inside_viewport(
        &rt,
        SETTINGS_UPDATE_SKIP_BTN_KEY,
        DEFAULT_WINDOW_SIZE.0,
        DEFAULT_WINDOW_SIZE.1,
    );
    assert_rect_inside_viewport(
        &rt,
        SETTINGS_UPDATE_NOTES_CARD_KEY,
        DEFAULT_WINDOW_SIZE.0,
        DEFAULT_WINDOW_SIZE.1,
    );
    assert_rect_inside_viewport(
        &rt,
        SETTINGS_UPDATE_NOTES_SCROLL_KEY,
        DEFAULT_WINDOW_SIZE.0,
        DEFAULT_WINDOW_SIZE.1,
    );

    click_key(&mut rt, SETTINGS_UPDATE_SKIP_BTN_KEY, &mut t);
    assert_eq!(
        rt.state
            .app_state
            .update_settings
            .skipped_version
            .as_deref(),
        Some("0.2.0")
    );
    assert_eq!(
        rt.state.app_state.update_status.phase,
        UpdatePhase::UpToDate
    );
    assert_rect_inside_viewport(
        &rt,
        SETTINGS_UPDATE_CLEAR_SKIPPED_BTN_KEY,
        DEFAULT_WINDOW_SIZE.0,
        DEFAULT_WINDOW_SIZE.1,
    );

    // Clear skipped version restores default state.
    click_key(&mut rt, SETTINGS_UPDATE_CLEAR_SKIPPED_BTN_KEY, &mut t);
    assert_eq!(rt.state.app_state.update_settings.skipped_version, None);

    // Downloading & Verifying states render determinate progress bar and block channel switching.
    rt.update(|app, _tx| {
        app.app_state.update_status.phase = UpdatePhase::Downloading;
        app.app_state.update_status.available_version = Some("0.2.0".to_owned());
        app.app_state.update_status.downloaded_bytes = 5_242_880;
        app.app_state.update_status.total_bytes = Some(10_485_760);
    });
    t = settle_frames(&mut rt, t);
    assert_rect_inside_viewport(
        &rt,
        SETTINGS_UPDATE_PROGRESS_CARD_KEY,
        DEFAULT_WINDOW_SIZE.0,
        DEFAULT_WINDOW_SIZE.1,
    );
    assert_rect_inside_viewport(
        &rt,
        SETTINGS_UPDATE_PROGRESS_BAR_KEY,
        DEFAULT_WINDOW_SIZE.0,
        DEFAULT_WINDOW_SIZE.1,
    );
    // Channel segmented button must be guarded while is_busy (Downloading).
    assert_eq!(
        rt.state.app_state.update_settings.channel,
        UpdateChannel::Stable
    );
    click_key(&mut rt, SETTINGS_UPDATE_CHANNEL_BETA_BTN_KEY, &mut t);
    assert_eq!(
        rt.state.app_state.update_settings.channel,
        UpdateChannel::Stable,
        "channel switch must be blocked while update download is in progress"
    );

    rt.update(|app, _tx| {
        app.app_state.update_status.phase = UpdatePhase::Verifying;
    });
    t = settle_frames(&mut rt, t);
    assert_rect_inside_viewport(
        &rt,
        SETTINGS_UPDATE_PROGRESS_CARD_KEY,
        DEFAULT_WINDOW_SIZE.0,
        DEFAULT_WINDOW_SIZE.1,
    );

    // InstallerRequired renders installer download CTA + Check button; non-HTTPS installer_url
    // must fall back to the official HTTPS releases page.
    rt.update(|app, _tx| {
        app.app_state.update_status.phase = UpdatePhase::InstallerRequired;
        app.app_state.update_status.available_version = Some("0.3.0".to_owned());
        app.app_state.update_status.update_kind = Some(UpdateKind::Installer);
        app.app_state.update_status.installer_url =
            Some("http://insecure.example.com/vard-setup.exe".to_owned());
    });
    t = settle_frames(&mut rt, t);
    assert_rect_inside_viewport(
        &rt,
        SETTINGS_UPDATE_INSTALLER_BTN_KEY,
        DEFAULT_WINDOW_SIZE.0,
        DEFAULT_WINDOW_SIZE.1,
    );
    assert_rect_inside_viewport(
        &rt,
        SETTINGS_UPDATE_CHECK_BTN_KEY,
        DEFAULT_WINDOW_SIZE.0,
        DEFAULT_WINDOW_SIZE.1,
    );
    let _ = rt.state.host.drain_events_for_test();
    click_key(&mut rt, SETTINGS_UPDATE_INSTALLER_BTN_KEY, &mut t);
    assert!(
        !rt.state
            .host
            .drain_events_for_test()
            .iter()
            .any(|ev| matches!(ev, AppEvent::OpenExternalUrlRequested { url } if url.starts_with("http://"))),
        "non-HTTPS installer_url must never be opened externally"
    );

    // Rollback + Error banners render cleanly without clipping.
    rt.update(|app, _tx| {
        app.app_state.update_status.phase = UpdatePhase::Error;
        app.app_state.update_status.rolled_back_from_version = Some("0.2.0".to_owned());
        app.app_state.update_status.last_error =
            Some("网络连接超时，请检查代理设置后重试。".to_owned());
    });
    let _ = settle_frames(&mut rt, t);
    assert_rect_inside_viewport(
        &rt,
        SETTINGS_UPDATE_ROLLBACK_BANNER_KEY,
        DEFAULT_WINDOW_SIZE.0,
        DEFAULT_WINDOW_SIZE.1,
    );
    assert_rect_inside_viewport(
        &rt,
        SETTINGS_UPDATE_ERROR_BANNER_KEY,
        DEFAULT_WINDOW_SIZE.0,
        DEFAULT_WINDOW_SIZE.1,
    );
}

#[test]
fn safe_restart_confirmation_blocks_on_prod_pane_or_sftp_transfer_and_flushes_persistence() {
    let (tmp, vault_path, secret_store, mut rt) =
        build_runtime_with_vault(DEFAULT_WINDOW_SIZE.0, DEFAULT_WINDOW_SIZE.1);
    let layout_path = tmp.path().join("workspace-layout.json");

    // Configure PaneId(1) as Environment::Prod, dirty BOTH Vault and Layout inside the 500ms
    // debounce window, and stage v0.2.0 ready to restart.
    rt.update(|app, _tx| {
        app.host
            .set_pane_host_profile_for_test(PaneId(1), "prod-db-01", Environment::Prod);
        app.app_state
            .push_input(TickInput::Command(AppCommand::UpdateSettingsChanged(
                UpdateSettings {
                    channel: UpdateChannel::Beta,
                    auto_check_enabled: false,
                    ..UpdateSettings::default()
                },
            )));
        app.app_state
            .push_input(TickInput::Command(AppCommand::CreateTab {
                title: Some("ops-extra".to_owned()),
            }));
        app.step_tick_for_test(0.05);

        app.app_state.update_status.phase = UpdatePhase::ReadyToRestart;
        app.app_state.update_status.available_version = Some("0.2.0".to_owned());
        app.app_state.update_status.staged_version = Some("0.2.0".to_owned());
        app.app_state.shell_ui.settings_tab = SettingsTab::AboutUpdate;
        app.app_state.shell_ui.settings_open = true;
    });
    let mut t = settle_frames(&mut rt, 0.05);

    // Clicking "立即重启并更新" with an active prod Pane MUST open confirmation modal first.
    click_key(&mut rt, SETTINGS_UPDATE_RESTART_BTN_KEY, &mut t);
    assert!(
        rt.state.app_state.shell_ui.update_restart_confirm.is_some(),
        "active prod Pane must trigger update_restart_confirm modal"
    );
    assert!(rt.state.app_state.has_blocking_modal());
    assert_eq!(rt.state.app_state.pending_update_restart, None);
    assert_rect_inside_viewport(
        &rt,
        UPDATE_RESTART_CONFIRM_MODAL_KEY,
        DEFAULT_WINDOW_SIZE.0,
        DEFAULT_WINDOW_SIZE.1,
    );
    let confirm = rt
        .state
        .app_state
        .shell_ui
        .update_restart_confirm
        .as_ref()
        .expect("confirm state");
    assert!(
        confirm.active_prod_panes.iter().any(|p| p == "prod-db-01"),
        "confirm modal must list active prod-db-01 pane, got {:?}",
        confirm.active_prod_panes
    );

    // Clicking outside the modal scrim must NOT dismiss `update_restart_confirm` (`click_outside = false`).
    rt.pointer_move(12.0, 12.0);
    rt.pointer_down(12.0, 12.0);
    rt.pointer_up(12.0, 12.0);
    t = settle_frames(&mut rt, t);
    assert!(
        rt.state.app_state.shell_ui.update_restart_confirm.is_some(),
        "update_restart_confirm must block click-outside dismissal"
    );

    // Enter MUST NOT auto-confirm; Paste & IME MUST be trapped by has_blocking_modal().
    rt.key(KeyEvent {
        key: Key::Enter,
        mods: Mods::NONE,
    });
    rt.update(|app, _tx| {
        app.app_state
            .push_input(TickInput::Paste("rm -rf /tmp/should-not-leak\n".to_owned()));
        app.app_state
            .push_input(TickInput::ImeCommit("danger\n".to_owned()));
        app.step_tick_for_test(0.10);
    });
    t = settle_frames(&mut rt, t);
    assert!(
        rt.state.app_state.shell_ui.update_restart_confirm.is_some(),
        "Enter must never auto-confirm update restart"
    );
    assert_eq!(rt.state.app_state.pending_update_restart, None);

    // Cancel via button dismisses modal without restarting.
    click_key(&mut rt, UPDATE_RESTART_CONFIRM_CANCEL_BTN_KEY, &mut t);
    assert!(rt.state.app_state.shell_ui.update_restart_confirm.is_none());
    assert_eq!(rt.state.app_state.pending_update_restart, None);

    // Trigger again and explicitly click "确认重启并更新".
    click_key(&mut rt, SETTINGS_UPDATE_RESTART_BTN_KEY, &mut t);
    assert!(rt.state.app_state.shell_ui.update_restart_confirm.is_some());
    click_key(&mut rt, UPDATE_RESTART_CONFIRM_OK_BTN_KEY, &mut t);

    assert!(rt.state.app_state.shell_ui.update_restart_confirm.is_none());
    assert_eq!(
        rt.state.app_state.pending_update_restart.as_deref(),
        Some("0.2.0")
    );

    // Drive `poll` until off-UI-thread PersistWorker completes the FlushBarrier (without advancing
    // virtual clock past the 500ms debounce window!).
    let deadline = Instant::now() + Duration::from_secs(5);
    while !rt.state.update_restart_dispatched() {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for PersistWorker flush barrier to complete"
        );
        std::thread::sleep(Duration::from_millis(10));
        rt.update(|app, tx| {
            let _ = poll(app, 0.15, tx);
        });
        t += 1.0 / 60.0;
        rt.frame(t);
    }

    // Verify BOTH Vault and Workspace Layout were atomically flushed to disk BEFORE relaunch!
    assert!(
        layout_path.exists(),
        "workspace-layout.json must be flushed to disk before restart"
    );
    let reopened =
        VaultSession::open(&vault_path, secret_store, 1.0).expect("reopen flushed vault");
    let persisted_update = &reopened
        .data()
        .expect("unlocked vault data")
        .settings
        .update;
    assert_eq!(persisted_update.channel, UpdateChannel::Beta);
    assert!(!persisted_update.auto_check_enabled);

    // Subcase B: Dev-only workspace with an in-flight SFTP transfer also blocks restart until confirmed.
    let (_tmp2, _vp2, _ss2, mut rt_sftp) =
        build_runtime_with_vault(DEFAULT_WINDOW_SIZE.0, DEFAULT_WINDOW_SIZE.1);
    rt_sftp.update(|app, _tx| {
        app.app_state.update_status.phase = UpdatePhase::ReadyToRestart;
        app.app_state.update_status.staged_version = Some("0.2.0".to_owned());
        app.app_state
            .sftp
            .upsert_transfer_for_test(SftpTransferItem {
                id: SftpTransferId(9),
                host_id: HostId(1),
                direction: SftpTransferDirection::Upload,
                local_path: PathBuf::from("release.tar.gz"),
                remote_path: "/srv/app/release.tar.gz".to_owned(),
                peer_host_id: None,
                peer_remote_path: None,
                bytes_transferred: 1024,
                total_bytes: Some(4096),
                resumed_from_offset: 0,
                status: SftpTransferStatus::Running,
                is_recursive: false,
                files_completed: 0,
                total_files: None,
                current_file: None,
            });
        app.app_state
            .push_input(TickInput::Command(AppCommand::ApplyStagedUpdateAndRestart));
        app.step_tick_for_test(0.1);
    });
    let confirm_sftp = rt_sftp
        .state
        .app_state
        .shell_ui
        .update_restart_confirm
        .as_ref()
        .expect("in-flight SFTP transfer must trigger restart confirmation");
    assert!(confirm_sftp.active_prod_panes.is_empty());
    assert!(
        confirm_sftp
            .active_sftp_transfers
            .iter()
            .any(|s| s.contains("/srv/app/release.tar.gz"))
    );
    assert_eq!(rt_sftp.state.app_state.pending_update_restart, None);

    // Once the transfer completes (and modal is cancelled), restart proceeds immediately.
    rt_sftp.update(|app, _tx| {
        app.app_state.shell_ui.update_restart_confirm = None;
        app.app_state
            .sftp
            .upsert_transfer_for_test(SftpTransferItem {
                id: SftpTransferId(9),
                host_id: HostId(1),
                direction: SftpTransferDirection::Upload,
                local_path: PathBuf::from("release.tar.gz"),
                remote_path: "/srv/app/release.tar.gz".to_owned(),
                peer_host_id: None,
                peer_remote_path: None,
                bytes_transferred: 4096,
                total_bytes: Some(4096),
                resumed_from_offset: 0,
                status: SftpTransferStatus::Completed,
                is_recursive: false,
                files_completed: 0,
                total_files: None,
                current_file: None,
            });
        app.app_state
            .push_input(TickInput::Command(AppCommand::ApplyStagedUpdateAndRestart));
        app.step_tick_for_test(0.2);
    });
    assert!(
        rt_sftp
            .state
            .app_state
            .shell_ui
            .update_restart_confirm
            .is_none()
    );
    assert_eq!(
        rt_sftp.state.app_state.pending_update_restart.as_deref(),
        Some("0.2.0")
    );
    assert!(rt_sftp.state.host.drain_events_for_test().iter().any(|ev| {
        matches!(ev, AppEvent::UpdateRestartRequested { staged_version } if staged_version == "0.2.0")
    }));
}

#[test]
fn headless_updater_scenes_render_cleanly_at_default_and_short_viewports() {
    let viewports = [(1140.0_f32, 740.0_f32), (1140.0_f32, 420.0_f32)];
    for (w, h) in viewports {
        // 1. design-settings-update-available
        let mut rt_avail = Runtime::new(
            DesktopApp::new_loopback(),
            view,
            (w, h),
            Env::new(true, 1.0),
        );
        rt_avail.update(|app, _tx| scene_design_settings_update_available(app));
        let _ = settle_frames(&mut rt_avail, 0.1);
        assert_rect_inside_viewport(&rt_avail, TOPBAR_UPDATE_BADGE_KEY, w, h);
        assert_rect_inside_viewport(&rt_avail, SETTINGS_MODAL_KEY, w, h);
        assert_rect_inside_viewport(&rt_avail, SETTINGS_UPDATE_DOWNLOAD_BTN_KEY, w, h);
        assert_rect_inside_viewport(&rt_avail, SETTINGS_UPDATE_SKIP_BTN_KEY, w, h);
        assert_rect_inside_viewport(&rt_avail, SETTINGS_UPDATE_NOTES_CARD_KEY, w, h);

        // 2. design-settings-update-ready
        let mut rt_ready = Runtime::new(
            DesktopApp::new_loopback(),
            view,
            (w, h),
            Env::new(true, 1.0),
        );
        rt_ready.update(|app, _tx| scene_design_settings_update_ready(app));
        let _ = settle_frames(&mut rt_ready, 0.1);
        assert_rect_inside_viewport(&rt_ready, TOPBAR_UPDATE_BADGE_KEY, w, h);
        assert_rect_inside_viewport(&rt_ready, SETTINGS_MODAL_KEY, w, h);
        assert_rect_inside_viewport(&rt_ready, SETTINGS_UPDATE_RESTART_BTN_KEY, w, h);

        // 3. design-update-restart-confirm
        let mut rt_confirm = Runtime::new(
            DesktopApp::new_loopback(),
            view,
            (w, h),
            Env::new(true, 1.0),
        );
        rt_confirm.update(|app, _tx| scene_design_update_restart_confirm(app));
        let _ = settle_frames(&mut rt_confirm, 0.1);
        assert_rect_inside_viewport(&rt_confirm, UPDATE_RESTART_CONFIRM_MODAL_KEY, w, h);
        assert_rect_inside_viewport(&rt_confirm, UPDATE_RESTART_CONFIRM_CANCEL_BTN_KEY, w, h);
        assert_rect_inside_viewport(&rt_confirm, UPDATE_RESTART_CONFIRM_OK_BTN_KEY, w, h);
    }
}

#[test]
fn resolve_relaunch_executable_prefers_launcher_exe() {
    let custom = Path::new("C:/Apps/Vard/vard-desktop-thin.exe");
    assert_eq!(
        resolve_relaunch_executable(Some(custom)),
        Some(custom.to_path_buf())
    );
    assert!(resolve_relaunch_executable(None).is_some());
}
