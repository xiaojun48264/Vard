use std::fs;
use std::sync::Arc;

use app_kernel::{AppCommand, ChallengeId, Environment, GroupId, HostId};
use feature_host_explorer::{
    HOST_EDITOR_AUTH_AGENT_BTN_KEY, HOST_EDITOR_AUTH_INDICATOR_KEY,
    HOST_EDITOR_AUTH_PRIVATE_KEY_BTN_KEY, HOST_EDITOR_AUTH_PROMPT_BTN_KEY,
    HOST_EDITOR_AUTH_ROW_KEY, HOST_EDITOR_ENV_INDICATOR_KEY, HOST_EDITOR_EXPORT_TOGGLE_KEY,
    HOST_EDITOR_GROUP_COMBOBOX_KEY, HOST_EDITOR_PANEL_KEY, HOST_GROUP_EDITOR_PANEL_KEY,
    HostExplorerAction, QUICK_CONNECT_LIST_KEY, QUICK_CONNECT_PANEL_KEY, quick_connect_item_id,
};
use rune::{Env, Key, KeyEvent, Mods, Runtime};
use ssh_core::{AuthChallenge, AuthChallengeKind};
use tempfile::TempDir;
use tokio::sync::oneshot;
use vard_desktop::auth_dialog::AUTH_DIALOG_PANEL_KEY;
use vard_desktop::tick::TickInput;
use vard_desktop::ui_overlays::{
    CONFIRM_DELETE_MODAL_KEY, CONTEXT_MENU_KEY, ContextMenuAction, ContextMenuEntry,
    ContextMenuState, DeleteConfirmState, PendingDeleteTarget, SETTINGS_MODAL_KEY,
    SETTINGS_NAV_INDICATOR_KEY, SETTINGS_SYNC_RIGHT_DRAWER_TOGGLE_KEY,
    SETTINGS_THEME_INDICATOR_KEY, SSH_DIAG_MODAL_KEY, ThemeMode,
};
use vard_desktop::vault_runtime::VaultBootstrapConfig;
use vard_desktop::{
    DEFAULT_WINDOW_SIZE, DesktopApp, VARD_CONF_EXPORT_TOGGLE_KEY, VAULT_LOCK_SCREEN_KEY,
    VAULT_PASSWORD_BOX_KEY, VAULT_TRIGGER_BUTTON_KEY, VAULT_UNLOCK_SUBMIT_BTN_KEY, on_key,
    tab_item_id, view,
};
use vault_core::{Argon2Params, HostGroup, InMemorySecretStore, VaultHostEntry, VaultSession};

fn build_seeded_runtime(win_w: f32, win_h: f32) -> (TempDir, Runtime<DesktopApp>) {
    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("home");
    let ssh_dir = home_dir.join(".ssh");
    fs::create_dir_all(&ssh_dir).expect("create .ssh");

    let vault_path = tmp.path().join("vault.vard");
    let secret_store = Arc::new(InMemorySecretStore::new());
    {
        let mut session =
            VaultSession::init_default(&vault_path, secret_store.clone(), 0.0).expect("init vault");
        let data = session.data_mut().expect("unlocked");
        data.groups.push(HostGroup {
            id: GroupId(1),
            name: "Production".to_owned(),
            parent_id: None,
        });
        data.groups.push(HostGroup {
            id: GroupId(2),
            name: "AP-East".to_owned(),
            parent_id: Some(GroupId(1)),
        });
        data.hosts.push(VaultHostEntry {
            id: HostId(1),
            alias: "prod-api-01".to_owned(),
            label: Some("Prod API 01".to_owned()),
            hostname: "10.20.0.1".to_owned(),
            port: Some(22),
            user: Some("ops".to_owned()),
            environment: Environment::Prod,
            group_id: Some(GroupId(2)),
            tags: vec!["api".to_owned()],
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
            export_to_ssh_config: true,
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
    (tmp, rt)
}

fn assert_centered_with_margin(
    rt: &Runtime<DesktopApp>,
    key: &str,
    win_w: f32,
    win_h: f32,
    min_margin: f32,
) -> [f32; 4] {
    let rect = rt
        .presented(key)
        .unwrap_or_else(|| panic!("expected modal `{key}` in presented tree"))
        .0;
    let [x, y, w, h] = rect;
    assert!(
        w > 0.0 && h > 0.0,
        "modal `{key}` had non-positive size: {rect:?}"
    );
    assert!(
        x >= min_margin - 0.5
            && y >= min_margin - 0.5
            && x + w <= win_w - min_margin + 0.5
            && y + h <= win_h - min_margin + 0.5,
        "modal `{key}` breached {min_margin}px safe margin: rect={rect:?}, window=({win_w}, {win_h})"
    );
    let center_x = x + w * 0.5;
    let center_y = y + h * 0.5;
    assert!(
        (center_x - win_w * 0.5).abs() <= 2.0,
        "modal `{key}` not horizontally centered: center_x={center_x}, win_w/2={}",
        win_w * 0.5
    );
    assert!(
        (center_y - win_h * 0.5).abs() <= 2.0,
        "modal `{key}` not vertically centered: center_y={center_y}, win_h/2={}",
        win_h * 0.5
    );
    rect
}

#[test]
fn all_modals_center_with_safe_margin_and_fit_short_viewport_with_scrolling() {
    for (win_w, win_h) in [(1120.0_f32, 700.0_f32), (1120.0_f32, 420.0_f32)] {
        let (_tmp, mut rt) = build_seeded_runtime(win_w, win_h);
        let mut t = 0.05;

        // 1. Host Editor modal: centered, within 16px safe margin, scrollable body, footer pinned inside panel.
        rt.update(|app, _tx| {
            app.app_state.push_input(TickInput::HostExplorer(
                HostExplorerAction::OpenNewHostEditor { group_id: None },
            ));
            app.step_tick_for_test(t);
        });
        rt.frame(t);
        rt.settle_all();
        t += 0.05;
        rt.frame(t);
        let panel = assert_centered_with_margin(&rt, HOST_EDITOR_PANEL_KEY, win_w, win_h, 16.0);
        let actions = rt
            .presented("host-editor-actions")
            .expect("host-editor-actions pinned inside panel")
            .0;
        assert!(
            actions[1] + actions[3] <= panel[1] + panel[3] + 0.5,
            "host-editor footer overflowed panel at ({win_w}, {win_h}): actions={actions:?}, panel={panel:?}"
        );
        rt.update(|app, _tx| {
            app.app_state
                .push_input(TickInput::HostExplorer(HostExplorerAction::CloseHostEditor));
            app.step_tick_for_test(t);
        });
        t += 0.05;
        rt.frame(t);
        rt.settle_all();

        // 2. Group Editor modal: centered within 16px safe margin.
        rt.update(|app, _tx| {
            app.app_state.push_input(TickInput::HostExplorer(
                HostExplorerAction::OpenNewGroupEditor { parent_id: None },
            ));
            app.step_tick_for_test(t);
        });
        t += 0.05;
        rt.frame(t);
        rt.settle_all();
        t += 0.05;
        rt.frame(t);
        assert_centered_with_margin(&rt, HOST_GROUP_EDITOR_PANEL_KEY, win_w, win_h, 16.0);
        rt.update(|app, _tx| {
            app.app_state.push_input(TickInput::HostExplorer(
                HostExplorerAction::CloseGroupEditor,
            ));
            app.step_tick_for_test(t);
        });
        t += 0.05;
        rt.frame(t);
        rt.settle_all();

        // 3. Quick Connect (Cmd/Ctrl+K): vertically & horizontally centered within 16px safe margin.
        rt.update(|app, _tx| {
            app.app_state.push_input(TickInput::HostExplorer(
                HostExplorerAction::OpenQuickConnect,
            ));
            app.step_tick_for_test(t);
        });
        t += 0.05;
        rt.frame(t);
        rt.settle_all();
        t += 0.05;
        rt.frame(t);
        assert_centered_with_margin(&rt, QUICK_CONNECT_PANEL_KEY, win_w, win_h, 16.0);
        rt.update(|app, _tx| {
            app.app_state.push_input(TickInput::HostExplorer(
                HostExplorerAction::CloseQuickConnect,
            ));
            app.step_tick_for_test(t);
        });
        t += 0.05;
        rt.frame(t);
        rt.settle_all();

        // 4. Settings modal: centered and shrinks cleanly inside short viewport with scrollable content.
        rt.update(|app, _tx| {
            app.app_state.shell_ui.settings_open = true;
        });
        t += 0.05;
        rt.frame(t);
        rt.settle_all();
        t += 0.05;
        rt.frame(t);
        let settings_rect =
            assert_centered_with_margin(&rt, SETTINGS_MODAL_KEY, win_w, win_h, 16.0);
        let settings_footer = rt
            .presented("settings-modal-footer")
            .expect("settings footer pinned")
            .0;
        assert!(
            settings_footer[1] + settings_footer[3] <= settings_rect[1] + settings_rect[3] + 0.5,
            "settings footer overflowed panel at ({win_w}, {win_h})"
        );
        rt.update(|app, _tx| {
            app.app_state.shell_ui.settings_open = false;
        });
        t += 0.05;
        rt.frame(t);
        rt.settle_all();

        // 5. SSH Config Diagnostics modal: centered within 16px safe margin.
        rt.update(|app, _tx| {
            app.app_state.shell_ui.ssh_diag_open = true;
        });
        t += 0.05;
        rt.frame(t);
        rt.settle_all();
        t += 0.05;
        rt.frame(t);
        assert_centered_with_margin(&rt, SSH_DIAG_MODAL_KEY, win_w, win_h, 16.0);
        rt.update(|app, _tx| {
            app.app_state.shell_ui.ssh_diag_open = false;
        });
        t += 0.05;
        rt.frame(t);
        rt.settle_all();

        // 6. Universal Secondary Delete Confirmation modal: centered within 16px safe margin.
        rt.update(|app, _tx| {
            app.app_state.shell_ui.delete_confirm = Some(DeleteConfirmState {
                badge: "DELETE HOST".to_owned(),
                env: Some(Environment::Prod),
                host_name: Some("prod-api-01".to_owned()),
                title: "确认删除主机 prod-api-01？".to_owned(),
                desc: "将从 Vault 中永久删除此主机及其保存凭据。".to_owned(),
                target_text: "ops@10.20.0.1:22".to_owned(),
                target: PendingDeleteTarget::Host(HostId(1)),
            });
        });
        t += 0.05;
        rt.frame(t);
        rt.settle_all();
        t += 0.05;
        rt.frame(t);
        assert_centered_with_margin(&rt, CONFIRM_DELETE_MODAL_KEY, win_w, win_h, 16.0);
        rt.update(|app, _tx| {
            app.app_state.shell_ui.delete_confirm = None;
        });
        t += 0.05;
        rt.frame(t);
        rt.settle_all();

        // 7. Auth Dialog (`rune_kit::Dialog`): centered within 16px safe margin & scrollable body.
        let (tx_reply, _rx_reply) = oneshot::channel();
        rt.update(|app, _tx| {
            app.app_state.auth_dialog.enqueue(AuthChallenge {
                id: ChallengeId(1),
                host_id: HostId(1),
                kind: AuthChallengeKind::HostKeyMismatch {
                    expected: "SHA256:expected-key-fingerprint".to_owned(),
                    actual: "SHA256:actual-different-fingerprint".to_owned(),
                },
                reply: tx_reply,
            });
        });
        t += 0.05;
        rt.frame(t);
        rt.settle_all();
        t += 0.05;
        rt.frame(t);
        assert_centered_with_margin(&rt, AUTH_DIALOG_PANEL_KEY, win_w, win_h, 16.0);
    }
}

#[test]
fn host_editor_group_combobox_searches_nested_paths_clears_to_none_and_escapes_scroll_clip() {
    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("home");
    fs::create_dir_all(home_dir.join(".ssh")).expect("create .ssh");
    let vault_path = tmp.path().join("vault.vard");
    let secret_store = Arc::new(InMemorySecretStore::new());
    {
        let mut session =
            VaultSession::init_default(&vault_path, secret_store.clone(), 0.0).expect("init vault");
        let data = session.data_mut().expect("unlocked");
        // Seed 6 groups (including nested child beyond the old 4-chip limit).
        for i in 1..=5u64 {
            data.groups.push(HostGroup {
                id: GroupId(i),
                name: format!("Region-{i:02}"),
                parent_id: None,
            });
        }
        data.groups.push(HostGroup {
            id: GroupId(6),
            name: "Tokyo-DB".to_owned(),
            parent_id: Some(GroupId(5)),
        });
        session.save().expect("save vault");
    }

    let cfg = VaultBootstrapConfig {
        vault_path,
        home_dir,
        secret_store,
        argon2_params: Argon2Params::fast_for_tests(),
    };

    let win_w = 1120.0_f32;
    let win_h = 700.0_f32;
    let mut rt = Runtime::new(
        DesktopApp::new_with_vault(cfg),
        view,
        (win_w, win_h),
        Env::new(true, 1.0),
    );
    rt.on_key = Some(on_key);
    let mut t = 0.0;
    rt.update(|app, _tx| {
        app.step_tick_for_test(t);
        app.app_state.push_input(TickInput::HostExplorer(
            HostExplorerAction::OpenNewHostEditor { group_id: None },
        ));
        app.step_tick_for_test(t);
    });
    rt.frame(t);
    rt.settle_all();
    t += 0.05;
    rt.frame(t);

    // Default state: no group pre-selected, placeholder shown.
    assert_eq!(rt.state.app_state.host_explorer.editor().group_id, None);
    let initial_tree = format!("{:?}", rt.elements());
    assert!(
        initial_tree.contains("选择分组（可选）"),
        "Host Editor group combobox must show optional placeholder when ungrouped"
    );

    // Open the Combobox trigger and verify its floating content renders above the modal unclipped.
    let trigger_key = format!("{HOST_EDITOR_GROUP_COMBOBOX_KEY}-value-trigger");
    let (tx, ty) = rt
        .find(&trigger_key)
        .expect("host editor group combobox trigger");
    rt.pointer_move(tx, ty);
    rt.pointer_down(tx, ty);
    rt.pointer_up(tx, ty);
    t += 0.05;
    rt.frame(t);
    rt.settle_all();
    t += 0.05;
    rt.frame(t);

    assert!(
        rt.state
            .app_state
            .host_explorer
            .editor()
            .group_combobox
            .is_open(),
        "clicking group combobox trigger must open searchable popup"
    );
    let content_key = format!("{HOST_EDITOR_GROUP_COMBOBOX_KEY}-content");
    let popup_rect = rt
        .presented(&content_key)
        .expect("combobox popup must mount in top-level overlays")
        .0;
    let editor_rect = rt
        .presented(HOST_EDITOR_PANEL_KEY)
        .expect("host editor panel")
        .0;
    assert!(
        popup_rect[2] > 100.0 && popup_rect[3] > 60.0,
        "combobox popup must have visible non-clipped bounds: {popup_rect:?}"
    );
    // Combobox popup escapes the Host Editor scroll container & panel bounds cleanly.
    assert!(
        popup_rect[1] + popup_rect[3] <= win_h + 0.5 && popup_rect[0] >= editor_rect[0] - 0.5,
        "combobox popup must stay inside window bounds: popup={popup_rect:?}, editor={editor_rect:?}"
    );
    let open_tree = format!("{:?}", rt.elements());
    assert!(
        open_tree.contains("无分组"),
        "combobox dropdown must include top `无分组` clear option"
    );
    assert!(
        open_tree.contains("Region-05 / Tokyo-DB"),
        "combobox dropdown must list nested full path beyond the old 4-chip cap"
    );

    // Search for the nested 6th group via the combobox search input and press Enter to select it.
    for ch in "tokyo".chars() {
        rt.key(KeyEvent {
            key: Key::Text(ch.to_string()),
            mods: Mods::NONE,
        });
        t += 0.02;
        rt.frame(t);
    }
    rt.key(KeyEvent {
        key: Key::Enter,
        mods: Mods::NONE,
    });
    t += 0.05;
    rt.frame(t);
    rt.settle_all();
    t += 0.05;
    rt.frame(t);

    assert_eq!(
        rt.state.app_state.host_explorer.editor().group_id,
        Some(GroupId(6)),
        "searching 'tokyo' + Enter must select nested GroupId(6)"
    );
    assert!(
        !rt.state
            .app_state
            .host_explorer
            .editor()
            .group_combobox
            .is_open(),
        "selecting a group must close the combobox popover"
    );

    // Re-open the combobox and choose top `无分组` option to clear back to None.
    let (tx2, ty2) = rt
        .find(&trigger_key)
        .expect("group combobox trigger for clear");
    rt.pointer_move(tx2, ty2);
    rt.pointer_down(tx2, ty2);
    rt.pointer_up(tx2, ty2);
    t += 0.05;
    rt.frame(t);
    rt.settle_all();
    t += 0.05;
    rt.frame(t);

    let none_opt_key = format!("{HOST_EDITOR_GROUP_COMBOBOX_KEY}-option-group:none");
    let (nx, ny) = rt
        .find(&none_opt_key)
        .expect("`无分组` option in combobox dropdown");
    rt.pointer_move(nx, ny);
    rt.pointer_down(nx, ny);
    rt.pointer_up(nx, ny);
    t += 0.05;
    rt.frame(t);
    rt.settle_all();
    t += 0.05;
    rt.frame(t);

    assert_eq!(
        rt.state.app_state.host_explorer.editor().group_id,
        None,
        "selecting `无分组` must clear group_id back to None"
    );
}

#[test]
fn scrim_click_outside_blocks_form_and_safety_modals_but_dismisses_browse_overlays() {
    let win_w = 1120.0_f32;
    let win_h = 700.0_f32;
    let (_tmp, mut rt) = build_seeded_runtime(win_w, win_h);
    let mut t = 0.05;

    let click_scrim = |rt: &mut Runtime<DesktopApp>, t: &mut f64| {
        rt.pointer_move(12.0, 12.0);
        rt.pointer_down(12.0, 12.0);
        rt.pointer_up(12.0, 12.0);
        *t += 0.05;
        rt.frame(*t);
        rt.settle_all();
        *t += 0.05;
        rt.frame(*t);
    };

    // 1. Host Editor: scrim click must NOT close or lose typed alias; Esc closes cleanly.
    rt.update(|app, _tx| {
        app.app_state.push_input(TickInput::HostExplorer(
            HostExplorerAction::OpenNewHostEditor { group_id: None },
        ));
        app.step_tick_for_test(t);
        app.app_state
            .host_explorer
            .editor_mut()
            .push_text("prod-db");
    });
    t += 0.05;
    rt.frame(t);
    rt.settle_all();
    t += 0.05;
    rt.frame(t);

    click_scrim(&mut rt, &mut t);
    assert!(
        rt.state.app_state.host_explorer.is_editor_open(),
        "Host Editor must ignore clicks on backdrop scrim to prevent form data loss"
    );
    assert_eq!(rt.state.app_state.host_explorer.editor().alias, "prod-db");
    rt.key(KeyEvent {
        key: Key::Escape,
        mods: Mods::NONE,
    });
    t += 0.05;
    rt.frame(t);
    rt.settle_all();
    assert!(!rt.state.app_state.host_explorer.is_editor_open());

    // 2. Group Editor: scrim click must NOT close or lose typed group name; Esc closes cleanly.
    rt.update(|app, _tx| {
        app.app_state.push_input(TickInput::HostExplorer(
            HostExplorerAction::OpenNewGroupEditor { parent_id: None },
        ));
        app.step_tick_for_test(t);
        app.app_state
            .host_explorer
            .group_editor_mut()
            .push_text("Infra");
    });
    t += 0.05;
    rt.frame(t);
    rt.settle_all();
    t += 0.05;
    rt.frame(t);

    click_scrim(&mut rt, &mut t);
    assert!(
        rt.state.app_state.host_explorer.is_group_editor_open(),
        "Group Editor must ignore clicks on backdrop scrim"
    );
    assert_eq!(
        rt.state.app_state.host_explorer.group_editor().name,
        "Infra"
    );
    rt.key(KeyEvent {
        key: Key::Escape,
        mods: Mods::NONE,
    });
    t += 0.05;
    rt.frame(t);
    rt.settle_all();
    assert!(!rt.state.app_state.host_explorer.is_group_editor_open());

    // 3. Auth Dialog (both TOFU and Passphrase): scrim click must NOT dismiss; Esc rejects safely.
    let (tx_tofu, _rx_tofu) = oneshot::channel();
    rt.update(|app, _tx| {
        app.app_state.auth_dialog.enqueue(AuthChallenge {
            id: ChallengeId(10),
            host_id: HostId(1),
            kind: AuthChallengeKind::HostKeyTofu {
                fingerprint: "SHA256:tofu-scrim-test".to_owned(),
            },
            reply: tx_tofu,
        });
    });
    t += 0.05;
    rt.frame(t);
    rt.settle_all();
    t += 0.05;
    rt.frame(t);

    click_scrim(&mut rt, &mut t);
    assert!(
        rt.state.app_state.auth_dialog.is_open(),
        "Auth Dialog TOFU must ignore backdrop scrim clicks"
    );
    rt.key(KeyEvent {
        key: Key::Escape,
        mods: Mods::NONE,
    });
    t += 0.05;
    rt.frame(t);
    rt.settle_all();
    assert!(!rt.state.app_state.auth_dialog.is_open());

    let (tx_secret, _rx_secret) = oneshot::channel();
    rt.update(|app, _tx| {
        app.app_state.auth_dialog.enqueue(AuthChallenge {
            id: ChallengeId(11),
            host_id: HostId(1),
            kind: AuthChallengeKind::Passphrase {
                key_label: "~/.ssh/id_ed25519".to_owned(),
            },
            reply: tx_secret,
        });
        app.app_state.auth_dialog.handle_paste("my-pass");
    });
    t += 0.05;
    rt.frame(t);
    rt.settle_all();
    t += 0.05;
    rt.frame(t);

    click_scrim(&mut rt, &mut t);
    assert!(
        rt.state.app_state.auth_dialog.is_open(),
        "Auth Dialog Passphrase form must ignore backdrop scrim clicks"
    );
    assert_eq!(rt.state.app_state.auth_dialog.secret_len(), 7);
    rt.key(KeyEvent {
        key: Key::Escape,
        mods: Mods::NONE,
    });
    t += 0.05;
    rt.frame(t);
    rt.settle_all();
    assert!(!rt.state.app_state.auth_dialog.is_open());

    // 4. Delete Confirmation Modal: scrim click must NOT dismiss; Esc cancels safely.
    rt.update(|app, _tx| {
        app.app_state.shell_ui.delete_confirm = Some(DeleteConfirmState {
            badge: "DELETE HOST".to_owned(),
            env: Some(Environment::Prod),
            host_name: Some("prod-api-01".to_owned()),
            title: "确认删除主机？".to_owned(),
            desc: "操作不可撤销。".to_owned(),
            target_text: "ops@10.20.0.1:22".to_owned(),
            target: PendingDeleteTarget::Host(HostId(1)),
        });
    });
    t += 0.05;
    rt.frame(t);
    rt.settle_all();
    t += 0.05;
    rt.frame(t);

    click_scrim(&mut rt, &mut t);
    assert!(
        rt.state.app_state.shell_ui.delete_confirm.is_some(),
        "Delete Confirmation must ignore backdrop scrim clicks"
    );
    rt.key(KeyEvent {
        key: Key::Escape,
        mods: Mods::NONE,
    });
    t += 0.05;
    rt.frame(t);
    rt.settle_all();
    assert!(rt.state.app_state.shell_ui.delete_confirm.is_none());

    // 5. Browse / lookup overlays (Quick Connect, Settings, SSH Diagnostics) MUST dismiss on scrim click.
    rt.update(|app, _tx| {
        app.app_state.push_input(TickInput::HostExplorer(
            HostExplorerAction::OpenQuickConnect,
        ));
        app.step_tick_for_test(t);
    });
    t += 0.05;
    rt.frame(t);
    rt.settle_all();
    t += 0.05;
    rt.frame(t);
    assert!(rt.state.app_state.host_explorer.is_quick_connect_open());
    click_scrim(&mut rt, &mut t);
    assert!(
        !rt.state.app_state.host_explorer.is_quick_connect_open(),
        "Quick Connect should still dismiss on outside scrim click"
    );

    rt.update(|app, _tx| {
        app.app_state.shell_ui.settings_open = true;
    });
    t += 0.05;
    rt.frame(t);
    rt.settle_all();
    t += 0.05;
    rt.frame(t);
    click_scrim(&mut rt, &mut t);
    assert!(
        !rt.state.app_state.shell_ui.settings_open,
        "Settings modal should still dismiss on outside scrim click"
    );

    rt.update(|app, _tx| {
        app.app_state.shell_ui.ssh_diag_open = true;
    });
    t += 0.05;
    rt.frame(t);
    rt.settle_all();
    t += 0.05;
    rt.frame(t);
    click_scrim(&mut rt, &mut t);
    assert!(
        !rt.state.app_state.shell_ui.ssh_diag_open,
        "SSH Diagnostics modal should still dismiss on outside scrim click"
    );
}

#[test]
fn sliding_background_indicators_glide_across_all_segmented_tabs_and_settings_nav() {
    let win_w = 1120.0_f32;
    let win_h = 700.0_f32;
    let (_tmp, mut rt) = build_seeded_runtime(win_w, win_h);
    let mut t = 0.05;

    let click_and_settle = |rt: &mut Runtime<DesktopApp>, key: &str, t: &mut f64| {
        let (x, y) = rt
            .find(key)
            .unwrap_or_else(|| panic!("expected clickable control `{key}`"));
        rt.pointer_move(x, y);
        rt.pointer_down(x, y);
        rt.pointer_up(x, y);
        *t += 0.05;
        rt.frame(*t);
        rt.settle_all();
        *t += 0.05;
        rt.frame(*t);
    };

    // 1. Host Editor: Auth Mode Tabs & Environment segmented sliding indicators.
    rt.update(|app, _tx| {
        app.app_state.push_input(TickInput::HostExplorer(
            HostExplorerAction::OpenNewHostEditor { group_id: None },
        ));
        app.step_tick_for_test(t);
    });
    t += 0.05;
    rt.frame(t);
    rt.settle_all();
    t += 0.05;
    rt.frame(t);

    let auth_row_0 = rt
        .presented(HOST_EDITOR_AUTH_ROW_KEY)
        .expect("auth row at Password")
        .0;
    let auth_ind_0 = rt
        .presented(HOST_EDITOR_AUTH_INDICATOR_KEY)
        .expect("auth indicator at Password")
        .0;
    click_and_settle(&mut rt, HOST_EDITOR_AUTH_PRIVATE_KEY_BTN_KEY, &mut t);
    let auth_ind_1 = rt
        .presented(HOST_EDITOR_AUTH_INDICATOR_KEY)
        .expect("auth indicator at PrivateKey")
        .0;
    click_and_settle(&mut rt, HOST_EDITOR_AUTH_PROMPT_BTN_KEY, &mut t);
    let auth_ind_2 = rt
        .presented(HOST_EDITOR_AUTH_INDICATOR_KEY)
        .expect("auth indicator at Prompt")
        .0;
    click_and_settle(&mut rt, HOST_EDITOR_AUTH_AGENT_BTN_KEY, &mut t);
    let auth_row_3 = rt
        .presented(HOST_EDITOR_AUTH_ROW_KEY)
        .expect("auth row at Agent")
        .0;
    let auth_ind_3 = rt
        .presented(HOST_EDITOR_AUTH_INDICATOR_KEY)
        .expect("auth indicator at Agent")
        .0;
    assert!(
        auth_ind_0[0] < auth_ind_1[0]
            && auth_ind_1[0] < auth_ind_2[0]
            && auth_ind_2[0] < auth_ind_3[0],
        "auth sliding indicator must advance monotonically across tabs: {auth_ind_0:?}, {auth_ind_1:?}, {auth_ind_2:?}, {auth_ind_3:?}"
    );
    let rel_y_0 = auth_ind_0[1] - auth_row_0[1];
    let rel_y_3 = auth_ind_3[1] - auth_row_3[1];
    assert!(
        (rel_y_0 - rel_y_3).abs() <= 1.0,
        "auth sliding indicator must keep consistent Y inside its track: rel_y_0={rel_y_0}, rel_y_3={rel_y_3}"
    );

    let env_ind_dev = rt
        .presented(HOST_EDITOR_ENV_INDICATOR_KEY)
        .expect("env indicator at DEV")
        .0;
    click_and_settle(&mut rt, "host-editor-env-STAGING", &mut t);
    let env_ind_stg = rt
        .presented(HOST_EDITOR_ENV_INDICATOR_KEY)
        .expect("env indicator at STAGING")
        .0;
    click_and_settle(&mut rt, "host-editor-env-PROD", &mut t);
    let env_ind_prod = rt
        .presented(HOST_EDITOR_ENV_INDICATOR_KEY)
        .expect("env indicator at PROD")
        .0;
    assert!(
        env_ind_dev[0] < env_ind_stg[0] && env_ind_stg[0] < env_ind_prod[0],
        "environment sliding indicator must glide across DEV -> STAGING -> PROD: {env_ind_dev:?}, {env_ind_stg:?}, {env_ind_prod:?}"
    );

    rt.update(|app, _tx| {
        app.app_state
            .push_input(TickInput::HostExplorer(HostExplorerAction::CloseHostEditor));
        app.step_tick_for_test(t);
    });
    t += 0.05;
    rt.frame(t);
    rt.settle_all();

    // 2. Settings Modal: vertical left nav sliding indicator & horizontal theme sliding indicator.
    rt.update(|app, _tx| {
        app.app_state.shell_ui.settings_open = true;
    });
    t += 0.05;
    rt.frame(t);
    rt.settle_all();
    t += 0.05;
    rt.frame(t);

    let nav_ind_0 = rt
        .presented(SETTINGS_NAV_INDICATOR_KEY)
        .expect("settings nav indicator at Appearance")
        .0;
    let theme_ind_0 = rt
        .presented(SETTINGS_THEME_INDICATOR_KEY)
        .expect("settings theme indicator at System")
        .0;
    click_and_settle(&mut rt, "vard-theme-dark", &mut t);
    let theme_ind_1 = rt
        .presented(SETTINGS_THEME_INDICATOR_KEY)
        .expect("settings theme indicator at Dark")
        .0;
    click_and_settle(&mut rt, "vard-theme-light", &mut t);
    let theme_ind_2 = rt
        .presented(SETTINGS_THEME_INDICATOR_KEY)
        .expect("settings theme indicator at Light")
        .0;
    assert!(
        theme_ind_0[0] < theme_ind_1[0] && theme_ind_1[0] < theme_ind_2[0],
        "settings theme sliding indicator must glide across System -> Dark -> Light: {theme_ind_0:?}, {theme_ind_1:?}, {theme_ind_2:?}"
    );

    click_and_settle(&mut rt, "settings-nav-plugins", &mut t);
    let nav_ind_1 = rt
        .presented(SETTINGS_NAV_INDICATOR_KEY)
        .expect("settings nav indicator at Plugins")
        .0;
    click_and_settle(&mut rt, "settings-nav-binds", &mut t);
    let nav_ind_2 = rt
        .presented(SETTINGS_NAV_INDICATOR_KEY)
        .expect("settings nav indicator at Binds")
        .0;
    assert!(
        nav_ind_0[1] < nav_ind_1[1] && nav_ind_1[1] < nav_ind_2[1],
        "settings left nav indicator must glide vertically across Appearance -> Plugins -> Binds: {nav_ind_0:?}, {nav_ind_1:?}, {nav_ind_2:?}"
    );
    assert!((nav_ind_0[0] - nav_ind_2[0]).abs() <= 1.0);

    // 3. Vault Lock Screen: mode-aware Keyring lock screen (no obsolete 2-tab switcher or password box).
    rt.update(|app, _tx| {
        app.app_state.shell_ui.settings_open = false;
        app.app_state
            .push_input(TickInput::Command(AppCommand::LockVault));
        app.step_tick_for_test(t);
    });
    t += 0.05;
    rt.frame(t);
    rt.settle_all();
    t += 0.05;
    rt.frame(t);

    assert!(
        rt.presented(VAULT_LOCK_SCREEN_KEY).is_some(),
        "Keyring lock screen must render cleanly after LockVault"
    );
    assert!(
        rt.presented(VAULT_PASSWORD_BOX_KEY).is_none(),
        "Keyring lock screen must omit irrelevant password input field"
    );
    assert!(
        rt.presented(VAULT_UNLOCK_SUBMIT_BTN_KEY).is_some(),
        "Keyring lock screen must present one-click unlock action"
    );
}

#[test]
fn context_menu_items_have_consistent_vertical_spacing_and_clamp_to_window() {
    let win_w = 1120.0_f32;
    let win_h = 700.0_f32;
    let (_tmp, mut rt) = build_seeded_runtime(win_w, win_h);
    let mut t = 0.05;

    // 1. Right-click a real sidebar Host row to open the Host context menu.
    let [hx, hy, hw, hh] = rt
        .presented("host-tree-host-1")
        .expect("seeded host row in sidebar")
        .0;
    rt.pointer_move(hx + hw * 0.5, hy + hh * 0.5);
    rt.secondary_down(hx + hw * 0.5, hy + hh * 0.5);
    rt.secondary_up(hx + hw * 0.5, hy + hh * 0.5);
    t += 0.05;
    rt.frame(t);
    rt.settle_all();
    t += 0.05;
    rt.frame(t);

    let menu_rect = rt
        .presented(CONTEXT_MENU_KEY)
        .expect("right-clicking sidebar host must mount context menu")
        .0;
    assert!(
        menu_rect[0] >= 0.0
            && menu_rect[1] >= 0.0
            && menu_rect[0] + menu_rect[2] <= win_w + 0.5
            && menu_rect[1] + menu_rect[3] <= win_h + 0.5,
        "context menu must stay within window bounds: {menu_rect:?}"
    );

    let mut consecutive_gaps = Vec::new();
    let item_count = rt
        .state
        .app_state
        .shell_ui
        .context_menu
        .as_ref()
        .expect("context_menu populated")
        .items
        .len();
    for idx in 0..item_count.saturating_sub(1) {
        let k0 = format!("ctx-menu-item-{idx}");
        let k1 = format!("ctx-menu-item-{}", idx + 1);
        if let (Some((r0, _)), Some((r1, _))) = (rt.presented(&k0), rt.presented(&k1)) {
            assert!(
                r0[1] >= menu_rect[1] - 0.5 && r1[1] + r1[3] <= menu_rect[1] + menu_rect[3] + 0.5,
                "context menu items must stay inside menu container: r0={r0:?}, r1={r1:?}, menu={menu_rect:?}"
            );
            let gap = r1[1] - (r0[1] + r0[3]);
            consecutive_gaps.push((idx, gap));
        }
    }
    assert!(
        !consecutive_gaps.is_empty(),
        "expected at least 1 consecutive action item pair in Host context menu, got {consecutive_gaps:?}"
    );
    for (idx, gap) in &consecutive_gaps {
        assert!(
            (3.0..=5.0).contains(gap),
            "context menu gap between item {idx} and {} must be ~3-4px (>= 3px), got {gap:.2}px",
            idx + 1
        );
    }

    // 2. Anchor a tall context menu at the bottom-right corner and verify it clamps cleanly inside
    //    window bounds without clipping or overflowing the viewport, with spacing on every pair.
    rt.update(|app, _tx| {
        app.app_state.shell_ui.context_menu = Some(ContextMenuState {
            x: win_w - 4.0,
            y: win_h - 4.0,
            items: (0..8)
                .map(|i| ContextMenuEntry::Action {
                    label: format!("操作项 {i}"),
                    kbd: None,
                    danger: false,
                    disabled: false,
                    action: ContextMenuAction::AddHostRoot,
                })
                .collect(),
        });
    });
    t += 0.05;
    rt.frame(t);
    rt.settle_all();
    t += 0.05;
    rt.frame(t);

    let clamped_rect = rt
        .presented(CONTEXT_MENU_KEY)
        .expect("bottom-right clamped context menu")
        .0;
    assert!(
        clamped_rect[0] >= 0.0
            && clamped_rect[1] >= 0.0
            && clamped_rect[0] + clamped_rect[2] <= win_w + 0.5
            && clamped_rect[1] + clamped_rect[3] <= win_h + 0.5,
        "bottom-right context menu must clamp cleanly inside window bounds: {clamped_rect:?}"
    );
    for idx in 0..7 {
        let r0 = rt
            .presented(&format!("ctx-menu-item-{idx}"))
            .expect("clamped menu item")
            .0;
        let r1 = rt
            .presented(&format!("ctx-menu-item-{}", idx + 1))
            .expect("next clamped menu item")
            .0;
        let gap = r1[1] - (r0[1] + r0[3]);
        assert!(
            (3.0..=5.0).contains(&gap),
            "clamped menu gap between item {idx} and {} must be ~3-4px (>= 3px), got {gap:.2}px",
            idx + 1
        );
        assert!(
            r1[1] + r1[3] <= clamped_rect[1] + clamped_rect[3] + 0.5,
            "clamped menu item {} must stay inside menu rect: r1={r1:?}, menu={clamped_rect:?}",
            idx + 1
        );
    }
}

#[test]
fn host_editor_combobox_options_have_vertical_spacing_and_preserve_scroll_and_bounds() {
    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("home");
    fs::create_dir_all(home_dir.join(".ssh")).expect("create .ssh");
    let vault_path = tmp.path().join("vault.vard");
    let secret_store = Arc::new(InMemorySecretStore::new());
    {
        let mut session =
            VaultSession::init_default(&vault_path, secret_store.clone(), 0.0).expect("init vault");
        let data = session.data_mut().expect("unlocked");
        for i in 1..=9_u64 {
            data.groups.push(HostGroup {
                id: GroupId(i),
                name: format!("Region-{i:02}"),
                parent_id: None,
            });
        }
        data.groups.push(HostGroup {
            id: GroupId(10),
            name: "Tokyo-DB".to_owned(),
            parent_id: Some(GroupId(9)),
        });
        session.save().expect("save vault");
    }

    let cfg = VaultBootstrapConfig {
        vault_path,
        home_dir,
        secret_store,
        argon2_params: Argon2Params::fast_for_tests(),
    };

    let win_w = 1120.0_f32;
    let win_h = 700.0_f32;
    let mut rt = Runtime::new(
        DesktopApp::new_with_vault(cfg),
        view,
        (win_w, win_h),
        Env::new(true, 1.0),
    );
    rt.on_key = Some(on_key);
    let mut t = 0.0;
    rt.update(|app, _tx| {
        app.step_tick_for_test(t);
        app.app_state.push_input(TickInput::HostExplorer(
            HostExplorerAction::OpenNewHostEditor { group_id: None },
        ));
        app.step_tick_for_test(t);
    });
    rt.frame(t);
    rt.settle_all();
    t += 0.05;
    rt.frame(t);

    let trigger_key = format!("{HOST_EDITOR_GROUP_COMBOBOX_KEY}-value-trigger");
    let (tx, ty) = rt.find(&trigger_key).expect("group combobox trigger");
    rt.pointer_move(tx, ty);
    rt.pointer_down(tx, ty);
    rt.pointer_up(tx, ty);
    t += 0.05;
    rt.frame(t);
    rt.settle_all();
    t += 0.05;
    rt.frame(t);

    let content_key = format!("{HOST_EDITOR_GROUP_COMBOBOX_KEY}-content");
    let popup_rect = rt
        .presented(&content_key)
        .expect("combobox popup content")
        .0;
    assert!(
        popup_rect[0] >= 0.0
            && popup_rect[1] >= 0.0
            && popup_rect[0] + popup_rect[2] <= win_w + 0.5
            && popup_rect[1] + popup_rect[3] <= win_h + 0.5,
        "combobox popup must stay inside window bounds: {popup_rect:?}"
    );

    let visible_ids = ["group:none", "group:1", "group:2", "group:3", "group:4"];
    let mut pill_rects = Vec::new();
    for id in visible_ids {
        let outer_key = format!("{HOST_EDITOR_GROUP_COMBOBOX_KEY}-option-{id}");
        let pill_key = format!("{HOST_EDITOR_GROUP_COMBOBOX_KEY}-pill-{id}");
        let outer = rt
            .presented(&outer_key)
            .unwrap_or_else(|| panic!("expected combobox outer option row `{outer_key}`"))
            .0;
        let pill = rt
            .presented(&pill_key)
            .unwrap_or_else(|| panic!("expected spaced combobox option pill `{pill_key}`"))
            .0;
        assert!(
            pill[2] > 80.0 && pill[3] >= 24.0,
            "combobox option pill `{pill_key}` must have visible non-clipped bounds: {pill:?}"
        );
        assert!(
            pill[1] >= outer[1] - 0.5 && pill[1] + pill[3] <= outer[1] + outer[3] + 0.5,
            "combobox pill must fit inside its outer virtual row slot: pill={pill:?}, outer={outer:?}"
        );
        assert!(
            pill[0] >= popup_rect[0] - 0.5
                && pill[0] + pill[2] <= popup_rect[0] + popup_rect[2] + 0.5
                && pill[1] >= popup_rect[1] - 0.5
                && pill[1] + pill[3] <= popup_rect[1] + popup_rect[3] + 0.5,
            "combobox pill `{pill_key}` must remain inside popup bounds: pill={pill:?}, popup={popup_rect:?}"
        );
        pill_rects.push((id, pill));
    }

    for pair in pill_rects.windows(2) {
        let (id0, r0) = pair[0];
        let (id1, r1) = pair[1];
        let gap = r1[1] - (r0[1] + r0[3]);
        assert!(
            (3.0..=5.0).contains(&gap),
            "combobox vertical spacing between `{id0}` and `{id1}` must be ~3-4px (>= 3px), got {gap:.2}px (r0={r0:?}, r1={r1:?})"
        );
    }

    // Keyboard navigation through the scrollable virtualized list must reveal and select the
    // 11th option (`group:10`, beyond max_height=210px) cleanly.
    for _ in 0..10 {
        rt.key(KeyEvent {
            key: Key::Down,
            mods: Mods::NONE,
        });
        t += 0.02;
        rt.frame(t);
    }
    rt.settle_all();
    t += 0.05;
    rt.frame(t);

    let last_pill_key = format!("{HOST_EDITOR_GROUP_COMBOBOX_KEY}-pill-group:10");
    let last_pill = rt
        .presented(&last_pill_key)
        .expect("scrolling via ArrowDown must mount and reveal final combobox option pill")
        .0;
    assert!(
        last_pill[1] >= popup_rect[1] - 0.5
            && last_pill[1] + last_pill[3] <= popup_rect[1] + popup_rect[3] + 0.5,
        "revealed final combobox option must lie inside popup viewport: pill={last_pill:?}, popup={popup_rect:?}"
    );

    rt.key(KeyEvent {
        key: Key::Enter,
        mods: Mods::NONE,
    });
    t += 0.05;
    rt.frame(t);
    rt.settle_all();
    t += 0.05;
    rt.frame(t);
    assert_eq!(
        rt.state.app_state.host_explorer.editor().group_id,
        Some(GroupId(10)),
        "pressing Enter after ArrowDown scroll must select GroupId(10)"
    );
}

#[test]
fn quick_connect_popup_list_items_have_vertical_spacing_and_preserve_scroll_and_bounds() {
    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("home");
    fs::create_dir_all(home_dir.join(".ssh")).expect("create .ssh");
    let vault_path = tmp.path().join("vault.vard");
    let secret_store = Arc::new(InMemorySecretStore::new());
    {
        let mut session =
            VaultSession::init_default(&vault_path, secret_store.clone(), 0.0).expect("init vault");
        let data = session.data_mut().expect("unlocked");
        data.groups.push(HostGroup {
            id: GroupId(1),
            name: "Cluster".to_owned(),
            parent_id: None,
        });
        for i in 1..=12_u64 {
            let env = match i % 3 {
                0 => Environment::Prod,
                1 => Environment::Dev,
                _ => Environment::Staging,
            };
            data.hosts.push(VaultHostEntry {
                id: HostId(i),
                alias: format!("node-{i:02}"),
                label: Some(format!("Node {i:02}")),
                hostname: format!("10.30.0.{i}"),
                port: Some(22),
                user: Some("ops".to_owned()),
                environment: env,
                group_id: Some(GroupId(1)),
                tags: vec![],
                jump_chain: (i == 12).then(|| vec!["bastion.internal".to_owned()]),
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
        }
        session.save().expect("save vault");
    }

    let cfg = VaultBootstrapConfig {
        vault_path,
        home_dir,
        secret_store,
        argon2_params: Argon2Params::fast_for_tests(),
    };

    let win_w = 1120.0_f32;
    let win_h = 700.0_f32;
    let mut rt = Runtime::new(
        DesktopApp::new_with_vault(cfg),
        view,
        (win_w, win_h),
        Env::new(true, 1.0),
    );
    rt.on_key = Some(on_key);
    let mut t = 0.0;
    rt.update(|app, _tx| {
        app.step_tick_for_test(t);
    });
    rt.frame(t);
    rt.settle_all();
    t += 0.05;
    rt.frame(t);

    // Open Quick Connect via Ctrl+K.
    rt.key(KeyEvent {
        key: Key::Text("k".to_owned()),
        mods: Mods {
            ctrl: true,
            ..Mods::NONE
        },
    });
    t += 0.05;
    rt.state.step_tick_for_test(t);
    rt.frame(t);
    rt.settle_all();
    t += 0.05;
    rt.frame(t);

    assert!(
        rt.state.app_state.host_explorer.is_quick_connect_open(),
        "Ctrl+K must open Quick Connect"
    );
    let panel_rect = rt
        .presented(QUICK_CONNECT_PANEL_KEY)
        .expect("quick connect panel rect")
        .0;
    assert!(
        panel_rect[0] >= 0.0
            && panel_rect[1] >= 0.0
            && panel_rect[0] + panel_rect[2] <= win_w + 0.5
            && panel_rect[1] + panel_rect[3] <= win_h + 0.5,
        "Quick Connect panel must stay inside window bounds: {panel_rect:?}"
    );

    let match_ids: Vec<u64> = rt
        .state
        .app_state
        .host_explorer
        .quick_connect_matches()
        .iter()
        .map(|m| m.host.host_id.0)
        .collect();
    assert_eq!(match_ids.len(), 12, "all 12 seeded hosts must appear");

    // Check first 6 visible items (6 * 36 = 216px < max_height=310px).
    let mut pill_rects = Vec::new();
    for &hid in &match_ids[..6] {
        let item_id = quick_connect_item_id(HostId(hid));
        let outer_key = format!("{QUICK_CONNECT_LIST_KEY}-option-{item_id}");
        let pill_key = format!("{QUICK_CONNECT_LIST_KEY}-pill-{item_id}");
        let outer = rt
            .presented(&outer_key)
            .unwrap_or_else(|| panic!("expected Quick Connect outer option row `{outer_key}`"))
            .0;
        let pill = rt
            .presented(&pill_key)
            .unwrap_or_else(|| panic!("expected spaced Quick Connect option pill `{pill_key}`"))
            .0;
        assert!(
            pill[2] > 200.0 && pill[3] >= 28.0,
            "Quick Connect option pill `{pill_key}` must have visible non-clipped bounds: {pill:?}"
        );
        assert!(
            pill[1] >= outer[1] - 0.5 && pill[1] + pill[3] <= outer[1] + outer[3] + 0.5,
            "Quick Connect pill must fit inside its outer virtual row slot: pill={pill:?}, outer={outer:?}"
        );
        assert!(
            pill[0] >= panel_rect[0] - 0.5
                && pill[0] + pill[2] <= panel_rect[0] + panel_rect[2] + 0.5
                && pill[1] >= panel_rect[1] - 0.5
                && pill[1] + pill[3] <= panel_rect[1] + panel_rect[3] + 0.5,
            "Quick Connect pill `{pill_key}` must remain inside panel bounds: pill={pill:?}, panel={panel_rect:?}"
        );
        pill_rects.push((hid, pill));
    }

    for pair in pill_rects.windows(2) {
        let (id0, r0) = pair[0];
        let (id1, r1) = pair[1];
        let gap = r1[1] - (r0[1] + r0[3]);
        assert!(
            (3.0..=5.0).contains(&gap),
            "Quick Connect vertical spacing between host:{id0} and host:{id1} must be ~3-4px (>= 3px), got {gap:.2}px (r0={r0:?}, r1={r1:?})"
        );
    }

    // Navigate down to the 12th item (beyond max_height=310px) and verify keyboard active-row
    // reveal mounts it inside panel bounds without clipping or overflow.
    for _ in 0..11 {
        rt.key(KeyEvent {
            key: Key::Down,
            mods: Mods::NONE,
        });
        t += 0.02;
        rt.state.step_tick_for_test(t);
        rt.frame(t);
    }
    rt.settle_all();
    t += 0.05;
    rt.frame(t);

    assert_eq!(
        rt.state
            .app_state
            .host_explorer
            .quick_connect_active_index(),
        11,
        "pressing Down 11 times must advance active index to final match"
    );
    let last_hid = *match_ids.last().expect("last match");
    let last_item_id = quick_connect_item_id(HostId(last_hid));
    let last_pill_key = format!("{QUICK_CONNECT_LIST_KEY}-pill-{last_item_id}");
    let last_pill = rt
        .presented(&last_pill_key)
        .expect("scrolling via Down must mount and reveal final Quick Connect option pill")
        .0;
    assert!(
        last_pill[1] >= panel_rect[1] - 0.5
            && last_pill[1] + last_pill[3] <= panel_rect[1] + panel_rect[3] + 0.5,
        "revealed final Quick Connect option pill must lie inside panel bounds: pill={last_pill:?}, panel={panel_rect:?}"
    );
}

#[test]
fn appearance_theme_uses_icons_and_on_off_toggles_use_native_switches() {
    // Default startup window width is narrowed for a balanced desktop aspect ratio.
    let (def_w, def_h) = DEFAULT_WINDOW_SIZE;
    let aspect = def_w / def_h;
    assert!(
        def_w < 1200.0 && (1.45..=1.65).contains(&aspect),
        "default startup window ({def_w}x{def_h}, aspect={aspect:.2}) must be narrower with balanced proportions"
    );
    // Switch active fill must use blue (not green) across dark & light modes.
    for dark in [true, false] {
        let tok = app_kit::EnvironmentTokens::for_environment(Environment::Dev, dark);
        assert!(
            tok.switch_on_bg.b > tok.switch_on_bg.g && tok.switch_on_bg.b > tok.switch_on_bg.r,
            "switch_on_bg must be blue in dark={dark}, got {:?}",
            tok.switch_on_bg
        );
    }

    let (_tmp, mut rt) = build_seeded_runtime(def_w, def_h);
    let mut t = 0.0;

    // 1. Settings -> Appearance: theme switcher uses icons (with accessible labels) and sync toggle is a Switch.
    rt.update(|app, _| {
        app.app_state.shell_ui.settings_open = true;
    });
    t += 0.05;
    rt.frame(t);
    rt.settle_all();
    t += 0.05;
    rt.frame(t);

    assert!(
        rt.presented("vard-theme-system").is_some()
            && rt.presented("vard-theme-dark").is_some()
            && rt.presented("vard-theme-light").is_some(),
        "icon theme segmented buttons must all mount"
    );
    let tree = format!("{:?}", rt.elements());
    assert!(
        tree.contains("switch") && tree.contains(SETTINGS_SYNC_RIGHT_DRAWER_TOGGLE_KEY),
        "right-drawer sync toggle must render as a native rune-kit Switch; tree:\n{tree}"
    );
    let sw_rect = rt
        .presented(SETTINGS_SYNC_RIGHT_DRAWER_TOGGLE_KEY)
        .expect("presented square switch")
        .0;
    assert!(
        sw_rect[2] <= 26.0 && sw_rect[3] <= 18.0,
        "square Switch::web() must render at compact 24x16 non-capsule dimensions, got {sw_rect:?}"
    );

    // Clicking Dark and Light theme icons switches theme_mode cleanly.
    let (dx, dy) = rt.find("vard-theme-dark").expect("dark theme icon button");
    rt.pointer_move(dx, dy);
    rt.pointer_down(dx, dy);
    rt.pointer_up(dx, dy);
    t += 0.05;
    rt.frame(t);
    assert_eq!(rt.state.app_state.shell_ui.theme_mode, ThemeMode::Dark);

    let (lx, ly) = rt
        .find("vard-theme-light")
        .expect("light theme icon button");
    rt.pointer_move(lx, ly);
    rt.pointer_down(lx, ly);
    rt.pointer_up(lx, ly);
    t += 0.05;
    rt.frame(t);
    assert_eq!(rt.state.app_state.shell_ui.theme_mode, ThemeMode::Light);

    // Clicking the native sync Switch toggles persisted setting cleanly.
    assert!(
        !rt.state
            .app_state
            .vault_status
            .sync_right_drawer_across_tabs
    );
    let (sx, sy) = rt
        .find(SETTINGS_SYNC_RIGHT_DRAWER_TOGGLE_KEY)
        .expect("sync right drawer switch");
    rt.pointer_move(sx, sy);
    rt.pointer_down(sx, sy);
    rt.pointer_up(sx, sy);
    t += 0.05;
    rt.state.step_tick_for_test(t);
    rt.frame(t);
    assert!(
        rt.state
            .app_state
            .vault_status
            .sync_right_drawer_across_tabs,
        "clicking native Switch must enable right-drawer sync"
    );

    // 2. Vault Popover: vard.conf export toggle is a Switch.
    rt.update(|app, _| {
        app.app_state.shell_ui.close_settings();
    });
    t += 0.05;
    rt.frame(t);
    let (vx, vy) = rt
        .find(VAULT_TRIGGER_BUTTON_KEY)
        .expect("vault popover button");
    rt.pointer_move(vx, vy);
    rt.pointer_down(vx, vy);
    rt.pointer_up(vx, vy);
    t += 0.05;
    rt.frame(t);
    assert!(
        rt.presented(VARD_CONF_EXPORT_TOGGLE_KEY).is_some(),
        "Vault popover vard.conf Switch must mount"
    );

    // 3. Host Editor: vard.conf export toggle is a Switch and toggles cleanly.
    rt.update(|app, _| {
        app.app_state.shell_ui.close_all_popovers();
        app.app_state.push_input(TickInput::HostExplorer(
            HostExplorerAction::OpenNewHostEditor { group_id: None },
        ));
        app.step_tick_for_test(t);
    });
    t += 0.05;
    rt.frame(t);
    assert!(
        rt.state
            .app_state
            .host_explorer
            .editor()
            .export_to_ssh_config
    );
    let (ex, ey) = rt
        .find(HOST_EDITOR_EXPORT_TOGGLE_KEY)
        .expect("host editor vard.conf Switch");
    rt.pointer_move(ex, ey);
    rt.pointer_down(ex, ey);
    rt.pointer_up(ex, ey);
    t += 0.05;
    rt.state.step_tick_for_test(t);
    rt.frame(t);
    assert!(
        !rt.state
            .app_state
            .host_explorer
            .editor()
            .export_to_ssh_config,
        "clicking Host Editor vard.conf Switch must flip export_to_ssh_config"
    );
}

#[test]
fn tab_strip_right_click_context_menu_supports_duplicate_and_close_actions() {
    let (_tmp, mut rt) = build_seeded_runtime(1280.0, 720.0);
    let mut t = 0.0;

    // Create 3 more tabs (total 4 tabs: Tab 1, Tab 2, Tab 3, Tab 4).
    for title in ["Tab 2", "Tab 3", "Tab 4"] {
        rt.update(|app, _| {
            app.app_state
                .push_input(TickInput::Command(AppCommand::CreateTab {
                    title: Some(title.to_owned()),
                }));
            app.step_tick_for_test(t);
        });
        t += 0.05;
        rt.frame(t);
    }
    assert_eq!(rt.state.app_state.workspace_layout.tabs.len(), 4);
    let tab2_id = rt.state.app_state.workspace_layout.tabs[1].id;
    let tab2_key = format!("t-{}", tab_item_id(tab2_id));

    // Right-click Tab 2 to open the Tab context menu.
    let tab2_rect = rt
        .presented(&tab2_key)
        .unwrap_or_else(|| panic!("expected tab element `{tab2_key}`"))
        .0;
    let rx = tab2_rect[0] + tab2_rect[2] * 0.5;
    let ry = tab2_rect[1] + tab2_rect[3] * 0.5;
    rt.pointer_move(rx, ry);
    rt.secondary_down(rx, ry);
    rt.secondary_up(rx, ry);
    t += 0.05;
    rt.frame(t);
    rt.settle_all();
    t += 0.05;
    rt.frame(t);

    assert!(
        rt.presented(CONTEXT_MENU_KEY).is_some(),
        "right-clicking a tab must open the tab context menu"
    );
    let snap = format!("{:?}", rt.elements());
    for expected in [
        "复制标签（复用会话）",
        "重新连接",
        "拆分为独立窗口",
        "关闭当前标签",
        "关闭其他标签",
        "关闭右侧标签",
        "关闭所有标签",
    ] {
        assert!(
            snap.contains(expected),
            "tab context menu must include `{expected}`; snapshot:\n{snap}"
        );
    }

    // Click "关闭右侧标签" (index 6 after divider at index 3 -> ctx-menu-item-6).
    let (crx, cry) = rt.find("ctx-menu-item-6").expect("关闭右侧标签 menu item");
    rt.pointer_move(crx, cry);
    rt.pointer_down(crx, cry);
    rt.pointer_up(crx, cry);
    t += 0.05;
    rt.state.step_tick_for_test(t);
    rt.frame(t);
    assert_eq!(
        rt.state.app_state.workspace_layout.tabs.len(),
        2,
        "关闭右侧标签 on Tab 2 must close Tab 3 and Tab 4"
    );

    // Right-click Tab 2 again and click "复制标签（复用会话）" (ctx-menu-item-0).
    let tab2_rect = rt.presented(&tab2_key).expect("tab 2 after close right").0;
    let rx = tab2_rect[0] + tab2_rect[2] * 0.5;
    let ry = tab2_rect[1] + tab2_rect[3] * 0.5;
    rt.pointer_move(rx, ry);
    rt.secondary_down(rx, ry);
    rt.secondary_up(rx, ry);
    t += 0.05;
    rt.frame(t);
    let (dx, dy) = rt
        .find("ctx-menu-item-0")
        .expect("复制标签（复用会话） menu item");
    rt.pointer_move(dx, dy);
    rt.pointer_down(dx, dy);
    rt.pointer_up(dx, dy);
    t += 0.05;
    rt.state.step_tick_for_test(t);
    rt.frame(t);
    assert_eq!(
        rt.state.app_state.workspace_layout.tabs.len(),
        3,
        "复制标签 must open a new tab"
    );

    // Right-click Tab 2 and click "关闭其他标签" (ctx-menu-item-5).
    let tab2_rect = rt.presented(&tab2_key).expect("tab 2 after duplicate").0;
    let rx = tab2_rect[0] + tab2_rect[2] * 0.5;
    let ry = tab2_rect[1] + tab2_rect[3] * 0.5;
    rt.pointer_move(rx, ry);
    rt.secondary_down(rx, ry);
    rt.secondary_up(rx, ry);
    t += 0.05;
    rt.frame(t);
    let (ox, oy) = rt.find("ctx-menu-item-5").expect("关闭其他标签 menu item");
    rt.pointer_move(ox, oy);
    rt.pointer_down(ox, oy);
    rt.pointer_up(ox, oy);
    t += 0.05;
    rt.state.step_tick_for_test(t);
    rt.frame(t);
    assert_eq!(
        rt.state.app_state.workspace_layout.tabs.len(),
        1,
        "关闭其他标签 must leave only Tab 2"
    );
    assert_eq!(rt.state.app_state.workspace_layout.tabs[0].id, tab2_id);
}

#[test]
fn terminal_context_menu_paste_delivers_clipboard_text_and_respects_danger_guard() {
    use app_kernel::PaneId;
    use rune::ClipboardContent;
    use std::time::{Duration, Instant};

    // Simulate the real native OS async clipboard worker (which receives outbound requests AFTER
    // `rt.frame()` finishes committing the closed context menu modal, rather than answering
    // synchronously inside `on_press`).
    let mut rt = Runtime::new(
        DesktopApp::new_loopback(),
        view,
        (1140.0, 740.0),
        Env::new(true, 1.0),
    );
    rt.on_key = Some(on_key);
    let mut t = 0.0;
    rt.state.step_tick_for_test(t);
    rt.frame(t);

    let pane_id = PaneId(1);
    let vp_key = feature_terminal_surface::pane_viewport_key(pane_id);
    let vp_rect = rt.presented(&vp_key).expect("terminal viewport rect").0;
    let vx = vp_rect[0] + vp_rect[2] * 0.5;
    let vy = vp_rect[1] + vp_rect[3] * 0.5;

    // Focus the terminal first via left-click (matching normal terminal usage on Windows).
    rt.pointer_move(vx, vy);
    rt.pointer_down(vx, vy);
    rt.pointer_up(vx, vy);
    t += 0.05;
    rt.state.step_tick_for_test(t);
    rt.frame(t);

    let click_context_menu_paste = |rt: &mut Runtime<DesktopApp>, t: &mut f64, clip_text: &str| {
        // Right-click terminal viewport to open context menu.
        rt.pointer_move(vx, vy);
        rt.secondary_down(vx, vy);
        rt.secondary_up(vx, vy);
        *t += 0.05;
        rt.frame(*t);
        assert!(
            rt.presented(CONTEXT_MENU_KEY).is_some(),
            "right-clicking terminal viewport must open context menu"
        );

        // Click "粘贴" (index 1 in terminal context menu -> ctx-menu-item-1).
        let (px, py) = rt.find("ctx-menu-item-1").expect("粘贴 menu item");
        rt.pointer_move(px, py);
        rt.pointer_down(px, py);
        rt.pointer_up(px, py);
        *t += 0.05;
        rt.frame(*t);

        // Native Windows clipboard worker drains outbound requests after the frame commits and
        // replies asynchronously on the next turn.
        let paste_reqs = rt.take_paste_requests();
        let read_reqs = rt.take_clipboard_read_requests();
        assert!(
            !paste_reqs.is_empty() || !read_reqs.is_empty(),
            "clicking terminal context menu '粘贴' must emit a live clipboard request \
             (not be dropped or cancelled by closing the context menu modal)"
        );
        for req in paste_reqs {
            let _ = rt.complete_paste(req.id, Some(ClipboardContent::new(clip_text)));
        }
        for req in read_reqs {
            assert!(
                rt.complete_clipboard_read(req.id, ClipboardContent::new(clip_text)),
                "clipboard read request must still be active when native worker replies"
            );
        }
        *t += 0.05;
        rt.state.step_tick_for_test(*t);
        rt.frame(*t);
    };

    click_context_menu_paste(&mut rt, &mut t, "echo ctx_paste_ok");

    let deadline = Instant::now() + Duration::from_secs(2);
    let mut echoed = false;
    while Instant::now() < deadline {
        t += 0.05;
        rt.state.step_tick_for_test(t);
        rt.frame(t);
        if rt
            .state
            .app_state
            .terminal(pane_id)
            .is_some_and(|s| s.snapshot().grid.plain_text().contains("echo ctx_paste_ok"))
        {
            echoed = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        echoed,
        "clicking terminal context menu '粘贴' must paste clipboard text into PTY (got: {:?})",
        rt.state
            .app_state
            .terminal(pane_id)
            .map(|s| s.snapshot().grid.plain_text())
    );

    // Pasting a dangerous command via context menu must still be intercepted by Danger Guard.
    click_context_menu_paste(&mut rt, &mut t, "rm -rf /\n");
    for _ in 0..4 {
        t += 0.05;
        rt.state.step_tick_for_test(t);
        rt.frame(t);
    }
    assert!(
        rt.state.app_state.danger_dialog.is_open(),
        "dangerous paste from context menu must trigger Danger Guard confirmation"
    );
}
