use std::fs;
use std::sync::Arc;

use app_kernel::{ChallengeId, Environment, GroupId, HostAuthMode, HostId, VaultHost};
use feature_host_explorer::{
    HOST_EDITOR_AUTH_AGENT_BTN_KEY, HOST_EDITOR_AUTH_PASSWORD_BTN_KEY,
    HOST_EDITOR_AUTH_PRIVATE_KEY_BTN_KEY, HOST_EDITOR_AUTH_PROMPT_BTN_KEY,
    HOST_EDITOR_AUTH_ROW_KEY, HOST_EDITOR_EXPORT_TOGGLE_KEY, HOST_EDITOR_GROUP_ROW_KEY,
    HOST_EDITOR_IDENTITY_FIELD_KEY, HOST_EDITOR_KEY_CLEAR_BTN_KEY,
    HOST_EDITOR_KEY_PATH_DISPLAY_KEY, HOST_EDITOR_KEY_PICKER_BTN_KEY, HOST_EDITOR_PANEL_KEY,
    HOST_GROUP_EDITOR_PANEL_KEY, HOST_SIDEBAR_NEW_GROUP_BTN_KEY, HOST_SIDEBAR_NEW_HOST_BTN_KEY,
    HOST_SIDEBAR_ROOT_KEY, HostExplorerAction, QUICK_CONNECT_LIST_KEY, QUICK_CONNECT_PANEL_KEY,
    QUICK_CONNECT_PILL_JUMP_KEY, QUICK_CONNECT_PILL_PROD_KEY, QUICK_CONNECT_QUERY_KEY,
};
use rune::{Env, FileDialogKind, Key, KeyEvent, Mods, Runtime};
use ssh_core::{AuthChallenge, AuthChallengeKind};
use tempfile::TempDir;
use tokio::sync::oneshot;
use vard_desktop::vault_runtime::VaultBootstrapConfig;
use vard_desktop::{
    DesktopApp, VARD_CONF_EXPORT_TOGGLE_KEY, VARD_CONF_INCLUDE_BANNER_KEY, VAULT_LOCK_BUTTON_KEY,
    VAULT_TRIGGER_BUTTON_KEY, on_key, view,
};
use vault_core::{Argon2Params, HostGroup, InMemorySecretStore, VaultHostEntry, VaultSession};

fn assert_within_window(rt: &Runtime<DesktopApp>, key: &str, win_w: f32, win_h: f32) -> [f32; 4] {
    let rect = rt
        .presented(key)
        .unwrap_or_else(|| panic!("expected element `{key}` in presented tree"))
        .0;
    let [x, y, w, h] = rect;
    assert!(
        x >= -0.5 && y >= -0.5 && x + w <= win_w + 0.5 && y + h <= win_h + 0.5,
        "element `{key}` overflowed window bounds: rect={rect:?}, window=({win_w}, {win_h})"
    );
    assert!(
        w > 0.0 && h > 0.0,
        "element `{key}` had non-positive size: rect={rect:?}"
    );
    rect
}

fn click_key(rt: &mut Runtime<DesktopApp>, key: &str, t: &mut f64) {
    let (x, y) = rt
        .find(key)
        .unwrap_or_else(|| panic!("expected clickable element `{key}`"));
    rt.pointer_move(x, y);
    rt.pointer_down(x, y);
    rt.pointer_up(x, y);
    *t += 1.0 / 60.0;
    rt.frame(*t);
    // Run the subsequent frame tick so Phase 2 (`Derive`) projects mutations made during Phase 3 (`React`).
    if rt.state.app_state.needs_derive() {
        *t += 1.0 / 60.0;
        let tick_t = *t;
        rt.update(|app, _tx| {
            app.step_tick_for_test(tick_t);
        });
        rt.frame(*t);
    }
}

#[test]
fn headless_sidebar_virtual_rows_and_cmdk_popup_list_render_within_bounds_without_overflow() {
    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("home");
    let ssh_dir = home_dir.join(".ssh");
    fs::create_dir_all(&ssh_dir).expect("create .ssh");
    fs::write(
        ssh_dir.join("config"),
        "Host legacy-ssh\n  HostName 10.90.0.1\n  User ubuntu\n",
    )
    .expect("write ssh config");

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
            name: "EU-West".to_owned(),
            parent_id: Some(GroupId(1)),
        });
        // Populate 24 Vault hosts to verify virtualized `Sidebar::virtual_rows` handles overflow cleanly.
        for i in 1..=24u64 {
            data.hosts.push(VaultHostEntry {
                id: HostId(i),
                alias: format!("srv-{i:02}"),
                label: Some(if i <= 4 {
                    format!("Prod API {i:02}")
                } else {
                    format!("Dev Worker {i:02}")
                }),
                hostname: format!("10.10.0.{i}"),
                port: Some(22),
                user: Some("ops".to_owned()),
                environment: if i <= 4 {
                    Environment::Prod
                } else {
                    Environment::Dev
                },
                // Keep 2 ungrouped Vault hosts at top (so flat ungrouped hosts, nested groups, and
                // virtualized overflow rows are all exercised cleanly).
                group_id: if i <= 22 { Some(GroupId(2)) } else { None },
                tags: vec!["fleet".to_owned()],
                jump_chain: if i <= 2 {
                    Some(vec!["bastion-eu".to_owned()])
                } else {
                    None
                },
                auth_mode: None,
                identity_file: None,
                password: None,
                passphrase: None,
                totp_secret: None,
                forward_agent: None,
                export_to_ssh_config: true,
                strict_danger_guard: false,
                auto_expect: false,
                auto_tmux_session: None,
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

    let win_w = 1040.0;
    let win_h = 680.0;
    let mut rt = Runtime::new(
        DesktopApp::new_with_vault(cfg),
        view,
        (win_w, win_h),
        Env::new(true, 1.0),
    );
    rt.on_key = Some(on_key);

    let mut t = 0.0;
    rt.state.step_tick_for_test(t);
    rt.frame(t);

    // 1. Sidebar virtual list renders ungrouped Vault Hosts flat above groups (no "Vault 主机"
    //    section header) and shows closed/open folder state icons on user groups.
    assert_within_window(&rt, "vard-root", win_w, win_h);
    let sidebar_rect = assert_within_window(&rt, HOST_SIDEBAR_ROOT_KEY, win_w, win_h);
    assert!(
        sidebar_rect[2] >= 170.0 && sidebar_rect[2] <= 370.0,
        "sidebar width out of expected range: {sidebar_rect:?}"
    );
    assert!(
        rt.presented("host-tree-section-vault").is_none(),
        "ungrouped Vault hosts must not render a synthetic Vault section header"
    );
    let ungrouped_rect = assert_within_window(&rt, "host-tree-host-23", win_w, win_h);
    let group1_rect = assert_within_window(&rt, "host-tree-group-1", win_w, win_h);
    assert!(
        ungrouped_rect[1] < group1_rect[1],
        "ungrouped Vault Host must appear above user groups: ungrouped={ungrouped_rect:?}, group1={group1_rect:?}"
    );
    assert_within_window(&rt, "host-tree-group-icon-1-open", win_w, win_h);
    assert_within_window(&rt, "host-tree-group-2", win_w, win_h);
    assert_within_window(&rt, "host-tree-group-icon-2-open", win_w, win_h);
    // Inside Group 2, hosts sort by label ("Dev Worker 05" precedes "Prod API 01").
    assert_within_window(&rt, "host-tree-host-5", win_w, win_h);

    // Toggle Group 1 collapsed -> switches from open folder icon to closed folder icon and hides child rows.
    click_key(&mut rt, "host-tree-group-1", &mut t);
    rt.settle_all();
    t += 1.0 / 60.0;
    rt.frame(t);
    assert_within_window(&rt, "host-tree-group-icon-1-closed", win_w, win_h);
    assert!(rt.presented("host-tree-group-icon-1-open").is_none());
    assert!(rt.presented("host-tree-group-2").is_none());
    // With Group 1 collapsed, `~/.ssh/config (只读)` section is also visible cleanly below.
    assert_within_window(&rt, "host-tree-section-ssh-ro", win_w, win_h);

    // Toggle Group 1 expanded again -> switches back to open folder icon.
    click_key(&mut rt, "host-tree-group-1", &mut t);
    rt.settle_all();
    t += 1.0 / 60.0;
    rt.frame(t);
    assert_within_window(&rt, "host-tree-group-icon-1-open", win_w, win_h);
    assert_within_window(&rt, "host-tree-group-2", win_w, win_h);

    // 2. Press Ctrl+K while terminal Pane is focused -> opens Cmd/Ctrl+K Quick Connect PopupList
    //    strictly within window bounds without overflow.
    rt.key(KeyEvent {
        key: Key::Text("k".to_owned()),
        mods: Mods {
            ctrl: true,
            ..Mods::NONE
        },
    });
    t += 1.0 / 60.0;
    rt.state.step_tick_for_test(t);
    rt.frame(t);

    assert!(rt.state.app_state.host_explorer.is_quick_connect_open());
    assert_within_window(&rt, QUICK_CONNECT_PANEL_KEY, win_w, win_h);
    assert_within_window(&rt, QUICK_CONNECT_QUERY_KEY, win_w, win_h);
    assert_within_window(&rt, QUICK_CONNECT_PILL_PROD_KEY, win_w, win_h);
    assert_within_window(&rt, QUICK_CONNECT_PILL_JUMP_KEY, win_w, win_h);
    assert!(
        rt.elements().iter().any(|e| e
            .key
            .as_deref()
            .is_some_and(|k| k.starts_with(QUICK_CONNECT_LIST_KEY))),
        "expected PopupList option elements mounted in Quick Connect panel"
    );

    // 3. Click `#prod` and `@jump` filter pills -> narrows live matches to the 2 prod jump hosts.
    click_key(&mut rt, QUICK_CONNECT_PILL_PROD_KEY, &mut t);
    click_key(&mut rt, QUICK_CONNECT_PILL_JUMP_KEY, &mut t);
    assert_eq!(
        rt.state
            .app_state
            .host_explorer
            .quick_connect_matches()
            .len(),
        2
    );
    assert_within_window(&rt, QUICK_CONNECT_PANEL_KEY, win_w, win_h);

    // 4. Press Escape -> closes Quick Connect cleanly.
    rt.key(KeyEvent {
        key: Key::Escape,
        mods: Mods::NONE,
    });
    t += 1.0 / 60.0;
    rt.frame(t);
    rt.settle_all();
    t += 1.0 / 60.0;
    rt.frame(t);
    assert!(!rt.state.app_state.host_explorer.is_quick_connect_open());
    assert!(rt.presented(QUICK_CONNECT_PANEL_KEY).is_none());

    // 5. Click `+ Host` -> opens Host Editor modal strictly within window bounds, starting in
    //    Password auth mode with switcher to PrivateKey (IdentityFile + Passphrase), Prompt, Agent.
    click_key(&mut rt, HOST_SIDEBAR_NEW_HOST_BTN_KEY, &mut t);
    assert!(rt.state.app_state.host_explorer.is_editor_open());
    assert_within_window(&rt, HOST_EDITOR_PANEL_KEY, win_w, win_h);
    assert_within_window(&rt, HOST_EDITOR_AUTH_ROW_KEY, win_w, win_h);
    assert_within_window(&rt, HOST_EDITOR_AUTH_PASSWORD_BTN_KEY, win_w, win_h);
    assert_within_window(&rt, HOST_EDITOR_AUTH_PRIVATE_KEY_BTN_KEY, win_w, win_h);
    assert_within_window(&rt, HOST_EDITOR_AUTH_PROMPT_BTN_KEY, win_w, win_h);
    assert_within_window(&rt, HOST_EDITOR_AUTH_AGENT_BTN_KEY, win_w, win_h);
    assert_within_window(&rt, "host-editor-field-Password", win_w, win_h);
    assert_within_window(&rt, HOST_EDITOR_GROUP_ROW_KEY, win_w, win_h);
    assert_within_window(&rt, HOST_EDITOR_EXPORT_TOGGLE_KEY, win_w, win_h);

    // Switch auth mode to PrivateKey -> IdentityFile & Passphrase fields render cleanly within bounds.
    click_key(&mut rt, HOST_EDITOR_AUTH_PRIVATE_KEY_BTN_KEY, &mut t);
    assert_within_window(&rt, "host-editor-field-IdentityFile", win_w, win_h);
    assert_within_window(&rt, "host-editor-field-Passphrase", win_w, win_h);

    // Close Host Editor via Escape.
    rt.key(KeyEvent {
        key: Key::Escape,
        mods: Mods::NONE,
    });
    t += 1.0 / 60.0;
    rt.state.step_tick_for_test(t);
    rt.frame(t);
    assert!(!rt.state.app_state.host_explorer.is_editor_open());

    // 6. Click `+ Grp` -> opens Group Editor modal strictly within bounds.
    click_key(&mut rt, HOST_SIDEBAR_NEW_GROUP_BTN_KEY, &mut t);
    assert!(rt.state.app_state.host_explorer.is_group_editor_open());
    assert_within_window(&rt, HOST_GROUP_EDITOR_PANEL_KEY, win_w, win_h);
    rt.key(KeyEvent {
        key: Key::Escape,
        mods: Mods::NONE,
    });
    t += 1.0 / 60.0;
    rt.state.step_tick_for_test(t);
    rt.frame(t);

    // 7. AuthDialog resolves host label from `challenge.host_id` (NOT focused Pane's `local-dev`)!
    let (tx_reply, _rx_reply) = oneshot::channel();
    rt.update(|app, _tx| {
        app.app_state.auth_dialog.enqueue(AuthChallenge {
            id: ChallengeId(99),
            host_id: HostId(2),
            kind: AuthChallengeKind::HostKeyTofu {
                fingerprint: "SHA256:test-bastion-fp".to_owned(),
            },
            reply: tx_reply,
        });
    });
    t += 1.0 / 60.0;
    rt.frame(t);
    let tree_text = format!("{:?}", rt.elements());
    assert!(
        tree_text.contains("Prod API 02"),
        "AuthDialog must resolve host label from challenge.host_id (Prod API 02), not focused Pane"
    );
    rt.key(KeyEvent {
        key: Key::Escape,
        mods: Mods::NONE,
    });
    t += 1.0 / 60.0;
    rt.frame(t);
    rt.settle_all();
    t += 1.0 / 60.0;
    rt.frame(t);

    // 8. Open top-right Vault popover, click `vard.conf` opt-in toggle -> enables export and
    //    renders `Include config.d/vard.conf` guidance banner without modifying `~/.ssh/config`!
    assert_within_window(&rt, VAULT_TRIGGER_BUTTON_KEY, win_w, win_h);
    click_key(&mut rt, VAULT_TRIGGER_BUTTON_KEY, &mut t);
    assert_within_window(&rt, VARD_CONF_EXPORT_TOGGLE_KEY, win_w, win_h);
    click_key(&mut rt, VARD_CONF_EXPORT_TOGGLE_KEY, &mut t);
    assert!(rt.state.app_state.vault_status.managed_export_enabled);
    assert_within_window(&rt, VARD_CONF_INCLUDE_BANNER_KEY, win_w, win_h);

    // 9. Click `Lock Vault` inside Vault popover -> locks Vault and shows vault-lock-screen cleanly.
    assert_within_window(&rt, VAULT_LOCK_BUTTON_KEY, win_w, win_h);
    click_key(&mut rt, VAULT_LOCK_BUTTON_KEY, &mut t);
    assert!(!rt.state.app_state.vault_status.lock_state.is_unlocked());
    assert_within_window(&rt, "vault-lock-screen", win_w, win_h);
}

fn assert_no_encryption_footer_hint(rt: &Runtime<DesktopApp>, mode_label: &str) {
    let has_hint = rt.elements().iter().any(|e| {
        e.text
            .as_deref()
            .is_some_and(|s| s.contains("AES-256-GCM") || s.contains("Keyring DEK"))
    });
    assert!(
        !has_hint,
        "Host Editor footer must not render `AES-256-GCM · Keyring DEK` in {mode_label} mode"
    );
}

#[test]
fn headless_host_editor_private_key_picker_sets_clears_persists_and_cleans_footer() {
    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("home");
    let ssh_dir = home_dir.join(".ssh");
    fs::create_dir_all(&ssh_dir).expect("create .ssh");
    fs::write(
        ssh_dir.join("config"),
        "Host legacy-ro\n  HostName 10.90.0.10\n  User ubuntu\n",
    )
    .expect("write ssh config");
    let key_path = ssh_dir.join("id_ed25519");
    fs::write(&key_path, "dummy-private-key").expect("write dummy key");
    let key_path_str = key_path.to_string_lossy().into_owned();

    let vault_path = tmp.path().join("vault.vard");
    let secret_store = Arc::new(InMemorySecretStore::new());
    let cfg = VaultBootstrapConfig {
        vault_path,
        home_dir: home_dir.clone(),
        secret_store,
        argon2_params: Argon2Params::fast_for_tests(),
    };

    let win_w = 1040.0;
    let win_h = 680.0;
    let mut rt = Runtime::new(
        DesktopApp::new_with_vault(cfg),
        view,
        (win_w, win_h),
        Env::new(true, 1.0),
    );
    rt.on_key = Some(on_key);

    let mut t = 0.0;
    rt.state.step_tick_for_test(t);
    rt.frame(t);

    // 1. Create mode: open Host Editor, verify footer has no encryption hint.
    click_key(&mut rt, HOST_SIDEBAR_NEW_HOST_BTN_KEY, &mut t);
    assert!(rt.state.app_state.host_explorer.is_editor_open());
    assert_no_encryption_footer_hint(&rt, "create");

    // 2. Switch to PrivateKey auth: read-only path display + picker button render, no clear button yet,
    //    and no editable text input exists inside the IdentityFile field container.
    click_key(&mut rt, HOST_EDITOR_AUTH_PRIVATE_KEY_BTN_KEY, &mut t);
    assert_within_window(&rt, HOST_EDITOR_IDENTITY_FIELD_KEY, win_w, win_h);
    assert_within_window(&rt, HOST_EDITOR_KEY_PATH_DISPLAY_KEY, win_w, win_h);
    assert_within_window(&rt, HOST_EDITOR_KEY_PICKER_BTN_KEY, win_w, win_h);
    assert!(
        rt.presented(HOST_EDITOR_KEY_CLEAR_BTN_KEY).is_none(),
        "clear button must be hidden when no private-key path is set"
    );

    let editable_input_role = rt
        .elements()
        .iter()
        .find(|e| e.path.contains("host-editor-field-Alias") && e.key.as_deref() == Some("input"))
        .map(|e| e.role)
        .expect("Alias TextInput must render an inner `input` node");
    let has_editable_key_input = rt.elements().iter().any(|e| {
        e.path.contains(HOST_EDITOR_IDENTITY_FIELD_KEY)
            && (e.key.as_deref() == Some("input") || e.role == editable_input_role)
    });
    assert!(
        !has_editable_key_input,
        "IdentityFile field must not render an editable TextInput"
    );

    // 3. Click picker button -> opens async Open file dialog defaulting to `~/.ssh` with no extension filters.
    click_key(&mut rt, HOST_EDITOR_KEY_PICKER_BTN_KEY, &mut t);
    {
        let (kind, opts) = rt
            .file_dialog()
            .expect("clicking picker button must request Rune file dialog");
        assert_eq!(kind, FileDialogKind::Open);
        assert_eq!(opts.directory.as_deref(), Some(ssh_dir.as_path()));
        assert!(
            opts.filters.is_empty(),
            "private-key picker must not restrict file extensions so extensionless keys are selectable"
        );
        assert!(
            !opts.add_to_recent,
            "private-key picker must not record SSH keys in OS recent files"
        );
    }

    // Resolve dialog with extensionless OpenSSH key `id_ed25519`.
    rt.resolve_file_dialog(Some(key_path.clone()))
        .expect("resolve open file dialog");
    t += 1.0 / 60.0;
    rt.frame(t);
    if rt.state.app_state.needs_derive() {
        t += 1.0 / 60.0;
        rt.state.step_tick_for_test(t);
        rt.frame(t);
    }

    assert!(rt.file_dialog().is_none());
    assert_eq!(
        rt.state.app_state.host_explorer.editor().identity_file,
        key_path_str
    );
    assert_within_window(&rt, HOST_EDITOR_KEY_CLEAR_BTN_KEY, win_w, win_h);
    assert!(
        rt.elements().iter().any(|e| {
            e.path.contains(HOST_EDITOR_KEY_PATH_DISPLAY_KEY)
                && e.text.as_deref() == Some(key_path_str.as_str())
        }),
        "read-only key path display must show selected key path"
    );
    let expected_preview_flag = format!("-i {key_path_str}");
    assert!(
        rt.elements().iter().any(|e| {
            e.path.contains("host-editor-preview")
                && e.text
                    .as_deref()
                    .is_some_and(|s| s.contains(&expected_preview_flag))
        }),
        "live SSH command preview must include `-i <selected path>`"
    );

    // 4. Clicking the read-only path display also invokes the file dialog; cancelling preserves path.
    click_key(&mut rt, HOST_EDITOR_KEY_PATH_DISPLAY_KEY, &mut t);
    assert!(
        rt.file_dialog().is_some(),
        "clicking read-only path display must also open native file dialog"
    );
    rt.resolve_file_dialog(None).expect("cancel file dialog");
    t += 1.0 / 60.0;
    rt.frame(t);
    assert_eq!(
        rt.state.app_state.host_explorer.editor().identity_file,
        key_path_str,
        "cancelling file dialog must preserve previously selected path"
    );

    // 5. Clicking clear button removes the selected path in create mode without reopening picker.
    click_key(&mut rt, HOST_EDITOR_KEY_CLEAR_BTN_KEY, &mut t);
    rt.settle_all();
    t += 1.0 / 60.0;
    rt.frame(t);
    assert!(
        rt.file_dialog().is_none(),
        "clicking clear button must not trigger file dialog"
    );
    assert_eq!(rt.state.app_state.host_explorer.editor().identity_file, "");
    assert!(
        rt.presented(HOST_EDITOR_KEY_CLEAR_BTN_KEY).is_none(),
        "clear button must hide once key path is cleared"
    );
    assert!(
        !rt.elements().iter().any(|e| {
            e.path.contains("host-editor-preview")
                && e.text.as_deref().is_some_and(|s| s.contains("-i "))
        }),
        "clearing key path must remove `-i` from live SSH command preview"
    );

    // 6. Pick key again via path display, fill alias & hostname, and save to Vault.
    click_key(&mut rt, HOST_EDITOR_KEY_PATH_DISPLAY_KEY, &mut t);
    rt.resolve_file_dialog(Some(key_path.clone()))
        .expect("resolve open file dialog");
    t += 1.0 / 60.0;
    rt.frame(t);

    rt.update(|app, _tx| {
        let ed = app.app_state.host_explorer.editor_mut();
        ed.alias_edit.replace_text("key-prod-01");
        ed.hostname_edit.replace_text("10.20.30.40");
        ed.sync_strings_from_edits();
    });
    t += 1.0 / 60.0;
    rt.frame(t);
    click_key(&mut rt, "host-editor-save-btn", &mut t);
    assert!(!rt.state.app_state.host_explorer.is_editor_open());

    let saved = rt
        .state
        .host
        .host_summaries()
        .into_iter()
        .find(|h| h.alias == "key-prod-01")
        .expect("saved host must exist in Vault");
    assert_eq!(saved.auth_mode, HostAuthMode::PrivateKey);
    assert_eq!(saved.identity_file.as_deref(), Some(key_path_str.as_str()));

    // 7. Edit mode: reopen saved host, verify footer has no encryption hint, clear path, and save.
    let saved_id = saved.host_id;
    t += 1.0 / 60.0;
    rt.update(|app, _tx| {
        app.app_state
            .push_input(vard_desktop::tick::TickInput::HostExplorer(
                HostExplorerAction::OpenEditHostEditor(saved_id),
            ));
        app.step_tick_for_test(t);
    });
    rt.frame(t);
    assert!(rt.state.app_state.host_explorer.is_editor_open());
    assert_no_encryption_footer_hint(&rt, "edit");
    assert_within_window(&rt, HOST_EDITOR_KEY_CLEAR_BTN_KEY, win_w, win_h);

    click_key(&mut rt, HOST_EDITOR_KEY_CLEAR_BTN_KEY, &mut t);
    assert_eq!(rt.state.app_state.host_explorer.editor().identity_file, "");
    click_key(&mut rt, "host-editor-save-btn", &mut t);
    assert!(!rt.state.app_state.host_explorer.is_editor_open());

    let updated = rt
        .state
        .host
        .host_summaries()
        .into_iter()
        .find(|h| h.host_id == saved_id)
        .expect("updated host must still exist in Vault");
    assert_eq!(
        updated.identity_file, None,
        "clearing key path in edit mode and saving must clear identity_file in Vault"
    );

    // 8. Read-only `~/.ssh/config` override mode: verify footer has no encryption hint.
    let ro_id = rt
        .state
        .host
        .host_summaries()
        .into_iter()
        .find(|h| h.alias == "legacy-ro")
        .expect("read-only ssh config host must be imported")
        .host_id;
    t += 1.0 / 60.0;
    rt.update(|app, _tx| {
        app.app_state
            .push_input(vard_desktop::tick::TickInput::HostExplorer(
                HostExplorerAction::OpenEditHostEditor(ro_id),
            ));
        app.step_tick_for_test(t);
    });
    rt.frame(t);
    assert!(rt.state.app_state.host_explorer.is_editor_open());
    assert_no_encryption_footer_hint(&rt, "read-only override");
}

#[test]
fn headless_host_editor_key_picker_falls_back_to_home_dir_when_dot_ssh_missing() {
    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("home-no-ssh");
    fs::create_dir_all(&home_dir).expect("create home dir without .ssh");

    let vault_path = tmp.path().join("vault.vard");
    let secret_store = Arc::new(InMemorySecretStore::new());
    let cfg = VaultBootstrapConfig {
        vault_path,
        home_dir: home_dir.clone(),
        secret_store,
        argon2_params: Argon2Params::fast_for_tests(),
    };

    let win_w = 1040.0;
    let win_h = 680.0;
    let mut rt = Runtime::new(
        DesktopApp::new_with_vault(cfg),
        view,
        (win_w, win_h),
        Env::new(true, 1.0),
    );
    rt.on_key = Some(on_key);

    let mut t = 0.0;
    rt.state.step_tick_for_test(t);
    rt.frame(t);

    click_key(&mut rt, HOST_SIDEBAR_NEW_HOST_BTN_KEY, &mut t);
    click_key(&mut rt, HOST_EDITOR_AUTH_PRIVATE_KEY_BTN_KEY, &mut t);
    click_key(&mut rt, HOST_EDITOR_KEY_PICKER_BTN_KEY, &mut t);

    let (kind, opts) = rt
        .file_dialog()
        .expect("clicking picker button must request Rune file dialog");
    assert_eq!(kind, FileDialogKind::Open);
    assert_eq!(
        opts.directory.as_deref(),
        Some(home_dir.as_path()),
        "when ~/.ssh is absent, file dialog must fall back to user's home directory"
    );
    assert!(opts.filters.is_empty());
}
