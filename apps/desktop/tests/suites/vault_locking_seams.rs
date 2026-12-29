//! Behavioral seam tests for Issue #31: mode-aware Vault lock screen, Keyring/Argon2id
//! idle auto-lock, dynamic Vault popover mode badge, background workspace retention, and
//! `Ctrl+Shift+L` / `Cmd+Shift+L` lock shortcut routing.

use std::sync::Arc;
use std::time::{Duration, Instant};

use app_kernel::{
    AppCommand, AppEvent, Environment, HostAuthMode, HostDraft, PaneId, RedactedString, SplitAxis,
    TunnelDraft, TunnelKind, VaultHost, VaultLockState, VaultUnlockMode,
};
use rune::{Env, Key, KeyEvent, Mods, Runtime};
use tempfile::TempDir;
use vard_desktop::tick::{FrameCtx, TickInput, run_tick};
use vard_desktop::ui_overlays::{ContextMenuState, VAULT_POPOVER_KEY};
use vard_desktop::vault_runtime::VaultBootstrapConfig;
use vard_desktop::{
    AppState, DesktopApp, DesktopHost, SETTINGS_TRIGGER_BUTTON_KEY, VAULT_LOCK_BUTTON_KEY,
    VAULT_LOCK_ERROR_KEY, VAULT_LOCK_SCREEN_KEY, VAULT_LOCK_SETTINGS_HINT_KEY,
    VAULT_PASSWORD_BOX_KEY, VAULT_POPOVER_MODE_BADGE_KEY, VAULT_TRIGGER_BUTTON_KEY,
    VAULT_UNLOCK_SPINNER_KEY, VAULT_UNLOCK_SUBMIT_BTN_KEY, on_key, view,
};
use vault_core::{
    Argon2Params, InMemorySecretStore, SecretStore, SecretStoreError, VaultSession, Zeroizing,
};

fn make_vault_config(dir: &TempDir, store: Arc<InMemorySecretStore>) -> VaultBootstrapConfig {
    let home_dir = dir.path().join("home");
    std::fs::create_dir_all(home_dir.join(".ssh")).expect("create .ssh");
    VaultBootstrapConfig {
        vault_path: dir.path().join("vault.vard"),
        home_dir,
        secret_store: store,
        argon2_params: Argon2Params::fast_for_tests(),
    }
}

fn click_key(rt: &mut Runtime<DesktopApp>, key: &str, t: &mut f64) {
    let rect = rt
        .presented(key)
        .unwrap_or_else(|| {
            let els = rt.elements();
            let keys: Vec<_> = els.iter().filter_map(|e| e.key.as_deref()).collect();
            panic!("expected key `{key}` to be presented; available keys={keys:?}")
        })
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

fn wait_until_runtime(
    rt: &mut Runtime<DesktopApp>,
    t: &mut f64,
    mut pred: impl FnMut(&DesktopApp) -> bool,
) -> bool {
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        if pred(&rt.state) {
            rt.settle_all();
            *t += 0.02;
            rt.frame(*t);
            return true;
        }
        *t += 0.02;
        rt.state.step_tick_for_test(*t);
        rt.frame(*t);
        std::thread::sleep(Duration::from_millis(10));
    }
    pred(&rt.state)
}

fn tree_contains_text(rt: &Runtime<DesktopApp>, needle: &str) -> bool {
    format!("{:?}", rt.elements()).contains(needle)
}

#[test]
fn keyring_mode_lock_screen_hides_password_field_unlocks_via_button_and_enter_and_shows_dynamic_badge()
 {
    let dir = TempDir::new().expect("tempdir");
    let store = Arc::new(InMemorySecretStore::new());
    let config = make_vault_config(&dir, store);

    let win_w = 1280.0;
    let win_h = 720.0;
    let mut rt = Runtime::new(
        DesktopApp::new_with_vault(config),
        view,
        (win_w, win_h),
        Env::new(true, 1.0),
    );
    rt.on_key = Some(on_key);

    let mut t = 0.0;
    rt.state.step_tick_for_test(t);
    rt.frame(t);

    assert_eq!(
        rt.state.app_state.vault_status.lock_state,
        VaultLockState::Unlocked {
            mode: VaultUnlockMode::Keyring
        }
    );
    assert_eq!(
        rt.state.app_state.vault_status.auto_lock_timeout_secs, None,
        "Keyring Vault must default auto_lock_timeout_secs to None (Off)"
    );

    // Open top-bar Vault popover and verify dynamic mode badge says "钥匙串".
    click_key(&mut rt, VAULT_TRIGGER_BUTTON_KEY, &mut t);
    assert!(
        rt.presented(VAULT_POPOVER_MODE_BADGE_KEY).is_some(),
        "Vault popover must present mode badge"
    );
    assert!(
        tree_contains_text(&rt, "钥匙串"),
        "Keyring mode popover badge must display `钥匙串`"
    );
    assert!(
        !tree_contains_text(&rt, "主密码"),
        "Keyring mode popover badge must NOT display `主密码`"
    );

    // Click Lock Vault in popover -> enters Keyring-only lock screen.
    click_key(&mut rt, VAULT_LOCK_BUTTON_KEY, &mut t);
    assert_eq!(
        rt.state.app_state.vault_status.lock_state,
        VaultLockState::Locked {
            mode: VaultUnlockMode::Keyring
        }
    );
    assert!(rt.presented(VAULT_LOCK_SCREEN_KEY).is_some());
    assert!(
        rt.presented(VAULT_PASSWORD_BOX_KEY).is_none(),
        "Keyring lock screen must NOT render a master-password input field"
    );
    assert!(
        rt.presented("vault-unlock-mode-tabs").is_none(),
        "Keyring lock screen must NOT render the obsolete 2-tab mode switcher"
    );
    assert!(
        rt.presented(VAULT_LOCK_SETTINGS_HINT_KEY).is_some(),
        "Keyring lock screen must show subtle guidance about configuring master password in Settings"
    );
    assert!(
        tree_contains_text(&rt, "通过系统钥匙串解锁"),
        "Keyring unlock CTA must present one-click Keyring unlock copy"
    );

    // 1. Unlock via one-click Keyring button (off UI thread).
    click_key(&mut rt, VAULT_UNLOCK_SUBMIT_BTN_KEY, &mut t);
    assert!(
        wait_until_runtime(&mut rt, &mut t, |app| {
            app.app_state.vault_status.lock_state
                == VaultLockState::Unlocked {
                    mode: VaultUnlockMode::Keyring,
                }
        }),
        "one-click Keyring unlock button must unlock Vault off the UI thread"
    );
    assert!(rt.presented(VAULT_LOCK_SCREEN_KEY).is_none());

    // 2. Lock again and unlock via Enter key on Keyring lock screen.
    rt.update(|app, _tx| {
        app.app_state
            .push_input(TickInput::Command(AppCommand::LockVault));
        app.step_tick_for_test(t);
    });
    t += 0.05;
    rt.frame(t);
    assert_eq!(
        rt.state.app_state.vault_status.lock_state,
        VaultLockState::Locked {
            mode: VaultUnlockMode::Keyring
        }
    );

    rt.key(KeyEvent {
        key: Key::Enter,
        mods: Mods::NONE,
    });
    t += 0.05;
    rt.frame(t);
    assert!(
        wait_until_runtime(&mut rt, &mut t, |app| {
            app.app_state.vault_status.lock_state
                == VaultLockState::Unlocked {
                    mode: VaultUnlockMode::Keyring,
                }
        }),
        "Enter on Keyring lock screen must trigger off-thread Keyring unlock"
    );
}

#[test]
fn argon2_mode_lock_screen_unifies_enter_and_button_clears_inputs_surfaces_errors_and_shows_dynamic_badge()
 {
    let dir = TempDir::new().expect("tempdir");
    let store = Arc::new(InMemorySecretStore::new());
    let config = make_vault_config(&dir, store.clone());

    {
        let mut seed = VaultSession::init_argon2id(
            &config.vault_path,
            store,
            "Master-Pass-42!",
            Argon2Params::fast_for_tests(),
            0.0,
        )
        .expect("init argon2");
        seed.save().expect("save");
    }

    let mut rt = Runtime::new(
        DesktopApp::new_with_vault(config),
        view,
        (1280.0, 720.0),
        Env::new(true, 1.0),
    );
    rt.on_key = Some(on_key);
    let mut t = 0.0;
    rt.state.step_tick_for_test(t);
    rt.frame(t);

    assert_eq!(
        rt.state.app_state.vault_status.lock_state,
        VaultLockState::Locked {
            mode: VaultUnlockMode::Argon2id
        }
    );
    assert!(rt.presented(VAULT_LOCK_SCREEN_KEY).is_some());
    assert!(
        rt.presented(VAULT_PASSWORD_BOX_KEY).is_some(),
        "Argon2id lock screen must render master-password input box"
    );
    assert!(rt.presented("vault-unlock-mode-tabs").is_none());

    // 1. Submit invalid password via button click (live text in `vault_password_edit` only).
    rt.update(|app, _| {
        app.app_state.vault_password_edit.replace_text("wrong-pw");
    });
    t += 0.05;
    rt.frame(t);
    click_key(&mut rt, VAULT_UNLOCK_SUBMIT_BTN_KEY, &mut t);

    assert!(
        rt.state.app_state.vault_password_edit.text.is_empty(),
        "button submit must clear vault_password_edit immediately"
    );
    assert!(
        rt.state.app_state.vault_password_input.is_empty(),
        "button submit must clear vault_password_input immediately"
    );
    assert!(
        wait_until_runtime(&mut rt, &mut t, |app| {
            app.app_state.vault_status.last_error.is_some()
        }),
        "wrong password must surface unlock error"
    );
    assert!(
        rt.presented(VAULT_LOCK_ERROR_KEY).is_some(),
        "lock screen must display unlock error banner"
    );
    assert!(!rt.state.app_state.vault_status.lock_state.is_unlocked());

    // 2. Submit valid password via button click reading live `vault_password_edit`.
    rt.update(|app, _| {
        app.app_state
            .vault_password_edit
            .replace_text("Master-Pass-42!");
    });
    t += 0.05;
    rt.frame(t);
    click_key(&mut rt, VAULT_UNLOCK_SUBMIT_BTN_KEY, &mut t);
    assert!(rt.state.app_state.vault_password_edit.text.is_empty());
    assert!(rt.state.app_state.vault_password_input.is_empty());

    assert!(
        wait_until_runtime(&mut rt, &mut t, |app| {
            app.app_state.vault_status.lock_state
                == VaultLockState::Unlocked {
                    mode: VaultUnlockMode::Argon2id,
                }
        }),
        "valid password via Unlock button must unlock Argon2id Vault"
    );

    // 3. Open top-bar Vault popover and verify dynamic mode badge says "主密码".
    click_key(&mut rt, VAULT_TRIGGER_BUTTON_KEY, &mut t);
    assert!(rt.presented(VAULT_POPOVER_MODE_BADGE_KEY).is_some());
    assert!(
        tree_contains_text(&rt, "主密码"),
        "Argon2id mode popover badge must display `主密码`"
    );
    assert!(
        !tree_contains_text(&rt, "钥匙串"),
        "Argon2id mode popover badge must NOT hardcode `钥匙串`"
    );

    // 4. Lock via popover button, then unlock via Enter key; verify both inputs clear immediately.
    click_key(&mut rt, VAULT_LOCK_BUTTON_KEY, &mut t);
    assert_eq!(
        rt.state.app_state.vault_status.lock_state,
        VaultLockState::Locked {
            mode: VaultUnlockMode::Argon2id
        }
    );

    for ch in "Master-Pass-42!".chars() {
        rt.key(KeyEvent {
            key: Key::Text(ch.to_string()),
            mods: Mods::NONE,
        });
    }
    rt.key(KeyEvent {
        key: Key::Enter,
        mods: Mods::NONE,
    });
    t += 0.05;
    rt.frame(t);
    assert!(rt.state.app_state.vault_password_edit.text.is_empty());
    assert!(rt.state.app_state.vault_password_input.is_empty());

    assert!(
        wait_until_runtime(&mut rt, &mut t, |app| {
            app.app_state.vault_status.lock_state
                == VaultLockState::Unlocked {
                    mode: VaultUnlockMode::Argon2id,
                }
        }),
        "valid password via Enter must unlock Argon2id Vault"
    );
}

#[test]
fn lock_and_unlock_preserve_tabs_panes_tunnels_and_flush_dirty_vault_edits() {
    let dir = TempDir::new().expect("tempdir");
    let store = Arc::new(InMemorySecretStore::new());
    let config = make_vault_config(&dir, store.clone());
    let vault_path = config.vault_path.clone();

    let mut state = AppState::new(PaneId(1));
    let mut host = DesktopHost::new_with_vault(PaneId(1), "local-dev", Environment::Dev, config);

    run_tick(
        &mut state,
        &mut host,
        &FrameCtx {
            now_secs: 0.0,
            dark: true,
        },
    );

    // Create a second Tab and split its Pane.
    state.push_input(TickInput::Command(AppCommand::CreateTab {
        title: Some("ops-prod".to_owned()),
    }));
    run_tick(
        &mut state,
        &mut host,
        &FrameCtx {
            now_secs: 0.1,
            dark: true,
        },
    );
    let second_tab_id = state.active_tab_id();
    let second_pane_id = state.focused_pane_id().expect("focused pane in tab 2");
    state.push_input(TickInput::Command(AppCommand::SplitPane {
        pane_id: second_pane_id,
        axis: SplitAxis::Horizontal,
    }));
    run_tick(
        &mut state,
        &mut host,
        &FrameCtx {
            now_secs: 0.2,
            dark: true,
        },
    );
    let tabs_before = state.workspace_layout.tabs.len();
    let focused_before = state.focused_pane_id();
    let pane_count_before = state.terminals.len();
    assert_eq!(tabs_before, 2);
    assert!(pane_count_before >= 3);

    // Create a dirty Host + Tunnel inside the 500ms debounce window.
    let host_id = host
        .upsert_host(HostDraft {
            host_id: None,
            alias: "prod-retain-01".to_owned(),
            label: Some("Prod Retain".to_owned()),
            hostname: "10.99.0.1".to_owned(),
            port: Some(22),
            user: Some("ops".to_owned()),
            environment: Environment::Prod,
            group_id: None,
            tags: Vec::new(),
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
            export_to_ssh_config: true,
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
        .expect("upsert host");
    host.upsert_tunnel(TunnelDraft {
        id: None,
        host_id,
        name: "pg-local".to_owned(),
        kind: TunnelKind::Local,
        bind_addr: "127.0.0.1".to_owned(),
        bind_port: 15432,
        target_host: Some("127.0.0.1".to_owned()),
        target_port: Some(5432),
        auto_start: false,
    })
    .expect("upsert tunnel");
    host.mark_vault_dirty();

    // Immediately lock Vault inside the debounce window.
    state.push_input(TickInput::Command(AppCommand::LockVault));
    run_tick(
        &mut state,
        &mut host,
        &FrameCtx {
            now_secs: 0.3,
            dark: true,
        },
    );
    assert!(!state.vault_status.lock_state.is_unlocked());
    assert!(!host.vault_has_active_dek());

    // Tabs and Panes remain intact while locked.
    assert_eq!(state.workspace_layout.tabs.len(), tabs_before);
    assert_eq!(state.active_tab_id(), second_tab_id);
    assert_eq!(state.focused_pane_id(), focused_before);
    assert_eq!(state.terminals.len(), pane_count_before);

    // Wait for background Vault flush before unlock and confirm disk persistence.
    let mut persisted = false;
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut t = 0.35;
    while Instant::now() < deadline && !persisted {
        run_tick(
            &mut state,
            &mut host,
            &FrameCtx {
                now_secs: t,
                dark: true,
            },
        );
        if host
            .drain_events_for_test()
            .iter()
            .any(|e| matches!(e, AppEvent::VaultPersisted))
        {
            persisted = true;
        }
        t += 0.02;
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        persisted,
        "dirty edits must flush to disk before DEK zeroization"
    );

    let disk_check = VaultSession::open(&vault_path, store, 1.0).expect("reopen from disk");
    assert!(
        disk_check
            .data()
            .unwrap()
            .hosts
            .iter()
            .any(|h| h.alias == "prod-retain-01")
    );
    assert!(
        disk_check
            .data()
            .unwrap()
            .tunnels
            .iter()
            .any(|tun| tun.name == "pg-local")
    );
    drop(disk_check);

    // Unlock via Keyring -> exact workspace & Vault state returns seamlessly.
    state.push_input(TickInput::Command(AppCommand::UnlockVaultWithKeyring));
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline && !state.vault_status.lock_state.is_unlocked() {
        run_tick(
            &mut state,
            &mut host,
            &FrameCtx {
                now_secs: t,
                dark: true,
            },
        );
        t += 0.02;
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(state.vault_status.lock_state.is_unlocked());
    assert_eq!(state.workspace_layout.tabs.len(), tabs_before);
    assert_eq!(state.active_tab_id(), second_tab_id);
    assert_eq!(state.focused_pane_id(), focused_before);
    assert_eq!(state.terminals.len(), pane_count_before);
    assert_eq!(state.vault_status.tunnel_count, 1);
}

#[test]
fn auto_lock_works_in_keyring_and_argon2_modes_and_switch_to_argon2_defaults_to_900s_when_unset() {
    let dir = TempDir::new().expect("tempdir");
    let store = Arc::new(InMemorySecretStore::new());
    let config = make_vault_config(&dir, store.clone());
    let vault_path = config.vault_path.clone();

    let mut state = AppState::new(PaneId(1));
    let mut host = DesktopHost::new_with_vault(PaneId(1), "local-dev", Environment::Dev, config);

    run_tick(
        &mut state,
        &mut host,
        &FrameCtx {
            now_secs: 0.0,
            dark: true,
        },
    );
    assert_eq!(state.vault_status.auto_lock_timeout_secs, None);

    // Stays unlocked indefinitely in Keyring mode when Off.
    run_tick(
        &mut state,
        &mut host,
        &FrameCtx {
            now_secs: 5_000.0,
            dark: true,
        },
    );
    assert!(state.vault_status.lock_state.is_unlocked());

    // Set 30s timeout in Keyring mode -> auto-locks after 30s idle.
    state.push_input(TickInput::Command(AppCommand::SetVaultAutoLockTimeout {
        timeout_secs: Some(30),
    }));
    run_tick(
        &mut state,
        &mut host,
        &FrameCtx {
            now_secs: 5_000.0,
            dark: true,
        },
    );
    assert_eq!(state.vault_status.auto_lock_timeout_secs, Some(30));

    run_tick(
        &mut state,
        &mut host,
        &FrameCtx {
            now_secs: 5_029.0,
            dark: true,
        },
    );
    assert!(state.vault_status.lock_state.is_unlocked());

    let _ = host.drain_events_for_test();
    run_tick(
        &mut state,
        &mut host,
        &FrameCtx {
            now_secs: 5_030.0,
            dark: true,
        },
    );
    assert_eq!(
        state.vault_status.lock_state,
        VaultLockState::Locked {
            mode: VaultUnlockMode::Keyring
        },
        "Keyring Vault must auto-lock when idle timeout elapses"
    );
    assert!(!host.vault_has_active_dek());
    assert!(
        host.drain_events_for_test()
            .iter()
            .any(|e| matches!(e, AppEvent::VaultLocked { auto_locked: true }))
    );

    // Unlock via Keyring; explicit 30s timeout is preserved when switching Keyring -> Argon2id.
    state.push_input(TickInput::Command(AppCommand::UnlockVaultWithKeyring));
    let mut t = 5_031.0;
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline && !state.vault_status.lock_state.is_unlocked() {
        run_tick(
            &mut state,
            &mut host,
            &FrameCtx {
                now_secs: t,
                dark: true,
            },
        );
        t += 0.02;
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(state.vault_status.lock_state.is_unlocked());
    assert_eq!(state.vault_status.auto_lock_timeout_secs, Some(30));

    state.push_input(TickInput::Command(AppCommand::SwitchVaultToArgon2 {
        password: RedactedString::new("pw-keep-30"),
    }));
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline
        && state.vault_status.lock_state
            != (VaultLockState::Unlocked {
                mode: VaultUnlockMode::Argon2id,
            })
    {
        run_tick(
            &mut state,
            &mut host,
            &FrameCtx {
                now_secs: t,
                dark: true,
            },
        );
        t += 0.02;
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(
        state.vault_status.auto_lock_timeout_secs,
        Some(30),
        "switching Keyring -> Argon2id must preserve explicit non-None timeout"
    );

    // Switch back to Keyring, disable timeout (None), then switch Keyring -> Argon2id:
    // auto_lock_timeout_secs must automatically default to Some(900)!
    state.push_input(TickInput::Command(AppCommand::SwitchVaultToKeyring));
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline
        && state.vault_status.lock_state
            != (VaultLockState::Unlocked {
                mode: VaultUnlockMode::Keyring,
            })
    {
        run_tick(
            &mut state,
            &mut host,
            &FrameCtx {
                now_secs: t,
                dark: true,
            },
        );
        t += 0.02;
        std::thread::sleep(Duration::from_millis(10));
    }

    state.push_input(TickInput::Command(AppCommand::SetVaultAutoLockTimeout {
        timeout_secs: None,
    }));
    run_tick(
        &mut state,
        &mut host,
        &FrameCtx {
            now_secs: t,
            dark: true,
        },
    );
    assert_eq!(state.vault_status.auto_lock_timeout_secs, None);

    state.push_input(TickInput::Command(AppCommand::SwitchVaultToArgon2 {
        password: RedactedString::new("pw-default-900"),
    }));
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline
        && state.vault_status.lock_state
            != (VaultLockState::Unlocked {
                mode: VaultUnlockMode::Argon2id,
            })
    {
        run_tick(
            &mut state,
            &mut host,
            &FrameCtx {
                now_secs: t,
                dark: true,
            },
        );
        t += 0.02;
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(
        state.vault_status.auto_lock_timeout_secs,
        Some(900),
        "switching Keyring -> Argon2id with unset timeout must default to 900s (15 min)"
    );

    // Verify Some(900) was written to disk atomically as part of the switch!
    let mut reopened = VaultSession::open(&vault_path, store, t + 1.0).expect("reopen");
    reopened
        .unlock_with_password("pw-default-900", t + 1.0)
        .expect("unlock with switched password");
    assert_eq!(
        reopened.data().unwrap().settings.auto_lock_timeout_secs,
        Some(900)
    );
    drop(reopened);

    // While already in Argon2id mode, setting Off (None) and changing master password preserves None.
    state.push_input(TickInput::Command(AppCommand::SetVaultAutoLockTimeout {
        timeout_secs: None,
    }));
    run_tick(
        &mut state,
        &mut host,
        &FrameCtx {
            now_secs: t + 2.0,
            dark: true,
        },
    );
    assert_eq!(state.vault_status.auto_lock_timeout_secs, None);
    state.push_input(TickInput::Command(AppCommand::SwitchVaultToArgon2 {
        password: RedactedString::new("pw-changed-still-off"),
    }));
    run_tick(
        &mut state,
        &mut host,
        &FrameCtx {
            now_secs: t + 2.1,
            dark: true,
        },
    );
    assert_eq!(
        state.vault_status.auto_lock_timeout_secs, None,
        "changing password while already in Argon2id mode must preserve explicit Off setting"
    );
}

#[test]
fn ctrl_shift_l_and_cmd_shift_l_lock_vault_while_pane_focused_bare_ctrl_l_stays_unlocked_and_settings_lists_shortcut()
 {
    let dir = TempDir::new().expect("tempdir");
    let store = Arc::new(InMemorySecretStore::new());
    let config = make_vault_config(&dir, store);

    let mut rt = Runtime::new(
        DesktopApp::new_with_vault(config),
        view,
        (1280.0, 720.0),
        Env::new(true, 1.0),
    );
    rt.on_key = Some(on_key);
    let mut t = 0.0;
    rt.state.step_tick_for_test(t);
    rt.frame(t);

    assert_eq!(rt.state.app_state.focused_pane_id(), Some(PaneId(1)));
    assert!(rt.state.app_state.vault_status.lock_state.is_unlocked());

    // 1. Settings -> Keybinds lists the Lock Vault shortcut.
    click_key(&mut rt, SETTINGS_TRIGGER_BUTTON_KEY, &mut t);
    click_key(&mut rt, "settings-nav-binds", &mut t);
    assert!(
        tree_contains_text(&rt, "锁定 Vault")
            && (tree_contains_text(&rt, "Ctrl + Shift + L")
                || tree_contains_text(&rt, "Ctrl / ⌘ + Shift + L")),
        "Settings -> Keybinds must document the Ctrl / ⌘ + Shift + L Vault lock shortcut"
    );
    // Close Settings with Escape.
    rt.key(KeyEvent {
        key: Key::Escape,
        mods: Mods::NONE,
    });
    t += 0.05;
    rt.frame(t);
    assert!(!rt.state.app_state.shell_ui.settings_open);

    // 2. Bare Ctrl+L while terminal Pane is focused must NOT lock Vault (Red Line #5).
    rt.key(KeyEvent {
        key: Key::Text("l".to_owned()),
        mods: Mods {
            ctrl: true,
            ..Mods::NONE
        },
    });
    t += 0.05;
    rt.frame(t);
    assert!(
        rt.state.app_state.vault_status.lock_state.is_unlocked(),
        "bare Ctrl+L must pass losslessly to focused terminal PTY and never lock Vault"
    );

    // 3. Ctrl+Shift+L locks Vault even while terminal Pane is focused.
    rt.key(KeyEvent {
        key: Key::Text("l".to_owned()),
        mods: Mods {
            ctrl: true,
            shift: true,
            ..Mods::NONE
        },
    });
    t += 0.05;
    rt.frame(t);
    assert_eq!(
        rt.state.app_state.vault_status.lock_state,
        VaultLockState::Locked {
            mode: VaultUnlockMode::Keyring
        },
        "Ctrl+Shift+L must lock Vault while terminal Pane is focused"
    );
    assert!(rt.presented(VAULT_LOCK_SCREEN_KEY).is_some());

    // Unlock via Keyring, then verify Cmd+Shift+L (Super+Shift+L) also locks Vault.
    click_key(&mut rt, VAULT_UNLOCK_SUBMIT_BTN_KEY, &mut t);
    assert!(wait_until_runtime(&mut rt, &mut t, |app| {
        app.app_state.vault_status.lock_state.is_unlocked()
    }));

    rt.key(KeyEvent {
        key: Key::Text("L".to_owned()),
        mods: Mods {
            logo: true,
            shift: true,
            ..Mods::NONE
        },
    });
    t += 0.05;
    rt.frame(t);
    assert_eq!(
        rt.state.app_state.vault_status.lock_state,
        VaultLockState::Locked {
            mode: VaultUnlockMode::Keyring
        },
        "Cmd+Shift+L must lock Vault while terminal Pane is focused"
    );
}

#[test]
fn idle_auto_lock_closes_open_popovers_and_context_menu_so_they_do_not_reappear_after_unlock() {
    let dir = TempDir::new().expect("tempdir");
    let store = Arc::new(InMemorySecretStore::new());
    let config = make_vault_config(&dir, store);

    let mut rt = Runtime::new(
        DesktopApp::new_with_vault(config),
        view,
        (1280.0, 720.0),
        Env::new(true, 1.0),
    );
    rt.on_key = Some(on_key);
    let mut t = 0.0;
    rt.state.step_tick_for_test(t);
    rt.frame(t);

    // Configure 30s idle auto-lock in Keyring mode.
    rt.update(|app, _| {
        app.app_state
            .push_input(TickInput::Command(AppCommand::SetVaultAutoLockTimeout {
                timeout_secs: Some(30),
            }));
        app.step_tick_for_test(t);
    });
    t += 0.05;
    rt.frame(t);

    // Open Vault popover and a context menu + seed stale password buffers.
    click_key(&mut rt, VAULT_TRIGGER_BUTTON_KEY, &mut t);
    assert!(
        rt.presented(VAULT_POPOVER_KEY).is_some(),
        "Vault popover should be open before auto-lock"
    );
    rt.update(|app, _| {
        app.app_state.shell_ui.context_menu = Some(ContextMenuState {
            x: 100.0,
            y: 100.0,
            items: Vec::new(),
        });
        app.app_state.vault_password_input = RedactedString::new("stale-secret");
        app.app_state
            .vault_password_edit
            .replace_text("stale-secret");
    });
    t += 0.05;
    rt.frame(t);

    // Advance past 30s idle timeout to trigger idle auto-lock during phase_ingest.
    t += 35.0;
    rt.update(|app, _| {
        app.step_tick_for_test(t);
    });
    rt.frame(t);
    rt.settle_all();
    t += 0.05;
    rt.frame(t);

    assert_eq!(
        rt.state.app_state.vault_status.lock_state,
        VaultLockState::Locked {
            mode: VaultUnlockMode::Keyring
        },
        "idle auto-lock must lock the Vault"
    );
    assert!(
        !rt.state.app_state.shell_ui.vault_popover_open,
        "idle auto-lock must close open popovers"
    );
    assert!(
        rt.state.app_state.shell_ui.context_menu.is_none(),
        "idle auto-lock must close any open context menu"
    );
    assert!(
        rt.state.app_state.vault_password_input.is_empty()
            && rt.state.app_state.vault_password_edit.text.is_empty(),
        "idle auto-lock must clear lock-screen password buffers"
    );

    // Unlock and verify popovers/context menu do NOT reappear.
    click_key(&mut rt, VAULT_UNLOCK_SUBMIT_BTN_KEY, &mut t);
    assert!(wait_until_runtime(&mut rt, &mut t, |app| {
        app.app_state.vault_status.lock_state.is_unlocked()
    }));
    assert!(
        rt.presented(VAULT_POPOVER_KEY).is_none(),
        "Vault popover must NOT reappear after unlocking from idle auto-lock"
    );
    assert!(
        rt.state.app_state.shell_ui.context_menu.is_none(),
        "context menu must NOT reappear after unlocking from idle auto-lock"
    );
}

type UnlockGate = std::sync::Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>;

struct BlockingGetSecretStore {
    inner: InMemorySecretStore,
    gate: std::sync::Mutex<Option<UnlockGate>>,
    entered: UnlockGate,
}

impl BlockingGetSecretStore {
    fn new() -> Self {
        Self {
            inner: InMemorySecretStore::new(),
            gate: std::sync::Mutex::new(None),
            entered: std::sync::Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new())),
        }
    }

    fn arm_gate(&self) -> UnlockGate {
        let g = std::sync::Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
        *self.entered.0.lock().unwrap() = false;
        *self.gate.lock().unwrap() = Some(std::sync::Arc::clone(&g));
        g
    }

    fn wait_until_entered(&self) {
        let (lock, cv) = &*self.entered;
        let mut guard = lock.lock().unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        while !*guard {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                panic!("timed out waiting for off-thread Keyring unlock to start");
            }
            let (next, _) = cv.wait_timeout(guard, rem).unwrap();
            guard = next;
        }
    }
}

impl SecretStore for BlockingGetSecretStore {
    fn get_secret(
        &self,
        service: &str,
        account: &str,
    ) -> Result<Zeroizing<Vec<u8>>, SecretStoreError> {
        let gate_opt = self.gate.lock().unwrap().take();
        if let Some(gate) = gate_opt {
            {
                let (lock, cv) = &*self.entered;
                *lock.lock().unwrap() = true;
                cv.notify_all();
            }
            let (lock, cv) = &*gate;
            let mut released = lock.lock().unwrap();
            while !*released {
                released = cv.wait(released).unwrap();
            }
        }
        self.inner.get_secret(service, account)
    }

    fn set_secret(
        &self,
        service: &str,
        account: &str,
        secret: &[u8],
    ) -> Result<(), SecretStoreError> {
        self.inner.set_secret(service, account, secret)
    }

    fn delete_secret(&self, service: &str, account: &str) -> Result<(), SecretStoreError> {
        self.inner.delete_secret(service, account)
    }
}

#[test]
fn vault_unlock_shows_spinner_loading_state_while_in_flight_and_chinese_validation_errors() {
    // Part 1: Deterministic in-flight loading state (Spinner + loading label + disabled button).
    let dir = TempDir::new().expect("tempdir");
    let home_dir = dir.path().join("home");
    std::fs::create_dir_all(home_dir.join(".ssh")).expect("create .ssh");
    let store = Arc::new(BlockingGetSecretStore::new());
    let config = VaultBootstrapConfig {
        vault_path: dir.path().join("vault.vard"),
        home_dir: home_dir.clone(),
        secret_store: store.clone(),
        argon2_params: Argon2Params::fast_for_tests(),
    };

    let mut rt = Runtime::new(
        DesktopApp::new_with_vault(config),
        view,
        (1280.0, 720.0),
        Env::new(true, 1.0),
    );
    rt.on_key = Some(on_key);
    let mut t = 0.0;
    rt.state.step_tick_for_test(t);
    rt.frame(t);

    // Lock the Keyring vault.
    rt.update(|app, _| {
        app.app_state
            .push_input(TickInput::Command(AppCommand::LockVault));
        app.step_tick_for_test(t);
    });
    t += 0.05;
    rt.frame(t);

    // Arm gate so the off-thread unlock pauses while in-flight.
    let gate = store.arm_gate();
    click_key(&mut rt, VAULT_UNLOCK_SUBMIT_BTN_KEY, &mut t);
    store.wait_until_entered();

    assert!(
        rt.state.app_state.vault_unlock_in_flight,
        "vault_unlock_in_flight must be true while background unlock is executing"
    );
    assert!(
        rt.presented(VAULT_UNLOCK_SPINNER_KEY).is_some(),
        "unlock button must mount GPU Spinner while unlock is in-flight"
    );
    let dump = format!("{:?}", rt.elements());
    assert!(
        dump.contains("正在通过系统钥匙串解锁..."),
        "unlock button must show Chinese loading text while in-flight; tree:\n{dump}"
    );

    // Release gate -> unlock completes, Spinner disappears, workspace restores.
    {
        let (lock, cv) = &*gate;
        *lock.lock().unwrap() = true;
        cv.notify_all();
    }
    assert!(wait_until_runtime(&mut rt, &mut t, |app| {
        app.app_state.vault_status.lock_state.is_unlocked() && !app.app_state.vault_unlock_in_flight
    }));
    assert!(
        rt.presented(VAULT_UNLOCK_SPINNER_KEY).is_none(),
        "Spinner must disappear after unlock completes"
    );

    // Part 2: Argon2id validation errors are localized in Chinese (empty & wrong password).
    let dir2 = TempDir::new().expect("tempdir2");
    let store2 = Arc::new(InMemorySecretStore::new());
    let cfg2 = make_vault_config(&dir2, store2.clone());
    let _ = VaultSession::init_argon2id(
        &cfg2.vault_path,
        store2,
        "correct-secret-123",
        Argon2Params::fast_for_tests(),
        0.0,
    )
    .expect("init argon2");

    let mut rt2 = Runtime::new(
        DesktopApp::new_with_vault(cfg2),
        view,
        (1280.0, 720.0),
        Env::new(true, 1.0),
    );
    rt2.on_key = Some(on_key);
    let mut t2 = 0.0;
    rt2.state.step_tick_for_test(t2);
    rt2.frame(t2);

    // Empty password -> immediate Chinese validation error.
    click_key(&mut rt2, VAULT_UNLOCK_SUBMIT_BTN_KEY, &mut t2);
    let empty_dump = format!("{:?}", rt2.elements());
    assert!(
        empty_dump.contains("主密码不能为空"),
        "empty password error must be in Chinese; got:\n{empty_dump}"
    );

    // Wrong password -> Chinese error from VaultError::InvalidPassword.
    rt2.update(|app, _| {
        app.app_state.vault_password_edit.replace_text("wrong-pw");
        app.app_state.vault_password_input = RedactedString::new("wrong-pw");
    });
    t2 += 0.05;
    rt2.frame(t2);
    click_key(&mut rt2, VAULT_UNLOCK_SUBMIT_BTN_KEY, &mut t2);
    assert!(wait_until_runtime(&mut rt2, &mut t2, |app| {
        !app.app_state.vault_unlock_in_flight
            && app
                .app_state
                .vault_status
                .last_error
                .as_deref()
                .is_some_and(|e| e.contains("主密码错误"))
    }));
    let err_dump = format!("{:?}", rt2.elements());
    assert!(
        err_dump.contains("主密码错误"),
        "wrong password error must be in Chinese; got:\n{err_dump}"
    );
}
