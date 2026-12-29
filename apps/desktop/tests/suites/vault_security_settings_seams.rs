//! Behavioral seam tests for Issue #32: Settings -> Vault & Security tab, top-bar Vault popover
//! jump, master password enable/change/disable with validation & sensitive input clearing, and
//! idle auto-lock timeout controls for both Keyring and Argon2id modes.

use std::sync::Arc;
use std::time::{Duration, Instant};

use app_kernel::{
    AppCommand, BackupImportMode, Environment, HostAuthMode, HostDraft, PaneId, RedactedString,
    SnippetDraft, TunnelDraft, TunnelKind, VaultHost, VaultLockState, VaultUnlockMode,
};
use rune::{Env, FileDialogKind, Key, KeyEvent, Mods, Runtime};
use tempfile::TempDir;
use vard_desktop::tick::{FrameCtx, TickHost, TickInput, run_tick};
use vard_desktop::ui_overlays::{
    SETTINGS_AUTOLOCK_5M_BTN_KEY, SETTINGS_AUTOLOCK_15M_BTN_KEY, SETTINGS_AUTOLOCK_30M_BTN_KEY,
    SETTINGS_AUTOLOCK_60M_BTN_KEY, SETTINGS_AUTOLOCK_OFF_BTN_KEY, SETTINGS_MODAL_KEY,
    SETTINGS_NAV_INDICATOR_KEY, SETTINGS_NAV_VAULT_KEY, SETTINGS_VAULT_BACKUP_CARD_KEY,
    SETTINGS_VAULT_BACKUP_EXPORT_BTN_KEY, SETTINGS_VAULT_BACKUP_IMPORT_BTN_KEY,
    SETTINGS_VAULT_BACKUP_NOTICE_KEY, SETTINGS_VAULT_CONFIRM_PASSWORD_KEY,
    SETTINGS_VAULT_DISABLE_PASSWORD_BTN_KEY, SETTINGS_VAULT_ERROR_KEY,
    SETTINGS_VAULT_MODE_BADGE_KEY, SETTINGS_VAULT_NEW_PASSWORD_KEY, SETTINGS_VAULT_NOTICE_KEY,
    SETTINGS_VAULT_PASSWORD_SUBMIT_BTN_KEY, SettingsTab, VAULT_BACKUP_CANCEL_BTN_KEY,
    VAULT_BACKUP_CONFIRM_PASSWORD_KEY, VAULT_BACKUP_ERROR_KEY, VAULT_BACKUP_EXPORT_MODAL_KEY,
    VAULT_BACKUP_IMPORT_MODAL_KEY, VAULT_BACKUP_MODE_MERGE_BTN_KEY,
    VAULT_BACKUP_MODE_REPLACE_BTN_KEY, VAULT_BACKUP_PASSWORD_KEY, VAULT_BACKUP_PATH_BTN_KEY,
    VAULT_BACKUP_REPLACE_WARNING_KEY, VAULT_BACKUP_SPINNER_KEY, VAULT_BACKUP_SUBMIT_BTN_KEY,
    VAULT_POPOVER_KEY, VAULT_POPOVER_SECURITY_SETTINGS_BTN_KEY,
    default_backup_filename_for_unix_secs,
};
use vard_desktop::vault_runtime::VaultBootstrapConfig;
use vard_desktop::{
    AppState, DesktopApp, DesktopHost, SETTINGS_TRIGGER_BUTTON_KEY, VAULT_LOCK_BUTTON_KEY,
    VAULT_LOCK_SCREEN_KEY, VAULT_PASSWORD_BOX_KEY, VAULT_POPOVER_MODE_BADGE_KEY,
    VAULT_TRIGGER_BUTTON_KEY, VAULT_UNLOCK_SUBMIT_BTN_KEY, on_key, view,
};
use vault_core::{
    Argon2Params, InMemorySecretStore, SecretStore, SecretStoreError, VaultSession, Zeroizing,
};

struct GatedSecretStore {
    inner: InMemorySecretStore,
    gate_set: parking_lot::Mutex<
        Option<(
            crossbeam_channel::Sender<()>,
            crossbeam_channel::Receiver<()>,
        )>,
    >,
    gate_delete: parking_lot::Mutex<
        Option<(
            crossbeam_channel::Sender<()>,
            crossbeam_channel::Receiver<()>,
        )>,
    >,
}

impl GatedSecretStore {
    fn new() -> Self {
        Self {
            inner: InMemorySecretStore::new(),
            gate_set: parking_lot::Mutex::new(None),
            gate_delete: parking_lot::Mutex::new(None),
        }
    }

    fn arm_delete_gate(
        &self,
    ) -> (
        crossbeam_channel::Receiver<()>,
        crossbeam_channel::Sender<()>,
    ) {
        let (entered_tx, entered_rx) = crossbeam_channel::bounded(1);
        let (release_tx, release_rx) = crossbeam_channel::bounded(1);
        *self.gate_delete.lock() = Some((entered_tx, release_rx));
        (entered_rx, release_tx)
    }

    fn arm_set_gate(
        &self,
    ) -> (
        crossbeam_channel::Receiver<()>,
        crossbeam_channel::Sender<()>,
    ) {
        let (entered_tx, entered_rx) = crossbeam_channel::bounded(1);
        let (release_tx, release_rx) = crossbeam_channel::bounded(1);
        *self.gate_set.lock() = Some((entered_tx, release_rx));
        (entered_rx, release_tx)
    }
}

impl SecretStore for GatedSecretStore {
    fn get_secret(
        &self,
        service: &str,
        account: &str,
    ) -> Result<Zeroizing<Vec<u8>>, SecretStoreError> {
        self.inner.get_secret(service, account)
    }

    fn set_secret(
        &self,
        service: &str,
        account: &str,
        secret: &[u8],
    ) -> Result<(), SecretStoreError> {
        let gate = self.gate_set.lock().take();
        if let Some((entered_tx, release_rx)) = gate {
            let _ = entered_tx.send(());
            let _ = release_rx.recv_timeout(Duration::from_secs(5));
        }
        self.inner.set_secret(service, account, secret)
    }

    fn delete_secret(&self, service: &str, account: &str) -> Result<(), SecretStoreError> {
        let gate = self.gate_delete.lock().take();
        if let Some((entered_tx, release_rx)) = gate {
            let _ = entered_tx.send(());
            let _ = release_rx.recv_timeout(Duration::from_secs(5));
        }
        self.inner.delete_secret(service, account)
    }
}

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

#[allow(dead_code)]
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
        rt.update(|app, _| {
            app.step_tick_for_test(*t);
        });
        rt.frame(*t);
        std::thread::sleep(Duration::from_millis(10));
    }
    pred(&rt.state)
}

fn scroll_settings_to_bottom(rt: &mut Runtime<DesktopApp>, t: &mut f64) {
    let rect = rt
        .presented("settings-content-scroll")
        .expect("settings-content-scroll must be presented")
        .0;
    let cx = rect[0] + rect[2] * 0.5;
    let cy = rect[1] + rect[3] * 0.5;
    rt.pointer_move(cx, cy);
    rt.wheel(cx, cy, -400.0);
    *t += 0.05;
    rt.frame(*t);
    rt.settle_all();
    *t += 0.05;
    rt.frame(*t);
    if rt
        .scroll_offset_f64("settings-content-scroll")
        .is_some_and(|(_, y)| y <= 1.0)
    {
        rt.wheel(cx, cy, 400.0);
        *t += 0.05;
        rt.frame(*t);
        rt.settle_all();
        *t += 0.05;
        rt.frame(*t);
    }
}

fn tree_contains_text(rt: &Runtime<DesktopApp>, needle: &str) -> bool {
    format!("{:?}", rt.elements()).contains(needle)
}

#[test]
fn settings_four_tabs_align_nav_indicator_and_vault_popover_jumps_directly_to_vault_security() {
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

    // 1. Open Settings via gear trigger and verify sliding nav indicator aligns across all 4 tabs.
    click_key(&mut rt, SETTINGS_TRIGGER_BUTTON_KEY, &mut t);
    assert!(rt.presented(SETTINGS_MODAL_KEY).is_some());

    let nav_0 = rt
        .presented(SETTINGS_NAV_INDICATOR_KEY)
        .expect("nav indicator at Appearance")
        .0;
    click_key(&mut rt, "settings-nav-plugins", &mut t);
    let nav_1 = rt
        .presented(SETTINGS_NAV_INDICATOR_KEY)
        .expect("nav indicator at Plugins")
        .0;
    click_key(&mut rt, "settings-nav-binds", &mut t);
    let nav_2 = rt
        .presented(SETTINGS_NAV_INDICATOR_KEY)
        .expect("nav indicator at Binds")
        .0;
    click_key(&mut rt, SETTINGS_NAV_VAULT_KEY, &mut t);
    let nav_3 = rt
        .presented(SETTINGS_NAV_INDICATOR_KEY)
        .expect("nav indicator at Vault & Security")
        .0;

    assert!(
        nav_0[1] < nav_1[1] && nav_1[1] < nav_2[1] && nav_2[1] < nav_3[1],
        "GPU sliding nav indicator must advance monotonically across all 4 tabs: {nav_0:?}, {nav_1:?}, {nav_2:?}, {nav_3:?}"
    );
    assert!((nav_0[0] - nav_3[0]).abs() <= 1.0);
    let step_01 = nav_1[1] - nav_0[1];
    let step_23 = nav_3[1] - nav_2[1];
    assert!(
        (step_01 - step_23).abs() <= 1.0,
        "4th tab indicator stride must match earlier tabs: step_01={step_01}, step_23={step_23}"
    );
    assert_eq!(
        rt.state.app_state.shell_ui.settings_tab,
        SettingsTab::VaultSecurity
    );

    // Close Settings, reset active tab back to Appearance, then jump via Vault popover shortcut.
    rt.update(|app, _| {
        app.app_state.shell_ui.settings_open = false;
        app.app_state.shell_ui.settings_tab = SettingsTab::Appearance;
    });
    t += 0.05;
    rt.frame(t);
    rt.settle_all();
    t += 0.05;
    rt.frame(t);

    // 2. Open top-bar Vault popover and click "安全设置..." shortcut.
    click_key(&mut rt, VAULT_TRIGGER_BUTTON_KEY, &mut t);
    assert!(rt.presented(VAULT_POPOVER_KEY).is_some());
    assert!(
        rt.presented(VAULT_POPOVER_SECURITY_SETTINGS_BTN_KEY)
            .is_some(),
        "Vault popover must expose `安全设置...` shortcut button"
    );
    assert!(
        tree_contains_text(&rt, "安全设置"),
        "Vault popover shortcut button must display `安全设置`"
    );

    click_key(&mut rt, VAULT_POPOVER_SECURITY_SETTINGS_BTN_KEY, &mut t);
    assert!(
        rt.presented(VAULT_POPOVER_KEY).is_none(),
        "clicking `安全设置...` must close Vault popover"
    );
    assert!(
        rt.presented(SETTINGS_MODAL_KEY).is_some(),
        "clicking `安全设置...` must open Settings modal"
    );
    assert_eq!(
        rt.state.app_state.shell_ui.settings_tab,
        SettingsTab::VaultSecurity,
        "clicking `安全设置...` must open directly to Vault & Security tab"
    );
    assert!(
        rt.presented(SETTINGS_VAULT_MODE_BADGE_KEY).is_some(),
        "Vault & Security tab must present current protection mode badge"
    );
    assert!(
        tree_contains_text(&rt, "系统钥匙串"),
        "Keyring Vault must display OS Keyring protection status"
    );
}

#[test]
fn enable_master_password_validates_inputs_switches_to_argon2_defaults_auto_lock_and_updates_popover_and_lock_screen()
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

    // Seed a Host record so we verify payload data remains intact after enabling master password.
    rt.state
        .host
        .upsert_host(HostDraft {
            host_id: None,
            alias: "prod-db-01".to_owned(),
            label: Some("Prod DB".to_owned()),
            hostname: "10.10.0.5".to_owned(),
            port: Some(22),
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
            proxy_mode: app_kernel::HostProxyMode::Direct,
            proxy_host: None,
            proxy_port: None,
            proxy_username: None,
            proxy_password: None,
            clear_proxy_password: false,
            proxy_command: None,
        })
        .expect("seed host");
    rt.state.step_tick_for_test(t);
    rt.frame(t);

    assert_eq!(rt.state.app_state.vault_status.auto_lock_timeout_secs, None);

    // Open Settings -> Vault & Security via Vault popover shortcut.
    click_key(&mut rt, VAULT_TRIGGER_BUTTON_KEY, &mut t);
    click_key(&mut rt, VAULT_POPOVER_SECURITY_SETTINGS_BTN_KEY, &mut t);
    assert!(rt.presented(SETTINGS_VAULT_NEW_PASSWORD_KEY).is_some());
    assert!(rt.presented(SETTINGS_VAULT_CONFIRM_PASSWORD_KEY).is_some());
    assert!(
        rt.presented(SETTINGS_VAULT_PASSWORD_SUBMIT_BTN_KEY)
            .is_some()
    );

    // 1. Short password (< 6 chars) must show inline validation error and NOT switch mode.
    rt.update(|app, _| {
        app.app_state
            .shell_ui
            .vault_security
            .new_password_edit
            .replace_text("12345");
        app.app_state
            .shell_ui
            .vault_security
            .confirm_password_edit
            .replace_text("12345");
    });
    t += 0.05;
    rt.frame(t);
    click_key(&mut rt, SETTINGS_VAULT_PASSWORD_SUBMIT_BTN_KEY, &mut t);
    assert!(
        rt.presented(SETTINGS_VAULT_ERROR_KEY).is_some(),
        "short password (< 6 chars) must render inline validation error"
    );
    assert_eq!(
        rt.state.app_state.vault_status.lock_state,
        VaultLockState::Unlocked {
            mode: VaultUnlockMode::Keyring
        }
    );

    // 2. Mismatched confirmation must show inline validation error and NOT switch mode.
    rt.update(|app, _| {
        app.app_state
            .shell_ui
            .vault_security
            .new_password_edit
            .replace_text("Secret-Pass-1!");
        app.app_state
            .shell_ui
            .vault_security
            .confirm_password_edit
            .replace_text("Secret-Pass-2!");
    });
    t += 0.05;
    rt.frame(t);
    click_key(&mut rt, SETTINGS_VAULT_PASSWORD_SUBMIT_BTN_KEY, &mut t);
    assert!(
        rt.presented(SETTINGS_VAULT_ERROR_KEY).is_some(),
        "mismatched confirmation must render inline validation error"
    );
    assert_eq!(
        rt.state.app_state.vault_status.lock_state,
        VaultLockState::Unlocked {
            mode: VaultUnlockMode::Keyring
        }
    );

    // 3. Valid matching password (>= 6 chars) switches to Argon2id off the UI thread, clears
    //    sensitive inputs immediately, and defaults auto-lock timeout to 15 min (900s).
    rt.update(|app, _| {
        app.app_state
            .shell_ui
            .vault_security
            .new_password_edit
            .replace_text("Master-Pass-99!");
        app.app_state
            .shell_ui
            .vault_security
            .confirm_password_edit
            .replace_text("Master-Pass-99!");
    });
    t += 0.05;
    rt.frame(t);
    click_key(&mut rt, SETTINGS_VAULT_PASSWORD_SUBMIT_BTN_KEY, &mut t);

    assert!(
        rt.state
            .app_state
            .shell_ui
            .vault_security
            .new_password_edit
            .text
            .is_empty(),
        "new password input must clear immediately on valid submit"
    );
    assert!(
        rt.state
            .app_state
            .shell_ui
            .vault_security
            .confirm_password_edit
            .text
            .is_empty(),
        "confirm password input must clear immediately on valid submit"
    );

    assert!(
        wait_until_runtime(&mut rt, &mut t, |app| {
            app.app_state.vault_status.lock_state
                == VaultLockState::Unlocked {
                    mode: VaultUnlockMode::Argon2id,
                }
                && !app.app_state.shell_ui.vault_security.in_flight
        }),
        "Vault must finish off-thread switch to Argon2id"
    );
    assert_eq!(
        rt.state.app_state.vault_status.auto_lock_timeout_secs,
        Some(900),
        "enabling master password from Keyring with unset timeout must default to 15 min (900s)"
    );
    assert!(
        rt.presented(SETTINGS_VAULT_NOTICE_KEY).is_some(),
        "completed switch must present status confirmation notice"
    );
    assert!(
        tree_contains_text(&rt, "主密码保护"),
        "Settings mode badge must update to master password mode"
    );

    // Close Settings, open top-bar Vault popover, verify badge updated to "主密码".
    rt.update(|app, _| {
        app.app_state.shell_ui.close_settings();
    });
    t += 0.05;
    rt.frame(t);
    rt.settle_all();
    t += 0.05;
    rt.frame(t);

    click_key(&mut rt, VAULT_TRIGGER_BUTTON_KEY, &mut t);
    assert!(rt.presented(VAULT_POPOVER_MODE_BADGE_KEY).is_some());
    assert!(
        tree_contains_text(&rt, "主密码"),
        "Vault popover badge must update to `主密码` after enabling master password"
    );

    // Lock Vault -> Argon2id lock screen must appear and unlock with the new master password.
    click_key(&mut rt, VAULT_LOCK_BUTTON_KEY, &mut t);
    assert_eq!(
        rt.state.app_state.vault_status.lock_state,
        VaultLockState::Locked {
            mode: VaultUnlockMode::Argon2id
        }
    );
    assert!(rt.presented(VAULT_LOCK_SCREEN_KEY).is_some());
    assert!(rt.presented(VAULT_PASSWORD_BOX_KEY).is_some());

    rt.update(|app, _| {
        app.app_state
            .vault_password_edit
            .replace_text("Master-Pass-99!");
    });
    t += 0.05;
    rt.frame(t);
    click_key(&mut rt, VAULT_UNLOCK_SUBMIT_BTN_KEY, &mut t);
    assert!(
        wait_until_runtime(&mut rt, &mut t, |app| {
            app.app_state.vault_status.lock_state
                == VaultLockState::Unlocked {
                    mode: VaultUnlockMode::Argon2id,
                }
        }),
        "newly enabled master password must unlock the Vault"
    );
    assert_eq!(rt.state.app_state.vault_status.host_count, 1);
    let _ = TickInput::Command(AppCommand::LockVault);
}

#[test]
fn change_and_disable_master_password_work_directly_while_unlocked_and_clear_sensitive_inputs() {
    let dir = TempDir::new().expect("tempdir");
    let store = Arc::new(InMemorySecretStore::new());
    let config = make_vault_config(&dir, store.clone());

    {
        let mut seed = VaultSession::init_argon2id(
            &config.vault_path,
            store,
            "Initial-Pass-11!",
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

    // Unlock seeded Argon2id Vault.
    rt.update(|app, _| {
        app.app_state
            .vault_password_edit
            .replace_text("Initial-Pass-11!");
    });
    t += 0.05;
    rt.frame(t);
    click_key(&mut rt, VAULT_UNLOCK_SUBMIT_BTN_KEY, &mut t);
    assert!(wait_until_runtime(&mut rt, &mut t, |app| {
        app.app_state.vault_status.lock_state
            == VaultLockState::Unlocked {
                mode: VaultUnlockMode::Argon2id,
            }
    }));

    // Open Settings -> Vault & Security.
    click_key(&mut rt, VAULT_TRIGGER_BUTTON_KEY, &mut t);
    click_key(&mut rt, VAULT_POPOVER_SECURITY_SETTINGS_BTN_KEY, &mut t);
    assert!(
        rt.presented(SETTINGS_VAULT_DISABLE_PASSWORD_BTN_KEY)
            .is_some(),
        "Argon2id mode must expose Disable Master Password / Switch to Keyring button"
    );

    // 1. Sensitive inputs must clear when switching away to another Settings tab.
    rt.update(|app, _| {
        app.app_state
            .shell_ui
            .vault_security
            .new_password_edit
            .replace_text("draft-secret-1");
        app.app_state
            .shell_ui
            .vault_security
            .confirm_password_edit
            .replace_text("draft-secret-1");
    });
    t += 0.05;
    rt.frame(t);
    click_key(&mut rt, "settings-nav-appearance", &mut t);
    assert!(
        rt.state
            .app_state
            .shell_ui
            .vault_security
            .new_password_edit
            .text
            .is_empty(),
        "switching Settings tab must clear new_password_edit"
    );
    assert!(
        rt.state
            .app_state
            .shell_ui
            .vault_security
            .confirm_password_edit
            .text
            .is_empty(),
        "switching Settings tab must clear confirm_password_edit"
    );

    // 2. Sensitive inputs must clear when closing Settings via Escape.
    click_key(&mut rt, SETTINGS_NAV_VAULT_KEY, &mut t);
    rt.update(|app, _| {
        app.app_state
            .shell_ui
            .vault_security
            .new_password_edit
            .replace_text("draft-secret-2");
        app.app_state
            .shell_ui
            .vault_security
            .confirm_password_edit
            .replace_text("draft-secret-2");
    });
    t += 0.05;
    rt.frame(t);
    rt.key(KeyEvent {
        key: Key::Escape,
        mods: Mods::NONE,
    });
    t += 0.05;
    rt.frame(t);
    rt.settle_all();
    t += 0.05;
    rt.frame(t);
    assert!(
        !rt.state.app_state.shell_ui.settings_open,
        "Escape must close Settings modal"
    );
    assert!(
        rt.state
            .app_state
            .shell_ui
            .vault_security
            .new_password_edit
            .text
            .is_empty(),
        "closing Settings via Escape must clear new_password_edit"
    );
    assert!(
        rt.state
            .app_state
            .shell_ui
            .vault_security
            .confirm_password_edit
            .text
            .is_empty(),
        "closing Settings via Escape must clear confirm_password_edit"
    );

    // 3. Change Master Password directly without old-password re-entry.
    click_key(&mut rt, VAULT_TRIGGER_BUTTON_KEY, &mut t);
    click_key(&mut rt, VAULT_POPOVER_SECURITY_SETTINGS_BTN_KEY, &mut t);
    rt.update(|app, _| {
        app.app_state
            .shell_ui
            .vault_security
            .new_password_edit
            .replace_text("Rotated-Pass-77!");
        app.app_state
            .shell_ui
            .vault_security
            .confirm_password_edit
            .replace_text("Rotated-Pass-77!");
    });
    t += 0.05;
    rt.frame(t);
    click_key(&mut rt, SETTINGS_VAULT_PASSWORD_SUBMIT_BTN_KEY, &mut t);
    assert!(
        rt.state
            .app_state
            .shell_ui
            .vault_security
            .new_password_edit
            .text
            .is_empty()
    );
    assert!(
        rt.state
            .app_state
            .shell_ui
            .vault_security
            .confirm_password_edit
            .text
            .is_empty()
    );
    assert!(
        wait_until_runtime(&mut rt, &mut t, |app| {
            !app.app_state.shell_ui.vault_security.in_flight
                && app
                    .app_state
                    .shell_ui
                    .vault_security
                    .status_notice
                    .is_some()
        }),
        "off-thread master password rotation must complete cleanly"
    );

    // Lock Vault -> old password fails, rotated password unlocks.
    rt.update(|app, _| {
        app.app_state.shell_ui.close_settings();
        app.app_state
            .push_input(TickInput::Command(AppCommand::LockVault));
        app.step_tick_for_test(t);
    });
    t += 0.05;
    rt.frame(t);

    rt.update(|app, _| {
        app.app_state
            .vault_password_edit
            .replace_text("Initial-Pass-11!");
    });
    t += 0.05;
    rt.frame(t);
    click_key(&mut rt, VAULT_UNLOCK_SUBMIT_BTN_KEY, &mut t);
    assert!(wait_until_runtime(&mut rt, &mut t, |app| {
        app.app_state.vault_status.last_error.is_some()
    }));
    assert!(!rt.state.app_state.vault_status.lock_state.is_unlocked());

    rt.update(|app, _| {
        app.app_state
            .vault_password_edit
            .replace_text("Rotated-Pass-77!");
    });
    t += 0.05;
    rt.frame(t);
    click_key(&mut rt, VAULT_UNLOCK_SUBMIT_BTN_KEY, &mut t);
    assert!(
        wait_until_runtime(&mut rt, &mut t, |app| {
            app.app_state.vault_status.lock_state
                == VaultLockState::Unlocked {
                    mode: VaultUnlockMode::Argon2id,
                }
        }),
        "rotated master password must unlock Vault"
    );

    // 4. Disable Master Password / Switch back to OS Keyring directly while unlocked.
    click_key(&mut rt, VAULT_TRIGGER_BUTTON_KEY, &mut t);
    click_key(&mut rt, VAULT_POPOVER_SECURITY_SETTINGS_BTN_KEY, &mut t);
    rt.update(|app, _| {
        app.app_state
            .shell_ui
            .vault_security
            .new_password_edit
            .replace_text("stale-input");
    });
    t += 0.05;
    rt.frame(t);
    click_key(&mut rt, SETTINGS_VAULT_DISABLE_PASSWORD_BTN_KEY, &mut t);
    assert!(
        rt.state
            .app_state
            .shell_ui
            .vault_security
            .new_password_edit
            .text
            .is_empty(),
        "disabling master password must clear any stale password input"
    );
    assert!(
        wait_until_runtime(&mut rt, &mut t, |app| {
            app.app_state.vault_status.lock_state
                == VaultLockState::Unlocked {
                    mode: VaultUnlockMode::Keyring,
                }
                && !app.app_state.shell_ui.vault_security.in_flight
        }),
        "Vault must switch back to OS Keyring off the UI thread"
    );
    assert!(
        rt.presented(SETTINGS_VAULT_DISABLE_PASSWORD_BTN_KEY)
            .is_none(),
        "Disable Master Password button must hide once Vault is back in Keyring mode"
    );

    // Close Settings -> popover badge says "钥匙串" -> lock shows Keyring-only lock screen.
    rt.update(|app, _| {
        app.app_state.shell_ui.close_settings();
    });
    t += 0.05;
    rt.frame(t);
    rt.settle_all();
    t += 0.05;
    rt.frame(t);

    click_key(&mut rt, VAULT_TRIGGER_BUTTON_KEY, &mut t);
    assert!(
        tree_contains_text(&rt, "钥匙串"),
        "Vault popover badge must revert to `钥匙串` after switching back to Keyring"
    );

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
        "after switching back to Keyring, lock screen must omit password input box"
    );
    click_key(&mut rt, VAULT_UNLOCK_SUBMIT_BTN_KEY, &mut t);
    assert!(wait_until_runtime(&mut rt, &mut t, |app| {
        app.app_state.vault_status.lock_state
            == VaultLockState::Unlocked {
                mode: VaultUnlockMode::Keyring,
            }
    }));
}

#[test]
fn disable_master_password_surfaces_keyring_unavailable_error_clearly_without_leaving_argon2() {
    let dir = TempDir::new().expect("tempdir");
    let home_dir = dir.path().join("home");
    std::fs::create_dir_all(home_dir.join(".ssh")).expect("create .ssh");
    let vault_path = dir.path().join("vault.vard");
    let failing_store = Arc::new(InMemorySecretStore::unavailable(
        "OS keyring daemon unavailable",
    ));

    {
        let mut seed = VaultSession::init_argon2id(
            &vault_path,
            failing_store.clone(),
            "Keep-Argon2-Pass!",
            Argon2Params::fast_for_tests(),
            0.0,
        )
        .expect("init argon2");
        seed.save().expect("save");
    }

    let config = VaultBootstrapConfig {
        vault_path,
        home_dir,
        secret_store: failing_store,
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

    rt.update(|app, _| {
        app.app_state
            .vault_password_edit
            .replace_text("Keep-Argon2-Pass!");
    });
    t += 0.05;
    rt.frame(t);
    click_key(&mut rt, VAULT_UNLOCK_SUBMIT_BTN_KEY, &mut t);
    assert!(wait_until_runtime(&mut rt, &mut t, |app| {
        app.app_state.vault_status.lock_state
            == VaultLockState::Unlocked {
                mode: VaultUnlockMode::Argon2id,
            }
    }));

    click_key(&mut rt, VAULT_TRIGGER_BUTTON_KEY, &mut t);
    click_key(&mut rt, VAULT_POPOVER_SECURITY_SETTINGS_BTN_KEY, &mut t);
    click_key(&mut rt, SETTINGS_VAULT_DISABLE_PASSWORD_BTN_KEY, &mut t);

    assert!(
        wait_until_runtime(&mut rt, &mut t, |app| {
            !app.app_state.shell_ui.vault_security.in_flight
                && app.app_state.vault_status.last_error.is_some()
        }),
        "keyring-unavailable error must be surfaced back to UI state"
    );
    assert_eq!(
        rt.state.app_state.vault_status.lock_state,
        VaultLockState::Unlocked {
            mode: VaultUnlockMode::Argon2id
        },
        "Vault must remain safely in Argon2id mode when OS keyring is unavailable"
    );
    assert!(
        rt.presented(SETTINGS_VAULT_ERROR_KEY).is_some(),
        "Settings -> Vault & Security must display keyring-unavailable error banner"
    );
    assert!(
        tree_contains_text(&rt, "系统钥匙串不可用"),
        "error banner must display localized Simplified Chinese keyring unavailability message"
    );
    assert!(
        !tree_contains_text(&rt, "OS keyring daemon unavailable"),
        "error banner must not leak raw English OS keyring error text"
    );
}

#[test]
fn idle_auto_lock_timeout_selector_updates_and_persists_in_both_keyring_and_argon2_modes() {
    let dir = TempDir::new().expect("tempdir");
    let store = Arc::new(InMemorySecretStore::new());
    let config = make_vault_config(&dir, store.clone());
    let vault_path = config.vault_path.clone();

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

    assert_eq!(rt.state.app_state.vault_status.auto_lock_timeout_secs, None);

    // Open Settings -> Vault & Security in Keyring mode.
    click_key(&mut rt, VAULT_TRIGGER_BUTTON_KEY, &mut t);
    click_key(&mut rt, VAULT_POPOVER_SECURITY_SETTINGS_BTN_KEY, &mut t);

    for key in [
        SETTINGS_AUTOLOCK_OFF_BTN_KEY,
        SETTINGS_AUTOLOCK_5M_BTN_KEY,
        SETTINGS_AUTOLOCK_15M_BTN_KEY,
        SETTINGS_AUTOLOCK_30M_BTN_KEY,
        SETTINGS_AUTOLOCK_60M_BTN_KEY,
    ] {
        assert!(
            rt.presented(key).is_some(),
            "auto-lock timeout option `{key}` must be presented"
        );
    }

    // 1. Keyring mode: select 5 min -> persists to Vault file and triggers real auto-lock after 300s.
    click_key(&mut rt, SETTINGS_AUTOLOCK_5M_BTN_KEY, &mut t);
    assert_eq!(
        rt.state.app_state.vault_status.auto_lock_timeout_secs,
        Some(300)
    );
    // Advance past 0.5s persist debounce and wait for VaultPersisted.
    t += 1.0;
    rt.state.step_tick_for_test(t);
    rt.frame(t);
    assert!(
        wait_until_runtime(&mut rt, &mut t, |_app| {
            VaultSession::open(&vault_path, store.clone(), 0.0)
                .ok()
                .and_then(|s| s.data().ok().map(|d| d.settings.auto_lock_timeout_secs))
                == Some(Some(300))
        }),
        "5 min auto-lock timeout must persist to disk in Keyring mode"
    );

    // Verify idle auto-lock triggers in Keyring mode after 300s of inactivity.
    t += 305.0;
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
        "configured 5 min timeout must auto-lock Keyring Vault after 300s idle"
    );

    // Unlock via Keyring button and verify explicit 300s choice is preserved when enabling master password.
    click_key(&mut rt, VAULT_UNLOCK_SUBMIT_BTN_KEY, &mut t);
    assert!(wait_until_runtime(&mut rt, &mut t, |app| {
        app.app_state.vault_status.lock_state
            == VaultLockState::Unlocked {
                mode: VaultUnlockMode::Keyring,
            }
    }));

    // Settings is still open on Vault & Security (or re-open cleanly).
    if !rt.state.app_state.shell_ui.settings_open {
        click_key(&mut rt, VAULT_TRIGGER_BUTTON_KEY, &mut t);
        click_key(&mut rt, VAULT_POPOVER_SECURITY_SETTINGS_BTN_KEY, &mut t);
    }
    rt.update(|app, _| {
        app.app_state
            .shell_ui
            .vault_security
            .new_password_edit
            .replace_text("AutoLock-Pass-1!");
        app.app_state
            .shell_ui
            .vault_security
            .confirm_password_edit
            .replace_text("AutoLock-Pass-1!");
    });
    t += 0.05;
    rt.frame(t);
    click_key(&mut rt, SETTINGS_VAULT_PASSWORD_SUBMIT_BTN_KEY, &mut t);
    assert!(wait_until_runtime(&mut rt, &mut t, |app| {
        app.app_state.vault_status.lock_state
            == VaultLockState::Unlocked {
                mode: VaultUnlockMode::Argon2id,
            }
            && !app.app_state.shell_ui.vault_security.in_flight
    }));
    assert_eq!(
        rt.state.app_state.vault_status.auto_lock_timeout_secs,
        Some(300),
        "explicit user auto-lock timeout must be preserved when switching to Argon2id"
    );

    // 2. Argon2id mode: exercise 15m -> 30m -> 60m -> Off and verify disk persistence.
    click_key(&mut rt, SETTINGS_AUTOLOCK_15M_BTN_KEY, &mut t);
    assert_eq!(
        rt.state.app_state.vault_status.auto_lock_timeout_secs,
        Some(900)
    );
    click_key(&mut rt, SETTINGS_AUTOLOCK_30M_BTN_KEY, &mut t);
    assert_eq!(
        rt.state.app_state.vault_status.auto_lock_timeout_secs,
        Some(1800)
    );
    click_key(&mut rt, SETTINGS_AUTOLOCK_60M_BTN_KEY, &mut t);
    assert_eq!(
        rt.state.app_state.vault_status.auto_lock_timeout_secs,
        Some(3600)
    );
    t += 1.0;
    rt.state.step_tick_for_test(t);
    rt.frame(t);
    assert!(
        wait_until_runtime(&mut rt, &mut t, |_app| {
            let Ok(mut reopened) = VaultSession::open(&vault_path, store.clone(), 0.0) else {
                return false;
            };
            reopened
                .unlock_with_password("AutoLock-Pass-1!", 0.0)
                .is_ok()
                && reopened
                    .data()
                    .ok()
                    .map(|d| d.settings.auto_lock_timeout_secs)
                    == Some(Some(3600))
        }),
        "60 min auto-lock timeout must persist to disk in Argon2id mode"
    );

    click_key(&mut rt, SETTINGS_AUTOLOCK_OFF_BTN_KEY, &mut t);
    assert_eq!(rt.state.app_state.vault_status.auto_lock_timeout_secs, None);
    t += 1.0;
    rt.state.step_tick_for_test(t);
    rt.frame(t);
    assert!(
        wait_until_runtime(&mut rt, &mut t, |_app| {
            let Ok(mut reopened) = VaultSession::open(&vault_path, store.clone(), 0.0) else {
                return false;
            };
            reopened
                .unlock_with_password("AutoLock-Pass-1!", 0.0)
                .is_ok()
                && reopened
                    .data()
                    .ok()
                    .map(|d| d.settings.auto_lock_timeout_secs)
                    == Some(None)
        }),
        "Off (None) auto-lock timeout must persist to disk in Argon2id mode"
    );
}

#[test]
fn envelope_switch_keeps_in_flight_without_premature_success_notice_until_worker_completes() {
    let dir = TempDir::new().expect("tempdir");
    let home_dir = dir.path().join("home");
    std::fs::create_dir_all(home_dir.join(".ssh")).expect("create .ssh");
    let store = Arc::new(GatedSecretStore::new());
    let config = VaultBootstrapConfig {
        vault_path: dir.path().join("vault.vard"),
        home_dir,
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

    click_key(&mut rt, VAULT_TRIGGER_BUTTON_KEY, &mut t);
    click_key(&mut rt, VAULT_POPOVER_SECURITY_SETTINGS_BTN_KEY, &mut t);

    // Pause the background worker inside delete_secret during Keyring -> Argon2id switch.
    let (entered_rx, release_tx) = store.arm_delete_gate();

    rt.update(|app, _| {
        app.app_state
            .shell_ui
            .vault_security
            .new_password_edit
            .replace_text("Gated-Pass-123!");
        app.app_state
            .shell_ui
            .vault_security
            .confirm_password_edit
            .replace_text("Gated-Pass-123!");
    });
    t += 0.05;
    rt.frame(t);
    click_key(&mut rt, SETTINGS_VAULT_PASSWORD_SUBMIT_BTN_KEY, &mut t);

    entered_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("background worker should enter delete_secret during envelope switch");

    // Step additional frames while worker is strictly still in flight.
    t += 0.05;
    rt.state.step_tick_for_test(t);
    rt.frame(t);

    assert!(
        rt.state.app_state.shell_ui.vault_security.in_flight,
        "in_flight must remain true while off-thread envelope switch is still running"
    );
    assert!(
        rt.state
            .app_state
            .shell_ui
            .vault_security
            .status_notice
            .is_none(),
        "status_notice must remain None until the off-thread envelope switch completes"
    );
    assert!(
        rt.presented(SETTINGS_VAULT_NOTICE_KEY).is_none(),
        "Settings must NOT display a premature success banner before the worker completes"
    );
    assert_eq!(
        rt.state.app_state.vault_status.lock_state,
        VaultLockState::Unlocked {
            mode: VaultUnlockMode::Keyring
        }
    );

    // Release worker and verify completion flips in_flight -> false and shows success notice.
    release_tx.send(()).expect("release worker");
    assert!(
        wait_until_runtime(&mut rt, &mut t, |app| {
            !app.app_state.shell_ui.vault_security.in_flight
                && app.app_state.vault_status.lock_state
                    == VaultLockState::Unlocked {
                        mode: VaultUnlockMode::Argon2id,
                    }
        }),
        "envelope switch must complete after worker is released"
    );
    assert_eq!(
        rt.state
            .app_state
            .shell_ui
            .vault_security
            .status_notice
            .as_deref(),
        Some("已启用主密码保护")
    );
    assert!(
        rt.presented(SETTINGS_VAULT_NOTICE_KEY).is_some(),
        "success notice must appear once the worker finishes"
    );
}

#[test]
fn keyring_unavailable_error_is_dismissed_by_typing_or_reopening_settings() {
    let dir = TempDir::new().expect("tempdir");
    let home_dir = dir.path().join("home");
    std::fs::create_dir_all(home_dir.join(".ssh")).expect("create .ssh");
    let vault_path = dir.path().join("vault.vard");
    let failing_store = Arc::new(InMemorySecretStore::unavailable(
        "OS keyring daemon unavailable",
    ));

    {
        let mut seed = VaultSession::init_argon2id(
            &vault_path,
            failing_store.clone(),
            "Keep-Argon2-Pass!",
            Argon2Params::fast_for_tests(),
            0.0,
        )
        .expect("init argon2");
        seed.save().expect("save");
    }

    let config = VaultBootstrapConfig {
        vault_path,
        home_dir,
        secret_store: failing_store,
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

    rt.update(|app, _| {
        app.app_state
            .vault_password_edit
            .replace_text("Keep-Argon2-Pass!");
    });
    t += 0.05;
    rt.frame(t);
    click_key(&mut rt, VAULT_UNLOCK_SUBMIT_BTN_KEY, &mut t);
    assert!(wait_until_runtime(&mut rt, &mut t, |app| {
        app.app_state.vault_status.lock_state
            == VaultLockState::Unlocked {
                mode: VaultUnlockMode::Argon2id,
            }
    }));

    // 1. Trigger KeyringUnavailable error in Settings -> Vault & Security.
    click_key(&mut rt, VAULT_TRIGGER_BUTTON_KEY, &mut t);
    click_key(&mut rt, VAULT_POPOVER_SECURITY_SETTINGS_BTN_KEY, &mut t);
    click_key(&mut rt, SETTINGS_VAULT_DISABLE_PASSWORD_BTN_KEY, &mut t);
    assert!(
        wait_until_runtime(&mut rt, &mut t, |app| {
            !app.app_state.shell_ui.vault_security.in_flight
                && app
                    .app_state
                    .shell_ui
                    .vault_security
                    .validation_error
                    .is_some()
        }),
        "KeyringUnavailable failure must be captured into vault_security.validation_error"
    );
    assert!(rt.presented(SETTINGS_VAULT_ERROR_KEY).is_some());

    // 2. Closing and reopening Settings must cleanly dismiss the error.
    rt.key(KeyEvent {
        key: Key::Escape,
        mods: Mods::NONE,
    });
    t += 0.05;
    rt.frame(t);
    rt.settle_all();
    t += 0.05;
    rt.frame(t);
    assert!(!rt.state.app_state.shell_ui.settings_open);

    click_key(&mut rt, VAULT_TRIGGER_BUTTON_KEY, &mut t);
    click_key(&mut rt, VAULT_POPOVER_SECURITY_SETTINGS_BTN_KEY, &mut t);
    assert!(
        rt.presented(SETTINGS_VAULT_ERROR_KEY).is_none(),
        "closing and reopening Settings must clear the KeyringUnavailable error banner"
    );

    // 3. Re-trigger KeyringUnavailable error, then type into the password field -> error clears.
    click_key(&mut rt, SETTINGS_VAULT_DISABLE_PASSWORD_BTN_KEY, &mut t);
    assert!(
        wait_until_runtime(&mut rt, &mut t, |app| {
            !app.app_state.shell_ui.vault_security.in_flight
                && app
                    .app_state
                    .shell_ui
                    .vault_security
                    .validation_error
                    .is_some()
        }),
        "re-triggering KeyringUnavailable must surface validation_error again"
    );
    assert!(rt.presented(SETTINGS_VAULT_ERROR_KEY).is_some());

    click_key(&mut rt, SETTINGS_VAULT_NEW_PASSWORD_KEY, &mut t);
    rt.key(KeyEvent {
        key: Key::Text("a".to_owned()),
        mods: Mods::NONE,
    });
    t += 0.05;
    rt.frame(t);
    rt.settle_all();
    t += 0.05;
    rt.frame(t);
    assert!(
        rt.presented(SETTINGS_VAULT_ERROR_KEY).is_none(),
        "typing into the new password field must dismiss the KeyringUnavailable error banner"
    );
}

#[test]
fn locking_while_envelope_switch_in_flight_keeps_vault_locked_with_new_mode_and_zeroized_dek() {
    let dir = TempDir::new().expect("tempdir");
    let home_dir = dir.path().join("home");
    std::fs::create_dir_all(home_dir.join(".ssh")).expect("create .ssh");
    let store = Arc::new(GatedSecretStore::new());
    let config = VaultBootstrapConfig {
        vault_path: dir.path().join("vault.vard"),
        home_dir,
        secret_store: store.clone(),
        argon2_params: Argon2Params::fast_for_tests(),
    };

    let mut state = AppState::new(PaneId(1));
    let mut host = DesktopHost::new_with_vault(PaneId(1), "local-dev", Environment::Dev, config);
    let mut t = 0.0;
    run_tick(
        &mut state,
        &mut host,
        &FrameCtx {
            now_secs: t,
            dark: true,
        },
    );
    assert_eq!(
        state.vault_status.lock_state,
        VaultLockState::Unlocked {
            mode: VaultUnlockMode::Keyring
        }
    );

    // Part A: Manual LockVault while SwitchVaultToArgon2 is in flight.
    let (entered_rx, release_tx) = store.arm_delete_gate();
    state.push_input(TickInput::Command(AppCommand::SwitchVaultToArgon2 {
        password: RedactedString::new("Race-Argon2-Pass!"),
    }));
    t += 0.1;
    run_tick(
        &mut state,
        &mut host,
        &FrameCtx {
            now_secs: t,
            dark: true,
        },
    );
    assert!(host.vault_envelope_switch_in_flight());
    entered_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("worker should pause inside delete_secret");

    state.push_input(TickInput::Command(AppCommand::LockVault));
    t += 0.1;
    run_tick(
        &mut state,
        &mut host,
        &FrameCtx {
            now_secs: t,
            dark: true,
        },
    );
    assert!(!state.vault_status.lock_state.is_unlocked());
    assert!(!host.vault_has_active_dek());

    release_tx.send(()).expect("release SwitchToArgon2 worker");
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline && host.vault_envelope_switch_in_flight() {
        t += 0.02;
        run_tick(
            &mut state,
            &mut host,
            &FrameCtx {
                now_secs: t,
                dark: true,
            },
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(!host.vault_envelope_switch_in_flight());
    assert_eq!(
        state.vault_status.lock_state,
        VaultLockState::Locked {
            mode: VaultUnlockMode::Argon2id
        },
        "completing SwitchToArgon2 after LockVault must keep Vault Locked in the newly committed Argon2id mode"
    );
    assert!(
        !host.vault_has_active_dek(),
        "Vault DEK must remain zeroized while locked"
    );

    // Unlocking with the newly committed master password must succeed.
    state.push_input(TickInput::Command(AppCommand::UnlockVaultWithPassword {
        password: RedactedString::new("Race-Argon2-Pass!"),
    }));
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline && !state.vault_status.lock_state.is_unlocked() {
        t += 0.02;
        run_tick(
            &mut state,
            &mut host,
            &FrameCtx {
                now_secs: t,
                dark: true,
            },
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(
        state.vault_status.lock_state,
        VaultLockState::Unlocked {
            mode: VaultUnlockMode::Argon2id
        }
    );
    assert!(host.vault_has_active_dek());

    // Part B: Idle auto-lock while SwitchVaultToKeyring is in flight.
    state.push_input(TickInput::Command(AppCommand::SetVaultAutoLockTimeout {
        timeout_secs: Some(10),
    }));
    t += 0.1;
    run_tick(
        &mut state,
        &mut host,
        &FrameCtx {
            now_secs: t,
            dark: true,
        },
    );

    let (entered_rx, release_tx) = store.arm_set_gate();
    state.push_input(TickInput::Command(AppCommand::SwitchVaultToKeyring));
    t += 0.1;
    run_tick(
        &mut state,
        &mut host,
        &FrameCtx {
            now_secs: t,
            dark: true,
        },
    );
    assert!(host.vault_envelope_switch_in_flight());
    entered_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("worker should pause inside set_secret");

    // Advance past 10s idle timeout while SwitchToKeyring is still running off-thread.
    t += 15.0;
    run_tick(
        &mut state,
        &mut host,
        &FrameCtx {
            now_secs: t,
            dark: true,
        },
    );
    assert!(
        !state.vault_status.lock_state.is_unlocked(),
        "idle auto-lock must lock the Vault even while an envelope switch is in flight"
    );
    assert!(!host.vault_has_active_dek());

    release_tx.send(()).expect("release SwitchToKeyring worker");
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline && host.vault_envelope_switch_in_flight() {
        t += 0.02;
        run_tick(
            &mut state,
            &mut host,
            &FrameCtx {
                now_secs: t,
                dark: true,
            },
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(!host.vault_envelope_switch_in_flight());
    assert_eq!(
        state.vault_status.lock_state,
        VaultLockState::Locked {
            mode: VaultUnlockMode::Keyring
        },
        "completing SwitchToKeyring after idle auto-lock must keep Vault Locked in the newly committed Keyring mode"
    );
    assert!(
        !host.vault_has_active_dek(),
        "Vault DEK must remain zeroized after SwitchToKeyring completes while locked"
    );

    // Keyring unlock must succeed cleanly with the newly committed envelope.
    state.push_input(TickInput::Command(AppCommand::UnlockVaultWithKeyring));
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline && !state.vault_status.lock_state.is_unlocked() {
        t += 0.02;
        run_tick(
            &mut state,
            &mut host,
            &FrameCtx {
                now_secs: t,
                dark: true,
            },
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(
        state.vault_status.lock_state,
        VaultLockState::Unlocked {
            mode: VaultUnlockMode::Keyring
        }
    );
    assert!(host.vault_has_active_dek());
}

#[test]
fn default_backup_filename_formats_utc_civil_dates_correctly() {
    assert_eq!(
        default_backup_filename_for_unix_secs(0),
        "vard-backup-19700101.vard.bak"
    );
    // 2024-02-29 12:00:00 UTC (leap day)
    assert_eq!(
        default_backup_filename_for_unix_secs(1_709_208_000),
        "vard-backup-20240229.vard.bak"
    );
    // 2026-04-15 00:00:00 UTC
    assert_eq!(
        default_backup_filename_for_unix_secs(1_776_211_200),
        "vard-backup-20260415.vard.bak"
    );
}

#[test]
fn encrypted_backup_export_modal_validates_enforces_click_outside_esc_layering_and_exports_via_native_save_dialog()
 {
    let dir = TempDir::new().expect("tempdir");
    let home_dir = dir.path().join("home");
    std::fs::create_dir_all(home_dir.join(".ssh")).expect("create .ssh");
    let store = Arc::new(InMemorySecretStore::new());
    // Use moderate Argon2 params so the background KDF genuinely stays in-flight for the immediate
    // post-submit frame and deterministically renders the Spinner.
    let config = VaultBootstrapConfig {
        vault_path: dir.path().join("vault.vard"),
        home_dir,
        secret_store: store,
        argon2_params: Argon2Params {
            m_cost_kib: 16 * 1024,
            t_cost: 2,
            p_cost: 1,
        },
    };
    let backup_path = dir.path().join("exported.vard.bak");

    let mut rt = Runtime::new(
        DesktopApp::new_with_vault(config),
        view,
        (1140.0, 740.0),
        Env::new(true, 1.0),
    );
    rt.on_key = Some(on_key);
    let mut t = 0.0;
    rt.state.step_tick_for_test(t);
    rt.frame(t);

    // Seed a Host with a password secret so we verify zero plaintext leakage in exported backup.
    rt.state
        .host
        .upsert_host(HostDraft {
            host_id: None,
            alias: "prod-backup-host".to_owned(),
            label: Some("Prod Backup Host".to_owned()),
            hostname: "10.88.0.10".to_owned(),
            port: Some(22),
            user: Some("ops".to_owned()),
            environment: Environment::Prod,
            group_id: None,
            tags: vec!["prod".to_owned()],
            jump_chain: None,
            auth_mode: HostAuthMode::Password,
            identity_file: None,
            certificate_file: None,
            fido2_application: None,
            fido2_require_pin: false,
            password: Some(RedactedString::new("ultra-secret-backup-pw")),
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
        .expect("seed host");
    rt.state.step_tick_for_test(t);
    rt.frame(t);

    // Open Settings -> Vault & Security.
    click_key(&mut rt, VAULT_TRIGGER_BUTTON_KEY, &mut t);
    click_key(&mut rt, VAULT_POPOVER_SECURITY_SETTINGS_BTN_KEY, &mut t);
    scroll_settings_to_bottom(&mut rt, &mut t);
    assert!(
        rt.presented(SETTINGS_VAULT_BACKUP_CARD_KEY).is_some(),
        "unlocked Vault & Security tab must present the Encrypted Backup card"
    );
    assert!(rt.presented(SETTINGS_VAULT_BACKUP_EXPORT_BTN_KEY).is_some());
    assert!(rt.presented(SETTINGS_VAULT_BACKUP_IMPORT_BTN_KEY).is_some());

    // 1. Open Export modal -> registered as blocking modal; click_outside = false.
    click_key(&mut rt, SETTINGS_VAULT_BACKUP_EXPORT_BTN_KEY, &mut t);
    assert!(rt.presented(VAULT_BACKUP_EXPORT_MODAL_KEY).is_some());
    assert!(rt.state.app_state.has_blocking_modal());
    assert!(rt.presented(VAULT_BACKUP_PASSWORD_KEY).is_some());
    assert!(rt.presented(VAULT_BACKUP_CONFIRM_PASSWORD_KEY).is_some());

    // Click outside the modal card on the scrim (10, 10) -> must NOT dismiss (click_outside = false).
    rt.pointer_move(10.0, 10.0);
    rt.pointer_down(10.0, 10.0);
    rt.pointer_up(10.0, 10.0);
    t += 0.05;
    rt.frame(t);
    rt.settle_all();
    t += 0.05;
    rt.frame(t);
    assert!(
        rt.presented(VAULT_BACKUP_EXPORT_MODAL_KEY).is_some(),
        "Export backup modal must enforce click_outside = false"
    );

    // 2. Validation: short password, mismatch, and missing destination path.
    rt.update(|app, _| {
        app.app_state
            .shell_ui
            .vault_backup
            .password_edit
            .replace_text("12345");
        app.app_state
            .shell_ui
            .vault_backup
            .confirm_password_edit
            .replace_text("12345");
    });
    t += 0.05;
    rt.frame(t);
    click_key(&mut rt, VAULT_BACKUP_SUBMIT_BTN_KEY, &mut t);
    assert!(rt.presented(VAULT_BACKUP_ERROR_KEY).is_some());

    rt.update(|app, _| {
        app.app_state
            .shell_ui
            .vault_backup
            .password_edit
            .replace_text("Backup-Pass-1!");
        app.app_state
            .shell_ui
            .vault_backup
            .confirm_password_edit
            .replace_text("Backup-Pass-2!");
    });
    t += 0.05;
    rt.frame(t);
    click_key(&mut rt, VAULT_BACKUP_SUBMIT_BTN_KEY, &mut t);
    assert!(rt.presented(VAULT_BACKUP_ERROR_KEY).is_some());

    rt.update(|app, _| {
        app.app_state
            .shell_ui
            .vault_backup
            .password_edit
            .replace_text("Backup-Pass-1!");
        app.app_state
            .shell_ui
            .vault_backup
            .confirm_password_edit
            .replace_text("Backup-Pass-1!");
    });
    t += 0.05;
    rt.frame(t);
    click_key(&mut rt, VAULT_BACKUP_SUBMIT_BTN_KEY, &mut t);
    assert!(
        rt.presented(VAULT_BACKUP_ERROR_KEY).is_some(),
        "submitting export without selecting a destination path must show inline validation error"
    );

    // 3. Pressing Escape closes ONLY the backup modal, clears passwords, and keeps Settings open!
    rt.key(KeyEvent {
        key: Key::Escape,
        mods: Mods::NONE,
    });
    t += 0.05;
    rt.frame(t);
    rt.settle_all();
    t += 0.05;
    rt.frame(t);
    assert!(
        rt.presented(VAULT_BACKUP_EXPORT_MODAL_KEY).is_none(),
        "Escape must close the backup modal"
    );
    assert!(
        rt.state.app_state.shell_ui.settings_open && rt.presented(SETTINGS_MODAL_KEY).is_some(),
        "Escape on backup modal must keep Settings modal open underneath"
    );
    assert!(
        rt.state
            .app_state
            .shell_ui
            .vault_backup
            .password_edit
            .text
            .is_empty(),
        "cancelling export modal must immediately clear password input"
    );
    assert!(
        rt.state
            .app_state
            .shell_ui
            .vault_backup
            .confirm_password_edit
            .text
            .is_empty(),
        "cancelling export modal must immediately clear confirm password input"
    );

    // 4. Re-open Export modal, pick destination via native Save file dialog, and submit.
    click_key(&mut rt, SETTINGS_VAULT_BACKUP_EXPORT_BTN_KEY, &mut t);
    click_key(&mut rt, VAULT_BACKUP_PATH_BTN_KEY, &mut t);
    {
        let (kind, opts) = rt
            .file_dialog()
            .expect("clicking Save path button must open native Save file dialog");
        assert_eq!(kind, FileDialogKind::Save);
        let default_name = opts
            .file_name
            .as_deref()
            .expect("Save file dialog must provide default filename");
        assert!(
            default_name.starts_with("vard-backup-") && default_name.ends_with(".vard.bak"),
            "unexpected default backup filename: {default_name}"
        );
    }
    rt.resolve_file_dialog(Some(backup_path.clone()))
        .expect("resolve save dialog");
    t += 0.05;
    rt.frame(t);
    assert_eq!(
        rt.state.app_state.shell_ui.vault_backup.path.as_deref(),
        Some(backup_path.to_string_lossy().as_ref())
    );

    rt.update(|app, _| {
        app.app_state
            .shell_ui
            .vault_backup
            .password_edit
            .replace_text("Export-Secret-2026!");
        app.app_state
            .shell_ui
            .vault_backup
            .confirm_password_edit
            .replace_text("Export-Secret-2026!");
    });
    t += 0.05;
    rt.frame(t);

    // Press Submit without settling all frames yet so we observe the immediate in-flight Spinner.
    let rect = rt
        .presented(VAULT_BACKUP_SUBMIT_BTN_KEY)
        .expect("export submit button")
        .0;
    let cx = rect[0] + rect[2] * 0.5;
    let cy = rect[1] + rect[3] * 0.5;
    rt.pointer_move(cx, cy);
    rt.pointer_down(cx, cy);
    rt.pointer_up(cx, cy);
    t += 0.02;
    rt.frame(t);

    assert!(
        rt.state
            .app_state
            .shell_ui
            .vault_backup
            .password_edit
            .text
            .is_empty(),
        "password input must clear immediately on export submission"
    );
    assert!(
        rt.state
            .app_state
            .shell_ui
            .vault_backup
            .confirm_password_edit
            .text
            .is_empty(),
        "confirm password input must clear immediately on export submission"
    );
    assert!(
        rt.state.app_state.shell_ui.vault_backup.in_flight,
        "backup export must be in-flight while background KDF/encryption runs"
    );
    assert!(
        rt.presented(VAULT_BACKUP_SPINNER_KEY).is_some(),
        "export modal must show Spinner while background encryption is in-flight"
    );

    // Wait for completion -> modal closes, Settings shows Chinese notice, file is encrypted on disk.
    assert!(
        wait_until_runtime(&mut rt, &mut t, |app| {
            !app.app_state.shell_ui.vault_backup.in_flight
                && !app.app_state.shell_ui.vault_backup.is_open()
        }),
        "off-thread encrypted backup export must complete and close modal"
    );
    assert!(
        rt.presented(SETTINGS_VAULT_BACKUP_NOTICE_KEY).is_some(),
        "Settings backup card must display completion notice"
    );
    assert!(
        backup_path.exists(),
        "exported backup file must exist on disk"
    );
    let raw = std::fs::read_to_string(&backup_path).expect("read exported backup");
    assert!(
        !raw.contains("ultra-secret-backup-pw"),
        "exported backup must never leak plaintext passwords"
    );
    let restored = VaultSession::import_encrypted_backup(raw.as_bytes(), "Export-Secret-2026!")
        .expect("exported backup must decrypt cleanly with chosen password");
    assert_eq!(restored.hosts.len(), 1);
    assert_eq!(restored.hosts[0].alias, "prod-backup-host");
}

#[test]
fn encrypted_backup_import_modal_supports_merge_replace_wrong_password_recovery_and_corrupted_file_errors()
 {
    let dir = TempDir::new().expect("tempdir");
    let store = Arc::new(InMemorySecretStore::new());
    let config = make_vault_config(&dir, store);
    let backup_path = dir.path().join("seed-backup.vard.bak");
    let bad_backup_path = dir.path().join("corrupted.vard.bak");
    std::fs::write(&bad_backup_path, b"{not valid backup json").expect("write corrupted file");

    let mut rt = Runtime::new(
        DesktopApp::new_with_vault(config),
        view,
        (1140.0, 740.0),
        Env::new(true, 1.0),
    );
    rt.on_key = Some(on_key);
    let mut t = 0.0;
    rt.state.step_tick_for_test(t);
    rt.frame(t);

    // 1. Seed Vault with Group A, Host A, Snippet A, Tunnel A and export backup.
    let grp_a = rt
        .state
        .host
        .create_group("Production".to_owned(), None)
        .expect("create grp_a");
    let host_a = rt
        .state
        .host
        .upsert_host(HostDraft {
            host_id: None,
            alias: "prod-alpha".to_owned(),
            label: Some("Prod Alpha".to_owned()),
            hostname: "10.1.0.1".to_owned(),
            port: Some(22),
            user: Some("deploy".to_owned()),
            environment: Environment::Prod,
            group_id: Some(grp_a),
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
            proxy_mode: app_kernel::HostProxyMode::Direct,
            proxy_host: None,
            proxy_port: None,
            proxy_username: None,
            proxy_password: None,
            clear_proxy_password: false,
            proxy_command: None,
        })
        .expect("seed host_a");
    let snip_a = rt
        .state
        .host
        .upsert_snippet(SnippetDraft {
            id: None,
            name: "Restart Nginx".to_owned(),
            body: "systemctl reload nginx".to_owned(),
            tags: vec!["ops".to_owned()],
            group_id: Some(grp_a),
        })
        .expect("seed snip_a");
    let tun_a = rt
        .state
        .host
        .upsert_tunnel(TunnelDraft {
            id: None,
            host_id: host_a,
            name: "Alpha DB".to_owned(),
            kind: TunnelKind::Local,
            bind_addr: "127.0.0.1".to_owned(),
            bind_port: 15432,
            target_host: Some("127.0.0.1".to_owned()),
            target_port: Some(5432),
            auto_start: false,
        })
        .expect("seed tun_a");
    rt.state.step_tick_for_test(t);
    rt.frame(t);

    // Export backup via command so we have a valid portable backup file.
    rt.update(|app, _| {
        app.app_state
            .push_input(TickInput::Command(AppCommand::ExportEncryptedBackup {
                path: backup_path.to_string_lossy().into_owned(),
                password: RedactedString::new("Restore-Pass-99!"),
            }));
        app.step_tick_for_test(t);
    });
    assert!(wait_until_runtime(&mut rt, &mut t, |_app| backup_path.exists()));

    // 2. Replace local Vault contents with different local records (Group B, Host B, Snippet B, Tunnel B).
    assert!(rt.state.host.delete_tunnel(tun_a).expect("del tun_a"));
    assert!(rt.state.host.delete_snippet(snip_a).expect("del snip_a"));
    assert!(rt.state.host.delete_host(host_a).expect("del host_a"));
    assert!(rt.state.host.delete_group(grp_a).expect("del grp_a"));

    let grp_b = rt
        .state
        .host
        .create_group("Staging".to_owned(), None)
        .expect("create grp_b");
    let host_b = rt
        .state
        .host
        .upsert_host(HostDraft {
            host_id: None,
            alias: "staging-beta".to_owned(),
            label: Some("Staging Beta".to_owned()),
            hostname: "10.2.0.2".to_owned(),
            port: Some(22),
            user: Some("dev".to_owned()),
            environment: Environment::Staging,
            group_id: Some(grp_b),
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
            proxy_mode: app_kernel::HostProxyMode::Direct,
            proxy_host: None,
            proxy_port: None,
            proxy_username: None,
            proxy_password: None,
            clear_proxy_password: false,
            proxy_command: None,
        })
        .expect("seed host_b");
    rt.state
        .host
        .upsert_snippet(SnippetDraft {
            id: None,
            name: "Local Uptime".to_owned(),
            body: "uptime".to_owned(),
            tags: vec![],
            group_id: Some(grp_b),
        })
        .expect("seed snip_b");
    rt.state
        .host
        .upsert_tunnel(TunnelDraft {
            id: None,
            host_id: host_b,
            name: "Beta Socks".to_owned(),
            kind: TunnelKind::Dynamic,
            bind_addr: "127.0.0.1".to_owned(),
            bind_port: 1080,
            target_host: None,
            target_port: None,
            auto_start: false,
        })
        .expect("seed tun_b");
    rt.state.step_tick_for_test(t);
    rt.frame(t);

    // Open Settings -> Vault & Security and click "从备份恢复".
    click_key(&mut rt, VAULT_TRIGGER_BUTTON_KEY, &mut t);
    click_key(&mut rt, VAULT_POPOVER_SECURITY_SETTINGS_BTN_KEY, &mut t);
    scroll_settings_to_bottom(&mut rt, &mut t);
    click_key(&mut rt, SETTINGS_VAULT_BACKUP_IMPORT_BTN_KEY, &mut t);
    {
        let (kind, _) = rt
            .file_dialog()
            .expect("clicking Import must open native Open file dialog");
        assert_eq!(kind, FileDialogKind::Open);
    }
    rt.resolve_file_dialog(Some(backup_path.clone()))
        .expect("resolve open dialog");
    t += 0.05;
    rt.frame(t);
    rt.settle_all();
    t += 0.05;
    rt.frame(t);

    assert!(rt.presented(VAULT_BACKUP_IMPORT_MODAL_KEY).is_some());
    assert!(rt.state.app_state.has_blocking_modal());
    assert_eq!(
        rt.state.app_state.shell_ui.vault_backup.import_mode,
        BackupImportMode::Merge
    );
    assert!(
        rt.presented(VAULT_BACKUP_REPLACE_WARNING_KEY).is_none(),
        "Merge mode must not display the destructive Replace warning banner"
    );

    // Click outside on scrim -> must NOT dismiss (click_outside = false).
    rt.pointer_move(10.0, 10.0);
    rt.pointer_down(10.0, 10.0);
    rt.pointer_up(10.0, 10.0);
    t += 0.05;
    rt.frame(t);
    assert!(
        rt.presented(VAULT_BACKUP_IMPORT_MODAL_KEY).is_some(),
        "Import backup modal must enforce click_outside = false"
    );

    // 3. Wrong password -> clears password, stays open, reports clean Chinese error without jargon.
    rt.update(|app, _| {
        app.app_state
            .shell_ui
            .vault_backup
            .password_edit
            .replace_text("wrong-password-xyz");
    });
    t += 0.05;
    rt.frame(t);
    click_key(&mut rt, VAULT_BACKUP_SUBMIT_BTN_KEY, &mut t);
    assert!(
        rt.state
            .app_state
            .shell_ui
            .vault_backup
            .password_edit
            .text
            .is_empty(),
        "import password must clear immediately on submit"
    );
    assert!(
        wait_until_runtime(&mut rt, &mut t, |app| {
            !app.app_state.shell_ui.vault_backup.in_flight
                && app.app_state.shell_ui.vault_backup.error.is_some()
        }),
        "wrong backup password must surface localized error"
    );
    assert!(
        rt.presented(VAULT_BACKUP_IMPORT_MODAL_KEY).is_some(),
        "wrong password must keep Import modal open for retry"
    );
    assert!(rt.presented(VAULT_BACKUP_ERROR_KEY).is_some());
    let wrong_err = rt
        .state
        .app_state
        .shell_ui
        .vault_backup
        .error
        .clone()
        .unwrap();
    for forbidden in ["Argon2id", "ADR-000", "VaultRuntime", "SessionPool"] {
        assert!(
            !wrong_err.contains(forbidden),
            "wrong-password backup error must not contain `{forbidden}`: {wrong_err}"
        );
    }

    // 4. Retry with correct password in Merge mode -> merges records and refreshes ALL projections!
    rt.update(|app, _| {
        app.app_state
            .shell_ui
            .vault_backup
            .password_edit
            .replace_text("Restore-Pass-99!");
    });
    t += 0.05;
    rt.frame(t);
    click_key(&mut rt, VAULT_BACKUP_SUBMIT_BTN_KEY, &mut t);
    assert!(
        wait_until_runtime(&mut rt, &mut t, |app| {
            !app.app_state.shell_ui.vault_backup.in_flight
                && !app.app_state.shell_ui.vault_backup.is_open()
        }),
        "Merge backup import must complete and close modal"
    );
    assert!(rt.presented(SETTINGS_VAULT_BACKUP_NOTICE_KEY).is_some());

    // Verify Host Explorer, Snippets, Tunnels, and Vault projections all refreshed with MERGED data!
    assert_eq!(rt.state.app_state.vault_status.host_count, 2);
    assert_eq!(rt.state.app_state.vault_status.snippet_count, 2);
    assert_eq!(rt.state.app_state.vault_status.tunnel_count, 2);
    assert_eq!(rt.state.app_state.host_explorer.host_count(), 2);
    assert_eq!(rt.state.app_state.host_explorer.groups().len(), 2);
    assert_eq!(rt.state.app_state.snippets.snippets().len(), 2);
    assert_eq!(rt.state.app_state.port_forward.cards().len(), 2);
    let host_aliases: Vec<String> = rt
        .state
        .host
        .host_summaries()
        .into_iter()
        .map(|h| h.alias)
        .collect();
    assert!(host_aliases.contains(&"prod-alpha".to_owned()));
    assert!(host_aliases.contains(&"staging-beta".to_owned()));
    assert_eq!(rt.state.host.group_summaries().len(), 2);

    // 5. Re-open Import modal and choose Replace mode -> shows explicit destructive warning banner!
    click_key(&mut rt, SETTINGS_VAULT_BACKUP_IMPORT_BTN_KEY, &mut t);
    rt.resolve_file_dialog(Some(backup_path.clone()))
        .expect("resolve open dialog for replace");
    t += 0.05;
    rt.frame(t);
    rt.settle_all();
    t += 0.05;
    rt.frame(t);

    assert!(rt.presented(VAULT_BACKUP_MODE_MERGE_BTN_KEY).is_some());
    click_key(&mut rt, VAULT_BACKUP_MODE_REPLACE_BTN_KEY, &mut t);
    assert_eq!(
        rt.state.app_state.shell_ui.vault_backup.import_mode,
        BackupImportMode::Replace
    );
    assert!(
        rt.presented(VAULT_BACKUP_REPLACE_WARNING_KEY).is_some(),
        "Replace mode must display an explicit destructive warning banner"
    );

    rt.update(|app, _| {
        app.app_state
            .shell_ui
            .vault_backup
            .password_edit
            .replace_text("Restore-Pass-99!");
    });
    t += 0.05;
    rt.frame(t);

    // Pressing Enter in destructive Replace mode must NEVER auto-confirm.
    rt.key(KeyEvent {
        key: Key::Enter,
        mods: Mods::NONE,
    });
    t += 0.05;
    rt.frame(t);
    assert!(
        rt.presented(VAULT_BACKUP_IMPORT_MODAL_KEY).is_some()
            && !rt.state.app_state.shell_ui.vault_backup.in_flight,
        "Enter must not auto-confirm destructive Replace restore"
    );

    click_key(&mut rt, VAULT_BACKUP_SUBMIT_BTN_KEY, &mut t);
    assert!(
        wait_until_runtime(&mut rt, &mut t, |app| {
            !app.app_state.shell_ui.vault_backup.in_flight
                && !app.app_state.shell_ui.vault_backup.is_open()
        }),
        "Replace backup import must complete and close modal"
    );

    // Verify Replace completely replaced Vault records (staging-beta removed, only prod-alpha remains).
    assert_eq!(rt.state.app_state.vault_status.host_count, 1);
    assert_eq!(rt.state.app_state.vault_status.snippet_count, 1);
    assert_eq!(rt.state.app_state.vault_status.tunnel_count, 1);
    assert_eq!(rt.state.app_state.host_explorer.host_count(), 1);
    assert_eq!(rt.state.app_state.host_explorer.groups().len(), 1);
    assert_eq!(rt.state.app_state.snippets.snippets().len(), 1);
    assert_eq!(rt.state.app_state.port_forward.cards().len(), 1);
    let replaced_aliases: Vec<String> = rt
        .state
        .host
        .host_summaries()
        .into_iter()
        .map(|h| h.alias)
        .collect();
    assert_eq!(replaced_aliases, vec!["prod-alpha".to_owned()]);

    // 6. Malformed/corrupted backup file reports clean Chinese error without internal jargon.
    click_key(&mut rt, SETTINGS_VAULT_BACKUP_IMPORT_BTN_KEY, &mut t);
    rt.resolve_file_dialog(Some(bad_backup_path))
        .expect("resolve open dialog for corrupted file");
    t += 0.05;
    rt.frame(t);
    rt.settle_all();
    t += 0.05;
    rt.frame(t);

    rt.update(|app, _| {
        app.app_state
            .shell_ui
            .vault_backup
            .password_edit
            .replace_text("any-password");
    });
    t += 0.05;
    rt.frame(t);
    click_key(&mut rt, VAULT_BACKUP_SUBMIT_BTN_KEY, &mut t);
    assert!(
        wait_until_runtime(&mut rt, &mut t, |app| {
            !app.app_state.shell_ui.vault_backup.in_flight
                && app.app_state.shell_ui.vault_backup.error.is_some()
        }),
        "corrupted backup file must surface localized Chinese error"
    );
    let bad_err = rt
        .state
        .app_state
        .shell_ui
        .vault_backup
        .error
        .clone()
        .unwrap();
    for forbidden in ["Argon2id", "ADR-000", "VaultRuntime", "invalid backup JSON"] {
        assert!(
            !bad_err.contains(forbidden),
            "corrupted backup error must not contain `{forbidden}`: {bad_err}"
        );
    }

    // Cancel button closes modal cleanly.
    click_key(&mut rt, VAULT_BACKUP_CANCEL_BTN_KEY, &mut t);
    assert!(rt.presented(VAULT_BACKUP_IMPORT_MODAL_KEY).is_none());
}

#[test]
fn vault_backup_modal_traps_paste_and_ime_even_when_settings_closed() {
    use app_kernel::{AppEvent, WorkspaceHost};
    use vard_desktop::tick::FrameCtx;

    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path().join("home");
    std::fs::create_dir_all(home.join(".ssh")).expect("create .ssh");
    let cfg = VaultBootstrapConfig {
        vault_path: tmp.path().join("vault.vard"),
        home_dir: home,
        secret_store: Arc::new(InMemorySecretStore::new()),
        argon2_params: Argon2Params::fast_for_tests(),
    };
    let mut host = DesktopHost::new_with_vault(PaneId(1), "prod-db", Environment::Prod, cfg);
    let mut state = AppState::from_layout(&host.workspace_layout());
    let mk_frame = |now_secs: f64| FrameCtx {
        now_secs,
        dark: true,
    };
    run_tick(&mut state, &mut host, &mk_frame(0.0));

    // Open backup modal independently with Settings closed (e.g. while an export is in-flight).
    state.shell_ui.settings_open = false;
    state.shell_ui.vault_backup.open_export();
    assert!(state.has_blocking_modal());

    let _ = host.drain_events_for_test();
    state.push_input(TickInput::Paste("rm -rf /\n".to_owned()));
    state.push_input(TickInput::ImeCommit("reboot\n".to_owned()));
    run_tick(&mut state, &mut host, &mk_frame(1.0));

    assert!(
        !state.danger_dialog.is_open(),
        "paste/IME while vault_backup modal is open must be trapped before reaching terminal/Danger Guard"
    );
    let events = host.drain_events_for_test();
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, AppEvent::CommandBatchDispatched { .. })),
        "vault_backup modal must never leak pasted or IME text to a background prod Pane"
    );
}

#[test]
fn ssh_key_manager_generates_ed25519_and_known_hosts_deletes_atomically_with_confirm_modal() {
    use vard_desktop::ui_overlays::{
        CONFIRM_DELETE_MODAL_KEY, SETTINGS_KNOWN_HOSTS_CARD_KEY, SETTINGS_SSH_KEY_GENERATE_BTN_KEY,
        SETTINGS_SSH_KEY_MANAGER_CARD_KEY, SETTINGS_SSH_KEY_NOTICE_KEY,
        SETTINGS_VAULT_SUBTAB_KNOWN_HOSTS_KEY, SETTINGS_VAULT_SUBTAB_SSH_KEYS_KEY,
        settings_known_host_delete_btn_key, settings_ssh_key_copy_btn_key,
    };

    let dir = TempDir::new().expect("tempdir");
    let store = Arc::new(InMemorySecretStore::new());
    let config = make_vault_config(&dir, store);
    let ssh_dir = config.home_dir.join(".ssh");
    std::fs::create_dir_all(&ssh_dir).expect("mkdir .ssh");

    // Seed known_hosts with a comment, a hashed entry, and a plain host entry.
    let kh_path = ssh_dir.join("known_hosts");
    let hashed_line = "|1|O33ESRMWPVkMYIwJ1Uw+n877jTo=|nuuC5vEqXlEZ/8BXQR7m619W6Ak= ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILIG2T/B0l0gaqj3puu510tu9N1OkQ4znY3LYuEm5zCF";
    let plain_line = "db-01.prod.internal ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILIG2T/B0l0gaqj3puu510tu9N1OkQ4znY3LYuEm5zCF prod-db";
    std::fs::write(
        &kh_path,
        format!("# Keep this header comment\n{hashed_line}\n{plain_line}\n"),
    )
    .expect("seed known_hosts");

    let mut rt = Runtime::new(
        DesktopApp::new_with_vault(config),
        view,
        (1280.0, 960.0),
        Env::new(true, 1.0),
    );
    rt.on_key = Some(on_key);
    let mut t = 0.0;
    rt.state.step_tick_for_test(t);
    rt.frame(t);

    // Open Settings -> Vault & Security via Vault popover shortcut, then switch to SSH 密钥管理.
    click_key(&mut rt, VAULT_TRIGGER_BUTTON_KEY, &mut t);
    click_key(&mut rt, VAULT_POPOVER_SECURITY_SETTINGS_BTN_KEY, &mut t);
    click_key(&mut rt, SETTINGS_VAULT_SUBTAB_SSH_KEYS_KEY, &mut t);

    // Wait for background refresh of keys & known_hosts off the UI thread.
    assert!(wait_until_runtime(&mut rt, &mut t, |app| {
        app.app_state.shell_ui.ssh_key_manager.known_hosts.len() >= 2
    }));

    assert!(rt.presented(SETTINGS_SSH_KEY_MANAGER_CARD_KEY).is_some());
    assert_eq!(
        rt.state
            .app_state
            .shell_ui
            .ssh_key_manager
            .known_hosts
            .len(),
        2
    );

    // 1. Generate a new Ed25519 keypair off the UI thread with comment & passphrase.
    rt.update(|app, _| {
        app.app_state
            .shell_ui
            .ssh_key_manager
            .key_filename_edit
            .replace_text("id_ed25519_wave3");
        app.app_state
            .shell_ui
            .ssh_key_manager
            .key_comment_edit
            .replace_text("ops@wave3");
        app.app_state
            .shell_ui
            .ssh_key_manager
            .key_passphrase_edit
            .replace_text("pass-wave3");
    });
    t += 0.05;
    rt.frame(t);
    click_key(&mut rt, SETTINGS_SSH_KEY_GENERATE_BTN_KEY, &mut t);

    // Sensitive passphrase input must be cleared immediately on submit.
    assert!(
        rt.state
            .app_state
            .shell_ui
            .ssh_key_manager
            .key_passphrase_edit
            .text
            .is_empty(),
        "passphrase edit must be cleared immediately after submission"
    );

    assert!(wait_until_runtime(&mut rt, &mut t, |app| {
        !app.app_state.shell_ui.ssh_key_manager.keys.is_empty()
    }));

    assert_eq!(rt.state.app_state.shell_ui.ssh_key_manager.keys.len(), 1);
    assert_eq!(
        rt.state.app_state.shell_ui.ssh_key_manager.keys[0].name,
        "id_ed25519_wave3"
    );
    assert!(ssh_dir.join("id_ed25519_wave3").is_file());
    assert!(ssh_dir.join("id_ed25519_wave3.pub").is_file());
    assert!(rt.presented(SETTINGS_SSH_KEY_NOTICE_KEY).is_some());

    // Clicking Copy Public Key succeeds and updates notice.
    let copy_btn = settings_ssh_key_copy_btn_key("id_ed25519_wave3");
    click_key(&mut rt, &copy_btn, &mut t);
    assert!(
        rt.state
            .app_state
            .shell_ui
            .ssh_key_manager
            .key_notice
            .as_deref()
            .is_some_and(|n| n.contains("已复制公钥"))
    );

    // 2. Switch to 已知主机 (known_hosts), filter to db-01.prod.internal (line 3), and click Delete.
    click_key(&mut rt, SETTINGS_VAULT_SUBTAB_KNOWN_HOSTS_KEY, &mut t);
    assert!(rt.presented(SETTINGS_KNOWN_HOSTS_CARD_KEY).is_some());
    rt.update(|app, _| {
        app.app_state
            .shell_ui
            .ssh_key_manager
            .known_hosts_filter_edit
            .replace_text("db-01.prod");
    });
    t += 0.05;
    rt.frame(t);

    let del_btn = settings_known_host_delete_btn_key(3);
    click_key(&mut rt, &del_btn, &mut t);
    assert!(
        rt.presented(CONFIRM_DELETE_MODAL_KEY).is_some(),
        "deleting a known_hosts entry must open the Universal Secondary Delete Confirmation modal"
    );

    // Confirm deletion -> atomic write removes line 3 while preserving comment & hashed entry.
    click_key(&mut rt, "vard-confirm-delete-ok", &mut t);
    assert!(rt.presented(CONFIRM_DELETE_MODAL_KEY).is_none());

    assert!(wait_until_runtime(&mut rt, &mut t, |app| {
        app.app_state.shell_ui.ssh_key_manager.known_hosts.len() <= 1
    }));

    assert_eq!(
        rt.state
            .app_state
            .shell_ui
            .ssh_key_manager
            .known_hosts
            .len(),
        1
    );
    let final_kh = std::fs::read_to_string(&kh_path).expect("read final known_hosts");
    assert!(final_kh.contains("# Keep this header comment"));
    assert!(final_kh.contains(hashed_line));
    assert!(!final_kh.contains("db-01.prod.internal"));
}

#[test]
fn vault_sync_settings_test_then_create_encrypted_snapshot_and_clear_passphrase() {
    let dir = TempDir::new().unwrap();
    let config = make_vault_config(&dir, Arc::new(InMemorySecretStore::new()));
    let mut rt = Runtime::new(
        DesktopApp::new_with_vault(config),
        view,
        (1140., 740.),
        Env::new(true, 1.),
    );
    let mut t = 0.;
    rt.state.step_tick_for_test(t);
    rt.frame(t);
    click_key(&mut rt, SETTINGS_TRIGGER_BUTTON_KEY, &mut t);
    click_key(&mut rt, SETTINGS_NAV_VAULT_KEY, &mut t);
    click_key(&mut rt, "settings-vault-subtab-sync", &mut t);
    assert!(rt.presented("sync-endpoint").is_some());
    rt.update(|app, _| {
        let sync = &mut app.app_state.shell_ui.vault_security.sync;
        sync.endpoint.replace_text(dir.path().to_str().unwrap());
        sync.password.replace_text("demo password 5637");
        assert!(!format!("{sync:?}").contains("5637"));
    });
    rt.frame(t + 0.01);
    assert!(!tree_contains_text(&rt, "demo password 5637"));
    click_key(&mut rt, "sync-test", &mut t);
    assert!(wait_until_runtime(&mut rt, &mut t, |app| !app
        .app_state
        .shell_ui
        .vault_security
        .sync
        .busy));
    assert!(!dir.path().join("vault.vard.sync").exists());
    click_key(&mut rt, "sync-run", &mut t);
    assert!(wait_until_runtime(&mut rt, &mut t, |app| app
        .app_state
        .shell_ui
        .vault_security
        .sync
        .last
        .is_some()));
    assert!(dir.path().join("vault.vard.sync").is_file());
    assert!(
        rt.state
            .app_state
            .shell_ui
            .vault_security
            .sync
            .password
            .text
            .is_empty()
    );
}

#[test]
fn vault_sync_settings_displays_side_by_side_conflicts_and_resolves_remote_choice() {
    use app_kernel::GroupId;
    use vault_core::{
        SecretString, VaultData,
        sync::{FolderTransport, synchronize},
    };

    let dir = TempDir::new().unwrap();
    let sync_dir = dir.path().join("remote-sync");
    std::fs::create_dir_all(&sync_dir).unwrap();
    let config = make_vault_config(&dir, Arc::new(InMemorySecretStore::new()));
    let mut rt = Runtime::new(
        DesktopApp::new_with_vault(config),
        view,
        (1140., 740.),
        Env::new(true, 1.),
    );
    let mut t = 0.;
    rt.state.step_tick_for_test(t);
    rt.frame(t);

    // Create a group in the desktop Vault and perform initial sync to establish common ancestry.
    rt.update(|app, _| {
        let _ = app.host.create_group("Ops-Base".into(), None).unwrap();
    });
    click_key(&mut rt, SETTINGS_TRIGGER_BUTTON_KEY, &mut t);
    click_key(&mut rt, SETTINGS_NAV_VAULT_KEY, &mut t);
    click_key(&mut rt, "settings-vault-subtab-sync", &mut t);
    rt.update(|app, _| {
        let sync = &mut app.app_state.shell_ui.vault_security.sync;
        sync.endpoint.replace_text(sync_dir.to_str().unwrap());
        sync.password.replace_text("shared-sync-pass");
    });
    click_key(&mut rt, "sync-run", &mut t);
    assert!(wait_until_runtime(&mut rt, &mut t, |app| {
        !app.app_state.shell_ui.vault_security.sync.busy
            && app.app_state.shell_ui.vault_security.sync.last.is_some()
    }));

    // Peer device pulls the snapshot, edits the same group, and pushes remotely.
    let mut peer = VaultData::default();
    let mut folder = FolderTransport::new(&sync_dir).unwrap();
    let key = SecretString::new("shared-sync-pass");
    assert!(
        synchronize(&mut peer, &key, &mut folder, 100, &[])
            .unwrap()
            .is_empty()
    );
    let group_id = peer
        .groups
        .iter()
        .find(|g| g.name == "Ops-Base")
        .map(|g| g.id)
        .unwrap_or(GroupId(1));
    peer.groups
        .iter_mut()
        .find(|g| g.id == group_id)
        .unwrap()
        .name = "Ops-Remote".into();
    assert!(
        synchronize(&mut peer, &key, &mut folder, 200, &[])
            .unwrap()
            .is_empty()
    );

    // Local desktop deletes the exact same group to force a three-way delete-vs-edit conflict.
    rt.update(|app, _| {
        assert!(app.host.delete_group(group_id).unwrap());
        let sync = &mut app.app_state.shell_ui.vault_security.sync;
        sync.password.replace_text("shared-sync-pass");
    });
    click_key(&mut rt, "sync-run", &mut t);
    assert!(wait_until_runtime(&mut rt, &mut t, |app| {
        !app.app_state.shell_ui.vault_security.sync.busy
    }));
    rt.frame(t + 0.01);
    assert!(rt.presented("sync-choice-0-false").is_some());
    assert!(rt.presented("sync-choice-0-true").is_some());
    assert!(tree_contains_text(&rt, "已删除"));
    assert!(tree_contains_text(&rt, "Ops-Remote"));

    // Choose the remote version side-by-side and re-sync.
    click_key(&mut rt, "sync-choice-0-true", &mut t);
    click_key(&mut rt, "sync-run", &mut t);
    assert!(wait_until_runtime(&mut rt, &mut t, |app| {
        !app.app_state.shell_ui.vault_security.sync.busy
            && app.app_state.shell_ui.vault_security.sync.notice.as_deref() == Some("同步完成")
    }));
    let resolved_name = rt
        .state
        .host
        .group_summaries()
        .into_iter()
        .find(|g| g.id == group_id)
        .map(|g| g.name);
    assert_eq!(resolved_name.as_deref(), Some("Ops-Remote"));
    assert!(
        rt.state
            .app_state
            .shell_ui
            .vault_security
            .sync
            .password
            .text
            .is_empty()
    );
}
