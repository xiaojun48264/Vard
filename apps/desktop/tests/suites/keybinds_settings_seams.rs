//! Behavioral & headless seam tests for Wave 4 Issue #50:
//! Customizable PTY-safe keybind overrides in `Settings → 快捷键`.

use std::sync::Arc;
use std::time::{Duration, Instant};

use app_kernel::{AppEvent, BindAction, KeyChord, KeySpec};
use rune::{Env, Key, KeyEvent, Mods, Runtime};
use tempfile::TempDir;
use vard_desktop::ui_overlays::{
    SETTINGS_BINDS_ERROR_KEY, SETTINGS_BINDS_NOTICE_KEY, SETTINGS_BINDS_RESET_ALL_BTN_KEY,
    SETTINGS_BINDS_RESET_ALL_CONFIRM_BTN_KEY, SETTINGS_MODAL_KEY, SETTINGS_NAV_BINDS_KEY,
    settings_bind_record_btn_key, settings_bind_reset_btn_key,
};
use vard_desktop::vault_runtime::VaultBootstrapConfig;
use vard_desktop::{DesktopApp, SETTINGS_TRIGGER_BUTTON_KEY, on_key, view};
use vault_core::{Argon2Params, InMemorySecretStore};
use vt_core::TerminalModifiers;

fn make_vault_config(dir: &TempDir, store: Arc<InMemorySecretStore>) -> VaultBootstrapConfig {
    let home = dir.path().join("home");
    std::fs::create_dir_all(home.join(".ssh")).expect("mkdir .ssh");
    VaultBootstrapConfig {
        vault_path: dir.path().join("vault.vard"),
        home_dir: home,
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

fn tree_contains_text(rt: &Runtime<DesktopApp>, needle: &str) -> bool {
    rt.elements()
        .iter()
        .any(|el| el.text.as_deref().is_some_and(|s| s.contains(needle)))
}

#[test]
fn settings_keybinds_records_validates_pty_safety_persists_and_resets_overrides() {
    let dir = TempDir::new().expect("tempdir");
    let store = Arc::new(InMemorySecretStore::new());
    let config = make_vault_config(&dir, Arc::clone(&store));

    let mut rt = Runtime::new(
        DesktopApp::new_with_vault(config.clone()),
        view,
        (1280.0, 900.0),
        Env::new(true, 1.0),
    );
    rt.on_key = Some(on_key);
    let mut t = 0.0;
    rt.update(|app, _| {
        app.step_tick_for_test(t);
    });
    rt.frame(t);

    // Open Settings -> 快捷键.
    click_key(&mut rt, SETTINGS_TRIGGER_BUTTON_KEY, &mut t);
    assert!(rt.presented(SETTINGS_MODAL_KEY).is_some());
    click_key(&mut rt, SETTINGS_NAV_BINDS_KEY, &mut t);

    let qc_btn = settings_bind_record_btn_key(BindAction::QuickConnect);
    assert!(rt.presented(&qc_btn).is_some());

    // 1. Click QuickConnect shortcut -> enters recording mode.
    click_key(&mut rt, &qc_btn, &mut t);
    assert!(tree_contains_text(&rt, "按下新快捷键，Esc 取消"));

    // 2. Press bare Ctrl+C -> rejected with clear Simplified Chinese error; recording stays active.
    rt.key(KeyEvent {
        key: Key::Text("c".into()),
        mods: Mods {
            ctrl: true,
            ..Mods::default()
        },
    });
    t += 0.05;
    rt.frame(t);
    assert!(
        rt.presented(SETTINGS_BINDS_ERROR_KEY).is_some(),
        "binding bare Ctrl+C must display a validation error"
    );
    assert!(tree_contains_text(&rt, "禁止绑定单独的 Ctrl+C"));
    assert_eq!(
        rt.state.app_state.shell_ui.keybinds_ui.recording_action,
        Some(BindAction::QuickConnect)
    );

    // 3. Press duplicate chord Ctrl+Shift+C (CopySelection) -> rejected as collision.
    rt.key(KeyEvent {
        key: Key::Text("c".into()),
        mods: Mods {
            ctrl: true,
            shift: true,
            ..Mods::default()
        },
    });
    t += 0.05;
    rt.frame(t);
    assert!(rt.presented(SETTINGS_BINDS_ERROR_KEY).is_some());
    assert!(tree_contains_text(&rt, "已被"));

    // 4. Press valid PTY-safe chord Ctrl+Shift+P -> accepted immediately.
    rt.key(KeyEvent {
        key: Key::Text("p".into()),
        mods: Mods {
            ctrl: true,
            shift: true,
            ..Mods::default()
        },
    });
    t += 0.05;
    rt.frame(t);
    assert!(rt.presented(SETTINGS_BINDS_NOTICE_KEY).is_some());
    assert_eq!(
        rt.state
            .app_state
            .keybind_overrides
            .get(&BindAction::QuickConnect)
            .copied(),
        Some(KeyChord {
            key: KeySpec::Char('p'),
            mods: TerminalModifiers {
                ctrl: true,
                shift: true,
                ..TerminalModifiers::NONE
            },
        })
    );

    // 5. Close Settings -> pressing Ctrl+Shift+P opens Quick Connect immediately!
    rt.update(|app, _| {
        app.app_state.shell_ui.close_settings();
    });
    t += 0.05;
    rt.frame(t);
    rt.key(KeyEvent {
        key: Key::Text("p".into()),
        mods: Mods {
            ctrl: true,
            shift: true,
            ..Mods::default()
        },
    });
    t += 0.05;
    rt.frame(t);
    assert!(
        rt.state.app_state.host_explorer.is_quick_connect_open(),
        "newly bound Ctrl+Shift+P must open Quick Connect immediately"
    );
    // Close Quick Connect via Esc.
    rt.key(KeyEvent {
        key: Key::Escape,
        mods: Mods::default(),
    });
    t += 0.05;
    rt.frame(t);

    // 6. Wait for debounced Vault persistence (> 0.5s), then restart DesktopApp and verify reload!
    let _ = rt.state.host.drain_events_for_test();
    t += 1.0;
    rt.update(|app, _| {
        app.step_tick_for_test(t);
    });
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut persisted = false;
    while Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
        t += 0.02;
        rt.update(|app, _| {
            app.step_tick_for_test(t);
        });
        if rt
            .state
            .host
            .drain_events_for_test()
            .iter()
            .any(|e| matches!(e, AppEvent::VaultPersisted))
        {
            persisted = true;
            break;
        }
    }
    assert!(persisted, "keybind override change must persist to Vault");
    drop(rt);

    let mut rt2 = Runtime::new(
        DesktopApp::new_with_vault(config),
        view,
        (1280.0, 900.0),
        Env::new(true, 1.0),
    );
    rt2.on_key = Some(on_key);
    let mut t2 = 0.0;
    rt2.update(|app, _| {
        app.step_tick_for_test(t2);
    });
    rt2.frame(t2);
    assert_eq!(
        rt2.state
            .app_state
            .keybind_overrides
            .get(&BindAction::QuickConnect)
            .copied(),
        Some(KeyChord {
            key: KeySpec::Char('p'),
            mods: TerminalModifiers {
                ctrl: true,
                shift: true,
                ..TerminalModifiers::NONE
            },
        }),
        "custom keybind override must persist across restarts in VaultSettings"
    );

    // 7. Per-row reset restores QuickConnect; also verify "恢复全部默认".
    click_key(&mut rt2, SETTINGS_TRIGGER_BUTTON_KEY, &mut t2);
    click_key(&mut rt2, SETTINGS_NAV_BINDS_KEY, &mut t2);
    let reset_qc_btn = settings_bind_reset_btn_key(BindAction::QuickConnect);
    assert!(rt2.presented(&reset_qc_btn).is_some());
    click_key(&mut rt2, &reset_qc_btn, &mut t2);
    assert!(rt2.state.app_state.keybind_overrides.is_empty());

    // Bind NewTab -> Ctrl+Shift+Y, then use "恢复全部默认" with confirmation.
    let new_tab_btn = settings_bind_record_btn_key(BindAction::NewTab);
    click_key(&mut rt2, &new_tab_btn, &mut t2);
    rt2.key(KeyEvent {
        key: Key::Text("y".into()),
        mods: Mods {
            ctrl: true,
            shift: true,
            ..Mods::default()
        },
    });
    t2 += 0.05;
    rt2.frame(t2);
    assert!(
        rt2.state
            .app_state
            .keybind_overrides
            .contains_key(&BindAction::NewTab)
    );
    click_key(&mut rt2, SETTINGS_BINDS_RESET_ALL_BTN_KEY, &mut t2);
    click_key(&mut rt2, SETTINGS_BINDS_RESET_ALL_CONFIRM_BTN_KEY, &mut t2);
    assert!(
        rt2.state.app_state.keybind_overrides.is_empty(),
        "confirming 恢复全部默认 must restore all shortcuts to DEFAULT_BINDS"
    );
}
