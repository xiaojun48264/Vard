//! Behavioral tick & headless UI seam tests for Issue #41:
//! - Live terminal zoom (`Ctrl/Cmd + = / - / 0`) with PTY/VT Resize recalculation and Vault persistence.
//! - `Settings -> 外观` controls (font family, font size stepper, line height, cursor style, cursor blink
//!   `square_switch`, and 5 curated color presets with live swatches) updating all open Panes live.
//! - Preserving `prod` and `staging` `Environment` visual isolation borders, top stripes, and caution
//!   bars across all terminal color presets.

use std::sync::Arc;
use std::time::{Duration, Instant};

use app_kernel::{
    AppCommand, Environment, PaneId, TerminalAppearanceSettings, TerminalColorScheme,
    TerminalCursorStyle, VaultHost,
};
use rune::{Env, Key, KeyEvent, Mods, Runtime};
use tempfile::TempDir;
use vard_desktop::tick::TickInput;
use vard_desktop::ui_overlays::{
    SETTINGS_MODAL_KEY, SETTINGS_TERM_CURSOR_BLINK_TOGGLE_KEY,
    SETTINGS_TERM_CURSOR_STYLE_INDICATOR_KEY, SETTINGS_TERM_FONT_FAMILY_INPUT_KEY,
    SETTINGS_TERM_FONT_SIZE_DEC_KEY, SETTINGS_TERM_FONT_SIZE_INC_KEY,
    SETTINGS_TERM_FONT_SIZE_VAL_KEY, SETTINGS_TERM_LINE_HEIGHT_INC_KEY,
    SETTINGS_TERM_LINE_HEIGHT_VAL_KEY, settings_color_scheme_btn_key,
    settings_cursor_style_btn_key,
};
use vard_desktop::vault_runtime::VaultBootstrapConfig;
use vard_desktop::{
    DesktopApp, ENV_WARNING_BAR_KEY, ENV_WARNING_STRIPE_KEY, SETTINGS_TRIGGER_BUTTON_KEY, on_key,
    view,
};
use vault_core::{Argon2Params, InMemorySecretStore, VaultSession};
use vt_core::CursorShape;

fn test_vault_config(dir: &TempDir) -> (VaultBootstrapConfig, Arc<InMemorySecretStore>) {
    let store = Arc::new(InMemorySecretStore::new());
    let cfg = VaultBootstrapConfig {
        vault_path: dir.path().join("vault.vard"),
        home_dir: dir.path().join("home"),
        secret_store: store.clone(),
        argon2_params: Argon2Params::fast_for_tests(),
    };
    (cfg, store)
}

fn settle_frames(rt: &mut Runtime<DesktopApp>, t: &mut f64) {
    for _ in 0..10 {
        *t += 0.05;
        rt.state.step_tick_for_test(*t);
        rt.frame(*t);
    }
}

fn click_key(rt: &mut Runtime<DesktopApp>, key: &str, t: &mut f64) {
    if let Some((scroll_rect, _)) = rt.presented("settings-content-scroll") {
        let sx = scroll_rect[0] + scroll_rect[2] * 0.5;
        let sy = scroll_rect[1] + scroll_rect[3] * 0.5;
        let top = scroll_rect[1] + 4.0;
        let bottom = scroll_rect[1] + scroll_rect[3] - 4.0;
        for _ in 0..16 {
            let Some((rect, _)) = rt.presented(key) else {
                break;
            };
            let cy = rect[1] + rect[3] * 0.5;
            if cy < top {
                rt.pointer_move(sx, sy);
                rt.wheel(sx, sy, 120.0);
                *t += 0.05;
                rt.frame(*t);
            } else if cy > bottom {
                rt.pointer_move(sx, sy);
                rt.wheel(sx, sy, -120.0);
                *t += 0.05;
                rt.frame(*t);
            } else {
                break;
            }
        }
    }
    let rect = rt
        .presented(key)
        .unwrap_or_else(|| panic!("expected UI element `{key}` to be presented"))
        .0;
    let cx = rect[0] + rect[2] * 0.5;
    let cy = rect[1] + rect[3] * 0.5;
    rt.pointer_move(cx, cy);
    rt.pointer_down(cx, cy);
    rt.pointer_up(cx, cy);
    settle_frames(rt, t);
}

fn wait_for_vault_file_appearance(
    vault_path: &std::path::Path,
    store: Arc<InMemorySecretStore>,
    expected: &TerminalAppearanceSettings,
    rt: &mut Runtime<DesktopApp>,
    t: &mut f64,
) {
    // Advance past the 0.5s Persist debounce window so Phase 4 dispatches WriteVault.
    *t += 1.0;
    rt.state.step_tick_for_test(*t);
    rt.frame(*t);

    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        *t += 0.05;
        rt.state.step_tick_for_test(*t);
        if vault_path.exists()
            && let Ok(reloaded) = VaultSession::open(vault_path, store.clone(), *t)
            && let Ok(data) = reloaded.data()
            && &data.settings.terminal_appearance == expected
        {
            return;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    let actual = VaultSession::open(vault_path, store, *t)
        .ok()
        .and_then(|s| {
            s.data()
                .ok()
                .map(|d| d.settings.terminal_appearance.clone())
        });
    panic!("timed out waiting for Vault persistence of {expected:?}; on-disk value was {actual:?}");
}

#[test]
fn live_zoom_shortcuts_update_metrics_persist_in_vault_and_trigger_pty_resize() {
    let dir = TempDir::new().expect("tempdir");
    let (vault_cfg, store) = test_vault_config(&dir);
    let vault_path = vault_cfg.vault_path.clone();

    let app = DesktopApp::new_with_vault(vault_cfg);
    let mut rt = Runtime::new(app, view, (1140.0, 740.0), Env::default());
    rt.on_key = Some(on_key);
    let mut t = 0.0;
    settle_frames(&mut rt, &mut t);

    let pane_id = PaneId(1);
    assert_eq!(rt.state.app_state.terminal_appearance.font_size, 13);
    let initial_metrics = rt
        .state
        .app_state
        .terminal(pane_id)
        .expect("pane 1")
        .cell_size();

    // Wait for initial viewport resize to settle on the VT Worker.
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut initial_dims = (80u16, 24u16);
    while Instant::now() < deadline {
        t += 0.05;
        rt.state.step_tick_for_test(t);
        rt.frame(t);
        let snap = rt
            .state
            .app_state
            .terminal(pane_id)
            .expect("pane 1")
            .snapshot();
        if snap.cols != 80 || snap.rows != 24 {
            initial_dims = (snap.cols, snap.rows);
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }

    // Press Ctrl+= four times (13 -> 17) while terminal Pane is focused.
    for expected_size in 14..=17u16 {
        rt.key(KeyEvent {
            key: Key::Text("=".into()),
            mods: Mods::CTRL,
        });
        settle_frames(&mut rt, &mut t);
        assert_eq!(
            rt.state.app_state.terminal_appearance.font_size,
            expected_size
        );
    }

    let zoomed_metrics = rt
        .state
        .app_state
        .terminal(pane_id)
        .expect("pane 1")
        .cell_size();
    assert!(zoomed_metrics.0 > initial_metrics.0);
    assert!(zoomed_metrics.1 > initial_metrics.1);

    // Wait for VT Worker to publish resized snapshot with strictly fewer columns & rows.
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut resized_dims = initial_dims;
    while Instant::now() < deadline {
        t += 0.05;
        rt.state.step_tick_for_test(t);
        rt.frame(t);
        let snap = rt
            .state
            .app_state
            .terminal(pane_id)
            .expect("pane 1")
            .snapshot();
        resized_dims = (snap.cols, snap.rows);
        if resized_dims.0 < initial_dims.0 && resized_dims.1 < initial_dims.1 {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        resized_dims.0 < initial_dims.0 && resized_dims.1 < initial_dims.1,
        "zooming font size up must shrink PTY grid dimensions: initial={initial_dims:?}, after={resized_dims:?}"
    );

    // Persist 17px zoom to encrypted Vault and verify reload from disk.
    let expected_zoomed = TerminalAppearanceSettings {
        font_size: 17,
        ..TerminalAppearanceSettings::default()
    };
    wait_for_vault_file_appearance(
        &vault_path,
        store.clone(),
        &expected_zoomed,
        &mut rt,
        &mut t,
    );

    // Ctrl+- decreases to 16px; Ctrl+0 resets back to 13px.
    rt.key(KeyEvent {
        key: Key::Text("-".into()),
        mods: Mods::CTRL,
    });
    settle_frames(&mut rt, &mut t);
    assert_eq!(rt.state.app_state.terminal_appearance.font_size, 16);

    rt.key(KeyEvent {
        key: Key::Text("0".into()),
        mods: Mods::CTRL,
    });
    settle_frames(&mut rt, &mut t);
    assert_eq!(rt.state.app_state.terminal_appearance.font_size, 13);
    assert_eq!(rt.state.host.terminal_appearance().font_size, 13);
}

#[test]
fn settings_appearance_controls_update_all_open_panes_live_and_persist() {
    let dir = TempDir::new().expect("tempdir");
    let (vault_cfg, store) = test_vault_config(&dir);
    let vault_path = vault_cfg.vault_path.clone();

    let app = DesktopApp::new_with_vault(vault_cfg);
    let mut rt = Runtime::new(app, view, (1140.0, 740.0), Env::default());
    rt.on_key = Some(on_key);
    let mut t = 0.0;
    settle_frames(&mut rt, &mut t);

    // Split Pane 1 so two Panes are open concurrently.
    rt.state
        .app_state
        .push_input(TickInput::Command(AppCommand::SplitPane {
            pane_id: PaneId(1),
            axis: app_kernel::SplitAxis::Horizontal,
        }));
    settle_frames(&mut rt, &mut t);
    let pane_ids: Vec<PaneId> = rt.state.app_state.terminals.keys().copied().collect();
    assert_eq!(pane_ids.len(), 2, "expected two open terminal Panes");

    // Open Settings -> 外观.
    click_key(&mut rt, SETTINGS_TRIGGER_BUTTON_KEY, &mut t);
    assert!(rt.presented(SETTINGS_MODAL_KEY).is_some());
    assert!(rt.presented(SETTINGS_TERM_FONT_FAMILY_INPUT_KEY).is_some());
    assert!(rt.presented(SETTINGS_TERM_FONT_SIZE_VAL_KEY).is_some());
    assert!(rt.presented(SETTINGS_TERM_LINE_HEIGHT_VAL_KEY).is_some());
    assert!(
        rt.presented(SETTINGS_TERM_CURSOR_STYLE_INDICATOR_KEY)
            .is_some()
    );
    assert!(
        rt.presented(SETTINGS_TERM_CURSOR_BLINK_TOGGLE_KEY)
            .is_some()
    );
    for scheme in TerminalColorScheme::ALL {
        assert!(
            rt.presented(&settings_color_scheme_btn_key(*scheme))
                .is_some(),
            "expected color scheme preset button for {scheme:?}"
        );
    }

    // Mutate font family, font size, and line height controls (upper section).
    click_key(&mut rt, "settings-term-font-preset-jetbrains", &mut t);
    click_key(&mut rt, SETTINGS_TERM_FONT_SIZE_INC_KEY, &mut t);
    click_key(&mut rt, SETTINGS_TERM_FONT_SIZE_INC_KEY, &mut t);
    click_key(&mut rt, SETTINGS_TERM_FONT_SIZE_DEC_KEY, &mut t);
    click_key(&mut rt, SETTINGS_TERM_LINE_HEIGHT_INC_KEY, &mut t);

    // Mutate cursor style, cursor blink, and color scheme preset controls.
    click_key(
        &mut rt,
        settings_cursor_style_btn_key(TerminalCursorStyle::Bar),
        &mut t,
    );
    click_key(&mut rt, SETTINGS_TERM_CURSOR_BLINK_TOGGLE_KEY, &mut t);
    click_key(
        &mut rt,
        &settings_color_scheme_btn_key(TerminalColorScheme::Nord),
        &mut t,
    );

    let expected = TerminalAppearanceSettings {
        font_family: "JetBrains Mono".to_owned(),
        font_size: 14,
        line_height_pct: 143,
        cursor_style: TerminalCursorStyle::Bar,
        cursor_blink: true,
        color_scheme: TerminalColorScheme::Nord,
    };
    assert_eq!(rt.state.app_state.terminal_appearance, expected);

    // Every open terminal Pane must receive the new settings immediately.
    let nord_pal = TerminalColorScheme::Nord.palette();
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        t += 0.05;
        rt.state.step_tick_for_test(t);
        rt.frame(t);
        let all_synced = pane_ids.iter().all(|pid| {
            let surf = rt.state.app_state.terminal(*pid).expect("pane");
            let snap = surf.snapshot();
            surf.appearance() == &expected
                && snap.grid.default_bg == nord_pal.bg
                && snap.grid.default_fg == nord_pal.fg
                && snap.grid.cursor.shape == CursorShape::Bar
                && snap.grid.cursor.blinking
        });
        if all_synced {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }

    for pid in &pane_ids {
        let surf = rt.state.app_state.terminal(*pid).expect("pane");
        assert_eq!(surf.appearance(), &expected);
        let snap = surf.snapshot();
        assert_eq!(snap.grid.default_bg, nord_pal.bg);
        assert_eq!(snap.grid.default_fg, nord_pal.fg);
        assert_eq!(snap.grid.cursor.shape, CursorShape::Bar);
        assert!(snap.grid.cursor.blinking);
    }

    // Persist to Vault and reload cleanly from disk.
    wait_for_vault_file_appearance(&vault_path, store, &expected, &mut rt, &mut t);
}

#[test]
fn prod_and_staging_isolation_preserved_across_all_terminal_color_presets() {
    let mut app = DesktopApp::new_loopback();
    app.host
        .set_pane_host_profile_for_test(PaneId(1), "prod-core-01", Environment::Prod);
    let mut rt = Runtime::new(app, view, (1140.0, 740.0), Env::default());
    let mut t = 0.0;
    settle_frames(&mut rt, &mut t);

    for scheme in TerminalColorScheme::ALL {
        let settings = TerminalAppearanceSettings {
            color_scheme: *scheme,
            ..TerminalAppearanceSettings::default()
        };
        rt.state
            .app_state
            .push_input(TickInput::Command(AppCommand::SetTerminalAppearance(
                settings,
            )));
        settle_frames(&mut rt, &mut t);

        assert_eq!(
            rt.state.app_state.active_tokens.environment,
            Environment::Prod,
            "Prod environment tokens must stay active on preset {scheme:?}"
        );
        assert!(
            rt.presented(ENV_WARNING_STRIPE_KEY).is_some(),
            "Prod top warning stripe must remain visible on preset {scheme:?}"
        );
        assert!(
            rt.presented(ENV_WARNING_BAR_KEY).is_some(),
            "Prod caution bar must remain visible on preset {scheme:?}"
        );
    }

    // Switch Pane to Staging and confirm isolation remains intact across presets.
    rt.state
        .host
        .set_pane_host_profile_for_test(PaneId(1), "staging-api-01", Environment::Staging);
    for scheme in [
        TerminalColorScheme::CleanLight,
        TerminalColorScheme::SolarizedDark,
        TerminalColorScheme::TokyoNight,
    ] {
        let settings = TerminalAppearanceSettings {
            color_scheme: scheme,
            ..TerminalAppearanceSettings::default()
        };
        rt.state
            .app_state
            .push_input(TickInput::Command(AppCommand::SetTerminalAppearance(
                settings,
            )));
        settle_frames(&mut rt, &mut t);

        assert_eq!(
            rt.state.app_state.active_tokens.environment,
            Environment::Staging
        );
        assert!(rt.presented(ENV_WARNING_STRIPE_KEY).is_some());
        assert!(rt.presented(ENV_WARNING_BAR_KEY).is_some());
    }
}
