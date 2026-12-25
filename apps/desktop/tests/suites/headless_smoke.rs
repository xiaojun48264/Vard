use std::sync::Arc;
use std::time::{Duration, Instant};

use app_kernel::{ChallengeId, HostId, PaneId};
use feature_host_explorer::{HOST_SIDEBAR_FILTER_INPUT_KEY, HOST_SIDEBAR_ROOT_KEY};
use feature_sftp_browser::SFTP_FILE_TABLE_KEY;
use feature_terminal_surface::{
    IME_PREEDIT_KEY, VIEWPORT_PAD_X, VIEWPORT_PAD_Y, pane_env_badge_key, pane_frame_key,
    pane_grid_key, pane_header_key, pane_meta_key, pane_title_key, pane_viewport_key,
};
use rune::{Env, Ime, Key, KeyEvent, Mods, Runtime};
use ssh_core::{AuthChallenge, AuthChallengeKind, AuthResponse, TransportSessionState};
use tempfile::TempDir;
use tokio::sync::oneshot;
use vard_desktop::tick::TickInput;
use vard_desktop::ui_overlays::{CONTEXT_MENU_KEY, LAUNCH_CANVAS_KEY, SETTINGS_MODAL_KEY};
use vard_desktop::vault_runtime::VaultBootstrapConfig;
use vard_desktop::{
    DesktopApp, NEW_TAB_BUTTON_KEY, SETTINGS_TRIGGER_BUTTON_KEY, SFTP_TOGGLE_BUTTON_KEY,
    SIDEBAR_TOGGLE_BUTTON_KEY, STATUS_BANNER_KEY, on_ime, on_key, on_key_capture, view,
};
use vault_core::{Argon2Params, InMemorySecretStore};

#[test]
fn headless_single_pane_renders_without_overflow_and_echoes_keys() {
    let win_w = 960.0;
    let win_h = 620.0;
    let env = Env::new(true, 1.0);
    let mut rt = Runtime::new(DesktopApp::new(), view, (win_w, win_h), env);
    rt.on_key = Some(on_key);

    // Drive ticks non-blockingly until the initial local-loopback banner renders.
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut t = 0.0;
    while Instant::now() < deadline {
        rt.state.step_tick_for_test(t);
        rt.frame(t);
        t += 1.0 / 60.0;
        if rt
            .state
            .app_state
            .focused_terminal()
            .unwrap()
            .snapshot()
            .grid
            .plain_text()
            .contains("Vard Terminal")
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }

    let p1 = PaneId(1);
    let expected_keys = [
        "vard-root".to_owned(),
        pane_frame_key(p1),
        pane_header_key(p1),
        pane_env_badge_key(p1),
        pane_title_key(p1),
        pane_meta_key(p1),
        pane_viewport_key(p1),
        pane_grid_key(p1),
    ];
    for key in &expected_keys {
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
    }

    // Type "hi" + Enter through Rune's key handler and verify non-blocking loopback echo reaches
    // the VT snapshot on subsequent frames.
    for ch in ["h", "i"] {
        rt.key(KeyEvent {
            key: Key::Text(ch.to_owned()),
            mods: Mods::NONE,
        });
    }
    rt.key(KeyEvent {
        key: Key::Enter,
        mods: Mods::NONE,
    });

    let deadline = Instant::now() + Duration::from_secs(2);
    let mut saw_loopback = false;
    while Instant::now() < deadline {
        rt.state.step_tick_for_test(t);
        rt.frame(t);
        t += 1.0 / 60.0;

        if rt
            .state
            .app_state
            .focused_terminal()
            .unwrap()
            .snapshot()
            .grid
            .plain_text()
            .contains("[loopback] hi")
        {
            saw_loopback = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }

    assert!(
        saw_loopback,
        "expected Rune headless key input to round-trip through local loopback and VT snapshot"
    );
}

#[test]
fn headless_ime_preedit_cjk_commit_and_link_hover_card_render_within_bounds() {
    let win_w = 960.0;
    let win_h = 620.0;
    let env = Env::new(true, 1.0);
    let mut rt = Runtime::new(DesktopApp::new(), view, (win_w, win_h), env);
    rt.on_key = Some(on_key);

    // Wait for initial loopback banner and layout pass.
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut t = 0.0;
    while Instant::now() < deadline {
        rt.state.step_tick_for_test(t);
        rt.frame(t);
        t += 1.0 / 60.0;
        if rt
            .state
            .app_state
            .focused_terminal()
            .unwrap()
            .snapshot()
            .grid
            .plain_text()
            .contains("Vard Terminal")
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }

    // 1. CJK IME Preedit mounts `terminal-ime-preedit` overlay inside window bounds.
    rt.update(|app, tx| {
        assert!(on_ime(
            app,
            &Ime::Preedit("你好".to_owned(), Some((0, 6)), Vec::new()),
            tx
        ));
    });
    rt.frame(t);
    t += 1.0 / 60.0;

    let preedit_rect = rt
        .presented(IME_PREEDIT_KEY)
        .expect("expected IME preedit overlay in presented tree")
        .0;
    let [px, py, pw, ph] = preedit_rect;
    assert!(
        px >= -0.5 && py >= -0.5 && px + pw <= win_w + 0.5 && py + ph <= win_h + 0.5,
        "IME preedit overlay overflowed window bounds: {preedit_rect:?}"
    );
    assert!(pw > 0.0 && ph > 0.0);

    // 2. IME Commit sends URL to loopback PTY, clears preedit immediately, and renders into VT snapshot.
    rt.update(|app, tx| {
        assert!(on_ime(
            app,
            &Ime::Commit("https://vard.dev/docs".to_owned()),
            tx
        ));
    });
    rt.frame(t);
    t += 1.0 / 60.0;
    assert!(
        rt.presented(IME_PREEDIT_KEY).is_none(),
        "IME preedit overlay must clear immediately after commit"
    );

    rt.key(KeyEvent {
        key: Key::Enter,
        mods: Mods::NONE,
    });

    let deadline = Instant::now() + Duration::from_secs(2);
    let mut url_row_idx = None;
    while Instant::now() < deadline {
        rt.update(|app, _tx| {
            app.step_tick_for_test(t);
        });
        rt.frame(t);
        t += 1.0 / 60.0;
        let snap = rt.state.app_state.focused_terminal().unwrap().snapshot();
        if let Some((idx, _)) = snap
            .grid
            .rows
            .iter()
            .enumerate()
            .find(|(_, r)| r.plain_text().contains("[loopback] https://vard.dev/docs"))
        {
            url_row_idx = Some(idx);
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let url_row_idx = url_row_idx.expect("expected URL loopback echo in VT snapshot");

    // 3. Hover over the URL cell and verify HoverCard renders within window bounds.
    let (cell_w, cell_h) = rt.state.app_state.focused_terminal().unwrap().cell_size();
    // "[loopback] " is 11 cols, so URL starts at col 11.
    rt.update(|app, _tx| {
        app.app_state.push_input(TickInput::PointerHover {
            x_pt: VIEWPORT_PAD_X + 15.5 * cell_w,
            y_pt: VIEWPORT_PAD_Y + (url_row_idx as f32 + 0.5) * cell_h,
        });
        app.step_tick_for_test(t);
    });
    rt.frame(t);

    assert_eq!(
        rt.state
            .app_state
            .focused_terminal()
            .unwrap()
            .hovered_link()
            .map(|l| l.target.as_str()),
        Some("https://vard.dev/docs")
    );
    for key in ["hover-card-body", "hover-action-open", "hover-action-copy"] {
        let rect = rt
            .presented(key)
            .unwrap_or_else(|| panic!("expected HoverCard element `{key}` in presented tree"))
            .0;
        let [x, y, w, h] = rect;
        assert!(
            x >= -0.5 && y >= -0.5 && x + w <= win_w + 0.5 && y + h <= win_h + 0.5,
            "HoverCard element `{key}` overflowed window bounds: rect={rect:?}"
        );
        assert!(w > 0.0 && h > 0.0);
    }
}

#[test]
fn headless_on_key_returns_accurate_handled_and_status_banner_and_overlay_paste_work() {
    let win_w = 960.0;
    let win_h = 620.0;
    let mut rt = Runtime::new(
        DesktopApp::new_loopback(),
        view,
        (win_w, win_h),
        Env::new(true, 1.0),
    );
    rt.on_key = Some(on_key);
    rt.frame(0.0);

    // 1. on_key returns true for consumed key and false for unhandled Super+q.
    let mut consumed_a = false;
    let mut consumed_super_q = true;
    rt.update(|app, tx| {
        consumed_a = on_key(
            app,
            &KeyEvent {
                key: Key::Text("a".to_owned()),
                mods: Mods::NONE,
            },
            tx,
        );
        consumed_super_q = on_key(
            app,
            &KeyEvent {
                key: Key::Text("q".to_owned()),
                mods: Mods {
                    logo: true,
                    ..Mods::NONE
                },
            },
            tx,
        );
    });
    assert!(
        consumed_a,
        "normal key on focused terminal must return true"
    );
    assert!(
        !consumed_super_q,
        "unhandled Super+q must return false from on_key"
    );

    // 2. Visible status banner renders within bounds when disconnected/error/backpressure occurs.
    assert!(
        rt.presented(STATUS_BANNER_KEY).is_none(),
        "healthy connected loopback pane should not show status banner"
    );
    rt.update(|app, _tx| {
        app.app_state.transport_state = TransportSessionState::Disconnected;
        app.app_state.last_transport_error = Some("connection reset by peer".to_owned());
        app.app_state
            .focused_terminal_mut()
            .unwrap()
            .record_backpressure_drop();
    });
    rt.frame(1.0 / 60.0);
    let banner_rect = rt
        .presented(STATUS_BANNER_KEY)
        .expect("expected visible status banner when disconnected/error/backpressure")
        .0;
    let [bx, by, bw, bh] = banner_rect;
    assert!(
        bx >= -0.5 && by >= -0.5 && bx + bw <= win_w + 0.5 && by + bh <= win_h + 0.5,
        "status banner overflowed window: {banner_rect:?}"
    );
    assert!(bw > 0.0 && bh > 0.0);

    // 3. Outermost root handles paste even while AuthDialog overlay is open, feeding secret input.
    let (reply_tx, mut reply_rx) = oneshot::channel();
    rt.update(|app, _tx| {
        app.app_state.auth_dialog.enqueue(AuthChallenge {
            id: ChallengeId(99),
            host_id: HostId(1),
            kind: AuthChallengeKind::Passphrase {
                key_label: "id_ed25519".to_owned(),
            },
            reply: reply_tx,
        });
    });
    rt.frame(2.0 / 60.0);
    assert!(rt.state.app_state.auth_dialog.is_open());

    rt.paste("overlay-pasted-passphrase");
    rt.frame(3.0 / 60.0);
    assert_eq!(
        rt.state.app_state.auth_dialog.secret_len(),
        "overlay-pasted-passphrase".len()
    );
    rt.key(KeyEvent {
        key: Key::Enter,
        mods: Mods::NONE,
    });
    rt.frame(4.0 / 60.0);
    assert_eq!(
        reply_rx.try_recv().expect("pasted passphrase reply"),
        AuthResponse::Secret("overlay-pasted-passphrase".to_owned())
    );
}

#[test]
fn headless_focused_terminal_and_capture_deliver_space_and_tab_losslessly() {
    let win_w = 960.0;
    let win_h = 620.0;
    let mut rt = Runtime::new(
        DesktopApp::new_loopback(),
        view,
        (win_w, win_h),
        Env::new(true, 1.0),
    );
    rt.on_key = Some(on_key);
    rt.hooks.on_key_capture = Some(on_key_capture);

    let mut t = 0.0;
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        rt.state.step_tick_for_test(t);
        rt.frame(t);
        t += 1.0 / 60.0;
        if rt
            .state
            .app_state
            .focused_terminal()
            .unwrap()
            .snapshot()
            .grid
            .plain_text()
            .contains("Vard Terminal")
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }

    // 1. Click inside the terminal viewport so Rune focuses `pane-1-terminal-viewport`.
    let vp_key = pane_viewport_key(PaneId(1));
    let [vx, vy, vw, vh] = rt.presented(&vp_key).expect("viewport rect").0;
    rt.pointer_down(vx + vw * 0.5, vy + vh * 0.5);
    rt.pointer_up(vx + vw * 0.5, vy + vh * 0.5);
    t += 1.0 / 60.0;
    rt.frame(t);
    assert!(
        rt.elements()
            .iter()
            .any(|el| el.key.as_deref() == Some(vp_key.as_str()) && el.focused),
        "clicking terminal viewport must give it Rune keyboard focus"
    );

    // 2. Type text containing Spaces (previously swallowed by Rune's `focus_key()`!).
    for ch in "echo hello world".chars() {
        rt.key(KeyEvent {
            key: Key::Text(ch.to_string()),
            mods: Mods::NONE,
        });
    }
    rt.key(KeyEvent {
        key: Key::Enter,
        mods: Mods::NONE,
    });

    let mut echoed_with_spaces = false;
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        rt.state.step_tick_for_test(t);
        rt.frame(t);
        t += 1.0 / 60.0;
        if rt
            .state
            .app_state
            .focused_terminal()
            .unwrap()
            .snapshot()
            .grid
            .plain_text()
            .contains("echo hello world")
        {
            echoed_with_spaces = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(
        echoed_with_spaces,
        "Space key must reach the focused terminal PTY losslessly; screen was:\n{}",
        rt.state
            .app_state
            .focused_terminal()
            .unwrap()
            .snapshot()
            .grid
            .plain_text()
    );

    // 3. Even after clicking a non-text chrome button (sidebar toggle), `on_key_capture` must
    //    keep delivering Space to the terminal rather than re-activating the button!
    let [bx, by, bw, bh] = rt
        .presented(SIDEBAR_TOGGLE_BUTTON_KEY)
        .expect("sidebar toggle rect")
        .0;
    rt.pointer_down(bx + bw * 0.5, by + bh * 0.5);
    rt.pointer_up(bx + bw * 0.5, by + bh * 0.5);
    t += 1.0 / 60.0;
    rt.frame(t);
    let collapsed_after_click = rt.state.app_state.host_explorer.sidebar_pane.collapsed();

    for ch in "ls -la".chars() {
        rt.key(KeyEvent {
            key: Key::Text(ch.to_string()),
            mods: Mods::NONE,
        });
    }
    rt.key(KeyEvent {
        key: Key::Enter,
        mods: Mods::NONE,
    });

    let mut echoed_after_btn = false;
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        rt.state.step_tick_for_test(t);
        rt.frame(t);
        t += 1.0 / 60.0;
        if rt
            .state
            .app_state
            .focused_terminal()
            .unwrap()
            .snapshot()
            .grid
            .plain_text()
            .contains("ls -la")
        {
            echoed_after_btn = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(
        echoed_after_btn,
        "Space must still reach terminal PTY after clicking a chrome button"
    );
    assert_eq!(
        rt.state.app_state.host_explorer.sidebar_pane.collapsed(),
        collapsed_after_click,
        "pressing Space must NOT re-trigger the previously clicked sidebar button"
    );
}

#[test]
fn headless_sidebar_filter_types_inline_and_modal_click_inside_does_not_dismiss() {
    let win_w = 1120.0;
    let win_h = 700.0;
    let mut rt = Runtime::new(
        DesktopApp::new_loopback(),
        view,
        (win_w, win_h),
        Env::new(true, 1.0),
    );
    rt.on_key = Some(on_key);
    rt.hooks.on_key_capture = Some(on_key_capture);

    let mut t = 0.0;
    rt.state.step_tick_for_test(t);
    rt.frame(t);

    // 1. Clicking the sidebar filter input must focus it directly (NOT open Quick Connect!)
    //    and typing directly populates the inline filter query.
    let [fx, fy, fw, fh] = rt
        .presented(HOST_SIDEBAR_FILTER_INPUT_KEY)
        .expect("sidebar filter input rect")
        .0;
    rt.pointer_down(fx + fw * 0.5, fy + fh * 0.5);
    rt.pointer_up(fx + fw * 0.5, fy + fh * 0.5);
    t += 1.0 / 60.0;
    rt.frame(t);
    assert!(
        !rt.state.app_state.host_explorer.is_quick_connect_open(),
        "clicking sidebar filter input must NOT open Quick Connect modal"
    );

    for ch in "prod".chars() {
        rt.key(KeyEvent {
            key: Key::Text(ch.to_string()),
            mods: Mods::NONE,
        });
    }
    t += 1.0 / 60.0;
    rt.frame(t);
    assert_eq!(
        rt.state.app_state.host_explorer.sidebar_filter_query(),
        "prod",
        "typing inside sidebar filter input must update the live filter text directly"
    );

    // 2. Open Settings modal, click INSIDE the modal card (empty body/header area) -> MUST STAY OPEN!
    let [sx, sy, sw, sh] = rt
        .presented(SETTINGS_TRIGGER_BUTTON_KEY)
        .expect("settings button rect")
        .0;
    rt.pointer_down(sx + sw * 0.5, sy + sh * 0.5);
    rt.pointer_up(sx + sw * 0.5, sy + sh * 0.5);
    for _ in 0..20 {
        t += 1.0 / 60.0;
        rt.frame(t);
    }
    assert!(
        rt.state.app_state.shell_ui.settings_open,
        "Settings modal should open after clicking Settings button"
    );

    let [mx, my, mw, mh] = rt
        .presented(SETTINGS_MODAL_KEY)
        .expect("settings modal card rect")
        .0;
    // Verify left navigation sidebar + right content pane layout.
    let [sb_x, _sb_y, sb_w, _sb_h] = rt
        .presented("settings-sidebar")
        .expect("settings left sidebar")
        .0;
    let [cp_x, _cp_y, cp_w, _cp_h] = rt
        .presented("settings-content-pane")
        .expect("settings right content pane")
        .0;
    assert!(
        sb_x + sb_w <= cp_x + 2.0 && cp_x + cp_w <= mx + mw + 1.0,
        "Settings modal must place sidebar on the left and content panel on the right"
    );

    // Switch to Binds tab and verify top explanatory text wraps strictly inside its container!
    let [bx, by, bw, bh] = rt
        .presented("settings-nav-binds")
        .expect("settings binds nav button")
        .0;
    rt.pointer_down(bx + bw * 0.5, by + bh * 0.5);
    rt.pointer_up(bx + bw * 0.5, by + bh * 0.5);
    t += 1.0 / 60.0;
    rt.frame(t);
    let [nx, _ny, nw, _nh] = rt
        .presented("settings-binds-notice")
        .expect("binds notice box")
        .0;
    let [tx, _ty, tw, th] = rt
        .presented("settings-binds-notice-text")
        .expect("binds notice text")
        .0;
    assert!(
        tx >= nx - 0.5 && tx + tw <= nx + nw + 0.5 && nx + nw <= cp_x + cp_w + 0.5,
        "binds notice text must wrap strictly inside container: text=[{tx}, {tw}], box=[{nx}, {nw}], pane=[{cp_x}, {cp_w}]"
    );
    assert!(
        th >= 14.0,
        "binds notice text must render with non-zero height inside the right content panel (h={th})"
    );

    // Click near the bottom-left interior of the Settings modal card (non-button space).
    rt.pointer_down(mx + 24.0, my + mh - 20.0);
    rt.pointer_up(mx + 24.0, my + mh - 20.0);
    t += 1.0 / 60.0;
    rt.frame(t);
    assert!(
        rt.state.app_state.shell_ui.settings_open,
        "clicking inside a modal card must NEVER dismiss the modal"
    );

    // 3. Clicking OUTSIDE the Settings modal card (on backdrop) cleanly dismisses it!
    rt.pointer_down(12.0, 12.0);
    rt.pointer_up(12.0, 12.0);
    t += 1.0 / 60.0;
    rt.frame(t);
    assert!(
        !rt.state.app_state.shell_ui.settings_open,
        "clicking outside the Settings modal card should dismiss it"
    );
}

#[test]
fn headless_empty_workspace_boots_without_local_dev_and_opens_quick_connect() {
    let tmp = TempDir::new().expect("tempdir");
    let config = VaultBootstrapConfig {
        vault_path: tmp.path().join("vault.vard"),
        home_dir: tmp.path().join("home"),
        secret_store: Arc::new(InMemorySecretStore::new()),
        argon2_params: Argon2Params::fast_for_tests(),
    };
    let mut rt = Runtime::new(
        DesktopApp::new_workspace_with_vault(config),
        view,
        (1120.0, 680.0),
        Env::new(true, 1.0),
    );
    rt.on_key = Some(on_key);

    let mut t = 0.0;
    rt.state.step_tick_for_test(t);
    rt.frame(t);

    assert!(
        rt.state.app_state.workspace_layout.tabs.is_empty(),
        "real-server workspace must start with 0 tabs (no default local-dev)"
    );
    assert!(
        rt.state.host.active_summary().is_none(),
        "real-server workspace must not spawn any local-dev loopback pane"
    );
    assert!(
        rt.presented(LAUNCH_CANVAS_KEY).is_some(),
        "empty workspace should render Launch Canvas"
    );
    assert!(
        rt.presented(STATUS_BANNER_KEY).is_none(),
        "empty workspace must not show a disconnected error banner"
    );
    assert!(
        rt.presented(SETTINGS_TRIGGER_BUTTON_KEY).is_some(),
        "settings gear button must render cleanly"
    );

    // Clicking `+` in empty real-server workspace opens Quick Connect instead of creating local-dev.
    let [nx, ny, nw, nh] = rt
        .presented(NEW_TAB_BUTTON_KEY)
        .expect("new connection button rect")
        .0;
    rt.pointer_down(nx + nw * 0.5, ny + nh * 0.5);
    rt.pointer_up(nx + nw * 0.5, ny + nh * 0.5);
    t += 1.0 / 60.0;
    rt.frame(t);
    assert!(
        rt.state.app_state.workspace_layout.tabs.is_empty(),
        "clicking + must not spawn a local-dev tab"
    );
    assert!(
        rt.state.app_state.host_explorer.is_quick_connect_open(),
        "clicking + should open Quick Connect to connect to a real server"
    );
}

#[test]
fn headless_right_click_opens_context_menus_on_host_sidebar_and_sftp_panel() {
    let mut rt = Runtime::new(
        DesktopApp::new_loopback(),
        view,
        (1160.0, 680.0),
        Env::new(true, 1.0),
    );
    rt.on_key = Some(on_key);
    let mut t = 0.0;
    rt.state.step_tick_for_test(t);
    rt.frame(t);

    // 1. Open left Host sidebar and right-click inside it -> context menu MUST appear!
    let [tbx, tby, tbw, tbh] = rt
        .presented(SIDEBAR_TOGGLE_BUTTON_KEY)
        .expect("sidebar toggle rect")
        .0;
    if !rt.state.app_state.host_explorer.sidebar_pane.is_open() {
        rt.pointer_down(tbx + tbw * 0.5, tby + tbh * 0.5);
        rt.pointer_up(tbx + tbw * 0.5, tby + tbh * 0.5);
        for _ in 0..45 {
            t += 1.0 / 60.0;
            rt.frame(t);
        }
    }
    let [hx, hy, hw, hh] = rt
        .presented(HOST_SIDEBAR_ROOT_KEY)
        .expect("host sidebar rect")
        .0;
    rt.secondary_down(hx + hw * 0.5, hy + hh * 0.6);
    rt.secondary_up(hx + hw * 0.5, hy + hh * 0.6);
    for _ in 0..30 {
        t += 1.0 / 60.0;
        rt.frame(t);
    }
    assert!(
        rt.state.app_state.shell_ui.context_menu.is_some(),
        "right-clicking Host sidebar must populate context_menu state"
    );
    let [_cx, _cy, cw, _ch] = rt
        .presented(CONTEXT_MENU_KEY)
        .expect("right-clicking Host sidebar must render the context menu overlay")
        .0;
    assert!(
        (100.0..195.0).contains(&cw),
        "Host context menu should size tightly to its text labels instead of fixed 216px (w={cw})"
    );

    // Dismiss Host context menu by clicking outside.
    rt.pointer_down(600.0, 300.0);
    rt.pointer_up(600.0, 300.0);
    t += 1.0 / 60.0;
    rt.frame(t);
    assert!(rt.state.app_state.shell_ui.context_menu.is_none());

    // 2. Open SFTP panel and right-click inside its viewport -> SFTP context menu MUST appear!
    let [sx, sy, sw, sh] = rt
        .presented(SFTP_TOGGLE_BUTTON_KEY)
        .expect("sftp toggle rect")
        .0;
    rt.pointer_down(sx + sw * 0.5, sy + sh * 0.5);
    rt.pointer_up(sx + sw * 0.5, sy + sh * 0.5);
    for _ in 0..45 {
        t += 1.0 / 60.0;
        rt.frame(t);
    }
    let [fx, fy, fw, fh] = rt
        .presented(SFTP_FILE_TABLE_KEY)
        .expect("sftp file table rect")
        .0;
    rt.secondary_down(fx + fw * 0.5, fy + fh * 0.6);
    rt.secondary_up(fx + fw * 0.5, fy + fh * 0.6);
    t += 1.0 / 60.0;
    rt.frame(t);
    assert!(
        rt.state.app_state.shell_ui.context_menu.is_some(),
        "right-clicking SFTP panel must populate context_menu state"
    );
    assert!(
        rt.presented(CONTEXT_MENU_KEY).is_some(),
        "right-clicking SFTP panel must render the context menu overlay"
    );
}
