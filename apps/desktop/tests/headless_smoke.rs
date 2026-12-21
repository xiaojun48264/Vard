use std::time::{Duration, Instant};

use app_kernel::{ChallengeId, HostId, PaneId};
use feature_terminal_surface::{
    IME_PREEDIT_KEY, VIEWPORT_PAD_X, VIEWPORT_PAD_Y, pane_env_badge_key, pane_frame_key,
    pane_grid_key, pane_header_key, pane_meta_key, pane_title_key, pane_viewport_key,
};
use rune::{Env, Ime, Key, KeyEvent, Mods, Runtime};
use ssh_core::{AuthChallenge, AuthChallengeKind, AuthResponse, TransportSessionState};
use tokio::sync::oneshot;
use vard_desktop::tick::TickInput;
use vard_desktop::{DesktopApp, STATUS_BANNER_KEY, on_ime, on_key, view};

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
