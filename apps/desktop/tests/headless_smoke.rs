use std::time::{Duration, Instant};

use feature_terminal_surface::{IME_PREEDIT_KEY, VIEWPORT_PAD_X, VIEWPORT_PAD_Y};
use rune::{Env, Ime, Key, KeyEvent, Mods, Runtime};
use vard_desktop::tick::TickInput;
use vard_desktop::{DesktopApp, on_ime, on_key, view};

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
            .terminal
            .snapshot()
            .grid
            .plain_text()
            .contains("Vard Terminal")
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }

    for key in [
        "vard-root",
        "terminal-pane-frame",
        "terminal-header",
        "pane-environment-badge",
        "pane-title",
        "pane-meta",
        "terminal-viewport",
        "terminal-grid",
    ] {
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
            .terminal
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
            .terminal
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
        let snap = rt.state.app_state.terminal.snapshot();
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
    let (cell_w, cell_h) = rt.state.app_state.terminal.cell_size();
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
            .terminal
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
