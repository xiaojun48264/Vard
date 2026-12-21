use std::time::{Duration, Instant};

use rune::{Env, Key, KeyEvent, Mods, Runtime};
use vard_desktop::{DesktopApp, on_key, view};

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
