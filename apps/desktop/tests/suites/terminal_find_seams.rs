use std::time::{Duration, Instant};

use app_kernel::{AppCommand, PaneId};
use bytes::Bytes;
use feature_terminal_surface::{
    TERMINAL_FIND_CASE_BTN_KEY, TERMINAL_FIND_CLOSE_BTN_KEY, TERMINAL_FIND_INPUT_KEY,
    TERMINAL_FIND_NEXT_BTN_KEY, TERMINAL_FIND_PREV_BTN_KEY, TERMINAL_FIND_REGEX_BTN_KEY,
    TERMINAL_FIND_STATUS_KEY, pane_viewport_key,
};
use rune::{Env, Key, KeyEvent, Mods, Runtime};
use vard_desktop::tick::{TerminalFindAction, TickInput};
use vard_desktop::{DesktopApp, on_key, on_key_capture, view};

fn drive_until(
    rt: &mut Runtime<DesktopApp>,
    t: &mut f64,
    timeout: Duration,
    mut pred: impl FnMut(&Runtime<DesktopApp>) -> bool,
) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        let now = *t;
        if rt.state.step_tick_for_test(now) {
            rt.update(|_, tx| tx.instant());
        }
        rt.frame(now);
        *t += 1.0 / 60.0;
        if pred(rt) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    false
}

fn find_el_text_by_key(rt: &Runtime<DesktopApp>, key: &str) -> Option<String> {
    let elements = rt.elements();
    let target = elements.iter().find(|e| e.key.as_deref() == Some(key))?;
    if let Some(txt) = target.text.as_deref().filter(|t| !t.is_empty()) {
        return Some(txt.to_owned());
    }
    let prefix = format!("{}/", target.path);
    let text: String = elements
        .iter()
        .filter(|e| e.path.starts_with(&prefix))
        .filter_map(|e| e.text.as_deref())
        .collect();
    Some(text)
}

fn has_key_prefix(rt: &Runtime<DesktopApp>, prefix: &str) -> bool {
    rt.elements()
        .iter()
        .any(|e| e.key.as_deref().is_some_and(|k| k.starts_with(prefix)))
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
}

#[test]
fn headless_terminal_find_searches_full_scrollback_highlights_and_navigates() {
    let env = Env::new(true, 1.0);
    let mut rt = Runtime::new(DesktopApp::new(), view, (960.0, 420.0), env);
    rt.on_key = Some(on_key);
    rt.hooks.on_key_capture = Some(on_key_capture);

    let mut t = 0.0;
    assert!(
        drive_until(&mut rt, &mut t, Duration::from_secs(2), |rt| {
            rt.state
                .app_state
                .focused_terminal()
                .is_some_and(|s| s.snapshot().grid.plain_text().contains("Vard Terminal"))
        }),
        "expected initial loopback banner"
    );

    // Emit 36 lines into the real VT Worker so early rows scroll off-screen into scrollback.
    let mut lines = Vec::new();
    lines.push("L00 FIND_ALPHA early".to_owned());
    for i in 1..=14 {
        lines.push(format!("L{i:02} filler line"));
    }
    lines.push("L15 find_alpha middle".to_owned());
    for i in 16..=28 {
        lines.push(format!("L{i:02} filler line"));
    }
    lines.push("L29 ERR-404 status".to_owned());
    lines.push("L30 ERR-500 status".to_owned());
    lines.push("L31 FIND_ALPHA recent".to_owned());
    lines.push("L32 FIND_ALPHA bottom".to_owned());
    lines.push("L33 sentinel_end".to_owned());

    let payload = format!("{}\r", lines.join("\r"));
    rt.state
        .app_state
        .push_input(TickInput::Command(AppCommand::SendPtyBytes {
            pane_id: PaneId(1),
            bytes: Bytes::from(payload),
        }));

    assert!(
        drive_until(&mut rt, &mut t, Duration::from_secs(3), |rt| {
            let Some(s) = rt.state.app_state.focused_terminal() else {
                return false;
            };
            s.snapshot().scrollback_len >= 10
                && s.snapshot().grid.plain_text().contains("L33 sentinel_end")
        }),
        "expected scrollback populated with L33 sentinel_end at live bottom"
    );
    assert_eq!(
        rt.state
            .app_state
            .focused_terminal()
            .unwrap()
            .scroll_offset(),
        0
    );

    // 1. Open Find bar via Ctrl+Shift+F and verify it mounts & focuses the input.
    rt.key(KeyEvent {
        key: Key::Text("f".to_owned()),
        mods: Mods {
            ctrl: true,
            shift: true,
            ..Mods::NONE
        },
    });
    rt.frame(t);
    t += 1.0 / 60.0;
    rt.frame(t);
    t += 1.0 / 60.0;
    assert!(
        rt.find("pane-1-find-bar").is_some(),
        "Ctrl+Shift+F must open the find bar"
    );

    // Type "find_alpha" via Rune key events into the focused find TextInput.
    for ch in "find_alpha".chars() {
        rt.key(KeyEvent {
            key: Key::Text(ch.to_string()),
            mods: Mods::NONE,
        });
    }

    // Local loopback echoes both the input line and `[loopback] <line>`, so the 4 lines yield 8 matches.
    assert!(
        drive_until(&mut rt, &mut t, Duration::from_secs(2), |rt| {
            find_el_text_by_key(rt, TERMINAL_FIND_STATUS_KEY).as_deref() == Some("1 / 8")
        }),
        "expected full-scrollback case-insensitive search to report `1 / 8`, got {:?}",
        find_el_text_by_key(&rt, TERMINAL_FIND_STATUS_KEY)
    );
    assert!(
        rt.state
            .app_state
            .focused_terminal()
            .unwrap()
            .scroll_offset()
            > 0,
        "jumping to off-screen match 1/8 must scroll viewport into scrollback"
    );
    assert!(
        has_key_prefix(&rt, "p1-vt-find-active-"),
        "expected active match highlight overlay in presented terminal tree"
    );
    // Verify all find bar controls fit cleanly inside the 960x420 window without overflow.
    for key in [
        "pane-1-find-bar",
        TERMINAL_FIND_INPUT_KEY,
        TERMINAL_FIND_STATUS_KEY,
        TERMINAL_FIND_PREV_BTN_KEY,
        TERMINAL_FIND_NEXT_BTN_KEY,
        TERMINAL_FIND_CASE_BTN_KEY,
        TERMINAL_FIND_REGEX_BTN_KEY,
        TERMINAL_FIND_CLOSE_BTN_KEY,
    ] {
        let rect = rt
            .presented(key)
            .unwrap_or_else(|| panic!("expected find bar element `{key}` in presented tree"))
            .0;
        let [x, y, w, h] = rect;
        assert!(
            x >= -0.5 && y >= -0.5 && x + w <= 960.5 && y + h <= 420.5 && w > 0.0 && h > 0.0,
            "find bar element `{key}` had invalid or overflowing bounds: {rect:?}"
        );
    }

    // 2. Press Enter to step 1/8 -> 2/8 -> 3/8, then Shift+Enter to wrap 1/8 -> 8/8 (bottom CJK row).
    for expected in ["2 / 8", "3 / 8"] {
        rt.key(KeyEvent {
            key: Key::Enter,
            mods: Mods::NONE,
        });
        assert!(
            drive_until(&mut rt, &mut t, Duration::from_secs(2), |rt| {
                find_el_text_by_key(rt, TERMINAL_FIND_STATUS_KEY).as_deref() == Some(expected)
            }),
            "Enter must step to `{expected}`, got {:?}, capturing={}, edit_focused={}, query={:?}, search={:?}",
            find_el_text_by_key(&rt, TERMINAL_FIND_STATUS_KEY),
            rt.state
                .app_state
                .focused_terminal()
                .unwrap()
                .is_find_capturing(),
            rt.state
                .app_state
                .focused_terminal()
                .unwrap()
                .find_edit()
                .focused,
            rt.state.app_state.focused_terminal().unwrap().find_query(),
            rt.state
                .app_state
                .focused_terminal()
                .unwrap()
                .search_snapshot()
                .map(|s| (s.total_matches, s.active_index))
        );
    }

    // Step backward 3/8 -> 2/8 -> 1/8 -> 8/8 (wrap-around to bottom visible CJK row).
    for expected in ["2 / 8", "1 / 8", "8 / 8"] {
        rt.key(KeyEvent {
            key: Key::Enter,
            mods: Mods {
                shift: true,
                ..Mods::NONE
            },
        });
        assert!(
            drive_until(&mut rt, &mut t, Duration::from_secs(2), |rt| {
                find_el_text_by_key(rt, TERMINAL_FIND_STATUS_KEY).as_deref() == Some(expected)
            }),
            "Shift+Enter must step backward to `{expected}`, got {:?}",
            find_el_text_by_key(&rt, TERMINAL_FIND_STATUS_KEY)
        );
    }
    let bottom_snap = rt.state.app_state.focused_terminal().unwrap().snapshot();
    assert!(
        bottom_snap
            .grid
            .plain_text()
            .contains("[loopback] L32 FIND_ALPHA bottom"),
        "stepping to match 8/8 must scroll the bottom row into view; offset={}, scrollback={}, rows={}, search={:?}\ngrid:\n{}",
        bottom_snap.viewport_offset,
        bottom_snap.scrollback_len,
        bottom_snap.rows,
        bottom_snap.search.as_ref().map(|s| (
            s.total_matches,
            s.active_index,
            s.target_scroll_offset
        )),
        bottom_snap.grid.plain_text()
    );
    // Both earlier visible matches (inactive) and match 8/8 (active) are visible near the bottom!
    assert!(
        has_key_prefix(&rt, "p1-vt-find-active-"),
        "expected active match highlight on bottom visible row"
    );
    assert!(
        rt.elements()
            .iter()
            .any(|e| e.key.as_deref().is_some_and(
                |k| k.starts_with("p1-vt-find-") && !k.starts_with("p1-vt-find-active-")
            )),
        "expected inactive match highlight alongside active match highlight"
    );

    // 4. Click Next (wraps 8/8 -> 1/8) and Prev (wraps 1/8 -> 8/8) icon buttons in the find bar.
    click_key(&mut rt, TERMINAL_FIND_NEXT_BTN_KEY, &mut t);
    assert!(
        drive_until(&mut rt, &mut t, Duration::from_secs(2), |rt| {
            find_el_text_by_key(rt, TERMINAL_FIND_STATUS_KEY).as_deref() == Some("1 / 8")
        }),
        "Next button must wrap to `1 / 8`, got {:?}",
        find_el_text_by_key(&rt, TERMINAL_FIND_STATUS_KEY)
    );

    click_key(&mut rt, TERMINAL_FIND_PREV_BTN_KEY, &mut t);
    assert!(
        drive_until(&mut rt, &mut t, Duration::from_secs(2), |rt| {
            find_el_text_by_key(rt, TERMINAL_FIND_STATUS_KEY).as_deref() == Some("8 / 8")
        }),
        "Prev button must wrap to `8 / 8`, got {:?}",
        find_el_text_by_key(&rt, TERMINAL_FIND_STATUS_KEY)
    );

    // 5. Toggle Case-Sensitive (`Aa`): lowercase "find_alpha" matches only L15 (typed + loopback) -> `1 / 2`.
    click_key(&mut rt, TERMINAL_FIND_CASE_BTN_KEY, &mut t);
    assert!(
        drive_until(&mut rt, &mut t, Duration::from_secs(2), |rt| {
            find_el_text_by_key(rt, TERMINAL_FIND_STATUS_KEY).as_deref() == Some("1 / 2")
        }),
        "Aa case-sensitive toggle must narrow `find_alpha` to `1 / 2`, got {:?}",
        find_el_text_by_key(&rt, TERMINAL_FIND_STATUS_KEY)
    );

    // 6. Toggle Regex (`.*`) and test valid regex `\[loopback\] L\d+ ERR-\d{3}` -> `1 / 2`, then invalid `[unclosed`.
    click_key(&mut rt, TERMINAL_FIND_REGEX_BTN_KEY, &mut t);
    rt.state.app_state.push_input(TickInput::PaneFind {
        pane_id: PaneId(1),
        action: TerminalFindAction::SetQuery(r"\[loopback\] L\d+ ERR-\d{3}".to_owned()),
    });
    assert!(
        drive_until(&mut rt, &mut t, Duration::from_secs(2), |rt| {
            find_el_text_by_key(rt, TERMINAL_FIND_STATUS_KEY).as_deref() == Some("1 / 2")
        }),
        "Regex mode must match `1 / 2`, got {:?}",
        find_el_text_by_key(&rt, TERMINAL_FIND_STATUS_KEY)
    );

    rt.state.app_state.push_input(TickInput::PaneFind {
        pane_id: PaneId(1),
        action: TerminalFindAction::SetQuery("[unclosed".to_owned()),
    });
    assert!(
        drive_until(&mut rt, &mut t, Duration::from_secs(2), |rt| {
            find_el_text_by_key(rt, TERMINAL_FIND_STATUS_KEY)
                .is_some_and(|text| text.contains("正则"))
        }),
        "Invalid regex must display concise Simplified Chinese error badge, got {:?}",
        find_el_text_by_key(&rt, TERMINAL_FIND_STATUS_KEY)
    );

    // 7. Press Esc to close find bar and clear highlights.
    rt.key(KeyEvent {
        key: Key::Escape,
        mods: Mods::NONE,
    });
    assert!(
        drive_until(&mut rt, &mut t, Duration::from_secs(2), |rt| {
            rt.find("pane-1-find-bar").is_none()
                && !has_key_prefix(rt, "p1-vt-find-")
                && rt
                    .state
                    .app_state
                    .focused_terminal()
                    .is_some_and(|s| s.search_snapshot().is_none())
        }),
        "Esc must close find bar and clear all highlights"
    );

    // 8. Cmd+F (Logo+F) also opens find bar cleanly.
    rt.key(KeyEvent {
        key: Key::Text("f".to_owned()),
        mods: Mods {
            logo: true,
            ..Mods::NONE
        },
    });
    rt.frame(t);
    t += 1.0 / 60.0;
    rt.frame(t);
    assert!(
        rt.find("pane-1-find-bar").is_some(),
        "Cmd+F must open the find bar"
    );
}

#[test]
fn headless_clicking_terminal_while_find_open_preserves_lossless_terminal_input() {
    let env = Env::new(true, 1.0);
    let mut rt = Runtime::new(DesktopApp::new(), view, (960.0, 420.0), env);
    rt.on_key = Some(on_key);
    rt.hooks.on_key_capture = Some(on_key_capture);

    let mut t = 0.0;
    assert!(drive_until(&mut rt, &mut t, Duration::from_secs(2), |rt| {
        rt.state
            .app_state
            .focused_terminal()
            .is_some_and(|s| s.snapshot().grid.plain_text().contains("Vard Terminal"))
    }));

    // Open Find bar and enter "Vard".
    rt.key(KeyEvent {
        key: Key::Text("f".to_owned()),
        mods: Mods {
            ctrl: true,
            shift: true,
            ..Mods::NONE
        },
    });
    rt.frame(t);
    t += 1.0 / 60.0;
    rt.frame(t);
    t += 1.0 / 60.0;

    for ch in "Vard".chars() {
        rt.key(KeyEvent {
            key: Key::Text(ch.to_string()),
            mods: Mods::NONE,
        });
    }
    assert!(drive_until(&mut rt, &mut t, Duration::from_secs(2), |rt| {
        rt.state
            .app_state
            .focused_terminal()
            .is_some_and(|s| s.find_query() == "Vard" && s.find_match_count() >= 1)
    }));

    // Click inside the terminal viewport: find bar stays open, but typing must reach PTY cleanly.
    click_key(&mut rt, &pane_viewport_key(PaneId(1)), &mut t);

    for ch in "pty_ok".chars() {
        rt.key(KeyEvent {
            key: Key::Text(ch.to_string()),
            mods: Mods::NONE,
        });
    }
    rt.key(KeyEvent {
        key: Key::Enter,
        mods: Mods::NONE,
    });

    assert!(
        drive_until(&mut rt, &mut t, Duration::from_secs(2), |rt| {
            rt.state
                .app_state
                .focused_terminal()
                .is_some_and(|s| s.snapshot().grid.plain_text().contains("[loopback] pty_ok"))
        }),
        "clicking terminal viewport while find bar is open must let typing reach PTY losslessly"
    );
    assert_eq!(
        rt.state.app_state.focused_terminal().unwrap().find_query(),
        "Vard",
        "find query must remain untouched while typing into focused terminal"
    );
}
