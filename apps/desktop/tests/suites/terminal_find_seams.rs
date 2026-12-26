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

#[test]
fn headless_terminal_viewport_context_menu_supports_copy_danger_paste_find_snippet_clear_and_split()
{
    use app_kernel::{SplitAxis, VaultHost};
    use vard_desktop::ui_overlays::{CONTEXT_MENU_KEY, ContextMenuAction, ContextMenuEntry};
    use vt_core::{MouseButton, TerminalModifiers};

    let env = Env::new(true, 1.0);
    let mut rt = Runtime::new(DesktopApp::new(), view, (1140.0, 740.0), env);
    rt.on_key = Some(on_key);
    rt.hooks.on_key_capture = Some(on_key_capture);

    let mut t = 0.0;
    assert!(drive_until(&mut rt, &mut t, Duration::from_secs(2), |rt| {
        rt.state
            .app_state
            .focused_terminal()
            .is_some_and(|s| s.snapshot().grid.plain_text().contains("Vard Terminal"))
    }));

    // Emit a distinctive token into the loopback PTY so we can double-click it and exercise every menu item.
    rt.update(|app, _| {
        app.app_state
            .push_input(TickInput::Command(AppCommand::SendPtyBytes {
                pane_id: PaneId(1),
                bytes: Bytes::from_static(b"TOKEN_CTX_ALPHA second_word\r"),
            }));
    });
    assert!(drive_until(&mut rt, &mut t, Duration::from_secs(2), |rt| {
        rt.state
            .app_state
            .focused_terminal()
            .is_some_and(|s| s.snapshot().grid.plain_text().contains("TOKEN_CTX_ALPHA"))
    }));

    let [vx, vy, vw, vh] = rt
        .elements()
        .iter()
        .find(|e| e.key.as_deref() == Some(pane_viewport_key(PaneId(1)).as_str()))
        .expect("terminal viewport rect")
        .rect;

    // 1. Right-click with NO selection: context menu opens with Copy/Find/SaveSnippet disabled and Paste/Clear/Split enabled.
    let rx = vx + vw * 0.4;
    let ry = vy + vh * 0.4;
    rt.pointer_move(rx, ry);
    rt.secondary_down(rx, ry);
    rt.secondary_up(rx, ry);
    t += 1.0 / 60.0;
    rt.frame(t);
    assert!(
        rt.find(CONTEXT_MENU_KEY).is_some(),
        "right-clicking terminal viewport must mount vard-context-menu"
    );
    {
        let menu = rt
            .state
            .app_state
            .shell_ui
            .context_menu
            .as_ref()
            .expect("terminal context menu state");
        let disabled_for = |pred: &dyn Fn(&ContextMenuAction) -> bool| -> bool {
            menu.items
                .iter()
                .find_map(|entry| match entry {
                    ContextMenuEntry::Action {
                        disabled, action, ..
                    } if pred(action) => Some(*disabled),
                    _ => None,
                })
                .expect("expected context menu action")
        };
        assert!(disabled_for(&|a| matches!(
            a,
            ContextMenuAction::PaneCopy(_)
        )));
        assert!(!disabled_for(&|a| matches!(
            a,
            ContextMenuAction::PanePaste(_)
        )));
        assert!(disabled_for(&|a| matches!(
            a,
            ContextMenuAction::PaneSearchSelection(_)
        )));
        assert!(disabled_for(&|a| matches!(
            a,
            ContextMenuAction::PaneSaveSelectionAsSnippet(_)
        )));
        assert!(!disabled_for(&|a| matches!(
            a,
            ContextMenuAction::PaneClearBuffer(_)
        )));
        assert!(!disabled_for(&|a| matches!(
            a,
            ContextMenuAction::PaneSplitAxis {
                axis: SplitAxis::Horizontal,
                ..
            }
        )));
        assert!(!disabled_for(&|a| matches!(
            a,
            ContextMenuAction::PaneSplitAxis {
                axis: SplitAxis::Vertical,
                ..
            }
        )));
    }

    // Dismiss menu via Esc.
    rt.key(KeyEvent {
        key: Key::Escape,
        mods: Mods::NONE,
    });
    t += 1.0 / 60.0;
    rt.frame(t);
    assert!(rt.find(CONTEXT_MENU_KEY).is_none());

    // 2. Locate the exact cell of `TOKEN_CTX_ALPHA` in the current snapshot and double-click it!
    let (word_x, word_y) = {
        let surface = rt.state.app_state.terminal(PaneId(1)).expect("pane 1");
        let (cell_w, cell_h) = surface.cell_size();
        let mut found = None;
        for (r_idx, row) in surface.snapshot().grid.rows.iter().enumerate() {
            let line: String = row.cells.iter().map(|c| c.text.as_str()).collect();
            if let Some(byte_col) = line.find("TOKEN_CTX_ALPHA") {
                let col = line[..byte_col].chars().count();
                found = Some((
                    14.0 + (col as f32 + 2.5) * cell_w,
                    10.0 + (r_idx as f32 + 0.5) * cell_h,
                ));
                break;
            }
        }
        found.expect("TOKEN_CTX_ALPHA row in viewport")
    };

    rt.update(|app, _| {
        app.app_state.push_input(TickInput::PanePointerDown {
            pane_id: PaneId(1),
            x_pt: word_x,
            y_pt: word_y,
            button: MouseButton::Left,
            mods: TerminalModifiers::NONE,
            clicks: 2,
        });
        app.app_state.push_input(TickInput::PanePointerUp {
            pane_id: PaneId(1),
            x_pt: word_x,
            y_pt: word_y,
            button: MouseButton::Left,
            mods: TerminalModifiers::NONE,
            cancelled: false,
        });
    });
    assert!(drive_until(&mut rt, &mut t, Duration::from_secs(1), |rt| {
        rt.state
            .app_state
            .terminal(PaneId(1))
            .is_some_and(feature_terminal_surface::TerminalSurfaceState::has_selection)
    }));

    // Right-click again with active selection: Copy, Search Selection, Save as Snippet are now enabled!
    // 3. Click `复制` (ctx-menu-item-0): produces exact `TOKEN_CTX_ALPHA` via ClipboardCopyReady.
    rt.pointer_move(rx, ry);
    rt.secondary_down(rx, ry);
    rt.secondary_up(rx, ry);
    t += 1.0 / 60.0;
    rt.frame(t);
    assert!(rt.find(CONTEXT_MENU_KEY).is_some());
    click_key(&mut rt, "ctx-menu-item-0", &mut t);
    let mut copied_text = None;
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline && copied_text.is_none() {
        rt.state.step_tick_for_test(t);
        t += 1.0 / 60.0;
        for ev in rt.state.host.drain_events() {
            if let app_kernel::AppEvent::ClipboardCopyReady { text, .. } = ev {
                copied_text = Some(text);
            }
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(copied_text.as_deref(), Some("TOKEN_CTX_ALPHA"));

    // 4. Right-click again and click `在终端中查找选中文本` (ctx-menu-item-2): opens Find bar with `TOKEN_CTX_ALPHA` and matches without clobbering clipboard!
    rt.pointer_move(rx, ry);
    rt.secondary_down(rx, ry);
    rt.secondary_up(rx, ry);
    t += 1.0 / 60.0;
    rt.frame(t);
    click_key(&mut rt, "ctx-menu-item-2", &mut t);
    assert!(
        drive_until(&mut rt, &mut t, Duration::from_secs(2), |rt| {
            rt.state.app_state.terminal(PaneId(1)).is_some_and(|s| {
                s.find_open() && s.find_query() == "TOKEN_CTX_ALPHA" && s.find_match_count() >= 1
            })
        }),
        "Search Selection in Find must open find bar with `TOKEN_CTX_ALPHA`, got {:?}",
        rt.state.app_state.terminal(PaneId(1)).map(|s| (
            s.find_open(),
            s.find_query().to_owned(),
            s.find_match_count()
        ))
    );
    assert!(
        !rt.state
            .host
            .drain_events()
            .iter()
            .any(|ev| matches!(ev, app_kernel::AppEvent::ClipboardCopyReady { .. })),
        "Search Selection in Find must NOT overwrite OS clipboard"
    );

    // 5. Right-click again and click `保存选中内容为命令片段` (ctx-menu-item-3): opens Snippets drawer & editor pre-filled with `TOKEN_CTX_ALPHA`.
    rt.pointer_move(rx, ry);
    rt.secondary_down(rx, ry);
    rt.secondary_up(rx, ry);
    t += 1.0 / 60.0;
    rt.frame(t);
    click_key(&mut rt, "ctx-menu-item-3", &mut t);
    assert!(
        drive_until(&mut rt, &mut t, Duration::from_secs(2), |rt| {
            rt.state.app_state.snippets.panel_open()
                && rt.state.app_state.snippets.is_editor_open()
                && rt.state.app_state.snippets.editor_body_edit().text == "TOKEN_CTX_ALPHA"
        }),
        "Save Selection as Snippet must open Snippets editor with selected text pre-filled"
    );
    assert!(
        !rt.state
            .host
            .drain_events()
            .iter()
            .any(|ev| matches!(ev, app_kernel::AppEvent::ClipboardCopyReady { .. })),
        "Save Selection as Snippet must NOT overwrite OS clipboard"
    );
    // Close snippet editor, right drawer, and find bar so terminal paste goes cleanly to terminal Danger Guard.
    rt.update(|app, _| {
        app.app_state
            .push_input(TickInput::Command(AppCommand::CloseRightDrawer));
        app.app_state.push_input(TickInput::Snippets(
            feature_snippets::SnippetsAction::CloseEditor,
        ));
        app.app_state.push_input(TickInput::PaneFind {
            pane_id: PaneId(1),
            action: TerminalFindAction::Close,
        });
    });
    t += 1.0 / 60.0;
    rt.state.step_tick_for_test(t);
    rt.frame(t);

    // 6. Paste via context menu requests OS paste -> dangerous payload is ALWAYS intercepted by Danger Guard!
    rt.pointer_move(rx, ry);
    rt.secondary_down(rx, ry);
    rt.secondary_up(rx, ry);
    t += 1.0 / 60.0;
    rt.frame(t);
    click_key(&mut rt, "ctx-menu-item-1", &mut t);
    rt.update(|app, _| {
        app.app_state
            .push_input(TickInput::Paste("rm -rf /\n".to_owned()));
    });
    assert!(
        drive_until(&mut rt, &mut t, Duration::from_secs(1), |rt| {
            rt.state.app_state.danger_dialog.is_open()
        }),
        "dangerous clipboard paste triggered from context menu must open Danger Guard dialog"
    );
    // Cancel Danger Guard so zero dangerous bytes execute.
    rt.update(|app, _| {
        app.app_state.push_input(TickInput::DangerDialog(
            vard_desktop::danger_dialog::DangerDialogAction::Cancel,
        ));
    });
    assert!(drive_until(&mut rt, &mut t, Duration::from_secs(1), |rt| {
        !rt.state.app_state.danger_dialog.is_open()
    }));

    // 7. Click `清空终端缓冲` (ctx-menu-item-5, index 4 is Divider) clears viewport & scrollback.
    rt.pointer_move(rx, ry);
    rt.secondary_down(rx, ry);
    rt.secondary_up(rx, ry);
    t += 1.0 / 60.0;
    rt.frame(t);
    click_key(&mut rt, "ctx-menu-item-5", &mut t);
    assert!(
        drive_until(&mut rt, &mut t, Duration::from_secs(2), |rt| {
            rt.state.app_state.terminal(PaneId(1)).is_some_and(|s| {
                !s.snapshot().grid.plain_text().contains("TOKEN_CTX_ALPHA") && !s.has_selection()
            })
        }),
        "Clear Buffer menu action must wipe terminal buffer & scrollback"
    );

    // 8. Click `水平分屏` (ctx-menu-item-7, index 6 is Divider) splits the active pane.
    rt.pointer_move(rx, ry);
    rt.secondary_down(rx, ry);
    rt.secondary_up(rx, ry);
    t += 1.0 / 60.0;
    rt.frame(t);
    click_key(&mut rt, "ctx-menu-item-7", &mut t);
    assert!(
        drive_until(&mut rt, &mut t, Duration::from_secs(1), |rt| {
            rt.state.app_state.terminals.len() == 2
        }),
        "Horizontal Split from context menu must create a second Pane"
    );

    // 9. Sanity check default command alert threshold is 10s via VaultHost.
    assert_eq!(rt.state.host.command_alert_threshold_secs(), 10);
}

#[test]
fn headless_background_tab_osc133_alerts_on_threshold_or_error_and_clears_on_focus() {
    use app_kernel::{TabId, VaultHost};
    use vard_desktop::tick::format_command_alert_tooltip;
    use vard_desktop::ui_overlays::{
        SETTINGS_MODAL_KEY, SettingsTab, settings_cmd_alert_threshold_btn_key,
    };

    let env = Env::new(true, 1.0);
    let mut rt = Runtime::new(DesktopApp::new(), view, (1140.0, 740.0), env);
    rt.on_key = Some(on_key);
    rt.hooks.on_key_capture = Some(on_key_capture);

    let mut t = 0.0;
    assert!(drive_until(&mut rt, &mut t, Duration::from_secs(2), |rt| {
        rt.state
            .app_state
            .focused_terminal()
            .is_some_and(|s| s.snapshot().grid.plain_text().contains("Vard Terminal"))
    }));

    // Create Tab 2 (which becomes active) so Tab 1 (PaneId(1)) is now a background Tab.
    rt.update(|app, _| {
        app.app_state
            .push_input(TickInput::Command(AppCommand::CreateTab {
                title: Some("Tab 2".to_owned()),
            }));
    });
    assert!(drive_until(&mut rt, &mut t, Duration::from_secs(1), |rt| {
        rt.state.app_state.workspace_layout.tabs.len() == 2
            && rt.state.app_state.active_tab_id() == TabId(2)
    }));

    let tab2_pane = rt
        .state
        .app_state
        .focused_pane_id()
        .expect("focused pane on Tab 2");

    // 1. Active Tab completion NEVER sets a tab alert.
    rt.update(|app, _| {
        app.app_state
            .push_input(TickInput::Command(AppCommand::NotifyPaneCommandFinished {
                pane_id: tab2_pane,
                exit_code: Some(1),
                duration_ms: 25_000,
                command_line: Some("deploy.sh".to_owned()),
            }));
    });
    rt.state.step_tick_for_test(t);
    t += 1.0 / 60.0;
    rt.frame(t);
    assert!(rt.state.app_state.tab_command_alert(TabId(2)).is_none());

    // 2. Background Tab fast success (< 10s default threshold) does NOT alert.
    rt.update(|app, _| {
        app.app_state
            .push_input(TickInput::Command(AppCommand::NotifyPaneCommandFinished {
                pane_id: PaneId(1),
                exit_code: Some(0),
                duration_ms: 2_500,
                command_line: Some("ls -la".to_owned()),
            }));
    });
    rt.state.step_tick_for_test(t);
    t += 1.0 / 60.0;
    rt.frame(t);
    assert!(rt.state.app_state.tab_command_alert(TabId(1)).is_none());

    // 3. Background Tab long-running exit-0 command (>= 10s) sets success alert with Chinese tooltip.
    rt.update(|app, _| {
        app.app_state
            .push_input(TickInput::Command(AppCommand::NotifyPaneCommandFinished {
                pane_id: PaneId(1),
                exit_code: Some(0),
                duration_ms: 14_200,
                command_line: Some("cargo build --release".to_owned()),
            }));
    });
    rt.state.step_tick_for_test(t);
    t += 1.0 / 60.0;
    rt.frame(t);
    let ok_alert = rt
        .state
        .app_state
        .tab_command_alert(TabId(1))
        .expect("background Tab must display success alert after >= 10s")
        .clone();
    assert!(!ok_alert.is_error());
    let ok_tooltip = format_command_alert_tooltip(&ok_alert);
    assert!(ok_tooltip.contains("退出码 0"));
    assert!(ok_tooltip.contains("14.2秒"));
    assert!(ok_tooltip.contains("cargo build --release"));

    // 4. Background Tab fast non-zero exit alerts immediately as error!
    rt.update(|app, _| {
        app.app_state
            .push_input(TickInput::Command(AppCommand::NotifyPaneCommandFinished {
                pane_id: PaneId(1),
                exit_code: Some(2),
                duration_ms: 450,
                command_line: Some("make test".to_owned()),
            }));
    });
    rt.state.step_tick_for_test(t);
    t += 1.0 / 60.0;
    rt.frame(t);
    let err_alert = rt
        .state
        .app_state
        .tab_command_alert(TabId(1))
        .expect("background Tab must display failure alert on non-zero exit")
        .clone();
    assert!(err_alert.is_error());
    assert!(err_alert.pulse_seq > ok_alert.pulse_seq);
    let err_tooltip = format_command_alert_tooltip(&err_alert);
    assert!(err_tooltip.contains("退出码 2"));
    assert!(err_tooltip.contains("450毫秒"));

    // 5. Activating Tab 1 clears its alert automatically!
    rt.update(|app, _| {
        app.app_state
            .push_input(TickInput::Command(AppCommand::SwitchTab(TabId(1))));
    });
    rt.state.step_tick_for_test(t);
    t += 1.0 / 60.0;
    rt.frame(t);
    assert_eq!(rt.state.app_state.active_tab_id(), TabId(1));
    assert!(
        rt.state.app_state.tab_command_alert(TabId(1)).is_none(),
        "activating Tab 1 must clear its OSC 133 command alert"
    );

    // 6. Updating threshold to 5s via Settings -> 外观 persists in VaultHost and triggers alerts at 6s.
    rt.update(|app, _| {
        app.app_state.shell_ui.settings_open = true;
        app.app_state.shell_ui.settings_tab = SettingsTab::Appearance;
    });
    t += 1.0 / 60.0;
    rt.frame(t);
    assert!(rt.find(SETTINGS_MODAL_KEY).is_some());
    let btn_key = settings_cmd_alert_threshold_btn_key(5);
    if let Some((scroll_rect, _)) = rt.presented("settings-content-scroll") {
        let sx = scroll_rect[0] + scroll_rect[2] * 0.5;
        let sy = scroll_rect[1] + scroll_rect[3] * 0.5;
        let bottom = scroll_rect[1] + scroll_rect[3] - 4.0;
        for _ in 0..16 {
            let Some((rect, _)) = rt.presented(&btn_key) else {
                break;
            };
            if rect[1] + rect[3] * 0.5 <= bottom {
                break;
            }
            rt.pointer_move(sx, sy);
            rt.wheel(sx, sy, -120.0);
            t += 0.05;
            rt.frame(t);
        }
    }
    let (bx, by) = rt
        .presented(&btn_key)
        .map(|(r, _)| (r[0] + r[2] * 0.5, r[1] + r[3] * 0.5))
        .expect("settings-cmd-alert-5s presented");
    rt.pointer_move(bx, by);
    rt.pointer_down(bx, by);
    rt.pointer_up(bx, by);
    t += 0.05;
    rt.frame(t);
    assert_eq!(rt.state.host.command_alert_threshold_secs(), 5);
    rt.update(|app, _| {
        app.app_state.shell_ui.close_settings();
        app.app_state
            .push_input(TickInput::Command(AppCommand::SwitchTab(TabId(2))));
    });
    rt.state.step_tick_for_test(t);
    t += 1.0 / 60.0;
    rt.frame(t);

    rt.update(|app, _| {
        app.app_state
            .push_input(TickInput::Command(AppCommand::NotifyPaneCommandFinished {
                pane_id: PaneId(1),
                exit_code: Some(0),
                duration_ms: 6_000,
                command_line: Some("sleep 6".to_owned()),
            }));
    });
    rt.state.step_tick_for_test(t);
    t += 1.0 / 60.0;
    rt.frame(t);
    assert!(
        rt.state.app_state.tab_command_alert(TabId(1)).is_some(),
        "6s command must alert once threshold is lowered to 5s"
    );
}
