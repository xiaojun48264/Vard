use std::time::{Duration, Instant};

use app_kernel::{AppCommand, PaneId, SplitNode, TabId};
use feature_terminal_surface::{pane_frame_key, pane_viewport_key};
use rune::{Env, Key, KeyEvent, Mods, Runtime};
use vard_desktop::tick::TickInput;
use vard_desktop::{
    DesktopApp, NEW_TAB_BUTTON_KEY, SPLIT_H_BUTTON_KEY, SPLIT_V_BUTTON_KEY, TAB_STRIP_KEY,
    WORKSPACE_BAR_KEY, on_key, split_node_key, view,
};

fn assert_within_window(rt: &Runtime<DesktopApp>, key: &str, win_w: f32, win_h: f32) -> [f32; 4] {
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
    rect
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
fn headless_nested_split_and_tab_strip_render_within_bounds_and_route_focus_and_keys() {
    let win_w = 1040.0;
    let win_h = 680.0;
    let mut rt = Runtime::new(
        DesktopApp::new_loopback(),
        view,
        (win_w, win_h),
        Env::new(true, 1.0),
    );
    rt.on_key = Some(on_key);
    let mut t = 0.0;
    rt.state.step_tick_for_test(t);
    rt.frame(t);

    assert_within_window(&rt, "vard-root", win_w, win_h);
    assert_within_window(&rt, WORKSPACE_BAR_KEY, win_w, win_h);
    assert_within_window(&rt, TAB_STRIP_KEY, win_w, win_h);
    assert_within_window(&rt, &pane_frame_key(PaneId(1)), win_w, win_h);

    // 1. Click Split Horizontal -> Pane 1 | Pane 2, then Split Vertical -> Pane 1 | (Pane 2 / Pane 3).
    click_key(&mut rt, SPLIT_H_BUTTON_KEY, &mut t);
    let pane2 = rt.state.app_state.focused_pane_id().expect("pane 2");
    assert_ne!(pane2, PaneId(1));

    click_key(&mut rt, SPLIT_V_BUTTON_KEY, &mut t);
    let pane3 = rt.state.app_state.focused_pane_id().expect("pane 3");
    assert_ne!(pane3, pane2);

    // Verify all 3 panes and both SplitPane handles render inside window bounds with non-overlapping rects.
    let r1 = assert_within_window(&rt, &pane_frame_key(PaneId(1)), win_w, win_h);
    let r2 = assert_within_window(&rt, &pane_frame_key(pane2), win_w, win_h);
    let r3 = assert_within_window(&rt, &pane_frame_key(pane3), win_w, win_h);
    let outer_handle_key = format!("{}-handle", split_node_key(app_kernel::SplitId(1)));
    let inner_handle_key = format!("{}-handle", split_node_key(app_kernel::SplitId(2)));
    assert_within_window(&rt, &outer_handle_key, win_w, win_h);
    assert_within_window(&rt, &inner_handle_key, win_w, win_h);

    assert!(
        r1[0] + r1[2] <= r2[0] + 1.0,
        "Pane 1 must sit strictly left of Pane 2: r1={r1:?} r2={r2:?}"
    );
    assert!(
        r2[1] + r2[3] <= r3[1] + 1.0,
        "Pane 2 must sit strictly above Pane 3: r2={r2:?} r3={r3:?}"
    );

    // 2. Drag outer horizontal split divider right by +80pt and verify ratio & Pane 1 width grow.
    let width_before = r1[2];
    let (hx, hy) = rt.find(&outer_handle_key).expect("outer handle");
    rt.pointer_down(hx, hy);
    t += 1.0 / 60.0;
    rt.frame(t);
    rt.pointer_move(hx + 80.0, hy);
    t += 1.0 / 60.0;
    rt.frame(t);
    rt.pointer_up(hx + 80.0, hy);
    t += 1.0 / 60.0;
    rt.frame(t);

    let r1_after = assert_within_window(&rt, &pane_frame_key(PaneId(1)), win_w, win_h);
    assert!(
        r1_after[2] > width_before + 40.0,
        "dragging outer divider right must widen Pane 1: before={width_before}, after={}",
        r1_after[2]
    );
    match &rt
        .state
        .app_state
        .workspace_layout
        .active_tab()
        .unwrap()
        .root
    {
        SplitNode::Split { ratio, .. } => {
            assert!(
                *ratio > 0.55,
                "expected outer split ratio > 0.55, got {ratio}"
            );
        }
        SplitNode::Leaf(_) => panic!("expected split root"),
    }

    // 3. Click inside Pane 1's viewport -> focuses Pane 1, and typing echoes strictly into Pane 1!
    click_key(&mut rt, &pane_viewport_key(PaneId(1)), &mut t);
    assert_eq!(rt.state.app_state.focused_pane_id(), Some(PaneId(1)));

    for ch in ["a", "l", "p", "h", "a"] {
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
    let mut saw_in_pane1 = false;
    while Instant::now() < deadline {
        t += 1.0 / 60.0;
        rt.state.step_tick_for_test(t);
        rt.frame(t);
        if rt
            .state
            .app_state
            .terminal(PaneId(1))
            .unwrap()
            .snapshot()
            .grid
            .plain_text()
            .contains("[loopback] alpha")
        {
            saw_in_pane1 = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(saw_in_pane1, "expected loopback echo in focused Pane 1");
    assert!(
        !rt.state
            .app_state
            .terminal(pane2)
            .unwrap()
            .snapshot()
            .grid
            .plain_text()
            .contains("[loopback] alpha"),
        "unfocused Pane 2 must not receive Pane 1's keystrokes"
    );
    assert!(
        !rt.state
            .app_state
            .terminal(pane3)
            .unwrap()
            .snapshot()
            .grid
            .plain_text()
            .contains("[loopback] alpha"),
        "unfocused Pane 3 must not receive Pane 1's keystrokes"
    );

    // 4. Click New Tab (+) -> creates Tab 2, hides Tab 1's 3 panes, mounts Tab 2 Pane 4 cleanly.
    click_key(&mut rt, NEW_TAB_BUTTON_KEY, &mut t);
    rt.settle_all();
    t += 1.0 / 60.0;
    rt.frame(t);
    let tab2 = rt.state.app_state.active_tab_id();
    let pane4 = rt.state.app_state.focused_pane_id().expect("pane 4");
    assert_ne!(tab2, TabId(1));
    assert!(!rt.state.app_state.terminal(PaneId(1)).unwrap().visible());
    assert!(!rt.state.app_state.terminal(pane2).unwrap().visible());
    assert!(!rt.state.app_state.terminal(pane3).unwrap().visible());
    assert!(rt.state.app_state.terminal(pane4).unwrap().visible());
    assert!(
        rt.presented(&pane_frame_key(PaneId(1))).is_none(),
        "active_tab={:?}, layout_active={:?}, pane1_presented={:?}",
        rt.state.app_state.active_tab_id(),
        rt.state.app_state.workspace_layout.active_tab_id,
        rt.presented(&pane_frame_key(PaneId(1)))
    );
    assert_within_window(&rt, &pane_frame_key(pane4), win_w, win_h);

    // 5. Switch back to Tab 1 via TabStrip -> restores all 3 split panes within bounds and hides Pane 4.
    let tab1_elem_key = rt
        .elements()
        .into_iter()
        .filter_map(|e| e.key)
        .find(|k| k.ends_with("tab-1"))
        .expect("expected Tab 1 item key in TabStrip");
    click_key(&mut rt, &tab1_elem_key, &mut t);
    assert_eq!(rt.state.app_state.active_tab_id(), TabId(1));
    assert!(rt.state.app_state.terminal(PaneId(1)).unwrap().visible());
    assert!(!rt.state.app_state.terminal(pane4).unwrap().visible());
    assert_within_window(&rt, &pane_frame_key(PaneId(1)), win_w, win_h);
    assert_within_window(&rt, &pane_frame_key(pane2), win_w, win_h);
    assert_within_window(&rt, &pane_frame_key(pane3), win_w, win_h);

    // 6. Tear off Tab 1 -> renders reattach chip inside bounds, clicking chip reattaches Tab 1 cleanly.
    rt.update(|app, _tx| {
        app.app_state
            .push_input(TickInput::Command(AppCommand::TearOffTab {
                tab_id: TabId(1),
                drop_position_tenths: Some([2000, 1200]),
            }));
        app.step_tick_for_test(t);
    });
    t += 1.0 / 60.0;
    rt.frame(t);
    assert_eq!(rt.state.app_state.active_tab_id(), tab2);
    assert_within_window(&rt, "detached-tab-1", win_w, win_h);

    click_key(&mut rt, "detached-tab-1", &mut t);
    rt.settle_all();
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.app_state.active_tab_id(), TabId(1));
    assert!(rt.presented("detached-tab-1").is_none());
    assert_within_window(&rt, &pane_frame_key(PaneId(1)), win_w, win_h);
}

#[test]
fn headless_tab_strip_pointer_drag_reorder_and_tear_off_route_through_tick() {
    let win_w = 1040.0;
    let win_h = 680.0;
    let mut rt = Runtime::new(
        DesktopApp::new_loopback(),
        view,
        (win_w, win_h),
        Env::new(true, 1.0),
    );
    rt.on_key = Some(on_key);
    let mut t = 0.0;
    rt.state.step_tick_for_test(t);
    rt.frame(t);

    // Create Tab 2 and Tab 3 via the New Tab button so the strip has [Tab 1, Tab 2, Tab 3].
    click_key(&mut rt, NEW_TAB_BUTTON_KEY, &mut t);
    click_key(&mut rt, NEW_TAB_BUTTON_KEY, &mut t);
    let initial_order: Vec<TabId> = rt
        .state
        .app_state
        .workspace_layout
        .tabs
        .iter()
        .map(|tab| tab.id)
        .collect();
    assert_eq!(initial_order, vec![TabId(1), TabId(2), TabId(3)]);

    // Find Tab 1 and Tab 3 element centers in the real rune-kit TabStrip.
    let tab_key = |rt: &Runtime<DesktopApp>, suffix: &str| {
        rt.elements()
            .into_iter()
            .filter_map(|e| e.key)
            .find(|k| k.ends_with(suffix))
            .unwrap_or_else(|| panic!("expected tab key ending with `{suffix}`"))
    };
    let k1 = tab_key(&rt, "tab-1");
    let k3 = tab_key(&rt, "tab-3");
    let (x1, y1) = rt.find(&k1).expect("tab 1 center");
    let (x3, _y3) = rt.find(&k3).expect("tab 3 center");

    // 1. Drag Tab 1 horizontally past Tab 3 to reorder [1, 2, 3] -> [2, 3, 1].
    rt.pointer_move(x1, y1);
    rt.pointer_down(x1, y1);
    t += 1.0 / 60.0;
    rt.frame(t);
    rt.pointer_move(x1 + 20.0, y1);
    t += 1.0 / 60.0;
    rt.frame(t);
    rt.pointer_move(x3 + 12.0, y1);
    t += 1.0 / 60.0;
    rt.frame(t);
    rt.pointer_up(x3 + 12.0, y1);
    t += 1.0 / 60.0;
    rt.frame(t);

    let reordered: Vec<TabId> = rt
        .state
        .app_state
        .workspace_layout
        .tabs
        .iter()
        .map(|tab| tab.id)
        .collect();
    assert_eq!(
        reordered,
        vec![TabId(2), TabId(3), TabId(1)],
        "dragging Tab 1 past Tab 3 must reorder via AppCommand::ReorderTab"
    );

    // 2. Let reorder spring settle, then drag Tab 1 vertically down off the strip to tear it out.
    rt.settle_all();
    rt.frame(1.0 / 60.0);
    let (tx, ty) = rt.find(&k1).expect("reordered tab 1 center");
    rt.pointer_move(tx, ty);
    rt.pointer_down(tx, ty);
    rt.frame(1.0 / 60.0);
    for dy in [10.0, 40.0, 90.0] {
        rt.pointer_move(tx, ty + dy);
        rt.frame(1.0 / 60.0);
    }
    assert!(
        rt.state.app_state.tab_drag.torn_out(),
        "dragging Tab 1 downward off TabStrip must enter torn-out state"
    );
    rt.pointer_up(tx, ty + 90.0);
    rt.frame(1.0 / 60.0);

    assert_eq!(
        rt.state.app_state.workspace_layout.detached_windows.len(),
        1,
        "releasing torn-out Tab 1 must detach it via AppCommand::TearOffTab"
    );
    assert_eq!(
        rt.state.app_state.workspace_layout.detached_windows[0].tabs[0].id,
        TabId(1)
    );
    assert!(
        !rt.state.app_state.terminal(PaneId(1)).unwrap().visible(),
        "torn-off Tab 1 Pane must be marked hidden (SetVisible(false))"
    );
    assert_within_window(&rt, "detached-tab-1", win_w, win_h);
}
