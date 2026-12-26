use app_kernel::{
    AppCommand, BindAction, DEFAULT_BINDS, DetachedWindowId, KeyRouteOutcome, PaneId, SplitAxis,
    SplitId, SplitNode, TabId, WorkspaceHost, WorkspaceLayout, route_key_layered,
};
use vt_core::{TerminalKey, TerminalModifiers};

#[test]
fn tab_lifecycle_tracks_visibility_diffs_per_tab_focus_and_adjacent_fallback() {
    let mut layout = WorkspaceLayout::single_pane(TabId(1), PaneId(1), "dev-1");
    assert_eq!(layout.active_tab_id, TabId(1));
    assert_eq!(layout.focused_pane_id, Some(PaneId(1)));
    assert_eq!(layout.visible_pane_ids(), vec![PaneId(1)]);

    // Split Tab 1 horizontally -> Pane 1 | Pane 2, focus moves to Pane 2.
    let split1 = layout
        .split_pane(PaneId(1), SplitAxis::Horizontal)
        .expect("split pane 1");
    assert_eq!(split1.tab_id, TabId(1));
    assert_eq!(layout.focused_pane_id, Some(split1.new_pane_id));
    assert_eq!(
        layout.visible_pane_ids(),
        vec![PaneId(1), split1.new_pane_id]
    );

    // Create Tab 2 -> Tab 1 panes become hidden, Tab 2 pane becomes visible & focused.
    let tab2 = layout.create_tab(Some("staging-1".to_owned()));
    assert_eq!(layout.active_tab_id, tab2.tab_id);
    assert_eq!(layout.focused_pane_id, Some(tab2.pane_id));
    assert_eq!(tab2.visibility.hidden, vec![PaneId(1), split1.new_pane_id]);
    assert_eq!(tab2.visibility.shown, vec![tab2.pane_id]);

    // Switch back to Tab 1 -> Tab 2 pane hidden, Tab 1 panes shown, focus restored to split1.new_pane_id!
    let vis_back = layout.switch_tab(TabId(1)).expect("switch back to tab 1");
    assert_eq!(vis_back.hidden, vec![tab2.pane_id]);
    assert_eq!(vis_back.shown, vec![PaneId(1), split1.new_pane_id]);
    assert_eq!(layout.focused_pane_id, Some(split1.new_pane_id));

    // Close active Tab 1 -> falls back to Tab 2, showing Tab 2 pane and focusing it.
    let closed = layout.close_tab(TabId(1)).expect("close tab 1");
    assert_eq!(closed.closed_tab_id, TabId(1));
    assert_eq!(closed.closed_pane_ids, vec![PaneId(1), split1.new_pane_id]);
    assert_eq!(closed.new_active_tab_id, tab2.tab_id);
    assert_eq!(closed.new_focused_pane_id, tab2.pane_id);
    assert_eq!(closed.visibility.shown, vec![tab2.pane_id]);
    assert_eq!(layout.active_tab_id, tab2.tab_id);
    assert_eq!(layout.focused_pane_id, Some(tab2.pane_id));

    // Refuses closing the last remaining tab in the main workspace.
    assert!(layout.close_tab(tab2.tab_id).is_none());
    assert_eq!(layout.tabs.len(), 1);
}

#[test]
fn nested_splits_ratios_focus_cycling_and_pane_close_collapse() {
    let mut layout = WorkspaceLayout::single_pane(TabId(1), PaneId(1), "main");

    // Build A | (B / C):
    let s_outer = layout
        .split_pane(PaneId(1), SplitAxis::Horizontal)
        .expect("outer split");
    let pane_b = s_outer.new_pane_id;
    let s_inner = layout
        .split_pane(pane_b, SplitAxis::Vertical)
        .expect("inner split");
    let pane_c = s_inner.new_pane_id;

    assert_eq!(layout.visible_pane_ids(), vec![PaneId(1), pane_b, pane_c]);
    assert_eq!(layout.focused_pane_id, Some(pane_c));

    // Updating inner split ratio affects ONLY [pane_b, pane_c] (not Pane 1).
    let affected = layout
        .set_split_ratio(s_inner.split_id, 0.72)
        .expect("ratio changed");
    assert_eq!(affected, vec![pane_b, pane_c]);

    // Same ratio again returns None (no redundant dirty/resize).
    assert!(layout.set_split_ratio(s_inner.split_id, 0.72).is_none());

    // Extreme ratio clamps safely within [0.10, 0.90].
    let _ = layout.set_split_ratio(s_outer.split_id, 0.99);
    let root = &layout.active_tab().unwrap().root;
    match root {
        SplitNode::Split { ratio, .. } => {
            assert!(
                (*ratio - 0.90).abs() < 1e-4,
                "expected clamped 0.90, got {ratio}"
            );
        }
        SplitNode::Leaf(_) => panic!("expected root split"),
    }

    // Focus cycling wraps cleanly in both directions across A -> B -> C.
    assert_eq!(layout.focus_next_pane_in_active_tab(false), Some(PaneId(1)));
    assert_eq!(layout.focus_next_pane_in_active_tab(false), Some(pane_b));
    assert_eq!(layout.focus_next_pane_in_active_tab(true), Some(PaneId(1)));

    // Closing focused Pane 1 collapses outer split into (B / C) and moves focus to B.
    let closed_a = layout.close_pane(PaneId(1)).expect("close pane A");
    assert_eq!(closed_a.closed_pane_id, PaneId(1));
    assert_eq!(closed_a.closed_tab_id, None);
    assert_eq!(closed_a.new_focused_pane_id, Some(pane_b));
    assert_eq!(layout.focused_pane_id, Some(pane_b));
    assert_eq!(layout.visible_pane_ids(), vec![pane_b, pane_c]);

    // Closing B collapses into leaf C; closing C (last pane in last tab) returns None.
    let closed_b = layout.close_pane(pane_b).expect("close pane B");
    assert_eq!(closed_b.new_focused_pane_id, Some(pane_c));
    assert_eq!(layout.visible_pane_ids(), vec![pane_c]);
    assert!(layout.close_pane(pane_c).is_none());
}

#[test]
fn tab_reorder_tear_off_reattach_and_json_round_trip() {
    let mut layout = WorkspaceLayout::single_pane(TabId(1), PaneId(1), "tab-a");
    let t2 = layout.create_tab(Some("tab-b".to_owned()));
    let t3 = layout.create_tab(Some("tab-c".to_owned()));
    let s3 = layout
        .split_pane(t3.pane_id, SplitAxis::Horizontal)
        .expect("split tab 3");

    // Reorder [t1, t2, t3] -> move index 2 to 0 -> [t3, t1, t2].
    assert!(layout.reorder_tab(2, 0));
    let ids: Vec<TabId> = layout.tabs.iter().map(|t| t.id).collect();
    assert_eq!(ids, vec![t3.tab_id, TabId(1), t2.tab_id]);
    assert!(!layout.reorder_tab(0, 0));

    // Tear off active tab t3 into a detached window -> hides t3's panes, activates t1, shows t1's pane.
    let torn = layout
        .tear_off_tab(t3.tab_id, Some([320.0, 180.0]))
        .expect("tear off t3");
    assert_eq!(torn.tab_id, t3.tab_id);
    assert_eq!(torn.detached_pane_ids, vec![t3.pane_id, s3.new_pane_id]);
    assert_eq!(torn.new_active_tab_id, TabId(1));
    assert_eq!(torn.new_focused_pane_id, PaneId(1));
    assert_eq!(torn.visibility.hidden, vec![t3.pane_id, s3.new_pane_id]);
    assert_eq!(torn.visibility.shown, vec![PaneId(1)]);
    assert_eq!(layout.detached_windows.len(), 1);
    assert_eq!(
        layout.detached_windows[0].drop_position,
        Some([320.0, 180.0])
    );

    // Serialize -> deserialize JSON round-trip preserves full split tree, detached windows, and counters.
    let json = layout.to_json_bytes().expect("serialize layout");
    let mut restored = WorkspaceLayout::from_json_bytes(&json).expect("deserialize layout");
    assert_eq!(restored, layout);

    // Reattach torn-off tab back into main workspace -> hides t1, shows t3's panes, restores focus.
    let reattached = restored
        .reattach_tab(torn.window_id, t3.tab_id)
        .expect("reattach t3");
    assert_eq!(reattached.visibility.hidden, vec![PaneId(1)]);
    assert_eq!(
        reattached.visibility.shown,
        vec![t3.pane_id, s3.new_pane_id]
    );
    assert_eq!(restored.active_tab_id, t3.tab_id);
    assert!(restored.detached_windows.is_empty());

    // Monotonic ID allocation after restore never collides with existing IDs.
    let t4 = restored.create_tab(Some("after-restore".to_owned()));
    assert!(t4.tab_id.0 > t3.tab_id.0);
    assert!(t4.pane_id.0 > s3.new_pane_id.0);

    // Rejects invalid / empty layouts safely.
    assert!(WorkspaceLayout::from_json_bytes(b"not-json").is_err());
    assert!(
        WorkspaceLayout::from_json_bytes(
            br#"{"version":1,"tabs":[],"active_tab_id":1,"focused_pane_id":null,"detached_windows":[],"next_tab_id":2,"next_pane_id":2,"next_split_id":1,"next_window_id":1}"#
        )
        .is_err()
    );
}

#[test]
fn workspace_host_is_object_safe_and_binds_preserve_lossless_ctrl_keys() {
    fn _assert_object_safe(_host: &mut dyn WorkspaceHost) {}

    // Ensure new split/tab commands are Eq and cloneable.
    let cmd = AppCommand::SetSplitRatio {
        split_id: SplitId(1),
        ratio_bps: 5000,
    };
    assert_eq!(cmd.clone(), cmd);
    let _reattach = AppCommand::ReattachTab {
        window_id: DetachedWindowId(1),
        tab_id: TabId(2),
    };

    // Ctrl+Shift+T / D / E / W intercept while focused (takes_from_pane = true).
    let ctrl_shift = TerminalModifiers {
        ctrl: true,
        shift: true,
        ..TerminalModifiers::NONE
    };
    assert_eq!(
        route_key_layered(
            DEFAULT_BINDS,
            &TerminalKey::Text("t".into()),
            ctrl_shift,
            true,
            |_, _| false
        ),
        KeyRouteOutcome::Bound {
            layer: app_kernel::BindLayer::WindowAccelerator,
            action: BindAction::NewTab,
        }
    );
    assert_eq!(
        route_key_layered(
            DEFAULT_BINDS,
            &TerminalKey::Text("d".into()),
            ctrl_shift,
            true,
            |_, _| false
        ),
        KeyRouteOutcome::Bound {
            layer: app_kernel::BindLayer::WindowAccelerator,
            action: BindAction::SplitHorizontal,
        }
    );
    assert_eq!(
        route_key_layered(
            DEFAULT_BINDS,
            &TerminalKey::Text("e".into()),
            ctrl_shift,
            true,
            |_, _| false
        ),
        KeyRouteOutcome::Bound {
            layer: app_kernel::BindLayer::WindowAccelerator,
            action: BindAction::SplitVertical,
        }
    );
    assert_eq!(
        route_key_layered(
            DEFAULT_BINDS,
            &TerminalKey::Text("w".into()),
            ctrl_shift,
            true,
            |_, _| false
        ),
        KeyRouteOutcome::Bound {
            layer: app_kernel::BindLayer::WindowAccelerator,
            action: BindAction::ClosePane,
        }
    );

    // Bare Ctrl+T / Ctrl+D / Ctrl+W / Ctrl+E / Ctrl+C / Ctrl+R MUST STILL pass losslessly!
    for ch in ["t", "d", "w", "e", "c", "r"] {
        assert_eq!(
            route_key_layered(
                DEFAULT_BINDS,
                &TerminalKey::Text(ch.into()),
                TerminalModifiers::CTRL,
                true,
                |_, _| false,
            ),
            KeyRouteOutcome::PassToTerminal,
            "Ctrl+{ch} must never be stolen from focused terminal Pane"
        );
    }
}

#[test]
fn detached_window_focus_split_and_close_preserve_main_window_isolation() {
    let mut layout = WorkspaceLayout::single_pane(TabId(1), PaneId(1), "dev-main");
    let main_split = layout
        .split_pane(PaneId(1), SplitAxis::Horizontal)
        .expect("split main tab");
    let main_pane2 = main_split.new_pane_id;
    let _ = layout.focus_pane(PaneId(1));

    let t2 = layout.create_tab(Some("prod-detached".to_owned()));
    let prod_pane = t2.pane_id;
    let torn = layout
        .tear_off_tab(t2.tab_id, Some([420.0, 240.0]))
        .expect("tear off prod tab");

    assert_eq!(layout.active_tab_id, TabId(1));
    assert_eq!(layout.main_focused_pane_id(), Some(PaneId(1)));
    assert_eq!(
        layout.detached_window_for_pane(prod_pane),
        Some(torn.window_id)
    );
    assert_eq!(layout.tab_for_pane(prod_pane), Some(t2.tab_id));

    // Focusing a Pane inside the detached window routes global focus there WITHOUT changing main_focused_pane_id!
    let diff = layout.focus_pane(prod_pane).expect("focus detached pane");
    assert!(diff.hidden.is_empty());
    assert!(diff.shown.is_empty());
    assert_eq!(layout.focused_pane_id, Some(prod_pane));
    assert_eq!(layout.main_focused_pane_id(), Some(PaneId(1)));
    assert_eq!(layout.active_tab_id, TabId(1));

    // Cycling focus in a single-pane detached window must NOT jump focus back into the multi-pane main window.
    assert_eq!(layout.focus_next_pane_in_active_tab(false), None);
    assert_eq!(layout.focused_pane_id, Some(prod_pane));
    assert_eq!(layout.main_focused_pane_id(), Some(PaneId(1)));

    // Splitting inside the detached window creates a sibling Pane inside the same detached window.
    let split = layout
        .split_pane(prod_pane, SplitAxis::Horizontal)
        .expect("split detached pane");
    let prod_sibling = split.new_pane_id;
    assert_eq!(
        layout.detached_window_for_pane(prod_sibling),
        Some(torn.window_id)
    );
    assert_eq!(
        layout
            .detached_window(torn.window_id)
            .and_then(|w| w.focused_pane_id()),
        Some(prod_sibling)
    );
    assert_eq!(layout.main_focused_pane_id(), Some(PaneId(1)));

    // FocusNext/FocusPreviousPane inside the split detached window cycles strictly between detached panes.
    assert_eq!(
        layout.focus_next_pane_in_active_tab(false),
        Some(prod_pane),
        "forward cycle in detached window must stay in detached window"
    );
    assert_eq!(
        layout
            .detached_window(torn.window_id)
            .and_then(|w| w.focused_pane_id()),
        Some(prod_pane)
    );
    assert_eq!(layout.main_focused_pane_id(), Some(PaneId(1)));
    assert_eq!(
        layout.focus_next_pane_in_active_tab(true),
        Some(prod_sibling),
        "reverse cycle in detached window must stay in detached window"
    );
    assert_eq!(layout.main_focused_pane_id(), Some(PaneId(1)));

    // Closing both panes in the detached window removes the detached window cleanly and returns focus to main.
    let close1 = layout.close_pane(prod_sibling).expect("close sibling");
    assert_eq!(close1.closed_tab_id, None);
    assert_eq!(layout.detached_windows.len(), 1);

    let close2 = layout
        .close_pane(prod_pane)
        .expect("close last detached pane");
    assert_eq!(close2.closed_tab_id, Some(t2.tab_id));
    assert!(layout.detached_windows.is_empty());
    assert_eq!(layout.focused_pane_id, Some(PaneId(1)));
    assert_eq!(layout.visible_pane_ids(), vec![PaneId(1), main_pane2]);
}
