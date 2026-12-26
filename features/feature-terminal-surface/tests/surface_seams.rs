use app_kernel::{AppCommand, AppEvent, PaneId, TerminalHost};
use bytes::Bytes;
use feature_terminal_surface::{
    HoverLinkAction, LinkKind, TerminalSurfaceState, detect_links_in_row,
};
use vt_core::{
    Cell, CellStyle, CellWidth, GridPos, MouseButton, MouseEncodingFormat, MouseModeState,
    MouseTrackingMode, RenderSnapshot, TerminalKey, TerminalModifiers, ViewportGrid, ViewportRow,
    VtEffectEvent,
};

#[derive(Default)]
struct FakeTerminalHost {
    dirty_snapshot: Option<RenderSnapshot>,
    commands: Vec<AppCommand>,
    events: Vec<AppEvent>,
}

impl TerminalHost for FakeTerminalHost {
    fn take_dirty_snapshot(&mut self, _pane_id: PaneId) -> Option<RenderSnapshot> {
        self.dirty_snapshot.take()
    }

    fn drain_vt_events(&mut self, _pane_id: PaneId) -> Vec<VtEffectEvent> {
        Vec::new()
    }

    fn push_command(&mut self, cmd: AppCommand) {
        self.commands.push(cmd);
    }

    fn emit_event(&mut self, event: AppEvent) {
        self.events.push(event);
    }
}

fn make_row(text: &str) -> ViewportRow {
    let mut cells = Vec::new();
    for ch in text.chars() {
        let is_wide = !ch.is_ascii() && (ch as u32) >= 0x1100;
        cells.push(Cell {
            text: ch.to_string(),
            width: if is_wide {
                CellWidth::Wide
            } else {
                CellWidth::Narrow
            },
            style: CellStyle::default(),
        });
        if is_wide {
            cells.push(Cell {
                text: String::new(),
                width: CellWidth::WideTail,
                style: CellStyle::default(),
            });
        }
    }
    ViewportRow {
        cells,
        wrapped: false,
    }
}

#[test]
fn bracketed_paste_and_ime_composition_emit_safe_pty_bytes() {
    let pane = PaneId(1);
    let mut surface = TerminalSurfaceState::new(pane);
    let mut host = FakeTerminalHost {
        dirty_snapshot: Some(RenderSnapshot {
            cols: 80,
            rows: 24,
            bracketed_paste_mode: true,
            ..RenderSnapshot::default()
        }),
        ..FakeTerminalHost::default()
    };
    assert!(surface.ingest(&mut host));

    // Multi-line paste in bracketed mode wraps in ESC[200~ ... ESC[201~ and neutralizes ESC[201~.
    assert!(surface.react_paste("echo a\necho b", &mut host));
    assert_eq!(
        host.commands.pop(),
        Some(AppCommand::SendPtyBytes {
            pane_id: pane,
            bytes: Bytes::from_static(b"\x1b[200~echo a\necho b\x1b[201~"),
        })
    );

    // Disable bracketed paste mode: newlines normalize to CR without brackets.
    host.dirty_snapshot = Some(RenderSnapshot {
        cols: 80,
        rows: 24,
        bracketed_paste_mode: false,
        ..RenderSnapshot::default()
    });
    assert!(surface.ingest(&mut host));
    assert!(surface.react_paste("echo a\necho b", &mut host));
    assert_eq!(
        host.commands.pop(),
        Some(AppCommand::SendPtyBytes {
            pane_id: pane,
            bytes: Bytes::from_static(b"echo a\recho b"),
        })
    );

    // IME preedit updates composition overlay without sending bytes; commit clears and sends UTF-8.
    assert!(surface.react_ime_preedit("nihao".to_owned(), Some((0, 5))));
    assert_eq!(
        surface.ime_preedit().map(|p| p.text.as_str()),
        Some("nihao")
    );
    assert!(host.commands.is_empty());

    assert!(surface.react_ime_commit("你好", &mut host));
    assert!(surface.ime_preedit().is_none());
    assert_eq!(
        host.commands.pop(),
        Some(AppCommand::SendPtyBytes {
            pane_id: pane,
            bytes: Bytes::from("你好"),
        })
    );

    // IME cancel clears active preedit without emitting PTY bytes.
    assert!(surface.react_ime_preedit("zhong".to_owned(), None));
    assert!(surface.react_ime_cancel());
    assert!(surface.ime_preedit().is_none());
    assert!(host.commands.is_empty());
}

#[test]
fn cross_viewport_mouse_selection_and_shortcuts_emit_copy_selection_with_screen_coords() {
    let pane = PaneId(1);
    let mut surface = TerminalSurfaceState::new(pane);
    // Terminal has 20 scrollback rows, currently scrolled UP by 10 (viewport top = screen row 10).
    let mut host = FakeTerminalHost {
        dirty_snapshot: Some(RenderSnapshot {
            cols: 80,
            rows: 10,
            scrollback_len: 20,
            viewport_offset: 10,
            ..RenderSnapshot::default()
        }),
        ..FakeTerminalHost::default()
    };
    assert!(surface.ingest(&mut host));

    let (cell_w, cell_h) = surface.cell_size();
    // Start drag at viewport row 2, col 3 -> absolute screen row = (20 - 10) + 2 = 12, col = 3.
    surface.react_pointer_select_start(12.0 + 3.5 * cell_w, 10.0 + 2.5 * cell_h);

    // User scrolls down to live bottom (viewport_offset = 0, viewport top = screen row 20).
    host.dirty_snapshot = Some(RenderSnapshot {
        cols: 80,
        rows: 10,
        scrollback_len: 20,
        viewport_offset: 0,
        ..RenderSnapshot::default()
    });
    assert!(surface.ingest(&mut host));

    // Finish drag at viewport row 4, col 12 -> absolute screen row = (20 - 0) + 4 = 24, col = 12.
    surface.react_pointer_select_move(12.0 + 12.5 * cell_w, 10.0 + 4.5 * cell_h);
    surface.react_pointer_select_end(12.0 + 12.5 * cell_w, 10.0 + 4.5 * cell_h, false);

    // Press Ctrl+Shift+C (takes_from_pane = true WindowAccelerator) to trigger CopySelection.
    let ctrl_shift = TerminalModifiers {
        ctrl: true,
        shift: true,
        ..TerminalModifiers::NONE
    };
    assert!(surface.react_key(&TerminalKey::Text("c".into()), ctrl_shift, &mut host));
    assert_eq!(
        host.commands.pop(),
        Some(AppCommand::CopySelection {
            pane_id: pane,
            start: GridPos { row: 12, col: 3 },
            end: GridPos { row: 24, col: 12 },
        })
    );

    // Ctrl+C without Shift MUST still pass losslessly as 0x03!
    assert!(surface.react_key(
        &TerminalKey::Text("c".into()),
        TerminalModifiers::CTRL,
        &mut host
    ));
    assert_eq!(
        host.commands.pop(),
        Some(AppCommand::SendPtyBytes {
            pane_id: pane,
            bytes: Bytes::from_static(b"\x03"),
        })
    );
}

#[test]
fn link_detection_handles_urls_paths_errors_cjk_columns_and_hover_card_actions() {
    // 1. Row with CJK prefix ("中文 ") occupies 5 columns before URL starts at col 5.
    let cjk_url_row = make_row("中文 https://vard.dev/docs?v=1.");
    let links = detect_links_in_row(0, &cjk_url_row);
    assert_eq!(links.len(), 1);
    assert_eq!(links[0].kind, LinkKind::Url);
    assert_eq!(links[0].target, "https://vard.dev/docs?v=1");
    assert_eq!(links[0].start_col, 5);

    // 2. Row with compiler error location and unix file path.
    let err_row = make_row("error at crates/vt-core/src/worker.rs:42:10 in /var/log/app.log");
    let err_links = detect_links_in_row(1, &err_row);
    assert_eq!(err_links.len(), 2, "got {err_links:?}");
    assert_eq!(err_links[0].kind, LinkKind::ErrorLocation);
    assert_eq!(err_links[0].target, "crates/vt-core/src/worker.rs:42:10");
    assert_eq!(err_links[0].line, Some(42));
    assert_eq!(err_links[0].col, Some(10));
    assert_eq!(err_links[1].kind, LinkKind::FilePath);
    assert_eq!(err_links[1].target, "/var/log/app.log");

    // 3. Hover state + HoverCard quick actions route via AppCommand (never auto-executing Enter!).
    let pane = PaneId(1);
    let mut surface = TerminalSurfaceState::new(pane);
    let mut host = FakeTerminalHost {
        dirty_snapshot: Some(RenderSnapshot {
            cols: 80,
            rows: 4,
            grid: ViewportGrid {
                rows: vec![cjk_url_row, err_row],
                ..ViewportGrid::default()
            },
            ..RenderSnapshot::default()
        }),
        ..FakeTerminalHost::default()
    };
    assert!(surface.ingest(&mut host));

    let (cell_w, cell_h) = surface.cell_size();
    // Hover over URL at row 0, col 8.
    assert!(surface.react_pointer_hover(12.0 + 8.5 * cell_w, 10.0 + 0.5 * cell_h));
    assert_eq!(
        surface.hovered_link().map(|l| l.target.as_str()),
        Some("https://vard.dev/docs?v=1")
    );
    assert!(surface.react_hover_card_action(HoverLinkAction::OpenUrl, &mut host));
    assert_eq!(
        host.commands.pop(),
        Some(AppCommand::OpenExternalUrl {
            url: "https://vard.dev/docs?v=1".to_owned(),
        })
    );

    // Hover over file path at row 1, col 50 ("/var/log/app.log").
    assert!(surface.react_pointer_hover(12.0 + 50.5 * cell_w, 10.0 + 1.5 * cell_h));
    assert_eq!(
        surface.hovered_link().map(|l| l.kind),
        Some(LinkKind::FilePath)
    );
    assert!(surface.react_hover_card_action(HoverLinkAction::CopyTarget, &mut host));
    assert_eq!(
        host.commands.pop(),
        Some(AppCommand::CopyText {
            pane_id: pane,
            text: "/var/log/app.log".to_owned(),
        })
    );
    assert!(surface.react_hover_card_action(HoverLinkAction::InsertPath, &mut host));
    let inserted = host.commands.pop();
    assert_eq!(
        inserted,
        Some(AppCommand::SendPtyBytes {
            pane_id: pane,
            bytes: Bytes::from("/var/log/app.log"),
        }),
        "InsertPath must insert path without trailing Enter (Red Line #6)"
    );
}

#[test]
fn insert_path_uses_rsplit_for_error_locations_with_colons_in_path() {
    let pane = PaneId(1);
    let mut surface = TerminalSurfaceState::new(pane);
    let row = make_row("failed at /tmp/foo:bar/main.rs:42:10 now");
    let mut host = FakeTerminalHost {
        dirty_snapshot: Some(RenderSnapshot {
            cols: 80,
            rows: 4,
            grid: ViewportGrid {
                rows: vec![row],
                ..ViewportGrid::default()
            },
            ..RenderSnapshot::default()
        }),
        ..FakeTerminalHost::default()
    };
    assert!(surface.ingest(&mut host));

    let (cell_w, cell_h) = surface.cell_size();
    // "failed at " is 10 cols; hover col 15 inside `/tmp/foo:bar/main.rs:42:10`.
    assert!(surface.react_pointer_hover(12.0 + 15.5 * cell_w, 10.0 + 0.5 * cell_h));
    assert_eq!(
        surface.hovered_link().map(|l| (l.kind, l.target.as_str())),
        Some((LinkKind::ErrorLocation, "/tmp/foo:bar/main.rs:42:10"))
    );

    assert!(surface.react_hover_card_action(HoverLinkAction::InsertPath, &mut host));
    assert_eq!(
        host.commands.pop(),
        Some(AppCommand::SendPtyBytes {
            pane_id: pane,
            bytes: Bytes::from("/tmp/foo:bar/main.rs"),
        }),
        "InsertPath must strip only :line[:col] from the right, preserving colons in the path"
    );
}

#[test]
fn remote_mouse_reporting_forwards_pointer_and_wheel_to_pty_with_shift_local_override() {
    let pane = PaneId(1);
    let mut surface = TerminalSurfaceState::new(pane);
    let mut host = FakeTerminalHost {
        dirty_snapshot: Some(RenderSnapshot {
            cols: 80,
            rows: 24,
            scrollback_len: 20,
            is_alt_screen: true,
            mouse_mode: MouseModeState {
                tracking: MouseTrackingMode::ButtonEvent,
                format: MouseEncodingFormat::Sgr,
                alternate_scroll: true,
            },
            ..RenderSnapshot::default()
        }),
        ..FakeTerminalHost::default()
    };
    assert!(surface.ingest(&mut host));
    let (cell_w, cell_h) = surface.cell_size();

    let x1 = 12.0 + 3.5 * cell_w; // col 3 -> 1-based 4
    let y1 = 10.0 + 2.5 * cell_h; // row 2 -> 1-based 3
    let x2 = 12.0 + 5.5 * cell_w; // col 5 -> 1-based 6

    // 1. Focused + mouse reporting ON (no Shift): press, drag, release forward to PTY, no local selection.
    assert!(surface.react_pointer_down(
        x1,
        y1,
        MouseButton::Left,
        TerminalModifiers::NONE,
        &mut host
    ));
    assert!(surface.selection().is_none());
    assert_eq!(
        host.commands.pop(),
        Some(AppCommand::SendPtyBytes {
            pane_id: pane,
            bytes: Bytes::from_static(b"\x1b[<0;4;3M"),
        })
    );

    assert!(surface.react_pointer_drag(
        x2,
        y1,
        MouseButton::Left,
        TerminalModifiers::NONE,
        &mut host
    ));
    assert_eq!(
        host.commands.pop(),
        Some(AppCommand::SendPtyBytes {
            pane_id: pane,
            bytes: Bytes::from_static(b"\x1b[<32;6;3M"),
        })
    );

    assert!(surface.react_pointer_up(
        x2,
        y1,
        MouseButton::Left,
        TerminalModifiers::NONE,
        false,
        &mut host
    ));
    assert_eq!(
        host.commands.pop(),
        Some(AppCommand::SendPtyBytes {
            pane_id: pane,
            bytes: Bytes::from_static(b"\x1b[<0;6;3m"),
        })
    );

    // 2. Wheel while mouse reporting ON (no Shift) forwards SGR wheel to PTY, not local scrollback.
    assert!(surface.react_wheel(x1, y1, 2, TerminalModifiers::NONE, &mut host));
    assert_eq!(surface.scroll_offset(), 0);
    assert_eq!(
        host.commands.pop(),
        Some(AppCommand::SendPtyBytes {
            pane_id: pane,
            bytes: Bytes::from_static(b"\x1b[<64;4;3M\x1b[<64;4;3M"),
        })
    );

    // 3. Shift override bypasses remote mouse reporting for local selection and local scrollback.
    assert!(surface.react_pointer_down(
        x1,
        y1,
        MouseButton::Left,
        TerminalModifiers::SHIFT,
        &mut host
    ));
    assert!(surface.selection().is_some());
    assert!(host.commands.is_empty());
    // Releasing Shift mid-drag keeps the gesture in local selection mode until release.
    assert!(surface.react_pointer_drag(
        x2,
        y1,
        MouseButton::Left,
        TerminalModifiers::NONE,
        &mut host
    ));
    assert!(surface.react_pointer_up(
        x2,
        y1,
        MouseButton::Left,
        TerminalModifiers::NONE,
        false,
        &mut host
    ));
    assert!(host.commands.is_empty());
    assert!(surface.selection().is_some());

    assert!(surface.react_wheel(x1, y1, 3, TerminalModifiers::SHIFT, &mut host));
    assert_eq!(surface.scroll_offset(), 3);
    assert_eq!(
        host.commands.pop(),
        Some(AppCommand::ScrollPane {
            pane_id: pane,
            offset_from_bottom: 3,
        })
    );

    // 4. AnyEvent (1003) forwards hover pointer motion and deduplicates within the same cell.
    host.dirty_snapshot = Some(RenderSnapshot {
        cols: 80,
        rows: 24,
        is_alt_screen: true,
        mouse_mode: MouseModeState {
            tracking: MouseTrackingMode::AnyEvent,
            format: MouseEncodingFormat::Sgr,
            alternate_scroll: true,
        },
        ..RenderSnapshot::default()
    });
    assert!(surface.ingest(&mut host));
    assert!(surface.react_pointer_move(x1, y1, TerminalModifiers::NONE, &mut host));
    assert_eq!(
        host.commands.pop(),
        Some(AppCommand::SendPtyBytes {
            pane_id: pane,
            bytes: Bytes::from_static(b"\x1b[<35;4;3M"),
        })
    );
    assert!(!surface.react_pointer_move(x1 + 1.0, y1, TerminalModifiers::NONE, &mut host));
    assert!(host.commands.is_empty());

    // 5. Alternate Scroll (1007) on alt screen with tracking=None converts wheel -> Up/Down arrows.
    host.dirty_snapshot = Some(RenderSnapshot {
        cols: 80,
        rows: 24,
        scrollback_len: 20,
        is_alt_screen: true,
        mouse_mode: MouseModeState {
            tracking: MouseTrackingMode::None,
            format: MouseEncodingFormat::X10,
            alternate_scroll: true,
        },
        ..RenderSnapshot::default()
    });
    assert!(surface.ingest(&mut host));
    assert!(surface.react_wheel(x1, y1, 1, TerminalModifiers::NONE, &mut host));
    assert_eq!(
        host.commands.pop(),
        Some(AppCommand::SendPtyBytes {
            pane_id: pane,
            bytes: Bytes::from_static(b"\x1b[A"),
        })
    );
    assert!(surface.react_wheel(x1, y1, -2, TerminalModifiers::NONE, &mut host));
    assert_eq!(
        host.commands.pop(),
        Some(AppCommand::SendPtyBytes {
            pane_id: pane,
            bytes: Bytes::from_static(b"\x1b[B\x1b[B"),
        })
    );
}

#[test]
fn resize_emits_only_when_cols_or_rows_change_and_workspace_shortcuts_emit_commands() {
    use app_kernel::SplitAxis;
    use feature_terminal_surface::{
        pane_frame_key, pane_grid_key, pane_header_key, pane_viewport_key,
    };

    let pane = PaneId(7);
    let mut surface = TerminalSurfaceState::new(pane);
    let mut host = FakeTerminalHost::default();
    let (cell_w, cell_h) = surface.cell_size();

    // 1. Initial resize to 50x15 emits ResizePane.
    let w50 = 24.0 + 50.0 * cell_w + 1.0;
    let h15 = 20.0 + 15.0 * cell_h + 1.0;
    assert!(surface.react_viewport_resize(w50, h15, &mut host));
    assert_eq!(
        host.commands.pop(),
        Some(AppCommand::ResizePane {
            pane_id: pane,
            cols: 50,
            rows: 15,
            pixel_w: (w50 - 24.0).round() as u16,
            pixel_h: (h15 - 20.0).round() as u16,
        })
    );

    // 2. Sub-cell pixel jitter that keeps (cols=50, rows=15) MUST NOT emit a redundant ResizePane.
    assert!(!surface.react_viewport_resize(w50 + 2.0, h15 + 2.0, &mut host));
    assert!(
        host.commands.is_empty(),
        "sub-cell pixel change without (cols, rows) change must not emit ResizePane"
    );

    // 3. Workspace shortcuts route via AppCommand while bare Ctrl+D/Ctrl+W pass losslessly to PTY.
    let ctrl_shift = TerminalModifiers {
        ctrl: true,
        shift: true,
        ..TerminalModifiers::NONE
    };
    assert!(surface.react_key(&TerminalKey::Text("d".into()), ctrl_shift, &mut host));
    assert_eq!(
        host.commands.pop(),
        Some(AppCommand::SplitPane {
            pane_id: pane,
            axis: SplitAxis::Horizontal,
        })
    );
    assert!(surface.react_key(&TerminalKey::Text("e".into()), ctrl_shift, &mut host));
    assert_eq!(
        host.commands.pop(),
        Some(AppCommand::SplitPane {
            pane_id: pane,
            axis: SplitAxis::Vertical,
        })
    );
    assert!(surface.react_key(&TerminalKey::Text("t".into()), ctrl_shift, &mut host));
    assert_eq!(
        host.commands.pop(),
        Some(AppCommand::CreateTab { title: None })
    );
    assert!(surface.react_key(&TerminalKey::Text("w".into()), ctrl_shift, &mut host));
    assert_eq!(host.commands.pop(), Some(AppCommand::ClosePane(pane)));
    assert!(surface.react_key(&TerminalKey::Text("]".into()), ctrl_shift, &mut host));
    assert_eq!(
        host.commands.pop(),
        Some(AppCommand::FocusNextPane { reverse: false })
    );

    // 4. Pane-scoped element keys are unique per PaneId.
    assert_ne!(pane_frame_key(PaneId(1)), pane_frame_key(PaneId(2)));
    assert_ne!(pane_header_key(PaneId(1)), pane_header_key(PaneId(2)));
    assert_ne!(pane_viewport_key(PaneId(1)), pane_viewport_key(PaneId(2)));
    assert_ne!(pane_grid_key(PaneId(1)), pane_grid_key(PaneId(2)));
}

#[test]
fn pane_header_always_renders_own_environment_badge_and_distinct_focused_border() {
    use app_kernel::{Environment, HostId, PaneSummary, TabId};
    use app_kit::EnvironmentTokens;
    use feature_terminal_surface::pane_env_badge_key;

    fn find_by_key<'a>(el: &'a rune::El, target: &str) -> Option<&'a rune::El> {
        if el.key.as_deref() == Some(target) {
            return Some(el);
        }
        for child in &el.children {
            if let Some(found) = find_by_key(child, target) {
                return Some(found);
            }
        }
        None
    }

    fn collect_text(el: &rune::El, out: &mut String) {
        if let Some(spec) = &el.text {
            out.push_str(&spec.content);
        }
        for child in &el.children {
            collect_text(child, out);
        }
    }

    let dev_pane = PaneId(1);
    let prod_pane = PaneId(2);
    let mut dev_surface = TerminalSurfaceState::with_initial_state(dev_pane, true, true);
    let mut prod_surface = TerminalSurfaceState::with_initial_state(prod_pane, true, false);

    let dev_summary = PaneSummary {
        pane_id: dev_pane,
        tab_id: TabId(1),
        host_id: HostId(1),
        host_label: "dev-app".to_owned(),
        environment: Environment::Dev,
        title: "bash".to_owned(),
        cwd: Some("/srv/dev".to_owned()),
        connected: true,
    };
    let prod_summary = PaneSummary {
        pane_id: prod_pane,
        tab_id: TabId(1),
        host_id: HostId(2),
        host_label: "prod-db".to_owned(),
        environment: Environment::Prod,
        title: "psql".to_owned(),
        cwd: Some("/var/lib/postgresql".to_owned()),
        connected: true,
    };

    // 1. Focus on `dev` Pane: `active_tokens` is Dev, yet `prod` Pane header MUST still show `PROD`!
    let dev_tokens = EnvironmentTokens::for_environment(Environment::Dev, true);
    let dev_frame = dev_surface.build_pane_frame(
        &dev_summary,
        &dev_tokens,
        dev_surface.build_viewport(&dev_tokens),
    );
    let prod_frame = prod_surface.build_pane_frame(
        &prod_summary,
        &dev_tokens,
        prod_surface.build_viewport(&dev_tokens),
    );

    let mut dev_badge_text = String::new();
    collect_text(
        find_by_key(&dev_frame, &pane_env_badge_key(dev_pane)).expect("dev badge"),
        &mut dev_badge_text,
    );
    let mut prod_badge_text = String::new();
    collect_text(
        find_by_key(&prod_frame, &pane_env_badge_key(prod_pane)).expect("prod badge"),
        &mut prod_badge_text,
    );
    assert_eq!(dev_badge_text, "DEV");
    assert_eq!(
        prod_badge_text, "PROD",
        "unfocused prod Pane header must render its own PROD badge even when Dev is focused"
    );

    // 2. Focus switches to `prod` Pane: `active_tokens` is Prod, yet `dev` Pane header MUST still show `DEV`!
    dev_surface.set_focused(false);
    prod_surface.set_focused(true);
    let prod_tokens = EnvironmentTokens::for_environment(Environment::Prod, true);
    let dev_frame_2 = dev_surface.build_pane_frame(
        &dev_summary,
        &prod_tokens,
        dev_surface.build_viewport(&prod_tokens),
    );
    let prod_frame_2 = prod_surface.build_pane_frame(
        &prod_summary,
        &prod_tokens,
        prod_surface.build_viewport(&prod_tokens),
    );

    let mut dev_badge_text_2 = String::new();
    collect_text(
        find_by_key(&dev_frame_2, &pane_env_badge_key(dev_pane)).expect("dev badge"),
        &mut dev_badge_text_2,
    );
    let mut prod_badge_text_2 = String::new();
    collect_text(
        find_by_key(&prod_frame_2, &pane_env_badge_key(prod_pane)).expect("prod badge"),
        &mut prod_badge_text_2,
    );
    assert_eq!(
        dev_badge_text_2, "DEV",
        "unfocused dev Pane header must keep its own DEV badge when Prod is focused"
    );
    assert_eq!(prod_badge_text_2, "PROD");

    // 3. Focused Prod pane frame must carry the thicker prod warning border while unfocused Dev pane stays subdued.
    assert_eq!(
        prod_frame_2.vis.border_width(),
        prod_tokens.focused_pane_border_width
    );
    assert_eq!(prod_frame_2.vis.border(), prod_tokens.focused_pane_border);
    assert_eq!(dev_frame_2.vis.border_width(), 1.0);
    assert_ne!(
        dev_frame_2.vis.border(),
        prod_tokens.focused_pane_border,
        "unfocused dev Pane must not inherit focused prod warning border"
    );
}

#[test]
fn terminal_find_emits_scrollback_commands_and_navigates_via_terminal_host() {
    let pane = PaneId(7);
    let mut surface = TerminalSurfaceState::new(pane);
    let mut host = FakeTerminalHost::default();

    assert!(surface.react_open_find(&mut host));
    assert!(surface.find_open());
    assert!(surface.is_find_capturing());
    assert!(host.commands.is_empty());

    assert!(surface.react_set_find_query("ERROR".to_owned(), &mut host));
    assert_eq!(
        host.commands.pop(),
        Some(AppCommand::SearchPaneScrollback {
            pane_id: pane,
            query: "ERROR".to_owned(),
            case_sensitive: false,
            regex: false,
        })
    );

    assert!(surface.react_toggle_find_case_sensitive(&mut host));
    assert_eq!(
        host.commands.pop(),
        Some(AppCommand::SearchPaneScrollback {
            pane_id: pane,
            query: "ERROR".to_owned(),
            case_sensitive: true,
            regex: false,
        })
    );

    assert!(surface.react_toggle_find_regex(&mut host));
    assert_eq!(
        host.commands.pop(),
        Some(AppCommand::SearchPaneScrollback {
            pane_id: pane,
            query: "ERROR".to_owned(),
            case_sensitive: true,
            regex: true,
        })
    );

    assert!(surface.react_find_step(1, &mut host));
    assert_eq!(
        host.commands.pop(),
        Some(AppCommand::NavigatePaneSearch {
            pane_id: pane,
            delta: 1,
        })
    );

    assert!(surface.react_find_step(-1, &mut host));
    assert_eq!(
        host.commands.pop(),
        Some(AppCommand::NavigatePaneSearch {
            pane_id: pane,
            delta: -1,
        })
    );

    assert!(surface.react_close_find(&mut host));
    assert!(!surface.find_open());
    assert!(!surface.is_find_capturing());
    assert!(surface.find_query().is_empty());
    assert_eq!(
        host.commands.pop(),
        Some(AppCommand::ClearPaneSearch { pane_id: pane })
    );
}

#[test]
fn terminal_find_renders_counter_error_badge_and_distinct_active_inactive_highlights() {
    use app_kernel::{Environment, HostId, PaneSummary, TabId};
    use app_kit::EnvironmentTokens;
    use feature_terminal_surface::{
        PaneHeaderActions, TERMINAL_FIND_NEXT_BTN_KEY, TERMINAL_FIND_PREV_BTN_KEY,
        TERMINAL_FIND_STATUS_KEY,
    };
    use vt_core::{SearchMatchSpan, SearchSnapshot};

    fn find_by_key<'a>(el: &'a rune::El, target: &str) -> Option<&'a rune::El> {
        if el.key.as_deref() == Some(target) {
            return Some(el);
        }
        for child in &el.children {
            if let Some(found) = find_by_key(child, target) {
                return Some(found);
            }
        }
        None
    }

    fn collect_text(el: &rune::El, out: &mut String) {
        if let Some(spec) = &el.text {
            out.push_str(&spec.content);
        }
        for child in &el.children {
            collect_text(child, out);
        }
    }

    let pane = PaneId(1);
    let mut surface = TerminalSurfaceState::new(pane);
    let mut host = FakeTerminalHost::default();
    let tokens = EnvironmentTokens::for_environment(Environment::Dev, true);
    let summary = PaneSummary {
        pane_id: pane,
        tab_id: TabId(1),
        host_id: HostId(1),
        host_label: "dev-app".to_owned(),
        environment: Environment::Dev,
        title: "bash".to_owned(),
        cwd: Some("/srv".to_owned()),
        connected: true,
    };

    surface.react_open_find(&mut host);
    surface.react_set_find_query("ERROR".to_owned(), &mut host);

    // 1. Active & inactive match spans on visible row + `2 / 5` counter.
    host.dirty_snapshot = Some(RenderSnapshot {
        cols: 30,
        rows: 1,
        grid: ViewportGrid {
            rows: vec![make_row("ERROR and ERROR here")],
            ..ViewportGrid::default()
        },
        search: Some(SearchSnapshot {
            total_matches: 5,
            active_index: Some(1),
            target_scroll_offset: Some(0),
            error: None,
            visible_row_matches: vec![vec![
                SearchMatchSpan {
                    start_col: 0,
                    end_col: 5,
                    is_active: false,
                },
                SearchMatchSpan {
                    start_col: 10,
                    end_col: 15,
                    is_active: true,
                },
            ]],
        }),
        ..RenderSnapshot::default()
    });
    assert!(surface.ingest(&mut host));
    assert_eq!(surface.find_match_count(), 5);
    assert_eq!(surface.find_active_match(), Some(1));
    assert_eq!(surface.find_error(), None);

    let viewport = surface.build_viewport(&tokens);
    let inactive_hl =
        find_by_key(&viewport, "p1-vt-find-0-0").expect("inactive search match highlight");
    let active_hl =
        find_by_key(&viewport, "p1-vt-find-active-0-1").expect("active search match highlight");
    assert_ne!(
        inactive_hl.vis.fill, active_hl.vis.fill,
        "active match highlight fill must be visually distinct from inactive matches"
    );

    let frame = surface.build_pane_frame_with_chrome(
        &summary,
        &tokens,
        viewport,
        PaneHeaderActions::default(),
        None,
    );
    assert!(find_by_key(&frame, TERMINAL_FIND_PREV_BTN_KEY).is_some());
    assert!(find_by_key(&frame, TERMINAL_FIND_NEXT_BTN_KEY).is_some());
    let mut status_text = String::new();
    collect_text(
        find_by_key(&frame, TERMINAL_FIND_STATUS_KEY).expect("find status counter"),
        &mut status_text,
    );
    assert_eq!(status_text, "2 / 5");

    // 2. Zero matches displays `无匹配`.
    host.dirty_snapshot = Some(RenderSnapshot {
        cols: 30,
        rows: 1,
        grid: ViewportGrid {
            rows: vec![make_row("no hits")],
            ..ViewportGrid::default()
        },
        search: Some(SearchSnapshot {
            total_matches: 0,
            active_index: None,
            target_scroll_offset: None,
            error: None,
            visible_row_matches: vec![Vec::new()],
        }),
        ..RenderSnapshot::default()
    });
    assert!(surface.ingest(&mut host));
    let frame_empty = surface.build_pane_frame_with_chrome(
        &summary,
        &tokens,
        surface.build_viewport(&tokens),
        PaneHeaderActions::default(),
        None,
    );
    let mut empty_text = String::new();
    collect_text(
        find_by_key(&frame_empty, TERMINAL_FIND_STATUS_KEY).expect("empty status"),
        &mut empty_text,
    );
    assert_eq!(empty_text, "无匹配");

    // 3. Regex syntax error displays concise Simplified Chinese error badge.
    host.dirty_snapshot = Some(RenderSnapshot {
        cols: 30,
        rows: 1,
        grid: ViewportGrid {
            rows: vec![make_row("no hits")],
            ..ViewportGrid::default()
        },
        search: Some(SearchSnapshot {
            total_matches: 0,
            active_index: None,
            target_scroll_offset: None,
            error: Some("正则表达式语法无效".to_owned()),
            visible_row_matches: vec![Vec::new()],
        }),
        ..RenderSnapshot::default()
    });
    assert!(surface.ingest(&mut host));
    let frame_err = surface.build_pane_frame_with_chrome(
        &summary,
        &tokens,
        surface.build_viewport(&tokens),
        PaneHeaderActions::default(),
        None,
    );
    let mut err_text = String::new();
    collect_text(
        find_by_key(&frame_err, TERMINAL_FIND_STATUS_KEY).expect("error status"),
        &mut err_text,
    );
    assert_eq!(err_text, "正则表达式语法无效");

    // 4. Clearing search removes highlight elements from viewport.
    host.dirty_snapshot = Some(RenderSnapshot {
        cols: 30,
        rows: 1,
        grid: ViewportGrid {
            rows: vec![make_row("ERROR and ERROR here")],
            ..ViewportGrid::default()
        },
        search: None,
        ..RenderSnapshot::default()
    });
    assert!(surface.ingest(&mut host));
    let cleared_vp = surface.build_viewport(&tokens);
    assert!(find_by_key(&cleared_vp, "p1-vt-find-0-0").is_none());
    assert!(find_by_key(&cleared_vp, "p1-vt-find-active-0-1").is_none());
}

#[test]
fn font_family_resolution_maps_empty_to_mono_and_keeps_monospace_fallback() {
    use feature_terminal_surface::resolve_terminal_font_family;

    assert_eq!(resolve_terminal_font_family(""), rune::Family::Mono);
    assert_eq!(resolve_terminal_font_family("   "), rune::Family::Mono);
    match resolve_terminal_font_family("JetBrains Mono") {
        rune::Family::Named(spec) => {
            assert!(
                spec.contains("JetBrains Mono"),
                "expected custom font name in spec, got `{spec}`"
            );
            assert!(
                spec.to_ascii_lowercase().contains("monospace"),
                "expected monospace fallback in spec, got `{spec}`"
            );
        }
        other => panic!("expected Family::Named with monospace fallback, got {other:?}"),
    }
}

#[test]
fn appearance_change_recalculates_metrics_guards_prelayout_resize_and_emits_zoom_commands() {
    use app_kernel::{
        TerminalAppearanceSettings, TerminalColorScheme, TerminalCursorStyle, TerminalZoomOp,
    };

    let pane = PaneId(7);
    let mut surface = TerminalSurfaceState::new(pane);
    let mut host = FakeTerminalHost::default();
    let (default_w, default_h) = surface.cell_size();
    assert_eq!(default_h, 18.0);

    // Before initial layout (`last_viewport_size == None`), applying larger font updates metrics
    // without emitting a bogus pre-layout `1x1` ResizePane.
    let large = TerminalAppearanceSettings {
        font_family: String::new(),
        font_size: 20,
        line_height_pct: 150,
        cursor_style: TerminalCursorStyle::Bar,
        cursor_blink: true,
        color_scheme: TerminalColorScheme::TokyoNight,
    };
    assert!(surface.react_apply_appearance(large.clone(), &mut host));
    let (large_w, large_h) = surface.cell_size();
    assert!(large_w > default_w, "larger font must increase cell width");
    assert_eq!(large_h, 30.0);
    assert!(
        host.commands.is_empty(),
        "must not emit pre-layout ResizePane before viewport bounds are known"
    );

    // Establish real viewport size (824x420) -> ResizePane emitted for large font.
    assert!(surface.react_viewport_resize(824.0, 420.0, &mut host));
    let (cols_large, rows_large) = match host.commands.pop() {
        Some(AppCommand::ResizePane {
            pane_id,
            cols,
            rows,
            ..
        }) => {
            assert_eq!(pane_id, pane);
            (cols, rows)
        }
        other => panic!("expected ResizePane on initial viewport layout, got {other:?}"),
    };

    // Returning to default 13px / 138% must immediately recalculate grid and emit larger (cols, rows).
    assert!(surface.react_apply_appearance(TerminalAppearanceSettings::default(), &mut host));
    let (cols_default, rows_default) = match host.commands.pop() {
        Some(AppCommand::ResizePane {
            pane_id,
            cols,
            rows,
            ..
        }) => {
            assert_eq!(pane_id, pane);
            (cols, rows)
        }
        other => panic!("expected ResizePane on font size change, got {other:?}"),
    };
    assert!(cols_default > cols_large);
    assert!(rows_default > rows_large);

    // Zoom shortcuts on focused terminal Pane emit AppCommand::ZoomTerminal.
    assert!(surface.react_key(
        &TerminalKey::Text("=".into()),
        TerminalModifiers::CTRL,
        &mut host
    ));
    assert_eq!(
        host.commands.pop(),
        Some(AppCommand::ZoomTerminal(TerminalZoomOp::In))
    );
    assert!(surface.react_key(
        &TerminalKey::Text("-".into()),
        TerminalModifiers::CTRL,
        &mut host
    ));
    assert_eq!(
        host.commands.pop(),
        Some(AppCommand::ZoomTerminal(TerminalZoomOp::Out))
    );
    assert!(surface.react_key(
        &TerminalKey::Text("0".into()),
        TerminalModifiers::CTRL,
        &mut host
    ));
    assert_eq!(
        host.commands.pop(),
        Some(AppCommand::ZoomTerminal(TerminalZoomOp::Reset))
    );
}

#[test]
fn dark_terminal_preset_in_light_chrome_preserves_legibility_cursor_shape_and_prod_isolation() {
    use app_kernel::{
        Environment, HostId, PaneSummary, RowHighlightSpan, TabId, TerminalAppearanceSettings,
        TerminalColorScheme, TerminalCursorStyle,
    };
    use app_kit::EnvironmentTokens;
    use feature_terminal_surface::{PaneHeaderActions, pane_env_badge_key, pane_frame_key};
    use vt_core::{CursorShape, CursorSnapshot, Rgb};

    let pane = PaneId(9);
    let mut surface = TerminalSurfaceState::new(pane);
    let mut host = FakeTerminalHost::default();

    let nord = TerminalAppearanceSettings {
        font_family: String::new(),
        font_size: 14,
        line_height_pct: 140,
        cursor_style: TerminalCursorStyle::Bar,
        cursor_blink: false,
        color_scheme: TerminalColorScheme::Nord,
    };
    surface.react_apply_appearance(nord.clone(), &mut host);

    let nord_pal = TerminalColorScheme::Nord.palette();
    host.dirty_snapshot = Some(RenderSnapshot {
        cols: 40,
        rows: 2,
        grid: ViewportGrid {
            rows: vec![make_row("ERROR disk full")],
            cursor: CursorSnapshot {
                col: 5,
                row: 0,
                visible: true,
                blinking: false,
                in_viewport: true,
                wide_tail: false,
                shape: CursorShape::Bar,
            },
            default_fg: nord_pal.fg,
            default_bg: nord_pal.bg,
            cursor_color: Some(nord_pal.cursor),
        },
        ..RenderSnapshot::default()
    });
    assert!(surface.ingest(&mut host));
    surface.set_row_highlights(vec![vec![RowHighlightSpan {
        start_col: 0,
        end_col: 5,
        fg: Some(Rgb::new(248, 113, 113)),
        bg: Some(Rgb::new(239, 68, 68)),
        bold: true,
        kind: "error".to_owned(),
    }]]);

    // Light chrome with Prod environment tokens.
    let light_prod_tokens = EnvironmentTokens::for_environment(Environment::Prod, false);
    let summary = PaneSummary {
        pane_id: pane,
        tab_id: TabId(1),
        host_id: HostId(1),
        host_label: "prod-db-01".to_owned(),
        environment: Environment::Prod,
        title: "prod-db-01".to_owned(),
        cwd: Some("/var/lib/pg".to_owned()),
        connected: true,
    };

    fn find_by_key<'a>(el: &'a rune::El, target: &str) -> Option<&'a rune::El> {
        if el.key.as_deref() == Some(target) {
            return Some(el);
        }
        for child in &el.children {
            if let Some(found) = find_by_key(child, target) {
                return Some(found);
            }
        }
        None
    }

    let vp = surface.build_viewport(&light_prod_tokens);
    // Viewport background must reflect the dark Nord preset, NOT white light chrome.
    assert_eq!(
        vp.vis.fill,
        rune::Color::srgb_u8(nord_pal.bg.r, nord_pal.bg.g, nord_pal.bg.b)
    );
    // Highlight overlay must use dark-surface alpha (0.36) rather than light-surface alpha (0.22).
    let hl_el = find_by_key(&vp, "p9-vt-hl-0-0").expect("highlight overlay element");
    let hl_alpha = hl_el.vis.fill.a;
    assert!(
        (hl_alpha - 0.36).abs() < 0.02,
        "dark terminal preset inside light chrome must keep dark-surface highlight alpha (~0.36), got {hl_alpha}"
    );
    // Bar cursor must be mounted on the focused viewport canvas.
    let cursor_el = find_by_key(&vp, "p9-terminal-cursor").expect("terminal cursor");
    assert_eq!(
        cursor_el.cold.get().and_then(|c| c.label.as_deref()),
        Some("terminal-cursor-bar")
    );

    // Prod isolation border & badge remain intact regardless of terminal preset.
    let frame = surface.build_pane_frame_with_chrome(
        &summary,
        &light_prod_tokens,
        vp,
        PaneHeaderActions::default(),
        None,
    );
    let frame_el = find_by_key(&frame, &pane_frame_key(pane)).expect("pane frame");
    assert_eq!(
        frame_el.vis.border_width(),
        light_prod_tokens.focused_pane_border_width
    );
    assert_eq!(
        frame_el.vis.border(),
        light_prod_tokens.focused_pane_border,
        "Prod focused pane border must stay red regardless of terminal color scheme"
    );
    assert!(find_by_key(&frame, &pane_env_badge_key(pane)).is_some());
}

#[test]
fn double_click_word_and_triple_click_wrapped_line_selection_with_cjk_and_drag() {
    use app_kernel::SelectionExtractPurpose;

    let pane = PaneId(11);
    let mut surface = TerminalSurfaceState::new(pane);
    let mut host = FakeTerminalHost::default();
    let (cell_w, cell_h) = surface.cell_size();

    // Row 0: "cat /var/log/nginx.log | grep" (unwrapped)
    // Row 1 (wrapped = true):  "alpha-beta-01234"
    // Row 2 (wrapped = false): "56789 end"  -> logical line spans rows 1..=2
    // Row 3 (wrapped = false): "日志 测试" (wide CJK cells)
    let row0 = make_row("cat /var/log/nginx.log | grep");
    let mut row1 = make_row("alpha-beta-01234");
    row1.wrapped = true;
    let row2 = make_row("56789 end");
    let row3 = make_row("日志 测试");

    host.dirty_snapshot = Some(RenderSnapshot {
        cols: 32,
        rows: 4,
        grid: ViewportGrid {
            rows: vec![row0, row1, row2, row3],
            ..ViewportGrid::default()
        },
        ..RenderSnapshot::default()
    });
    assert!(surface.ingest(&mut host));

    let x_for_col = |col: usize| 14.0 + (col as f32 + 0.5) * cell_w;
    let y_for_row = |row: usize| 10.0 + (row as f32 + 0.5) * cell_h;

    // 1. Double-click inside `/var/log/nginx.log` (cols 4..=21) selects the full path token.
    assert!(surface.react_pointer_down_clicks(
        x_for_col(10),
        y_for_row(0),
        MouseButton::Left,
        TerminalModifiers::NONE,
        2,
        &mut host,
    ));
    assert_eq!(
        surface.selection_range(),
        Some((GridPos { row: 0, col: 4 }, GridPos { row: 0, col: 21 }))
    );

    // Extending word drag over `grep` (cols 25..=28) snaps to word boundary at col 28.
    assert!(surface.react_pointer_drag(
        x_for_col(26),
        y_for_row(0),
        MouseButton::Left,
        TerminalModifiers::NONE,
        &mut host,
    ));
    assert_eq!(
        surface.selection_range(),
        Some((GridPos { row: 0, col: 4 }, GridPos { row: 0, col: 28 }))
    );
    assert!(surface.react_pointer_up(
        x_for_col(26),
        y_for_row(0),
        MouseButton::Left,
        TerminalModifiers::NONE,
        false,
        &mut host,
    ));
    assert!(surface.has_selection());

    // ExtractSelection emits purpose-tagged command.
    assert!(surface.react_extract_selection(SelectionExtractPurpose::SearchInFind, &mut host));
    assert_eq!(
        host.commands.pop(),
        Some(AppCommand::ExtractSelection {
            pane_id: pane,
            start: GridPos { row: 0, col: 4 },
            end: GridPos { row: 0, col: 28 },
            purpose: SelectionExtractPurpose::SearchInFind,
        })
    );

    // 2. Double-click on wide CJK cell tail (col 1 of `日`, cols 0..=3 = `日志`) selects full CJK word including trailing WideTail!
    assert!(surface.react_pointer_down_clicks(
        x_for_col(1),
        y_for_row(3),
        MouseButton::Left,
        TerminalModifiers::NONE,
        2,
        &mut host,
    ));
    assert_eq!(
        surface.selection_range(),
        Some((GridPos { row: 3, col: 0 }, GridPos { row: 3, col: 3 }))
    );

    // 3. Triple-click on wrapped continuation row 2 selects the entire soft-wrapped logical line (rows 1..=2).
    assert!(surface.react_pointer_down_clicks(
        x_for_col(3),
        y_for_row(2),
        MouseButton::Left,
        TerminalModifiers::NONE,
        3,
        &mut host,
    ));
    assert_eq!(
        surface.selection_range(),
        Some((GridPos { row: 1, col: 0 }, GridPos { row: 2, col: 31 }))
    );
    assert!(surface.react_pointer_up(
        x_for_col(3),
        y_for_row(2),
        MouseButton::Left,
        TerminalModifiers::NONE,
        false,
        &mut host,
    ));
    assert_eq!(
        surface.selection_range(),
        Some((GridPos { row: 1, col: 0 }, GridPos { row: 2, col: 31 }))
    );
}

#[test]
fn mouse_tracking_suppresses_word_line_selection_unless_shift_held_and_right_click_keeps_selection()
{
    let pane = PaneId(12);
    let mut surface = TerminalSurfaceState::new(pane);
    let mut host = FakeTerminalHost::default();
    let (cell_w, cell_h) = surface.cell_size();

    host.dirty_snapshot = Some(RenderSnapshot {
        cols: 30,
        rows: 2,
        grid: ViewportGrid {
            rows: vec![make_row("hello world"), make_row("second line")],
            ..ViewportGrid::default()
        },
        mouse_mode: MouseModeState {
            tracking: MouseTrackingMode::Normal,
            format: MouseEncodingFormat::Sgr,
            alternate_scroll: false,
        },
        ..RenderSnapshot::default()
    });
    assert!(surface.ingest(&mut host));

    let x_pt = 14.0 + 2.5 * cell_w;
    let y_pt = 10.0 + 0.5 * cell_h;

    // 1. Without Shift, remote mouse tracking intercepts double-click & forwards to PTY (no local selection).
    assert!(surface.should_forward_mouse_event(TerminalModifiers::NONE));
    assert!(surface.react_pointer_down_clicks(
        x_pt,
        y_pt,
        MouseButton::Left,
        TerminalModifiers::NONE,
        2,
        &mut host,
    ));
    assert!(!surface.has_selection());
    assert!(
        matches!(host.commands.pop(), Some(AppCommand::SendPtyBytes { .. })),
        "remote MouseTrackingMode must receive mouse press bytes"
    );
    let _ = surface.react_pointer_up(
        x_pt,
        y_pt,
        MouseButton::Left,
        TerminalModifiers::NONE,
        false,
        &mut host,
    );
    host.commands.clear();

    // 2. Holding Shift overrides mouse tracking and performs local word selection with zero PTY bytes.
    let shift = TerminalModifiers {
        shift: true,
        ..TerminalModifiers::NONE
    };
    assert!(!surface.should_forward_mouse_event(shift));
    assert!(surface.react_pointer_down_clicks(x_pt, y_pt, MouseButton::Left, shift, 2, &mut host));
    assert!(host.commands.is_empty());
    assert_eq!(
        surface.selection_range(),
        Some((GridPos { row: 0, col: 0 }, GridPos { row: 0, col: 4 }))
    );

    // 3. Right-click with Shift (or when mouse tracking is off) preserves existing selection.
    assert!(!surface.react_pointer_down_clicks(
        x_pt,
        y_pt,
        MouseButton::Right,
        shift,
        1,
        &mut host,
    ));
    assert_eq!(
        surface.selection_range(),
        Some((GridPos { row: 0, col: 0 }, GridPos { row: 0, col: 4 }))
    );
}
