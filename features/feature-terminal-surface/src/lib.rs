//! Tier-2 terminal surface feature crate.
//!
//! Enforces ADR-0003:
//! - Zero horizontal Cargo dependencies on other `features/*` crates.
//! - Privately owns `TerminalSurfaceState`.
//! - Calls host capabilities exclusively through `&mut dyn TerminalHost` (non-generic).

#![forbid(unsafe_code)]

mod links;
mod render;

pub use links::{DetectedLink, HoverLinkAction, LinkKind, detect_links_in_row, link_at_col};
pub use render::{HOVER_CARD_KEY, HoverCardHandlers, IME_PREEDIT_KEY};

use app_kernel::{
    AppCommand, AppEvent, BindAction, DEFAULT_BINDS, Environment, KeyRouteOutcome, PaneId,
    PaneSummary, RowHighlightSpan, SplitAxis, TerminalHost, route_key_layered,
};
use app_kit::EnvironmentTokens;
use bytes::Bytes;
use rune::{El, TextStyle, col, el, row, spacer, text};
use vt_core::{
    GridPos, KeyEncoder, MouseButton, MouseEncoder, MouseEvent, MouseEventKind, MouseTrackingMode,
    RenderSnapshot, Rgb, TerminalKey, TerminalModifiers, VtEffectEvent, encode_paste,
};

use crate::render::{
    RowOverlays, RowRenderStyle, build_link_hover_card_overlay, render_cursor, render_ime_preedit,
    render_terminal_row, rgb_to_color,
};

pub const VIEWPORT_KEY: &str = "terminal-viewport";
pub const HEADER_KEY: &str = "terminal-header";
pub const GRID_KEY: &str = "terminal-grid";

/// Returns a stable Rune element key for a specific **Pane**'s outer frame.
pub fn pane_frame_key(pane_id: PaneId) -> String {
    format!("pane-{}-frame", pane_id.0)
}

/// Returns a stable Rune element key for a specific **Pane**'s header bar.
pub fn pane_header_key(pane_id: PaneId) -> String {
    format!("pane-{}-{HEADER_KEY}", pane_id.0)
}

/// Returns a stable Rune element key for a specific **Pane**'s interactive viewport.
pub fn pane_viewport_key(pane_id: PaneId) -> String {
    format!("pane-{}-{VIEWPORT_KEY}", pane_id.0)
}

/// Returns a stable Rune element key for a specific **Pane**'s cell grid.
pub fn pane_grid_key(pane_id: PaneId) -> String {
    format!("pane-{}-{GRID_KEY}", pane_id.0)
}

/// Returns a stable Rune element key for a specific **Pane**'s environment badge.
pub fn pane_env_badge_key(pane_id: PaneId) -> String {
    format!("pane-{}-environment-badge", pane_id.0)
}

/// Returns a stable Rune element key for a specific **Pane**'s title text.
pub fn pane_title_key(pane_id: PaneId) -> String {
    format!("pane-{}-title", pane_id.0)
}

/// Returns a stable Rune element key for a specific **Pane**'s metadata text.
pub fn pane_meta_key(pane_id: PaneId) -> String {
    format!("pane-{}-meta", pane_id.0)
}

const TERMINAL_FONT_SIZE: f32 = 13.0;
const DEFAULT_CELL_H: f32 = 18.0;
pub const VIEWPORT_PAD_X: f32 = 12.0;
pub const VIEWPORT_PAD_Y: f32 = 10.0;

fn terminal_mono_style(cell_h: f32) -> TextStyle {
    TextStyle::new(TERMINAL_FONT_SIZE, 400.0).mono().lh(cell_h)
}

fn measure_cell_width(cell_h: f32) -> f32 {
    rune::text::advance("M", terminal_mono_style(cell_h)).max(4.0)
}

/// Active mouse/keyboard text selection stored in full-screen coordinates so drags survive scrolling.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TerminalSelection {
    pub anchor: GridPos,
    pub focus: GridPos,
    pub active_drag: bool,
}

impl TerminalSelection {
    /// Returns the top-left endpoint in full-screen order.
    pub fn start(self) -> GridPos {
        self.anchor.min(self.focus)
    }

    /// Returns the bottom-right endpoint in full-screen order.
    pub fn end(self) -> GridPos {
        self.anchor.max(self.focus)
    }
}

/// Active OS input method (IME) preedit composition state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImeComposition {
    pub text: String,
    pub cursor_range: Option<(usize, usize)>,
}

/// Private UI state slice owned by `feature-terminal-surface` for one Pane.
#[derive(Debug)]
pub struct TerminalSurfaceState {
    pane_id: PaneId,
    focused: bool,
    visible: bool,
    snapshot: RenderSnapshot,
    snapshot_revision: u64,
    row_highlights: Vec<Vec<RowHighlightSpan>>,
    cell_w: f32,
    cell_h: f32,
    requested_cols: u16,
    requested_rows: u16,
    requested_pixel_w: u16,
    requested_pixel_h: u16,
    viewport_origin: [f32; 2],
    scroll_offset: usize,
    selection: Option<TerminalSelection>,
    drag_moved: bool,
    remote_mouse_button: Option<MouseButton>,
    last_reported_mouse_cell: Option<(usize, u16)>,
    ime_preedit: Option<ImeComposition>,
    hovered_link: Option<DetectedLink>,
    hover_card_hovered: bool,
    bell_count: u64,
    backpressure_drops: u64,
}

impl TerminalSurfaceState {
    pub fn new(pane_id: PaneId) -> Self {
        Self::with_initial_state(pane_id, true, true)
    }

    /// Creates a Pane UI state with explicit initial visibility and focus (used when restoring
    /// multi-Tab / split layouts where background Tabs start hidden).
    pub fn with_initial_state(pane_id: PaneId, visible: bool, focused: bool) -> Self {
        let cell_h = DEFAULT_CELL_H;
        let cell_w = measure_cell_width(cell_h);
        Self {
            pane_id,
            focused,
            visible,
            snapshot: RenderSnapshot {
                cols: 80,
                rows: 24,
                ..RenderSnapshot::default()
            },
            snapshot_revision: 0,
            row_highlights: Vec::new(),
            cell_w,
            cell_h,
            requested_cols: 80,
            requested_rows: 24,
            requested_pixel_w: 0,
            requested_pixel_h: 0,
            viewport_origin: [0.0, 0.0],
            scroll_offset: 0,
            selection: None,
            drag_moved: false,
            remote_mouse_button: None,
            last_reported_mouse_cell: None,
            ime_preedit: None,
            hovered_link: None,
            hover_card_hovered: false,
            bell_count: 0,
            backpressure_drops: 0,
        }
    }

    pub fn pane_id(&self) -> PaneId {
        self.pane_id
    }

    pub fn focused(&self) -> bool {
        self.focused
    }

    pub fn set_focused(&mut self, focused: bool) {
        self.focused = focused;
        if !focused {
            self.ime_preedit = None;
        }
    }

    pub fn visible(&self) -> bool {
        self.visible
    }

    pub fn snapshot(&self) -> &RenderSnapshot {
        &self.snapshot
    }

    /// Monotonic counter incremented each time a new dirty `RenderSnapshot` is ingested.
    pub fn snapshot_revision(&self) -> u64 {
        self.snapshot_revision
    }

    /// Cached per-row `log-highlighter` overlay spans aligned with `snapshot.grid.rows`.
    pub fn row_highlights(&self) -> &[Vec<RowHighlightSpan>] {
        &self.row_highlights
    }

    /// Replaces the cached per-row `log-highlighter` overlay spans delivered from Phase 2 (`Derive`).
    pub fn set_row_highlights(&mut self, highlights: Vec<Vec<RowHighlightSpan>>) {
        self.row_highlights = highlights;
    }

    /// Clears cached per-row highlight overlays.
    pub fn clear_row_highlights(&mut self) {
        self.row_highlights.clear();
    }

    pub fn cell_size(&self) -> (f32, f32) {
        (self.cell_w, self.cell_h)
    }

    pub fn scroll_offset(&self) -> usize {
        self.scroll_offset
    }

    pub fn selection(&self) -> Option<TerminalSelection> {
        self.selection
    }

    pub fn clear_selection(&mut self) -> bool {
        self.drag_moved = false;
        self.selection.take().is_some()
    }

    pub fn ime_preedit(&self) -> Option<&ImeComposition> {
        self.ime_preedit.as_ref()
    }

    pub fn hovered_link(&self) -> Option<&DetectedLink> {
        self.hovered_link.as_ref()
    }

    pub fn set_viewport_origin(&mut self, x: f32, y: f32) {
        self.viewport_origin = [x, y];
    }

    pub fn set_hover_card_hovered(&mut self, hovered: bool) {
        self.hover_card_hovered = hovered;
    }

    pub fn bell_count(&self) -> u64 {
        self.bell_count
    }

    pub fn record_bell(&mut self) {
        self.bell_count = self.bell_count.saturating_add(1);
    }

    pub fn backpressure_drops(&self) -> u64 {
        self.backpressure_drops
    }

    pub fn record_backpressure_drop(&mut self) {
        self.backpressure_drops = self.backpressure_drops.saturating_add(1);
    }

    fn viewport_top_screen_row(&self) -> usize {
        self.snapshot
            .scrollback_len
            .saturating_sub(self.snapshot.viewport_offset)
    }

    fn point_to_viewport_cell(&self, x_pt: f32, y_pt: f32) -> (usize, u16) {
        let local_x = (x_pt - VIEWPORT_PAD_X).max(0.0);
        let local_y = (y_pt - VIEWPORT_PAD_Y).max(0.0);
        let max_col = self.snapshot.cols.saturating_sub(1);
        let max_row = usize::from(self.snapshot.rows.saturating_sub(1));
        let col = ((local_x / self.cell_w).floor() as u16).min(max_col);
        let vrow = ((local_y / self.cell_h).floor() as usize).min(max_row);
        (vrow, col)
    }

    fn point_to_screen_pos(&self, x_pt: f32, y_pt: f32) -> GridPos {
        let (vrow, col) = self.point_to_viewport_cell(x_pt, y_pt);
        GridPos {
            row: self.viewport_top_screen_row() + vrow,
            col,
        }
    }

    fn scroll_to_bottom(&mut self, host: &mut dyn TerminalHost) -> bool {
        if self.scroll_offset == 0 {
            return false;
        }
        self.scroll_offset = 0;
        host.push_command(AppCommand::ScrollPane {
            pane_id: self.pane_id,
            offset_from_bottom: 0,
        });
        true
    }

    /// Phase 1 (`Ingest`): swaps `RenderSnapshot` ONLY when visible and dirty, and drains
    /// semantic VT events without blocking.
    pub fn ingest(&mut self, host: &mut dyn TerminalHost) -> bool {
        let mut changed = false;

        if self.visible
            && let Some(snap) = host.take_dirty_snapshot(self.pane_id)
        {
            self.scroll_offset = snap.viewport_offset;
            self.snapshot = snap;
            self.snapshot_revision = self.snapshot_revision.saturating_add(1);
            host.emit_event(AppEvent::PaneSnapshotUpdated {
                pane_id: self.pane_id,
            });
            changed = true;
        }

        for event in host.drain_vt_events(self.pane_id) {
            changed = true;
            match event {
                VtEffectEvent::TitleChanged(title) => {
                    host.push_command(AppCommand::UpdatePaneTitle {
                        pane_id: self.pane_id,
                        title,
                    });
                }
                VtEffectEvent::CwdChanged(cwd) => {
                    host.push_command(AppCommand::UpdatePaneCwd {
                        pane_id: self.pane_id,
                        cwd,
                    });
                }
                VtEffectEvent::Bell => {
                    host.push_command(AppCommand::RingBell {
                        pane_id: self.pane_id,
                    });
                }
                VtEffectEvent::OutputLine(line) => {
                    host.push_command(AppCommand::ProcessPaneOutputLine {
                        pane_id: self.pane_id,
                        line,
                    });
                }
            }
        }

        changed
    }

    /// Phase 3 (`React`): updates Pane visibility and emits `AppCommand::SetPaneVisibility`.
    pub fn react_set_visible(&mut self, visible: bool, host: &mut dyn TerminalHost) -> bool {
        if self.visible == visible {
            return false;
        }
        self.visible = visible;
        if !visible {
            self.hovered_link = None;
            self.hover_card_hovered = false;
        }
        host.push_command(AppCommand::SetPaneVisibility {
            pane_id: self.pane_id,
            visible,
        });
        true
    }

    /// Phase 3 (`React`): routes a logical key press through the 4-layer compile-time `Bind`
    /// pipeline (`WindowAccelerator -> BeforePlugins -> (Plugins) -> AfterPlugins -> Global`).
    ///
    /// While focused, only bindings marked `takes_from_pane = true` are intercepted; every other
    /// keystroke (including `Ctrl+C` and `Ctrl+R`) passes losslessly to the remote PTY.
    pub fn react_key(
        &mut self,
        key: &TerminalKey,
        mods: TerminalModifiers,
        host: &mut dyn TerminalHost,
    ) -> bool {
        match route_key_layered(DEFAULT_BINDS, key, mods, self.focused, |_, _| false) {
            KeyRouteOutcome::Bound { action, .. } => self.execute_bind_action(action, host),
            KeyRouteOutcome::PluginConsumed | KeyRouteOutcome::Unhandled => false,
            KeyRouteOutcome::PassToTerminal => {
                let Some(bytes) = KeyEncoder::encode(key, mods) else {
                    return false;
                };
                let _ = self.scroll_to_bottom(host);
                self.hovered_link = None;
                host.push_command(AppCommand::SendPtyBytes {
                    pane_id: self.pane_id,
                    bytes,
                });
                true
            }
        }
    }

    fn execute_bind_action(&mut self, action: BindAction, host: &mut dyn TerminalHost) -> bool {
        let page = usize::from(self.snapshot.rows.max(1))
            .saturating_sub(1)
            .max(1);
        match action {
            BindAction::ScrollPageUp => self.react_scroll_lines(page as i32, host),
            BindAction::ScrollPageDown => self.react_scroll_lines(-(page as i32), host),
            BindAction::ScrollToTop => {
                let target = self.snapshot.scrollback_len;
                if self.scroll_offset == target {
                    return false;
                }
                self.scroll_offset = target;
                host.push_command(AppCommand::ScrollPane {
                    pane_id: self.pane_id,
                    offset_from_bottom: target,
                });
                true
            }
            BindAction::ScrollToBottom => self.scroll_to_bottom(host),
            BindAction::CopySelection => self.react_copy_selection(host),
            BindAction::PasteClipboard => {
                host.push_command(AppCommand::RequestClipboardPaste {
                    pane_id: self.pane_id,
                });
                true
            }
            BindAction::QuickConnect => {
                host.push_command(AppCommand::RequestQuickConnect);
                true
            }
            BindAction::NewTab => {
                host.push_command(AppCommand::CreateTab { title: None });
                true
            }
            BindAction::ClosePane => {
                host.push_command(AppCommand::ClosePane(self.pane_id));
                true
            }
            BindAction::SplitHorizontal => {
                host.push_command(AppCommand::SplitPane {
                    pane_id: self.pane_id,
                    axis: SplitAxis::Horizontal,
                });
                true
            }
            BindAction::SplitVertical => {
                host.push_command(AppCommand::SplitPane {
                    pane_id: self.pane_id,
                    axis: SplitAxis::Vertical,
                });
                true
            }
            BindAction::FocusNextPane => {
                host.push_command(AppCommand::FocusNextPane { reverse: false });
                true
            }
            BindAction::FocusPrevPane => {
                host.push_command(AppCommand::FocusNextPane { reverse: true });
                true
            }
        }
    }

    /// Phase 3 (`React`): encodes pasted text with Bracketed Paste Protection (`DECSET 2004`) and
    /// emits `AppCommand::SendPtyBytes`.
    pub fn react_paste(&mut self, text: &str, host: &mut dyn TerminalHost) -> bool {
        if !self.focused || text.is_empty() {
            return false;
        }
        let encoded = encode_paste(text, self.snapshot.bracketed_paste_mode);
        if encoded.is_empty() {
            return false;
        }
        let _ = self.scroll_to_bottom(host);
        host.push_command(AppCommand::SendPtyBytes {
            pane_id: self.pane_id,
            bytes: encoded,
        });
        true
    }

    /// Phase 3 (`React`): updates or clears the inline IME preedit overlay without sending bytes.
    pub fn react_ime_preedit(
        &mut self,
        text: String,
        cursor_range: Option<(usize, usize)>,
    ) -> bool {
        if !self.focused {
            return self.ime_preedit.take().is_some();
        }
        let next = (!text.is_empty()).then_some(ImeComposition { text, cursor_range });
        if self.ime_preedit == next {
            return false;
        }
        self.ime_preedit = next;
        true
    }

    /// Phase 3 (`React`): commits composed IME text (e.g. CJK characters) to the PTY and clears
    /// the preedit overlay.
    pub fn react_ime_commit(&mut self, text: &str, host: &mut dyn TerminalHost) -> bool {
        let cleared = self.ime_preedit.take().is_some();
        if !self.focused || text.is_empty() {
            return cleared;
        }
        let _ = self.scroll_to_bottom(host);
        host.push_command(AppCommand::SendPtyBytes {
            pane_id: self.pane_id,
            bytes: Bytes::copy_from_slice(text.as_bytes()),
        });
        true
    }

    /// Phase 3 (`React`): cancels any active IME composition (e.g. `Ime::Disabled`).
    pub fn react_ime_cancel(&mut self) -> bool {
        self.ime_preedit.take().is_some()
    }

    fn should_forward_mouse(&self, mods: TerminalModifiers) -> bool {
        self.focused && self.snapshot.mouse_mode.is_mouse_reporting_active() && !mods.shift
    }

    /// Phase 3 (`React`): handles pointer press, forwarding to remote PTY via `MouseEncoder` when
    /// remote mouse reporting is enabled (unless Shift override is held for local selection).
    pub fn react_pointer_down(
        &mut self,
        x_pt: f32,
        y_pt: f32,
        button: MouseButton,
        mods: TerminalModifiers,
        host: &mut dyn TerminalHost,
    ) -> bool {
        if self.should_forward_mouse(mods) {
            let (vrow, col) = self.point_to_viewport_cell(x_pt, y_pt);
            self.hovered_link = None;
            self.remote_mouse_button = Some(button);
            self.last_reported_mouse_cell = Some((vrow, col));
            if let Some(bytes) = MouseEncoder::encode(
                MouseEvent {
                    kind: MouseEventKind::Press(button),
                    col,
                    row: vrow as u16,
                    mods,
                },
                self.snapshot.mouse_mode,
                self.snapshot.is_alt_screen,
            ) {
                host.push_command(AppCommand::SendPtyBytes {
                    pane_id: self.pane_id,
                    bytes,
                });
                return true;
            }
            return false;
        }
        self.remote_mouse_button = None;
        self.last_reported_mouse_cell = None;
        if button == MouseButton::Left {
            self.react_pointer_select_start(x_pt, y_pt)
        } else {
            false
        }
    }

    /// Phase 3 (`React`): handles pointer drag motion, continuing either remote mouse drag
    /// reporting or local text selection based on how the gesture began.
    pub fn react_pointer_drag(
        &mut self,
        x_pt: f32,
        y_pt: f32,
        button: MouseButton,
        mods: TerminalModifiers,
        host: &mut dyn TerminalHost,
    ) -> bool {
        if let Some(active_btn) = self.remote_mouse_button {
            let (vrow, col) = self.point_to_viewport_cell(x_pt, y_pt);
            if self.last_reported_mouse_cell == Some((vrow, col)) {
                return false;
            }
            self.last_reported_mouse_cell = Some((vrow, col));
            if let Some(bytes) = MouseEncoder::encode(
                MouseEvent {
                    kind: MouseEventKind::Drag(active_btn),
                    col,
                    row: vrow as u16,
                    mods,
                },
                self.snapshot.mouse_mode,
                self.snapshot.is_alt_screen,
            ) {
                host.push_command(AppCommand::SendPtyBytes {
                    pane_id: self.pane_id,
                    bytes,
                });
                return true;
            }
            return false;
        }
        if button == MouseButton::Left {
            self.react_pointer_select_move(x_pt, y_pt)
        } else {
            false
        }
    }

    /// Phase 3 (`React`): handles pointer release, completing either remote mouse reporting or
    /// local text selection.
    pub fn react_pointer_up(
        &mut self,
        x_pt: f32,
        y_pt: f32,
        button: MouseButton,
        mods: TerminalModifiers,
        cancelled: bool,
        host: &mut dyn TerminalHost,
    ) -> bool {
        if let Some(active_btn) = self.remote_mouse_button.take() {
            self.last_reported_mouse_cell = None;
            if cancelled {
                return false;
            }
            let (vrow, col) = self.point_to_viewport_cell(x_pt, y_pt);
            if let Some(bytes) = MouseEncoder::encode(
                MouseEvent {
                    kind: MouseEventKind::Release(active_btn),
                    col,
                    row: vrow as u16,
                    mods,
                },
                self.snapshot.mouse_mode,
                self.snapshot.is_alt_screen,
            ) {
                host.push_command(AppCommand::SendPtyBytes {
                    pane_id: self.pane_id,
                    bytes,
                });
                return true;
            }
            return false;
        }
        if button == MouseButton::Left {
            self.react_pointer_select_end(x_pt, y_pt, cancelled)
        } else {
            false
        }
    }

    /// Phase 3 (`React`): handles unpressed pointer motion — forwards to remote PTY when AnyEvent
    /// mode (1003) is active (unless Shift override is held), otherwise updates link hover state.
    pub fn react_pointer_move(
        &mut self,
        x_pt: f32,
        y_pt: f32,
        mods: TerminalModifiers,
        host: &mut dyn TerminalHost,
    ) -> bool {
        if self.should_forward_mouse(mods)
            && self.snapshot.mouse_mode.tracking == MouseTrackingMode::AnyEvent
            && self.remote_mouse_button.is_none()
        {
            let (vrow, col) = self.point_to_viewport_cell(x_pt, y_pt);
            let cleared_hover = self.hovered_link.take().is_some();
            if self.last_reported_mouse_cell == Some((vrow, col)) {
                return cleared_hover;
            }
            self.last_reported_mouse_cell = Some((vrow, col));
            if let Some(bytes) = MouseEncoder::encode(
                MouseEvent {
                    kind: MouseEventKind::Move,
                    col,
                    row: vrow as u16,
                    mods,
                },
                self.snapshot.mouse_mode,
                self.snapshot.is_alt_screen,
            ) {
                host.push_command(AppCommand::SendPtyBytes {
                    pane_id: self.pane_id,
                    bytes,
                });
                return true;
            }
            return cleared_hover;
        }
        self.last_reported_mouse_cell = None;
        self.react_pointer_hover(x_pt, y_pt)
    }

    /// Phase 3 (`React`): handles wheel scrolling — forwards via `MouseEncoder` when remote mouse
    /// reporting or Alternate Scroll (DEC mode 1007 on Alternate Screen) is active (unless Shift
    /// override is held), otherwise scrolls local scrollback.
    pub fn react_wheel(
        &mut self,
        x_pt: f32,
        y_pt: f32,
        delta_lines: i32,
        mods: TerminalModifiers,
        host: &mut dyn TerminalHost,
    ) -> bool {
        if delta_lines == 0 {
            return false;
        }
        let wants_remote_wheel = self.focused
            && !mods.shift
            && (self.snapshot.mouse_mode.is_mouse_reporting_active()
                || (self.snapshot.is_alt_screen && self.snapshot.mouse_mode.alternate_scroll));

        if wants_remote_wheel {
            let (vrow, col) = self.point_to_viewport_cell(x_pt, y_pt);
            let button = if delta_lines > 0 {
                MouseButton::WheelUp
            } else {
                MouseButton::WheelDown
            };
            if let Some(one) = MouseEncoder::encode(
                MouseEvent {
                    kind: MouseEventKind::Press(button),
                    col,
                    row: vrow as u16,
                    mods,
                },
                self.snapshot.mouse_mode,
                self.snapshot.is_alt_screen,
            ) {
                let steps = delta_lines.unsigned_abs().min(32) as usize;
                let bytes = if steps <= 1 {
                    one
                } else {
                    let mut buf = Vec::with_capacity(one.len() * steps);
                    for _ in 0..steps {
                        buf.extend_from_slice(&one);
                    }
                    Bytes::from(buf)
                };
                host.push_command(AppCommand::SendPtyBytes {
                    pane_id: self.pane_id,
                    bytes,
                });
                return true;
            }
        }

        self.react_scroll_lines(delta_lines, host)
    }

    /// Phase 3 (`React`): starts a pointer drag selection in full-screen coordinates.
    pub fn react_pointer_select_start(&mut self, x_pt: f32, y_pt: f32) -> bool {
        let pos = self.point_to_screen_pos(x_pt, y_pt);
        self.drag_moved = false;
        self.selection = Some(TerminalSelection {
            anchor: pos,
            focus: pos,
            active_drag: true,
        });
        true
    }

    /// Phase 3 (`React`): extends an active drag selection (survives mid-drag scrolling because
    /// `anchor` is stored in absolute screen coordinates).
    pub fn react_pointer_select_move(&mut self, x_pt: f32, y_pt: f32) -> bool {
        let pos = self.point_to_screen_pos(x_pt, y_pt);
        let Some(sel) = self.selection.as_mut() else {
            return false;
        };
        if !sel.active_drag {
            return false;
        }
        if sel.focus != pos {
            sel.focus = pos;
            self.drag_moved = true;
            true
        } else {
            false
        }
    }

    /// Phase 3 (`React`): completes or cancels a pointer drag selection.
    pub fn react_pointer_select_end(&mut self, x_pt: f32, y_pt: f32, cancelled: bool) -> bool {
        if cancelled {
            return self.clear_selection();
        }
        let pos = self.point_to_screen_pos(x_pt, y_pt);
        let Some(mut sel) = self.selection else {
            return false;
        };
        if sel.focus != pos {
            sel.focus = pos;
            self.drag_moved = true;
        }
        sel.active_drag = false;
        if !self.drag_moved && sel.anchor == sel.focus {
            self.selection = None;
        } else {
            self.selection = Some(sel);
        }
        true
    }

    /// Phase 3 (`React`): emits `AppCommand::CopySelection` for the active selection range.
    pub fn react_copy_selection(&mut self, host: &mut dyn TerminalHost) -> bool {
        let Some(sel) = self.selection else {
            return false;
        };
        host.push_command(AppCommand::CopySelection {
            pane_id: self.pane_id,
            start: sel.start(),
            end: sel.end(),
        });
        true
    }

    /// Phase 3 (`React`): updates hovered interactive link (URL / file path / error location).
    pub fn react_pointer_hover(&mut self, x_pt: f32, y_pt: f32) -> bool {
        if self.selection.is_some_and(|s| s.active_drag) {
            return self.hovered_link.take().is_some();
        }
        let (vrow_idx, col) = self.point_to_viewport_cell(x_pt, y_pt);
        let next = self
            .snapshot
            .grid
            .rows
            .get(vrow_idx)
            .and_then(|vrow| link_at_col(vrow_idx, vrow, col));
        if self.hovered_link == next {
            return false;
        }
        self.hovered_link = next;
        true
    }

    /// Phase 3 (`React`): clears hovered link when pointer leaves the viewport (unless over card).
    pub fn react_pointer_leave(&mut self) -> bool {
        if self.hover_card_hovered {
            return false;
        }
        self.hovered_link.take().is_some()
    }

    /// Phase 3 (`React`): executes a quick action from the active link `HoverCard`.
    pub fn react_hover_card_action(
        &mut self,
        action: HoverLinkAction,
        host: &mut dyn TerminalHost,
    ) -> bool {
        let Some(link) = self.hovered_link.clone() else {
            return false;
        };
        match action {
            HoverLinkAction::OpenUrl => {
                if link.kind != LinkKind::Url {
                    return false;
                }
                host.push_command(AppCommand::OpenExternalUrl { url: link.target });
                true
            }
            HoverLinkAction::CopyTarget => {
                host.push_command(AppCommand::CopyText {
                    pane_id: self.pane_id,
                    text: link.target,
                });
                true
            }
            HoverLinkAction::InsertPath => {
                // Safe insertion into the active input line WITHOUT trailing Enter (Red Line #6).
                let path = match link.kind {
                    LinkKind::ErrorLocation => crate::links::error_location_path(&link.target),
                    LinkKind::FilePath | LinkKind::Url => link.target.as_str(),
                };
                if !self.focused || path.is_empty() {
                    return false;
                }
                host.push_command(AppCommand::SendPtyBytes {
                    pane_id: self.pane_id,
                    bytes: Bytes::copy_from_slice(path.as_bytes()),
                });
                true
            }
        }
    }

    /// Phase 3 (`React`): adjusts scrollback offset (`delta_lines > 0` scrolls UP into history,
    /// `delta_lines < 0` scrolls DOWN toward the live bottom).
    pub fn react_scroll_lines(&mut self, delta_lines: i32, host: &mut dyn TerminalHost) -> bool {
        let max_offset = self.snapshot.scrollback_len;
        let next = if delta_lines >= 0 {
            self.scroll_offset
                .saturating_add(delta_lines as usize)
                .min(max_offset)
        } else {
            self.scroll_offset
                .saturating_sub(delta_lines.unsigned_abs() as usize)
        };

        if next == self.scroll_offset {
            return false;
        }
        self.scroll_offset = next;
        self.hovered_link = None;
        host.push_command(AppCommand::ScrollPane {
            pane_id: self.pane_id,
            offset_from_bottom: next,
        });
        true
    }

    /// Phase 3 (`React`): recomputes grid dimensions from viewport points using the measured
    /// monospace cell metrics and dispatches `AppCommand::ResizePane` when dimensions change.
    pub fn react_viewport_resize(
        &mut self,
        width_pt: f32,
        height_pt: f32,
        host: &mut dyn TerminalHost,
    ) -> bool {
        let inner_w = (width_pt - VIEWPORT_PAD_X * 2.0).max(self.cell_w);
        let inner_h = (height_pt - VIEWPORT_PAD_Y * 2.0).max(self.cell_h);
        let cols = ((inner_w / self.cell_w).floor() as u16).max(1);
        let rows = ((inner_h / self.cell_h).floor() as u16).max(1);
        let pixel_w = (inner_w.round().max(1.0) as u32).min(u32::from(u16::MAX)) as u16;
        let pixel_h = (inner_h.round().max(1.0) as u32).min(u32::from(u16::MAX)) as u16;

        if cols == self.requested_cols && rows == self.requested_rows {
            self.requested_pixel_w = pixel_w;
            self.requested_pixel_h = pixel_h;
            return false;
        }

        self.requested_cols = cols;
        self.requested_rows = rows;
        self.requested_pixel_w = pixel_w;
        self.requested_pixel_h = pixel_h;

        host.push_command(AppCommand::ResizePane {
            pane_id: self.pane_id,
            cols,
            rows,
            pixel_w,
            pixel_h,
        });
        true
    }

    /// Builds the Rune GPU header bar for this Pane.
    ///
    /// Always renders the **Pane**'s own **Host** `Environment` badge independently of whichever
    /// sibling **Pane** is currently focused, so mixed `dev` + `prod` splits remain unambiguous.
    pub fn build_header(&self, summary: &PaneSummary, tokens: &EnvironmentTokens) -> El {
        let header_style = TextStyle::new(12.0, 500.0);
        let badge_style = TextStyle::new(10.5, 700.0).mono();
        let meta_style = TextStyle::new(11.5, 400.0).mono();

        let pane_badge = EnvironmentTokens::badge_for(summary.environment, tokens.dark);
        let focused_warning_pane = self.focused && summary.environment != Environment::Dev;
        let header_bg = if focused_warning_pane {
            tokens.warning_banner_bg
        } else {
            tokens.header_bg
        };
        let meta_color = if focused_warning_pane {
            tokens.warning_banner_fg
        } else {
            tokens.status_fg
        };

        let environment_badge = el()
            .key(pane_env_badge_key(self.pane_id))
            .px(6.0)
            .py(2.0)
            .radius(4.0)
            .fill(pane_badge.bg)
            .border(1.0, pane_badge.border)
            .child(
                text(pane_badge.label)
                    .font(badge_style)
                    .color(pane_badge.fg),
            );

        let title_label = text(format!("{} — {}", summary.host_label, summary.title))
            .key(pane_title_key(self.pane_id))
            .font(header_style)
            .color(tokens.terminal_fg)
            .truncate()
            .shrink();

        let cwd_text = summary.cwd.as_deref().unwrap_or("~");
        let scroll_text = if self.scroll_offset > 0 {
            format!(
                " · SCROLL -{}/{}",
                self.scroll_offset, self.snapshot.scrollback_len
            )
        } else {
            String::new()
        };
        let paste_text = if self.snapshot.bracketed_paste_mode {
            " · BP"
        } else {
            ""
        };
        let dims_text = format!(
            "{cwd_text} · {}×{}{scroll_text}{paste_text}",
            self.snapshot.cols, self.snapshot.rows
        );
        let meta_label = text(dims_text)
            .key(pane_meta_key(self.pane_id))
            .font(meta_style)
            .color(meta_color)
            .truncate()
            .shrink();

        row()
            .key(pane_header_key(self.pane_id))
            .w_full()
            .h(32.0)
            .px(12.0)
            .gap(8.0)
            .items_center()
            .fill(header_bg)
            .clip_soft(0.0)
            .child(environment_badge)
            .child(title_label)
            .child(spacer())
            .child(meta_label)
    }

    /// Builds the Rune GPU terminal viewport element from the cached `RenderSnapshot`.
    ///
    /// Returns the viewport `El` (keyed as `VIEWPORT_KEY`) so `apps/desktop` can attach
    /// platform layout/wheel/drag/pointer/focus handlers without introducing generics in Tier 2.
    pub fn build_viewport(&self, tokens: &EnvironmentTokens) -> El {
        let mono_style = terminal_mono_style(self.cell_h);
        let default_fg = self.snapshot.grid.default_fg;
        let default_bg = self.snapshot.grid.default_bg;
        let has_grid_palette = default_fg != Rgb::default() || default_bg != Rgb::default();
        let bg_fill = if !has_grid_palette {
            tokens.terminal_bg
        } else {
            rgb_to_color(default_bg)
        };

        let viewport_top = self.viewport_top_screen_row();
        let max_col = usize::from(self.snapshot.cols.saturating_sub(1));
        let sel_ordered = self.selection.map(|s| (s.start(), s.end()));

        let row_style = RowRenderStyle {
            cell_w: self.cell_w,
            cell_h: self.cell_h,
            default_bg,
            has_grid_palette,
            mono_style,
            fallback_fg: tokens.terminal_fg,
            accent_color: tokens.accent_border,
        };

        let mut rows_col = col()
            .key(pane_grid_key(self.pane_id))
            .w_full()
            .grow(1.0)
            .min_h(0.0);

        for (row_idx, vrow) in self.snapshot.grid.rows.iter().enumerate() {
            let screen_row = viewport_top + row_idx;
            let selection_cols = sel_ordered.and_then(|(start, end)| {
                if screen_row < start.row || screen_row > end.row {
                    return None;
                }
                let col_start = if screen_row == start.row {
                    usize::from(start.col)
                } else {
                    0
                };
                let col_end = if screen_row == end.row {
                    usize::from(end.col)
                } else {
                    max_col
                };
                Some((col_start, col_end))
            });
            let hovered_link_cols = self
                .hovered_link
                .as_ref()
                .filter(|link| link.row == row_idx)
                .map(|link| (usize::from(link.start_col), usize::from(link.end_col)));

            let highlight_spans = self
                .row_highlights
                .get(row_idx)
                .map_or(&[][..], Vec::as_slice);

            rows_col = rows_col.child(render_terminal_row(
                self.pane_id,
                row_idx,
                vrow,
                &row_style,
                RowOverlays {
                    selection_cols,
                    hovered_link_cols,
                    highlight_spans,
                },
            ));
        }

        let mut surface = el()
            .key(format!("pane-{}-surface-canvas", self.pane_id.0))
            .w_full()
            .grow(1.0)
            .min_h(0.0)
            .clip_soft(0.0)
            .child(rows_col);

        let cursor = self.snapshot.grid.cursor;
        if cursor.visible && cursor.in_viewport {
            let cursor_color = self
                .snapshot
                .grid
                .cursor_color
                .map(rgb_to_color)
                .unwrap_or(tokens.cursor_color);
            surface = surface.child(render_cursor(
                self.pane_id,
                cursor,
                self.cell_w,
                self.cell_h,
                self.focused,
                cursor_color,
            ));

            if let Some(preedit) = self.ime_preedit.as_ref() {
                surface = surface.child(render_ime_preedit(
                    preedit,
                    cursor,
                    self.cell_w,
                    self.cell_h,
                    mono_style,
                    tokens,
                ));
            }
        }

        col()
            .key(pane_viewport_key(self.pane_id))
            .role("region")
            .label("Terminal")
            .focusable(true)
            .w_full()
            .grow(1.0)
            .min_h(0.0)
            .px(VIEWPORT_PAD_X)
            .py(VIEWPORT_PAD_Y)
            .fill(bg_fill)
            .clip_soft(0.0)
            .child(surface)
    }

    /// Appends the active link `HoverCard` (if any) into `overlay_layer` anchored to the hovered
    /// link's window-point rect.
    pub fn build_hover_card_overlay(
        &self,
        tokens: &EnvironmentTokens,
        handlers: HoverCardHandlers,
        overlay_layer: &mut Vec<El>,
    ) {
        let Some(link) = self.hovered_link.as_ref() else {
            return;
        };
        let x = self.viewport_origin[0] + VIEWPORT_PAD_X + f32::from(link.start_col) * self.cell_w;
        let y = self.viewport_origin[1] + VIEWPORT_PAD_Y + (link.row as f32) * self.cell_h;
        let cols = link
            .end_col
            .saturating_sub(link.start_col)
            .saturating_add(1);
        let w = f32::from(cols) * self.cell_w;
        build_link_hover_card_overlay(
            link,
            [x, y, w, self.cell_h],
            pane_viewport_key(self.pane_id),
            tokens,
            handlers,
            overlay_layer,
        );
    }

    /// Composes the complete Pane frame (header + viewport) styled with `EnvironmentTokens`.
    pub fn build_pane_frame(
        &self,
        summary: &PaneSummary,
        tokens: &EnvironmentTokens,
        viewport: El,
    ) -> El {
        let pane_badge = EnvironmentTokens::badge_for(summary.environment, tokens.dark);
        let (border_w, border_color) = if self.focused {
            (tokens.focused_pane_border_width, tokens.focused_pane_border)
        } else if summary.environment != Environment::Dev {
            (1.0, pane_badge.border.alpha(0.55))
        } else {
            (1.0, tokens.unfocused_pane_border)
        };
        col()
            .key(pane_frame_key(self.pane_id))
            .w_full()
            .h_full()
            .min_w(0.0)
            .min_h(0.0)
            .radius(8.0)
            .border(border_w, border_color)
            .fill(tokens.terminal_bg)
            .clip_soft(8.0)
            .child(self.build_header(summary, tokens))
            .child(viewport)
    }
}
