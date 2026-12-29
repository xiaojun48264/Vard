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
pub use render::{
    HOVER_CARD_KEY, HoverCardHandlers, IME_PREEDIT_KEY, PLUGIN_HOVER_CARD_BODY_KEY,
    plugin_hover_action_btn_key,
};

use app_kernel::{
    AiSelectionMode, AppCommand, AppEvent, Bind, BindAction, DEFAULT_BINDS, Environment,
    KeyRouteOutcome, PaneId, PaneSummary, PluginHoverCardProjection, RowHighlightSpan,
    SelectionExtractPurpose, SplitAxis, SshCertSummary, SshCertValidity,
    TerminalAppearanceSettings, TerminalColorScheme, TerminalHost, TerminalZoomOp,
    route_key_layered,
};
use app_kit::{EnvironmentTokens, icons};
use bytes::Bytes;
use rune::{
    Color, El, Family, PointerButton, ScrollSpec, TextEdit, TextStyle, TxHandler, col, el, icon,
    row, spacer, text,
};
use vt_core::{
    CellWidth, CommandBlockSummary, GridPos, KeyEncoder, MouseButton, MouseEncoder, MouseEvent,
    MouseEventKind, MouseTrackingMode, RenderSnapshot, Rgb, SearchSnapshot, TerminalKey,
    TerminalModifiers, VtEffectEvent, encode_paste,
};

use crate::render::{
    RowOverlays, RowRenderStyle, build_link_hover_card_overlay, is_light_color, render_cursor,
    render_ime_preedit, render_terminal_row, rgb_to_color,
};

pub const VIEWPORT_KEY: &str = "terminal-viewport";
pub const HEADER_KEY: &str = "terminal-header";
pub const GRID_KEY: &str = "terminal-grid";
pub const TERMINAL_FIND_INPUT_KEY: &str = "terminal-find-input";
pub const TERMINAL_FIND_STATUS_KEY: &str = "terminal-find-status";
pub const TERMINAL_FIND_PREV_BTN_KEY: &str = "terminal-find-prev-btn";
pub const TERMINAL_FIND_NEXT_BTN_KEY: &str = "terminal-find-next-btn";
pub const TERMINAL_FIND_CASE_BTN_KEY: &str = "terminal-find-case-btn";
pub const TERMINAL_FIND_REGEX_BTN_KEY: &str = "terminal-find-regex-btn";
pub const TERMINAL_FIND_CLOSE_BTN_KEY: &str = "terminal-find-close-btn";
pub const AI_SELECTION_POPOVER_KEY: &str = "terminal-ai-selection-popover";
pub const AI_SELECTION_POPOVER_BODY_KEY: &str = "terminal-ai-selection-popover-body";
pub const AI_SELECTION_POPOVER_TITLE_KEY: &str = "terminal-ai-selection-popover-title";
pub const AI_SELECTION_EXPLAIN_BTN_KEY: &str = "terminal-ai-selection-explain-btn";
pub const AI_SELECTION_FIX_BTN_KEY: &str = "terminal-ai-selection-fix-btn";
pub const AI_SELECTION_ATTACH_BTN_KEY: &str = "terminal-ai-selection-attach-btn";
pub const AI_SELECTION_CLOSE_BTN_KEY: &str = "terminal-ai-selection-close-btn";
pub const AI_SELECTION_RESPONSE_KEY: &str = "terminal-ai-selection-response";
pub const AI_SELECTION_REDACTED_BADGE_KEY: &str = "terminal-ai-selection-redacted";
pub const AI_SELECTION_ERROR_KEY: &str = "terminal-ai-selection-error";
pub const AI_SELECTION_HINT_KEY: &str = "terminal-ai-selection-hint";

/// Returns a stable Rune element key for a fill-only command button inside the selection popover.
pub fn ai_selection_fill_command_btn_key(index: usize) -> String {
    format!("terminal-ai-selection-fill-{index}")
}

/// Actions offered by the lightweight floating terminal selection popover.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AiSelectionPopoverAction {
    /// Inline explanation without leaving the terminal.
    Explain,
    /// Inline fix suggestion without leaving the terminal.
    Fix,
    /// Open/focus the right-drawer AI assistant and attach the selection as a context chip.
    AttachToAssistant,
    /// Dismiss the popover without clearing the selection.
    Close,
}

/// Private UI state for the selection popover's inline AI response.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AiSelectionPopoverUiState {
    pub dismissed: bool,
    pub active_mode: Option<AiSelectionMode>,
    pub loading: bool,
    pub done: bool,
    pub response: String,
    pub commands: Vec<String>,
    pub error: Option<String>,
    pub redacted: bool,
    pub truncated: bool,
}

/// Pre-erased `TxHandler` callbacks wired by Tier 4 for the selection popover actions.
#[derive(Default)]
pub struct AiSelectionPopoverHandlers {
    pub on_explain: Option<TxHandler>,
    pub on_fix: Option<TxHandler>,
    pub on_attach: Option<TxHandler>,
    pub on_close: Option<TxHandler>,
    pub fill_command_handlers: Vec<(String, TxHandler)>,
}

/// Maximum characters rendered inside the inline selection popover response.
pub const MAX_AI_SELECTION_RESPONSE_CHARS: usize = 16_000;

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

/// Returns a stable Rune element key for a specific **Pane**'s SSH user certificate validity badge.
pub fn pane_cert_badge_key(pane_id: PaneId) -> String {
    format!("pane-{}-cert-badge", pane_id.0)
}

/// Returns a stable Rune element key for a specific **Pane**'s title text.
pub fn pane_title_key(pane_id: PaneId) -> String {
    format!("pane-{}-title", pane_id.0)
}

/// Returns a stable Rune element key for a specific **Pane**'s metadata text.
pub fn pane_meta_key(pane_id: PaneId) -> String {
    format!("pane-{}-meta", pane_id.0)
}

/// Returns a stable Rune element key for a specific **Pane**'s read-only lock toggle/status pill.
pub fn pane_readonly_btn_key(pane_id: PaneId) -> String {
    format!("pane-{}-readonly-btn", pane_id.0)
}

pub const VIEWPORT_PAD_X: f32 = 12.0;
pub const VIEWPORT_PAD_Y: f32 = 10.0;

/// Resolves a persisted terminal font family string to a Rune [`Family`], explicitly mapping empty
/// or default values to [`Family::Mono`] (never `Family::intern("")` which returns `Sans`) and
/// appending monospace fallbacks for custom family names.
pub fn resolve_terminal_font_family(font_family: &str) -> Family {
    let trimmed = font_family.trim();
    if trimmed.is_empty()
        || trimmed == "默认等宽"
        || trimmed.eq_ignore_ascii_case("default")
        || trimmed.eq_ignore_ascii_case("mono")
    {
        return Family::Mono;
    }
    if trimmed.eq_ignore_ascii_case("system-mono") || trimmed.eq_ignore_ascii_case("systemmono") {
        return Family::SystemMono;
    }
    let has_mono_fallback = trimmed.split(',').any(|part| {
        part.trim()
            .trim_matches(['"', '\''])
            .eq_ignore_ascii_case("monospace")
    });
    let spec = if has_mono_fallback {
        trimmed.to_owned()
    } else {
        format!("{trimmed}, \"Cascadia Mono\", \"Consolas\", \"SF Mono\", monospace")
    };
    Family::try_intern(&spec).unwrap_or(Family::Mono)
}

fn terminal_mono_style(appearance: &TerminalAppearanceSettings, cell_h: f32) -> TextStyle {
    TextStyle::new(f32::from(appearance.font_size), 400.0)
        .family(resolve_terminal_font_family(&appearance.font_family))
        .lh(cell_h)
}

fn measure_cell_metrics(appearance: &TerminalAppearanceSettings) -> (f32, f32) {
    let cell_h = appearance.cell_height_pt();
    let cell_w = rune::text::advance("M", terminal_mono_style(appearance, cell_h)).max(4.0);
    (cell_w, cell_h)
}

/// Renders an isolated, read-only terminal snapshot grid (for offline `.cast` session replay)
/// with TrueColor, CJK alignment, and cursor rendering, with zero PTY or host callbacks.
pub fn render_readonly_snapshot(
    snapshot: &RenderSnapshot,
    appearance: &TerminalAppearanceSettings,
    tokens: &EnvironmentTokens,
) -> El {
    render_readonly_snapshot_fitted(snapshot, appearance, tokens, None)
}

/// Computes `(font_pt, cell_w, cell_h)` for a read-only terminal snapshot so that when
/// `max_frame_size` is provided, the rendered `cols × rows` grid plus frame padding/border fits
/// strictly inside the available viewport without overflowing.
pub fn compute_readonly_snapshot_metrics(
    cols: u16,
    rows: usize,
    appearance: &TerminalAppearanceSettings,
    max_frame_size: Option<(f32, f32)>,
) -> (f32, f32, f32) {
    const FRAME_PAD_X: f32 = 22.0; // px(10.0) * 2 + 2px border
    const FRAME_PAD_Y: f32 = 18.0; // py(8.0) * 2 + 2px border
    const MIN_FONT_PT: f32 = 4.5;

    let mut base_appearance = appearance.clone();
    base_appearance.font_size = base_appearance.font_size.clamp(10, 13);
    let base_font = f32::from(base_appearance.font_size);
    let (base_cell_w, base_cell_h) = measure_cell_metrics(&base_appearance);
    let family = resolve_terminal_font_family(&base_appearance.font_family);

    let Some((max_w, max_h)) = max_frame_size else {
        return (base_font, base_cell_w, base_cell_h);
    };

    let avail_w = (max_w - FRAME_PAD_X).max(120.0);
    let avail_h = (max_h - FRAME_PAD_Y).max(80.0);
    let cols_f = f32::from(cols.max(1));
    let rows_f = rows.max(1) as f32;
    let natural_w = cols_f * base_cell_w;
    let natural_h = rows_f * base_cell_h;
    let scale = (avail_w / natural_w).min(avail_h / natural_h).min(1.0);
    if scale >= 0.999 {
        return (base_font, base_cell_w, base_cell_h);
    }

    let mut font_pt = (base_font * scale).clamp(MIN_FONT_PT, base_font);
    let mut cell_h = (base_cell_h * (font_pt / base_font)).max(6.0);
    let style = TextStyle::new(font_pt, 400.0).family(family).lh(cell_h);
    let mut cell_w = rune::text::advance("M", style).max(2.5);

    // One refinement pass in case font metrics round wider than linear scaling.
    let fitted_w = cols_f * cell_w;
    let fitted_h = rows_f * cell_h;
    if fitted_w > avail_w || fitted_h > avail_h {
        let refine = (avail_w / fitted_w).min(avail_h / fitted_h).min(1.0);
        font_pt = (font_pt * refine).clamp(MIN_FONT_PT, base_font);
        cell_h = (cell_h * refine).max(5.0);
        let refined_style = TextStyle::new(font_pt, 400.0).family(family).lh(cell_h);
        cell_w = rune::text::advance("M", refined_style)
            .min(avail_w / cols_f)
            .max(2.0);
    }

    (font_pt, cell_w, cell_h)
}

/// Renders an isolated, read-only terminal snapshot grid optionally auto-fitted within
/// `max_frame_size` (`(max_w, max_h)` in logical px) so large `.cast` recordings never overflow
/// their host modal.
pub fn render_readonly_snapshot_fitted(
    snapshot: &RenderSnapshot,
    appearance: &TerminalAppearanceSettings,
    tokens: &EnvironmentTokens,
    max_frame_size: Option<(f32, f32)>,
) -> El {
    let rows_len = snapshot.grid.rows.len().max(1);
    let (font_pt, cell_w, cell_h) =
        compute_readonly_snapshot_metrics(snapshot.cols, rows_len, appearance, max_frame_size);
    let family = resolve_terminal_font_family(&appearance.font_family);
    let mono_style = TextStyle::new(font_pt, 400.0).family(family).lh(cell_h);

    let default_bg = snapshot.grid.default_bg;
    let default_fg = snapshot.grid.default_fg;
    let has_grid_palette = default_bg != Rgb::new(0, 0, 0) || default_fg != Rgb::new(0, 0, 0);
    let bg_fill = if has_grid_palette {
        rgb_to_color(default_bg)
    } else {
        tokens.terminal_bg
    };
    let fallback_fg = if has_grid_palette {
        rgb_to_color(default_fg)
    } else {
        tokens.terminal_fg
    };
    let is_light_surface = is_light_color(bg_fill);

    let row_style = RowRenderStyle {
        cell_w,
        cell_h,
        default_bg,
        has_grid_palette,
        is_light_surface,
        mono_style,
        fallback_fg,
        accent_color: tokens.accent_border,
    };

    let replay_pane_id = PaneId(u64::MAX - 1);
    let grid_w = (f32::from(snapshot.cols.max(1)) * cell_w).ceil();
    let grid_h = (rows_len as f32 * cell_h).ceil();

    let mut rows_col = col().key("cast-replay-terminal-grid").w(grid_w).h(grid_h);

    for (row_idx, vrow) in snapshot.grid.rows.iter().enumerate() {
        rows_col = rows_col.child(render_terminal_row(
            replay_pane_id,
            row_idx,
            vrow,
            &row_style,
            RowOverlays::default(),
        ));
    }

    let mut canvas_box = el()
        .key("cast-replay-terminal-surface")
        .size(grid_w, grid_h)
        .clip_soft(0.0)
        .child(rows_col);

    let cursor = snapshot.grid.cursor;
    if cursor.visible && cursor.in_viewport {
        let cursor_color = snapshot
            .grid
            .cursor_color
            .map(rgb_to_color)
            .unwrap_or(tokens.cursor_color);
        canvas_box = canvas_box.child(render_cursor(
            replay_pane_id,
            cursor,
            cell_w,
            cell_h,
            false,
            cursor_color,
        ));
    }

    el().key("cast-replay-terminal-frame")
        .px(10.0)
        .py(8.0)
        .radius(8.0)
        .fill(bg_fill)
        .border(1.0, tokens.border_hairline)
        .clip_soft(8.0)
        .child(canvas_box)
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

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum SelectionGranularity {
    #[default]
    Char,
    Word,
    Line,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WordCellClass {
    Whitespace,
    Word,
    Punctuation,
}

/// Active OS input method (IME) preedit composition state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImeComposition {
    pub text: String,
    pub cursor_range: Option<(usize, usize)>,
}

/// Bundled optional callbacks and input element for the in-terminal Find bar.
#[derive(Default)]
pub struct FindBarActions {
    pub on_prev: Option<TxHandler>,
    pub on_next: Option<TxHandler>,
    pub on_toggle_case: Option<TxHandler>,
    pub on_toggle_regex: Option<TxHandler>,
    pub on_close: Option<TxHandler>,
    pub find_input_el: Option<El>,
}

/// Pre-erased optional callbacks for the quiet 27px **Pane** micro-header controls (`ADR-0003`).
#[derive(Default)]
pub struct PaneHeaderActions {
    pub is_split: bool,
    pub is_zoomed: bool,
    pub broadcast_selected: bool,
    pub broadcast_has_prod: bool,
    pub recording_elapsed_secs: Option<u64>,
    pub read_only_locked: bool,
    pub write_unlock_remaining_secs: Option<u64>,
    pub rtt_label: Option<String>,
    pub jump_label: Option<String>,
    pub cert_summary: Option<SshCertSummary>,
    pub on_toggle_broadcast: Option<TxHandler>,
    pub on_toggle_recording: Option<TxHandler>,
    pub on_toggle_read_only_lock: Option<TxHandler>,
    pub on_find: Option<TxHandler>,
    pub on_clear: Option<TxHandler>,
    pub on_split: Option<TxHandler>,
    pub on_zoom: Option<TxHandler>,
    pub on_close: Option<TxHandler>,
    pub on_context_menu: Option<TxHandler>,
    pub on_find_prev: Option<TxHandler>,
    pub on_find_next: Option<TxHandler>,
    pub on_find_toggle_case: Option<TxHandler>,
    pub on_find_toggle_regex: Option<TxHandler>,
    pub on_find_close: Option<TxHandler>,
    pub find_input_el: Option<El>,
    pub on_copy_last_command_output: Option<TxHandler>,
    pub on_toggle_last_command_fold: Option<TxHandler>,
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
    appearance: TerminalAppearanceSettings,
    cell_w: f32,
    cell_h: f32,
    last_viewport_size: Option<(f32, f32)>,
    requested_cols: u16,
    requested_rows: u16,
    requested_pixel_w: u16,
    requested_pixel_h: u16,
    viewport_origin: [f32; 2],
    scroll_offset: usize,
    selection: Option<TerminalSelection>,
    selection_granularity: SelectionGranularity,
    selection_base_range: Option<(GridPos, GridPos)>,
    drag_moved: bool,
    remote_mouse_button: Option<MouseButton>,
    last_reported_mouse_cell: Option<(usize, u16)>,
    ime_preedit: Option<ImeComposition>,
    hovered_cell: Option<(usize, u16)>,
    hovered_link: Option<DetectedLink>,
    plugin_hover_row: Option<usize>,
    plugin_hover_card: Option<PluginHoverCardProjection>,
    hover_card_hovered: bool,
    bell_count: u64,
    backpressure_drops: u64,
    find_open: bool,
    find_input_focused: bool,
    find_query: String,
    find_edit: TextEdit,
    find_case_sensitive: bool,
    find_regex: bool,
    ai_popover: AiSelectionPopoverUiState,
}

impl TerminalSurfaceState {
    pub fn new(pane_id: PaneId) -> Self {
        Self::with_initial_state(pane_id, true, true)
    }

    /// Creates a Pane UI state with explicit initial visibility and focus (used when restoring
    /// multi-Tab / split layouts where background Tabs start hidden).
    pub fn with_initial_state(pane_id: PaneId, visible: bool, focused: bool) -> Self {
        Self::with_initial_state_and_appearance(
            pane_id,
            visible,
            focused,
            TerminalAppearanceSettings::default(),
        )
    }

    /// Creates a Pane UI state initialized with explicit visibility, focus, and persisted
    /// [`TerminalAppearanceSettings`].
    pub fn with_initial_state_and_appearance(
        pane_id: PaneId,
        visible: bool,
        focused: bool,
        appearance: TerminalAppearanceSettings,
    ) -> Self {
        let appearance = appearance.normalized();
        let (cell_w, cell_h) = measure_cell_metrics(&appearance);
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
            appearance,
            cell_w,
            cell_h,
            last_viewport_size: None,
            requested_cols: 80,
            requested_rows: 24,
            requested_pixel_w: 0,
            requested_pixel_h: 0,
            viewport_origin: [0.0, 0.0],
            scroll_offset: 0,
            selection: None,
            selection_granularity: SelectionGranularity::Char,
            selection_base_range: None,
            drag_moved: false,
            remote_mouse_button: None,
            last_reported_mouse_cell: None,
            ime_preedit: None,
            hovered_cell: None,
            hovered_link: None,
            plugin_hover_row: None,
            plugin_hover_card: None,
            hover_card_hovered: false,
            bell_count: 0,
            backpressure_drops: 0,
            find_open: false,
            find_input_focused: false,
            find_query: String::new(),
            find_edit: TextEdit::default(),
            find_case_sensitive: false,
            find_regex: false,
            ai_popover: AiSelectionPopoverUiState::default(),
        }
    }

    pub fn find_open(&self) -> bool {
        self.find_open
    }

    /// Returns `true` when the find bar is open and its input owns keyboard focus (preventing
    /// terminal typing leakage while allowing clicks back into the terminal to type normally).
    pub fn is_find_capturing(&self) -> bool {
        self.find_open && self.find_input_focused
    }

    pub fn set_find_input_focused(&mut self, focused: bool) {
        self.find_input_focused = self.find_open && focused;
    }

    pub fn set_find_open(&mut self, open: bool) {
        self.find_open = open;
        self.find_input_focused = open;
        if !open {
            self.find_query.clear();
            self.find_edit.replace_text("");
        }
    }

    pub fn find_query(&self) -> &str {
        &self.find_query
    }

    pub fn find_edit(&self) -> &TextEdit {
        &self.find_edit
    }

    pub fn find_edit_mut(&mut self) -> &mut TextEdit {
        &mut self.find_edit
    }

    pub fn sync_find_from_edit(&mut self) {
        self.find_query = self.find_edit.text.clone();
    }

    pub fn set_find_query(&mut self, q: String) {
        self.find_query = q;
        self.find_edit.replace_text(&self.find_query);
    }

    pub fn push_find_char(&mut self, text: &str) {
        for ch in text.chars() {
            if !ch.is_control() {
                self.find_query.push(ch);
            }
        }
        self.find_edit.replace_text(&self.find_query);
    }

    pub fn pop_find_char(&mut self) -> bool {
        let popped = self.find_query.pop().is_some();
        if popped {
            self.find_edit.replace_text(&self.find_query);
        }
        popped
    }

    pub fn find_case_sensitive(&self) -> bool {
        self.find_case_sensitive
    }

    pub fn toggle_find_case_sensitive(&mut self) {
        self.find_case_sensitive = !self.find_case_sensitive;
    }

    pub fn find_regex(&self) -> bool {
        self.find_regex
    }

    pub fn toggle_find_regex(&mut self) {
        self.find_regex = !self.find_regex;
    }

    fn emit_search_command(&self, host: &mut dyn TerminalHost) {
        if !self.find_open || self.find_query.is_empty() {
            host.push_command(AppCommand::ClearPaneSearch {
                pane_id: self.pane_id,
            });
        } else {
            host.push_command(AppCommand::SearchPaneScrollback {
                pane_id: self.pane_id,
                query: self.find_query.clone(),
                case_sensitive: self.find_case_sensitive,
                regex: self.find_regex,
            });
        }
    }

    /// Phase 3 (`React`): opens the find bar, marks its input focused, and re-runs any existing
    /// non-empty query in the VT Worker.
    pub fn react_open_find(&mut self, host: &mut dyn TerminalHost) -> bool {
        let was_open = self.find_open;
        let was_focused = self.find_input_focused;
        self.find_open = true;
        self.find_input_focused = true;
        if !self.find_query.is_empty() {
            self.emit_search_command(host);
        }
        !was_open || !was_focused
    }

    /// Phase 3 (`React`): closes the find bar, clears the query, and emits `ClearPaneSearch`.
    pub fn react_close_find(&mut self, host: &mut dyn TerminalHost) -> bool {
        if !self.find_open && self.find_query.is_empty() && self.snapshot.search.is_none() {
            return false;
        }
        self.set_find_open(false);
        self.snapshot.search = None;
        host.push_command(AppCommand::ClearPaneSearch {
            pane_id: self.pane_id,
        });
        true
    }

    /// Phase 3 (`React`): sets the find query and dispatches full-scrollback search (or clear).
    pub fn react_set_find_query(&mut self, query: String, host: &mut dyn TerminalHost) -> bool {
        if self.find_query == query {
            return false;
        }
        self.set_find_query(query);
        if self.find_query.is_empty() {
            self.snapshot.search = None;
        }
        self.emit_search_command(host);
        true
    }

    /// Phase 3 (`React`): syncs `find_query` from the native Rune `TextEdit` and dispatches search.
    pub fn react_sync_find_from_edit(&mut self, host: &mut dyn TerminalHost) -> bool {
        let next = self.find_edit.text.clone();
        if self.find_query == next {
            return false;
        }
        self.find_query = next;
        if self.find_query.is_empty() {
            self.snapshot.search = None;
        }
        self.emit_search_command(host);
        true
    }

    /// Phase 3 (`React`): appends printable characters to the find query and dispatches search.
    pub fn react_push_find_char(&mut self, text: &str, host: &mut dyn TerminalHost) -> bool {
        let prev_len = self.find_query.len();
        self.push_find_char(text);
        if self.find_query.len() == prev_len {
            return false;
        }
        self.emit_search_command(host);
        true
    }

    /// Phase 3 (`React`): pops the last character from the find query and dispatches search/clear.
    pub fn react_pop_find_char(&mut self, host: &mut dyn TerminalHost) -> bool {
        if !self.pop_find_char() {
            return false;
        }
        if self.find_query.is_empty() {
            self.snapshot.search = None;
        }
        self.emit_search_command(host);
        true
    }

    /// Phase 3 (`React`): toggles case-sensitive matching (`Aa`) and re-runs active search.
    pub fn react_toggle_find_case_sensitive(&mut self, host: &mut dyn TerminalHost) -> bool {
        self.toggle_find_case_sensitive();
        if self.find_open && !self.find_query.is_empty() {
            self.emit_search_command(host);
        }
        true
    }

    /// Phase 3 (`React`): toggles regex matching (`.*`) and re-runs active search.
    pub fn react_toggle_find_regex(&mut self, host: &mut dyn TerminalHost) -> bool {
        self.toggle_find_regex();
        if self.find_open && !self.find_query.is_empty() {
            self.emit_search_command(host);
        }
        true
    }

    /// Phase 3 (`React`): steps to the next (`delta > 0`) or previous (`delta < 0`) match across
    /// the full scrollback buffer.
    pub fn react_find_step(&mut self, delta: i32, host: &mut dyn TerminalHost) -> bool {
        if !self.find_open || self.find_query.is_empty() || delta == 0 {
            return false;
        }
        host.push_command(AppCommand::NavigatePaneSearch {
            pane_id: self.pane_id,
            delta,
        });
        true
    }

    /// Latest full-scrollback search snapshot published by the VT Worker.
    pub fn search_snapshot(&self) -> Option<&SearchSnapshot> {
        self.snapshot.search.as_ref()
    }

    /// Returns total match count across scrollback + active screen from the VT Worker snapshot.
    pub fn find_match_count(&self) -> usize {
        if !self.find_open || self.find_query.is_empty() {
            return 0;
        }
        self.snapshot
            .search
            .as_ref()
            .map_or(0, |search| search.total_matches)
    }

    /// Returns the 0-indexed active match index from the VT Worker snapshot, if any.
    pub fn find_active_match(&self) -> Option<usize> {
        if !self.find_open || self.find_query.is_empty() {
            return None;
        }
        self.snapshot
            .search
            .as_ref()
            .and_then(|search| search.active_index)
    }

    /// Returns the concise Simplified Chinese regex error from the VT Worker snapshot, if any.
    pub fn find_error(&self) -> Option<&str> {
        if !self.find_open || self.find_query.is_empty() {
            return None;
        }
        self.snapshot
            .search
            .as_ref()
            .and_then(|search| search.error.as_deref())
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

    /// Summary of the most recently completed OSC 133 command output block, if any.
    pub fn last_command_block(&self) -> Option<&CommandBlockSummary> {
        self.snapshot.last_command_block.as_ref()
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

    pub fn appearance(&self) -> &TerminalAppearanceSettings {
        &self.appearance
    }

    /// Updates local terminal appearance and recalculates `(cell_w, cell_h)` without emitting a
    /// resize command. Returns `true` when appearance changed.
    pub fn set_appearance(&mut self, appearance: TerminalAppearanceSettings) -> bool {
        let normalized = appearance.normalized();
        if self.appearance == normalized {
            return false;
        }
        let (cell_w, cell_h) = measure_cell_metrics(&normalized);
        self.appearance = normalized;
        self.cell_w = cell_w;
        self.cell_h = cell_h;
        true
    }

    /// Phase 3 (`React`): applies updated terminal typography/cursor/color settings, recalculates
    /// `(cell_w, cell_h)`, and emits `AppCommand::ResizePane` when this Pane has already observed
    /// a real layout viewport size (guarding against pre-layout `1x1` resizes).
    pub fn react_apply_appearance(
        &mut self,
        appearance: TerminalAppearanceSettings,
        host: &mut dyn TerminalHost,
    ) -> bool {
        let prev_metrics = (self.cell_w, self.cell_h);
        if !self.set_appearance(appearance) {
            return false;
        }
        let metrics_changed = (self.cell_w - prev_metrics.0).abs() > f32::EPSILON
            || (self.cell_h - prev_metrics.1).abs() > f32::EPSILON;
        if metrics_changed && let Some((w, h)) = self.last_viewport_size {
            let _ = self.react_viewport_resize(w, h, host);
        }
        true
    }

    pub fn scroll_offset(&self) -> usize {
        self.scroll_offset
    }

    pub fn selection(&self) -> Option<TerminalSelection> {
        self.selection
    }

    pub fn clear_selection(&mut self) -> bool {
        self.drag_moved = false;
        self.selection_granularity = SelectionGranularity::Char;
        self.selection_base_range = None;
        self.ai_popover = AiSelectionPopoverUiState::default();
        self.selection.take().is_some()
    }

    /// Returns the selection popover's inline AI response state.
    pub fn ai_popover_state(&self) -> &AiSelectionPopoverUiState {
        &self.ai_popover
    }

    /// Returns `true` when a completed, non-dismissed text selection should show the floating
    /// `解释 / 修复` popover.
    pub fn ai_popover_visible(&self) -> bool {
        self.selection.is_some_and(|sel| !sel.active_drag) && !self.ai_popover.dismissed
    }

    /// Programmatically sets a completed selection (used by deterministic headless scenes).
    pub fn set_selection_for_scene(&mut self, anchor: GridPos, focus: GridPos) {
        self.drag_moved = true;
        self.selection_granularity = SelectionGranularity::Char;
        self.selection_base_range = None;
        self.ai_popover = AiSelectionPopoverUiState::default();
        self.selection = Some(TerminalSelection {
            anchor,
            focus,
            active_drag: false,
        });
    }

    /// Dismisses the selection popover without clearing the selection.
    pub fn dismiss_ai_popover(&mut self) -> bool {
        if self.ai_popover.dismissed {
            false
        } else {
            self.ai_popover.dismissed = true;
            true
        }
    }

    /// Clears inline AI popover content and hides it (for example, on **Vault** lock) so remote
    /// command explanations never linger in memory across lock/unlock transitions.
    pub fn reset_ai_popover(&mut self) {
        self.ai_popover = AiSelectionPopoverUiState {
            dismissed: true,
            ..AiSelectionPopoverUiState::default()
        };
    }

    /// Phase 3 (`React`): handles a selection popover action, emitting an extraction command to
    /// obtain the selected text from the VT Worker (never sends PTY bytes).
    pub fn react_ai_selection_action(
        &mut self,
        action: AiSelectionPopoverAction,
        host: &mut dyn TerminalHost,
    ) -> bool {
        let Some(sel) = self.selection else {
            return false;
        };
        match action {
            AiSelectionPopoverAction::Close => self.dismiss_ai_popover(),
            AiSelectionPopoverAction::Explain | AiSelectionPopoverAction::Fix => {
                let (mode, purpose) = if action == AiSelectionPopoverAction::Explain {
                    (AiSelectionMode::Explain, SelectionExtractPurpose::AiExplain)
                } else {
                    (AiSelectionMode::Fix, SelectionExtractPurpose::AiFix)
                };
                self.ai_popover = AiSelectionPopoverUiState {
                    active_mode: Some(mode),
                    loading: true,
                    ..AiSelectionPopoverUiState::default()
                };
                host.push_command(AppCommand::ExtractSelection {
                    pane_id: self.pane_id,
                    start: sel.start(),
                    end: sel.end(),
                    purpose,
                });
                true
            }
            AiSelectionPopoverAction::AttachToAssistant => {
                host.push_command(AppCommand::ExtractSelection {
                    pane_id: self.pane_id,
                    start: sel.start(),
                    end: sel.end(),
                    purpose: SelectionExtractPurpose::AiAttachToAssistant,
                });
                true
            }
        }
    }

    /// Marks the inline popover request as started in `mode`.
    pub fn ai_popover_begin_request(&mut self, mode: AiSelectionMode) {
        self.ai_popover = AiSelectionPopoverUiState {
            active_mode: Some(mode),
            loading: true,
            ..AiSelectionPopoverUiState::default()
        };
    }

    /// Updates the `prod` redaction indicator for the inline popover.
    pub fn ai_popover_set_redacted(&mut self, redacted: bool) {
        self.ai_popover.redacted = redacted;
    }

    /// Appends one streamed inline explanation/fix delta (bounded).
    pub fn ai_popover_push_delta(&mut self, text: &str) -> bool {
        if text.is_empty() {
            return false;
        }
        let remaining = MAX_AI_SELECTION_RESPONSE_CHARS
            .saturating_sub(self.ai_popover.response.chars().count());
        if remaining == 0 {
            let changed = !self.ai_popover.truncated;
            self.ai_popover.truncated = true;
            return changed;
        }
        let end = text
            .char_indices()
            .nth(remaining)
            .map_or(text.len(), |(idx, _)| idx);
        let piece = &text[..end];
        if piece.is_empty() {
            return false;
        }
        self.ai_popover.response.push_str(piece);
        if end < text.len() {
            self.ai_popover.truncated = true;
        }
        true
    }

    /// Marks the inline popover response complete with optional fill-only command proposals.
    pub fn ai_popover_finish(&mut self, redacted: bool, commands: Vec<String>, truncated: bool) {
        self.ai_popover.truncated |= truncated;
        self.ai_popover.loading = false;
        self.ai_popover.done = true;
        self.ai_popover.error = None;
        self.ai_popover.redacted = redacted;
        self.ai_popover.commands = commands;
    }

    /// Marks the inline popover request failed with a concise Simplified Chinese message.
    pub fn ai_popover_fail(&mut self, message: impl Into<String>) {
        self.ai_popover.loading = false;
        self.ai_popover.done = false;
        self.ai_popover.error = Some(message.into());
    }

    pub fn has_selection(&self) -> bool {
        self.selection.is_some()
    }

    pub fn selection_range(&self) -> Option<(GridPos, GridPos)> {
        self.selection.map(|sel| (sel.start(), sel.end()))
    }

    /// Returns `true` when mouse events should be forwarded to the remote PTY rather than handled
    /// as local selection or context-menu triggers.
    pub fn should_forward_mouse_event(&self, mods: TerminalModifiers) -> bool {
        self.should_forward_mouse(mods)
    }

    pub fn ime_preedit(&self) -> Option<&ImeComposition> {
        self.ime_preedit.as_ref()
    }

    pub fn hovered_link(&self) -> Option<&DetectedLink> {
        self.hovered_link.as_ref()
    }

    pub fn hovered_cell(&self) -> Option<(usize, u16)> {
        self.hovered_cell
    }

    pub fn hover_card_hovered(&self) -> bool {
        self.hover_card_hovered
    }

    pub fn plugin_hover_card(&self) -> Option<&PluginHoverCardProjection> {
        self.plugin_hover_card.as_ref()
    }

    pub fn plugin_hover_row(&self) -> Option<usize> {
        self.plugin_hover_row
    }

    /// Updates the read-only plugin `HoverCard` projection computed by Tier 4 (`apps/desktop`).
    pub fn set_plugin_hover_card(
        &mut self,
        row: Option<usize>,
        card: Option<PluginHoverCardProjection>,
    ) -> bool {
        let next_row = card.as_ref().and(row);
        if self.plugin_hover_row == next_row && self.plugin_hover_card == card {
            return false;
        }
        self.plugin_hover_row = next_row;
        self.plugin_hover_card = card;
        true
    }

    /// Clears any active plugin `HoverCard` projection.
    pub fn clear_plugin_hover_card(&mut self) -> bool {
        self.set_plugin_hover_card(None, None)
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
        self.record_backpressure_drops(1);
    }

    pub fn record_backpressure_drops(&mut self, count: u64) {
        self.backpressure_drops = self.backpressure_drops.saturating_add(count);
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
            && !(snap.grid.rows.is_empty() && !self.snapshot.grid.rows.is_empty())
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
                VtEffectEvent::CommandFinished {
                    exit_code,
                    duration_ms,
                    command_line,
                } => {
                    host.push_command(AppCommand::NotifyPaneCommandFinished {
                        pane_id: self.pane_id,
                        exit_code,
                        duration_ms,
                        command_line,
                    });
                }
                VtEffectEvent::ClipboardWriteRequested { text, truncated } => {
                    host.push_command(AppCommand::HandleOsc52ClipboardWrite {
                        pane_id: self.pane_id,
                        text,
                        truncated,
                    });
                }
                VtEffectEvent::ClipboardReadRequested { request_id } => {
                    host.push_command(AppCommand::HandleOsc52ClipboardRead {
                        pane_id: self.pane_id,
                        request_id: Some(request_id),
                    });
                }
                VtEffectEvent::ClipboardReadBlocked => {
                    host.push_command(AppCommand::HandleOsc52ClipboardRead {
                        pane_id: self.pane_id,
                        request_id: None,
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
            self.hovered_cell = None;
            self.hovered_link = None;
            self.plugin_hover_row = None;
            self.plugin_hover_card = None;
            self.hover_card_hovered = false;
        }
        host.push_command(AppCommand::SetPaneVisibility {
            pane_id: self.pane_id,
            visible,
        });
        true
    }

    /// Phase 3 (`React`): routes a logical key press through the 4-layer `Bind` pipeline
    /// (`WindowAccelerator -> BeforePlugins -> (Plugins) -> AfterPlugins -> Global`) using
    /// `DEFAULT_BINDS`.
    pub fn react_key(
        &mut self,
        key: &TerminalKey,
        mods: TerminalModifiers,
        host: &mut dyn TerminalHost,
    ) -> bool {
        self.react_key_with_binds(DEFAULT_BINDS, key, mods, host)
    }

    /// Phase 3 (`React`): routes a logical key press through the 4-layer `Bind` pipeline using an
    /// explicit effective bind table (e.g. `app_kernel::effective_binds(&overrides)`).
    ///
    /// While focused, only bindings marked `takes_from_pane = true` are intercepted; every other
    /// keystroke (including `Ctrl+C` and `Ctrl+R`) passes losslessly to the remote PTY.
    pub fn react_key_with_binds(
        &mut self,
        binds: &[Bind],
        key: &TerminalKey,
        mods: TerminalModifiers,
        host: &mut dyn TerminalHost,
    ) -> bool {
        match route_key_layered(binds, key, mods, self.focused, |_, _| false) {
            KeyRouteOutcome::Bound { action, .. } => self.execute_bind_action(action, host),
            KeyRouteOutcome::PluginConsumed | KeyRouteOutcome::Unhandled => false,
            KeyRouteOutcome::PassToTerminal => {
                let Some(bytes) = KeyEncoder::encode(key, mods) else {
                    return false;
                };
                let _ = self.scroll_to_bottom(host);
                self.hovered_cell = None;
                self.hovered_link = None;
                self.plugin_hover_row = None;
                self.plugin_hover_card = None;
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
            BindAction::LockVault => {
                host.push_command(AppCommand::LockVault);
                true
            }
            BindAction::ZoomIn => {
                host.push_command(AppCommand::ZoomTerminal(TerminalZoomOp::In));
                true
            }
            BindAction::ZoomOut => {
                host.push_command(AppCommand::ZoomTerminal(TerminalZoomOp::Out));
                true
            }
            BindAction::ZoomReset => {
                host.push_command(AppCommand::ZoomTerminal(TerminalZoomOp::Reset));
                true
            }
            BindAction::JumpPrevPrompt => {
                host.push_command(AppCommand::JumpPanePrompt {
                    pane_id: self.pane_id,
                    delta: -1,
                });
                true
            }
            BindAction::JumpNextPrompt => {
                host.push_command(AppCommand::JumpPanePrompt {
                    pane_id: self.pane_id,
                    delta: 1,
                });
                true
            }
            BindAction::CopyLastCommandOutput => {
                host.push_command(AppCommand::CopyLastCommandOutput {
                    pane_id: self.pane_id,
                });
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
        self.react_pointer_down_clicks(x_pt, y_pt, button, mods, 1, host)
    }

    /// Phase 3 (`React`): handles pointer press with click count (`1` char, `2` word, `3+` wrapped
    /// logical line), preserving remote `MouseTrackingMode` unless `Shift` override is held.
    pub fn react_pointer_down_clicks(
        &mut self,
        x_pt: f32,
        y_pt: f32,
        button: MouseButton,
        mods: TerminalModifiers,
        clicks: u32,
        host: &mut dyn TerminalHost,
    ) -> bool {
        if self.should_forward_mouse(mods) {
            let (vrow, col) = self.point_to_viewport_cell(x_pt, y_pt);
            self.hovered_cell = None;
            self.hovered_link = None;
            self.plugin_hover_row = None;
            self.plugin_hover_card = None;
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
            match clicks {
                0 | 1 => self.react_pointer_select_start(x_pt, y_pt),
                2 => self.react_pointer_select_word_start(x_pt, y_pt),
                _ => self.react_pointer_select_line_start(x_pt, y_pt),
            }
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
            self.hovered_cell = None;
            let cleared_hover = self.hovered_link.take().is_some() | self.clear_plugin_hover_card();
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

    fn classify_cell_for_word(text: &str) -> WordCellClass {
        let Some(first) = text.chars().next() else {
            return WordCellClass::Whitespace;
        };
        if first.is_whitespace() {
            WordCellClass::Whitespace
        } else if first.is_alphanumeric() || matches!(first, '_' | '-' | '.' | '/' | '~') {
            WordCellClass::Word
        } else {
            WordCellClass::Punctuation
        }
    }

    fn word_range_at_viewport_cell(&self, vrow: usize, col: u16) -> (GridPos, GridPos) {
        let top = self.viewport_top_screen_row();
        let screen_row = top + vrow;
        let Some(row) = self.snapshot.grid.rows.get(vrow) else {
            let pos = GridPos {
                row: screen_row,
                col,
            };
            return (pos, pos);
        };
        if row.cells.is_empty() {
            let pos = GridPos {
                row: screen_row,
                col,
            };
            return (pos, pos);
        }
        let mut idx = usize::from(col).min(row.cells.len() - 1);
        if row.cells[idx].width == CellWidth::WideTail && idx > 0 {
            idx -= 1;
        }
        let target_class = Self::classify_cell_for_word(&row.cells[idx].text);

        let mut start_idx = idx;
        while start_idx > 0 {
            let mut prev = start_idx - 1;
            if row.cells[prev].width == CellWidth::WideTail && prev > 0 {
                prev -= 1;
            }
            if Self::classify_cell_for_word(&row.cells[prev].text) == target_class {
                start_idx = prev;
            } else {
                break;
            }
        }

        let mut end_idx = idx;
        if row.cells[end_idx].width == CellWidth::Wide && end_idx + 1 < row.cells.len() {
            end_idx += 1;
        }
        while end_idx + 1 < row.cells.len() {
            let next = end_idx + 1;
            if Self::classify_cell_for_word(&row.cells[next].text) == target_class {
                end_idx = next;
                if row.cells[end_idx].width == CellWidth::Wide && end_idx + 1 < row.cells.len() {
                    end_idx += 1;
                }
            } else {
                break;
            }
        }

        (
            GridPos {
                row: screen_row,
                col: start_idx.min(usize::from(u16::MAX)) as u16,
            },
            GridPos {
                row: screen_row,
                col: end_idx.min(usize::from(u16::MAX)) as u16,
            },
        )
    }

    fn logical_line_range_at_viewport_row(&self, vrow: usize) -> (GridPos, GridPos) {
        let top = self.viewport_top_screen_row();
        let rows = &self.snapshot.grid.rows;
        if rows.is_empty() {
            let max_col = self.snapshot.cols.saturating_sub(1);
            return (
                GridPos {
                    row: top + vrow,
                    col: 0,
                },
                GridPos {
                    row: top + vrow,
                    col: max_col,
                },
            );
        }
        let clamped_vrow = vrow.min(rows.len() - 1);
        let mut start_vrow = clamped_vrow;
        while start_vrow > 0 && rows[start_vrow - 1].wrapped {
            start_vrow -= 1;
        }
        let mut end_vrow = clamped_vrow;
        while end_vrow + 1 < rows.len() && rows[end_vrow].wrapped {
            end_vrow += 1;
        }
        let end_col = rows[end_vrow]
            .cells
            .len()
            .saturating_sub(1)
            .max(usize::from(self.snapshot.cols.saturating_sub(1)))
            .min(usize::from(u16::MAX)) as u16;
        (
            GridPos {
                row: top + start_vrow,
                col: 0,
            },
            GridPos {
                row: top + end_vrow,
                col: end_col,
            },
        )
    }

    /// Phase 3 (`React`): starts a pointer drag selection in full-screen coordinates.
    pub fn react_pointer_select_start(&mut self, x_pt: f32, y_pt: f32) -> bool {
        let pos = self.point_to_screen_pos(x_pt, y_pt);
        self.drag_moved = false;
        self.selection_granularity = SelectionGranularity::Char;
        self.selection_base_range = None;
        self.ai_popover = AiSelectionPopoverUiState::default();
        self.selection = Some(TerminalSelection {
            anchor: pos,
            focus: pos,
            active_drag: true,
        });
        true
    }

    fn react_pointer_select_word_start(&mut self, x_pt: f32, y_pt: f32) -> bool {
        let (vrow, col) = self.point_to_viewport_cell(x_pt, y_pt);
        let (start, end) = self.word_range_at_viewport_cell(vrow, col);
        self.drag_moved = true;
        self.selection_granularity = SelectionGranularity::Word;
        self.selection_base_range = Some((start, end));
        self.ai_popover = AiSelectionPopoverUiState::default();
        self.selection = Some(TerminalSelection {
            anchor: start,
            focus: end,
            active_drag: true,
        });
        true
    }

    fn react_pointer_select_line_start(&mut self, x_pt: f32, y_pt: f32) -> bool {
        let (vrow, _) = self.point_to_viewport_cell(x_pt, y_pt);
        let (start, end) = self.logical_line_range_at_viewport_row(vrow);
        self.drag_moved = true;
        self.selection_granularity = SelectionGranularity::Line;
        self.selection_base_range = Some((start, end));
        self.ai_popover = AiSelectionPopoverUiState::default();
        self.selection = Some(TerminalSelection {
            anchor: start,
            focus: end,
            active_drag: true,
        });
        true
    }

    /// Phase 3 (`React`): extends an active drag selection (survives mid-drag scrolling because
    /// `anchor` is stored in absolute screen coordinates).
    pub fn react_pointer_select_move(&mut self, x_pt: f32, y_pt: f32) -> bool {
        let Some(sel) = self.selection else {
            return false;
        };
        if !sel.active_drag {
            return false;
        }
        let (next_anchor, next_focus) =
            match (self.selection_granularity, self.selection_base_range) {
                (SelectionGranularity::Word, Some((base_start, base_end))) => {
                    let (vrow, col) = self.point_to_viewport_cell(x_pt, y_pt);
                    let (cur_start, cur_end) = self.word_range_at_viewport_cell(vrow, col);
                    (base_start.min(cur_start), base_end.max(cur_end))
                }
                (SelectionGranularity::Line, Some((base_start, base_end))) => {
                    let (vrow, _) = self.point_to_viewport_cell(x_pt, y_pt);
                    let (cur_start, cur_end) = self.logical_line_range_at_viewport_row(vrow);
                    (base_start.min(cur_start), base_end.max(cur_end))
                }
                _ => (sel.anchor, self.point_to_screen_pos(x_pt, y_pt)),
            };
        if sel.anchor != next_anchor || sel.focus != next_focus {
            if let Some(active) = self.selection.as_mut() {
                active.anchor = next_anchor;
                active.focus = next_focus;
            }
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
        if self.selection_granularity != SelectionGranularity::Char {
            let _ = self.react_pointer_select_move(x_pt, y_pt);
            if let Some(sel) = self.selection.as_mut() {
                sel.active_drag = false;
                return true;
            }
            return false;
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
            self.ai_popover = AiSelectionPopoverUiState::default();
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

    /// Phase 3 (`React`): emits `AppCommand::ExtractSelection` for a specific destination
    /// (`Clipboard`, `SearchInFind`, or `SaveAsSnippet`).
    pub fn react_extract_selection(
        &mut self,
        purpose: SelectionExtractPurpose,
        host: &mut dyn TerminalHost,
    ) -> bool {
        let Some(sel) = self.selection else {
            return false;
        };
        host.push_command(AppCommand::ExtractSelection {
            pane_id: self.pane_id,
            start: sel.start(),
            end: sel.end(),
            purpose,
        });
        true
    }

    /// Phase 3 (`React`): updates hovered cell and built-in interactive link (URL / file path /
    /// error location). External plugin `HoverCard` recognition is evaluated centrally by Tier 4
    /// (`apps/desktop`) whenever `(pane_id, snapshot_revision, row, col)` changes.
    pub fn react_pointer_hover(&mut self, x_pt: f32, y_pt: f32) -> bool {
        if self.selection.is_some_and(|s| s.active_drag) {
            self.hovered_cell = None;
            let cleared_link = self.hovered_link.take().is_some();
            let cleared_plugin = self.clear_plugin_hover_card();
            return cleared_link || cleared_plugin;
        }
        let (vrow_idx, col) = self.point_to_viewport_cell(x_pt, y_pt);
        self.hovered_cell = Some((vrow_idx, col));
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

    /// Phase 3 (`React`): clears hovered link and plugin `HoverCard` when pointer leaves the
    /// viewport (unless the pointer is currently over the card itself).
    pub fn react_pointer_leave(&mut self) -> bool {
        if self.hover_card_hovered {
            return false;
        }
        self.hovered_cell = None;
        let cleared_link = self.hovered_link.take().is_some();
        let cleared_plugin = self.clear_plugin_hover_card();
        cleared_link || cleared_plugin
    }

    /// Phase 3 (`React`): executes a safe action button from the active plugin `HoverCard`,
    /// routing through `AppCommand::ExecutePluginSafeAction` (`ADR-0003`, Red Line #6).
    pub fn react_plugin_hover_action(
        &mut self,
        action_id: &str,
        host: &mut dyn TerminalHost,
    ) -> bool {
        let Some(card) = self.plugin_hover_card.as_ref() else {
            return false;
        };
        let Some(act) = card.actions.iter().find(|a| a.id == action_id) else {
            return false;
        };
        host.push_command(AppCommand::ExecutePluginSafeAction {
            pane_id: Some(self.pane_id),
            plugin_id: card.plugin_id.clone(),
            action: act.action.clone(),
        });
        true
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
        self.hovered_cell = None;
        self.hovered_link = None;
        self.plugin_hover_row = None;
        self.plugin_hover_card = None;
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
        if width_pt > VIEWPORT_PAD_X * 2.0 && height_pt > VIEWPORT_PAD_Y * 2.0 {
            self.last_viewport_size = Some((width_pt, height_pt));
        }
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
    /// Builds the quiet 27px micro Pane header bar matching the OpenCode Minimal design spec.
    pub fn build_header(&self, summary: &PaneSummary, tokens: &EnvironmentTokens) -> El {
        self.build_header_with_actions(summary, tokens, PaneHeaderActions::default())
    }

    /// Builds the quiet 27px micro Pane header bar with compact SVG icon actions and optional
    /// right-click context menu handler.
    pub fn build_header_with_actions(
        &self,
        summary: &PaneSummary,
        tokens: &EnvironmentTokens,
        mut actions: PaneHeaderActions,
    ) -> El {
        let host_style = TextStyle::new(11.5, 500.0).mono();
        let badge_style = TextStyle::new(9.5, 600.0).mono();
        let meta_style = TextStyle::new(10.5, 400.0).mono();

        let pane_badge = EnvironmentTokens::badge_for(summary.environment, tokens.dark);

        let env_dot = el()
            .key(format!("pane-{}-env-dot", self.pane_id.0))
            .size(6.0, 6.0)
            .radius(3.0)
            .fill(pane_badge.dot);

        let title_label = text(summary.host_label.clone())
            .key(pane_title_key(self.pane_id))
            .font(host_style)
            .color(if self.focused {
                tokens.terminal_fg
            } else {
                tokens.fg_secondary
            })
            .truncate()
            .shrink();

        let (badge_text, badge_bg, badge_fg) = if summary.is_local_shell() {
            ("本地终端", tokens.active_bg, tokens.terminal_fg)
        } else {
            (pane_badge.label, pane_badge.bg, pane_badge.fg)
        };
        let environment_badge = el()
            .key(pane_env_badge_key(self.pane_id))
            .px(5.0)
            .py(1.5)
            .radius(3.0)
            .fill(badge_bg)
            .child(text(badge_text).font(badge_style).color(badge_fg));

        let mut left_group = row()
            .gap(6.0)
            .items_center()
            .grow(1.0)
            .min_w(0.0)
            .clip_soft(0.0)
            .child(env_dot)
            .child(title_label)
            .child(environment_badge);

        let mut lock_handler = actions.on_toggle_read_only_lock.take();
        if actions.read_only_locked
            && let Some(on_lock) = lock_handler.take()
        {
            let (lock_label, lock_bg, lock_fg, lock_a11y, lock_icon) =
                match actions.write_unlock_remaining_secs {
                    Some(secs) => (
                        format!("临时解锁 {:02}:{:02}", secs / 60, secs % 60),
                        tokens.warn_bg,
                        tokens.warn_fg,
                        format!(
                            "只读锁定已临时解锁，剩余 {:02}:{:02}（点击重新锁定）",
                            secs / 60,
                            secs % 60
                        ),
                        &icons::LOCK_OPEN,
                    ),
                    None => (
                        "只读".to_owned(),
                        tokens.err_bg,
                        tokens.err_fg,
                        "只读锁定已开启（点击解除）".to_owned(),
                        &icons::LOCK,
                    ),
                };
            left_group = left_group.child(
                el().key(pane_readonly_btn_key(self.pane_id))
                    .role("button")
                    .label(lock_a11y)
                    .h(20.0)
                    .px(6.0)
                    .radius(4.0)
                    .gap(4.0)
                    .items_center()
                    .justify_center()
                    .fill(lock_bg)
                    .hover_fill(tokens.hover_bg)
                    .on_press(on_lock)
                    .child(icon(lock_icon, 10.5).color(lock_fg))
                    .child(
                        text(lock_label)
                            .font(TextStyle::new(9.5, 600.0).mono())
                            .color(lock_fg)
                            .single_line(),
                    ),
            );
        }

        if actions.broadcast_selected {
            let (bc_bg, bc_fg) = if actions.broadcast_has_prod {
                (tokens.err_bg, tokens.err_fg)
            } else {
                (tokens.switch_on_bg.alpha(0.18), tokens.switch_on_bg)
            };
            left_group = left_group.child(
                el().key(format!("pane-{}-broadcast-pill", self.pane_id.0))
                    .px(5.0)
                    .py(1.5)
                    .radius(3.0)
                    .fill(bc_bg)
                    .child(text("广播").font(badge_style).color(bc_fg)),
            );
        }

        if let Some(cert) = actions.cert_summary.as_ref() {
            let (cert_bg, cert_fg) = match cert.validity {
                SshCertValidity::Valid { .. } => (tokens.ok_bg, tokens.ok_fg),
                SshCertValidity::ExpiringSoon { .. } => (tokens.warn_bg, tokens.warn_fg),
                SshCertValidity::NotYetValid { .. } | SshCertValidity::Expired { .. } => {
                    (tokens.err_bg, tokens.err_fg)
                }
            };
            let cert_a11y = format!(
                "{} · 适用用户：{}",
                cert.status_badge_label(),
                cert.principals_display()
            );
            left_group = left_group.child(
                el().key(pane_cert_badge_key(self.pane_id))
                    .label(cert_a11y)
                    .px(5.0)
                    .py(1.5)
                    .radius(3.0)
                    .fill(cert_bg)
                    .child(
                        text(cert.pane_header_badge_label())
                            .font(badge_style)
                            .color(cert_fg)
                            .single_line(),
                    ),
            );
        }

        if let Some(jump) = actions.jump_label.as_deref().filter(|j| !j.is_empty()) {
            left_group = left_group.child(
                text(format!("via {jump}"))
                    .font(meta_style)
                    .color(tokens.fg_muted)
                    .truncate()
                    .shrink(),
            );
        }

        let scroll_text = if self.scroll_offset > 0 {
            format!(" -{}/{}", self.scroll_offset, self.snapshot.scrollback_len)
        } else {
            String::new()
        };
        let rtt_or_dims = if let Some(rtt) = actions.rtt_label.as_deref() {
            format!("{rtt}{scroll_text}")
        } else {
            let cwd_text = summary.cwd.as_deref().unwrap_or("~");
            format!("{cwd_text}{scroll_text}")
        };
        let meta_label = el().max_w(116.0).min_w(0.0).clip_soft(0.0).child(
            text(rtt_or_dims)
                .key(pane_meta_key(self.pane_id))
                .font(meta_style)
                .color(tokens.fg_muted)
                .truncate(),
        );

        let ghost_icon_btn = |key: String,
                              label: &'static str,
                              ic: &'static rune::Icon,
                              active: bool,
                              handler: Option<TxHandler>| {
            let mut btn = el()
                .key(key)
                .role("button")
                .label(label)
                .size(20.0, 20.0)
                .radius(4.0)
                .items_center()
                .justify_center()
                .fill(if active {
                    tokens.active_bg
                } else {
                    Color::TRANSPARENT
                })
                .hover_fill(tokens.hover_bg)
                .child(icon(ic, 12.0).color(if active {
                    tokens.terminal_fg
                } else {
                    tokens.fg_muted
                }));
            if let Some(h) = handler {
                btn = btn.on_press(h);
            }
            btn
        };

        let mut right_group = row().gap(3.0).items_center();
        if !actions.read_only_locked {
            right_group = right_group.child(meta_label);
        }
        if !actions.read_only_locked
            && let Some(on_lock) = lock_handler
        {
            right_group = right_group.child(ghost_icon_btn(
                pane_readonly_btn_key(self.pane_id),
                "锁定为只读",
                &icons::LOCK,
                false,
                Some(on_lock),
            ));
        }

        if let Some(on_rec) = actions.on_toggle_recording {
            let is_rec = actions.recording_elapsed_secs.is_some();
            let rec_label = match actions.recording_elapsed_secs {
                Some(secs) => format!("REC {:02}:{:02}", secs / 60, secs % 60),
                None => "录制".to_owned(),
            };
            let rec_btn = el()
                .key(format!("pane-{}-record-btn", self.pane_id.0))
                .role("button")
                .label(if is_rec {
                    "停止会话录制 (.cast)"
                } else {
                    "开始会话录制 (.cast)"
                })
                .h(20.0)
                .px(6.0)
                .radius(4.0)
                .gap(4.0)
                .items_center()
                .justify_center()
                .fill(if is_rec {
                    tokens.err_bg
                } else {
                    Color::TRANSPARENT
                })
                .hover_fill(if is_rec {
                    tokens.err_bg
                } else {
                    tokens.hover_bg
                })
                .on_press(on_rec)
                .child(el().size(6.0, 6.0).radius(3.0).fill(if is_rec {
                    Color::srgb(0xEF4444)
                } else {
                    tokens.fg_muted
                }))
                .child(
                    text(rec_label)
                        .font(TextStyle::new(9.5, if is_rec { 600.0 } else { 500.0 }).mono())
                        .color(if is_rec {
                            tokens.err_fg
                        } else {
                            tokens.fg_muted
                        })
                        .single_line(),
                );
            right_group = right_group.child(rec_btn);
        }
        if let Some(on_bc) = actions.on_toggle_broadcast {
            let bc_active = actions.broadcast_selected;
            let bc_btn = el()
                .key(format!("pane-{}-broadcast-btn", self.pane_id.0))
                .role("button")
                .label("切换多窗格广播输入")
                .h(20.0)
                .px(6.0)
                .radius(4.0)
                .items_center()
                .justify_center()
                .fill(if bc_active {
                    if actions.broadcast_has_prod {
                        tokens.err_bg
                    } else {
                        tokens.switch_on_bg.alpha(0.18)
                    }
                } else {
                    Color::TRANSPARENT
                })
                .hover_fill(tokens.hover_bg)
                .on_press(on_bc)
                .child(
                    text("广播")
                        .font(TextStyle::new(9.5, if bc_active { 600.0 } else { 500.0 }))
                        .color(if bc_active {
                            if actions.broadcast_has_prod {
                                tokens.err_fg
                            } else {
                                tokens.switch_on_bg
                            }
                        } else {
                            tokens.fg_muted
                        })
                        .single_line(),
                );
            right_group = right_group.child(bc_btn);
        }
        if actions.on_find.is_some() {
            right_group = right_group.child(ghost_icon_btn(
                format!("pane-{}-find-btn", self.pane_id.0),
                "在终端中查找 (Ctrl+Shift+F)",
                &icons::SEARCH,
                self.focused && self.find_open,
                actions.on_find,
            ));
        }
        if actions.on_clear.is_some() {
            right_group = right_group.child(ghost_icon_btn(
                format!("pane-{}-clear-btn", self.pane_id.0),
                "清空输出",
                &icons::TRASH,
                false,
                actions.on_clear,
            ));
        }
        if actions.is_split {
            if actions.on_zoom.is_some() {
                right_group = right_group.child(ghost_icon_btn(
                    format!("pane-{}-zoom-btn", self.pane_id.0),
                    if actions.is_zoomed {
                        "恢复分屏"
                    } else {
                        "最大化窗格"
                    },
                    &icons::MAXIMIZE,
                    actions.is_zoomed,
                    actions.on_zoom,
                ));
            }
            if actions.on_close.is_some() {
                right_group = right_group.child(ghost_icon_btn(
                    format!("pane-{}-close-btn", self.pane_id.0),
                    "关闭窗格",
                    &icons::CLOSE,
                    false,
                    actions.on_close,
                ));
            }
        } else if actions.on_split.is_some() {
            right_group = right_group.child(ghost_icon_btn(
                format!("pane-{}-split-btn", self.pane_id.0),
                "分屏打开",
                &icons::SPLIT_HORIZONTAL,
                false,
                actions.on_split,
            ));
        }

        let mut header_row = row()
            .key(pane_header_key(self.pane_id))
            .w_full()
            .h(27.0)
            .px(10.0)
            .gap(6.0)
            .items_center()
            .fill(tokens.chrome_bg)
            .clip_soft(0.0)
            .child(left_group)
            .child(right_group);

        if let Some(ctx_handler) = actions.on_context_menu {
            header_row = header_row
                .pointer_buttons([PointerButton::Secondary])
                .on_press(ctx_handler);
        }

        col()
            .w_full()
            .child(header_row)
            .child(el().w_full().h(1.0).fill(tokens.border_hairline))
    }

    /// Builds the floating in-terminal Find bar (`Ctrl+Shift+F`) shown beneath the 27px header.
    pub fn build_find_bar(
        &self,
        tokens: &EnvironmentTokens,
        actions: FindBarActions,
    ) -> Option<El> {
        let FindBarActions {
            on_prev,
            on_next,
            on_toggle_case,
            on_toggle_regex,
            on_close,
            find_input_el,
        } = actions;
        if !self.focused || !self.find_open {
            return None;
        }
        let total = self.find_match_count();
        let active_idx = self.find_active_match();
        let regex_error = self.find_error();

        let find_input_el = find_input_el.unwrap_or_else(|| {
            let query_display = if self.find_query.is_empty() {
                "在终端回滚记录中查找 (WARN / ERROR / nginx)...".to_owned()
            } else {
                self.find_query.clone()
            };
            let query_color = if self.find_query.is_empty() {
                tokens.fg_muted
            } else {
                tokens.terminal_fg
            };
            text(query_display)
                .font(TextStyle::new(11.5, 400.0).mono())
                .color(query_color)
                .truncate()
        });

        let status_el = if let Some(err) = regex_error {
            let err_badge = EnvironmentTokens::badge_for(Environment::Prod, tokens.dark);
            el().key(TERMINAL_FIND_STATUS_KEY)
                .px(6.0)
                .py(1.5)
                .radius(4.0)
                .fill(err_badge.bg)
                .child(
                    text(err.to_owned())
                        .font(TextStyle::new(10.5, 500.0))
                        .color(err_badge.fg),
                )
        } else {
            let status_copy = if self.find_query.is_empty() {
                String::new()
            } else if total == 0 {
                "无匹配".to_owned()
            } else {
                let current = active_idx.map_or(1, |idx| idx.saturating_add(1).min(total));
                format!("{current} / {total}")
            };
            let status_color = if !self.find_query.is_empty() && total == 0 {
                tokens.fg_secondary
            } else {
                tokens.fg_muted
            };
            text(status_copy)
                .key(TERMINAL_FIND_STATUS_KEY)
                .font(TextStyle::new(10.5, 400.0).mono())
                .color(status_color)
        };

        let make_nav_btn = |key: &'static str,
                            label: &'static str,
                            ic: &'static rune::Icon,
                            h: Option<TxHandler>| {
            let mut btn = el()
                .key(key)
                .role("button")
                .label(label)
                .size(20.0, 20.0)
                .radius(4.0)
                .items_center()
                .justify_center()
                .hover_fill(tokens.hover_bg)
                .child(icon(ic, 12.0).color(if total > 0 {
                    tokens.fg_secondary
                } else {
                    tokens.fg_muted
                }));
            if let Some(handler) = h {
                btn = btn.on_press(handler);
            }
            btn
        };

        let make_toggle =
            |key: &'static str, label: &'static str, active: bool, h: Option<TxHandler>| {
                let mut b =
                    el().key(key)
                        .role("button")
                        .label(label)
                        .px(6.0)
                        .py(2.0)
                        .radius(4.0)
                        .fill(if active {
                            tokens.active_bg
                        } else {
                            Color::TRANSPARENT
                        })
                        .border(1.0, tokens.border_hairline)
                        .hover_fill(tokens.hover_bg)
                        .child(text(label).font(TextStyle::new(10.5, 500.0).mono()).color(
                            if active {
                                tokens.terminal_fg
                            } else {
                                tokens.fg_muted
                            },
                        ));
                if let Some(handler) = h {
                    b = b.on_press(handler);
                }
                b
            };

        let mut close_btn = el()
            .key(TERMINAL_FIND_CLOSE_BTN_KEY)
            .role("button")
            .label("关闭查找")
            .size(20.0, 20.0)
            .radius(4.0)
            .items_center()
            .justify_center()
            .hover_fill(tokens.hover_bg)
            .child(icon(&icons::CLOSE, 11.0).color(tokens.fg_muted));
        if let Some(handler) = on_close {
            close_btn = close_btn.on_press(handler);
        }

        Some(
            col()
                .key(format!("pane-{}-find-bar", self.pane_id.0))
                .w_full()
                .child(
                    row()
                        .w_full()
                        .h(30.0)
                        .px(12.0)
                        .gap(6.0)
                        .items_center()
                        .fill(tokens.elevated_bg)
                        .child(icon(&icons::SEARCH, 13.0).color(tokens.fg_muted))
                        .child(
                            el().key(TERMINAL_FIND_INPUT_KEY)
                                .w(0.0)
                                .grow(1.0)
                                .min_w(0.0)
                                .child(find_input_el),
                        )
                        .child(status_el)
                        .child(make_nav_btn(
                            TERMINAL_FIND_PREV_BTN_KEY,
                            "上一个匹配 (Shift+Enter)",
                            &icons::CHEVRON_UP,
                            on_prev,
                        ))
                        .child(make_nav_btn(
                            TERMINAL_FIND_NEXT_BTN_KEY,
                            "下一个匹配 (Enter)",
                            &icons::CHEVRON_DOWN,
                            on_next,
                        ))
                        .child(make_toggle(
                            TERMINAL_FIND_CASE_BTN_KEY,
                            "Aa",
                            self.find_case_sensitive,
                            on_toggle_case,
                        ))
                        .child(make_toggle(
                            TERMINAL_FIND_REGEX_BTN_KEY,
                            ".*",
                            self.find_regex,
                            on_toggle_regex,
                        ))
                        .child(close_btn),
                )
                .child(el().w_full().h(1.0).fill(tokens.border_strong)),
        )
    }

    /// Builds the Rune GPU terminal viewport element from the cached `RenderSnapshot`.
    ///
    /// Returns the viewport `El` (keyed as `VIEWPORT_KEY`) so `apps/desktop` can attach
    /// platform layout/wheel/drag/pointer/focus handlers without introducing generics in Tier 2.
    pub fn build_viewport(&self, tokens: &EnvironmentTokens) -> El {
        let mono_style = terminal_mono_style(&self.appearance, self.cell_h);
        let preset_palette = self.appearance.color_scheme.palette();
        let default_fg = self.snapshot.grid.default_fg;
        let default_bg = self.snapshot.grid.default_bg;
        let has_grid_palette = default_fg != Rgb::default() || default_bg != Rgb::default();
        let bg_fill = if has_grid_palette {
            rgb_to_color(default_bg)
        } else if self.appearance.color_scheme == TerminalColorScheme::DefaultDark {
            tokens.terminal_bg
        } else {
            rgb_to_color(preset_palette.bg)
        };
        let fallback_fg = if has_grid_palette {
            rgb_to_color(default_fg)
        } else if self.appearance.color_scheme == TerminalColorScheme::DefaultDark {
            tokens.terminal_fg
        } else {
            rgb_to_color(preset_palette.fg)
        };
        let is_light_surface = is_light_color(bg_fill);

        let viewport_top = self.viewport_top_screen_row();
        let max_col = usize::from(self.snapshot.cols.saturating_sub(1));
        let sel_ordered = self.selection.map(|s| (s.start(), s.end()));

        let row_style = RowRenderStyle {
            cell_w: self.cell_w,
            cell_h: self.cell_h,
            default_bg,
            has_grid_palette,
            is_light_surface,
            mono_style,
            fallback_fg,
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
                .map(|link| (usize::from(link.start_col), usize::from(link.end_col)))
                .or_else(|| {
                    self.plugin_hover_card
                        .as_ref()
                        .filter(|_| self.plugin_hover_row == Some(row_idx))
                        .map(|card| (usize::from(card.start_col), usize::from(card.end_col)))
                });

            let highlight_spans = self
                .row_highlights
                .get(row_idx)
                .map_or(&[][..], Vec::as_slice);
            let search_spans = self
                .snapshot
                .search
                .as_ref()
                .and_then(|s| s.visible_row_matches.get(row_idx))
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
                    search_spans,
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

        let mut cursor = self.snapshot.grid.cursor;
        if !has_grid_palette {
            cursor.shape = self.appearance.cursor_style.to_vt_cursor_shape();
        }
        if cursor.visible && cursor.in_viewport {
            let cursor_color = self
                .snapshot
                .grid
                .cursor_color
                .map(rgb_to_color)
                .unwrap_or_else(|| {
                    if self.appearance.color_scheme == TerminalColorScheme::DefaultDark {
                        tokens.cursor_color
                    } else {
                        rgb_to_color(preset_palette.cursor)
                    }
                });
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

    /// Appends the active link and/or trusted external plugin `HoverCard` (if any) into
    /// `overlay_layer`, anchored to the hovered token's window-point rect.
    pub fn build_hover_card_overlay(
        &self,
        tokens: &EnvironmentTokens,
        handlers: HoverCardHandlers,
        overlay_layer: &mut Vec<El>,
    ) {
        let anchor_span = if let Some(link) = self.hovered_link.as_ref() {
            Some((link.row, link.start_col, link.end_col))
        } else if let (Some(row), Some(card)) =
            (self.plugin_hover_row, self.plugin_hover_card.as_ref())
        {
            Some((row, card.start_col, card.end_col))
        } else {
            None
        };
        let Some((row, start_col, end_col)) = anchor_span else {
            return;
        };
        let x = self.viewport_origin[0] + VIEWPORT_PAD_X + f32::from(start_col) * self.cell_w;
        let y = self.viewport_origin[1] + VIEWPORT_PAD_Y + (row as f32) * self.cell_h;
        let cols = end_col.saturating_sub(start_col).saturating_add(1);
        let w = f32::from(cols) * self.cell_w;
        build_link_hover_card_overlay(
            self.hovered_link.as_ref(),
            self.plugin_hover_card.as_ref(),
            [x, y, w, self.cell_h],
            pane_viewport_key(self.pane_id),
            tokens,
            handlers,
            overlay_layer,
        );
    }

    /// Builds the lightweight floating AI selection action popover (`解释 / 修复` +
    /// `引入到右侧助手`) into `overlay_layer` when a completed terminal selection is active.
    pub fn build_ai_selection_popover_overlay(
        &self,
        tokens: &EnvironmentTokens,
        handlers: AiSelectionPopoverHandlers,
        overlay_layer: &mut Vec<El>,
    ) {
        if !self.ai_popover_visible() {
            return;
        }
        let Some(sel) = self.selection else {
            return;
        };
        let end = sel.end();
        let viewport_top = self.viewport_top_screen_row();
        let max_row = self.snapshot.rows.saturating_sub(1) as usize;
        let vrow = end.row.saturating_sub(viewport_top).min(max_row);
        let max_col = self.snapshot.cols.saturating_sub(1);
        let end_col = end.col.min(max_col);
        let x = self.viewport_origin[0] + VIEWPORT_PAD_X + f32::from(end_col) * self.cell_w;
        let y = self.viewport_origin[1] + VIEWPORT_PAD_Y + (vrow as f32) * self.cell_h;
        let anchor_rect = [x, y, self.cell_w.max(4.0), self.cell_h.max(8.0)];

        let AiSelectionPopoverHandlers {
            on_explain,
            on_fix,
            on_attach,
            on_close,
            mut fill_command_handlers,
        } = handlers;

        let state = &self.ai_popover;
        let mut header_row = row()
            .w_full()
            .gap(8.0)
            .items_center()
            .child(
                el().size(22.0, 22.0)
                    .radius(6.0)
                    .fill(tokens.active_bg)
                    .border(1.0, tokens.border_hairline)
                    .items_center()
                    .justify_center()
                    .child(icon(&icons::AI_ASSISTANT, 12.0).color(tokens.switch_on_bg)),
            )
            .child(
                text("AI 助手")
                    .key(AI_SELECTION_POPOVER_TITLE_KEY)
                    .font(TextStyle::new(12.5, 600.0))
                    .color(tokens.terminal_fg)
                    .single_line(),
            )
            .child(el().size(3.0, 3.0).radius(1.5).fill(tokens.fg_muted))
            .child(
                text("选中文本")
                    .font(TextStyle::new(10.5, 400.0))
                    .color(tokens.fg_muted)
                    .single_line(),
            )
            .child(spacer());
        if let Some(close) = on_close {
            header_row = header_row.child(
                el().key(AI_SELECTION_CLOSE_BTN_KEY)
                    .role("button")
                    .label("关闭")
                    .size(22.0, 22.0)
                    .radius(5.0)
                    .items_center()
                    .justify_center()
                    .hover_fill(tokens.hover_bg)
                    .on_press(close)
                    .child(icon(&icons::CLOSE, 11.0).color(tokens.fg_muted)),
            );
        }

        let active_mode_index = match state.active_mode {
            Some(AiSelectionMode::Explain) => 0,
            Some(AiSelectionMode::Fix) => 1,
            None => 0,
        };
        let indicator_visible = state.active_mode.is_some();
        let mut mode_group = row()
            .key("terminal-ai-selection-modes")
            .w(0.0)
            .grow(1.0)
            .min_w(0.0)
            .h(30.0)
            .px(2.0)
            .py(2.0)
            .gap(2.0)
            .radius(7.0)
            .fill(tokens.chrome_bg)
            .border(1.0, tokens.border_hairline)
            .items_center()
            .equal_columns(2)
            .child(
                el().h(24.0)
                    .radius(5.0)
                    .fill(tokens.active_bg)
                    .opacity(if indicator_visible { 1.0 } else { 0.0 })
                    .motion(tokens.kit.motion.control)
                    .a11y_hidden()
                    .grid_cell(active_mode_index),
            );
        let mode_btn = |key: &'static str,
                        label: &'static str,
                        handler: Option<TxHandler>,
                        index: usize,
                        active: bool| {
            let mut btn = el()
                .key(key)
                .role("tab")
                .label(label)
                .h(24.0)
                .px(10.0)
                .radius(5.0)
                .items_center()
                .justify_center()
                .fill(Color::TRANSPARENT)
                .hover_fill(if active {
                    Color::TRANSPARENT
                } else {
                    tokens.hover_bg
                })
                .grid_cell(index)
                .child(
                    text(label)
                        .font(TextStyle::new(11.5, if active { 600.0 } else { 500.0 }))
                        .color(if active {
                            tokens.terminal_fg
                        } else {
                            tokens.fg_secondary
                        })
                        .single_line(),
                );
            if let Some(h) = handler {
                btn = btn.on_press(h);
            }
            btn
        };
        mode_group = mode_group
            .child(mode_btn(
                AI_SELECTION_EXPLAIN_BTN_KEY,
                "解释",
                on_explain,
                0,
                state.active_mode == Some(AiSelectionMode::Explain),
            ))
            .child(mode_btn(
                AI_SELECTION_FIX_BTN_KEY,
                "修复",
                on_fix,
                1,
                state.active_mode == Some(AiSelectionMode::Fix),
            ));

        let mut attach_btn = el()
            .key(AI_SELECTION_ATTACH_BTN_KEY)
            .role("button")
            .label("引入到右侧助手")
            .h(30.0)
            .px(10.0)
            .gap(6.0)
            .radius(6.0)
            .items_center()
            .fill(tokens.active_bg)
            .border(1.0, tokens.border_strong)
            .hover_fill(tokens.hover_bg)
            .child(icon(&icons::AI_ASSISTANT, 12.0).color(tokens.fg_secondary))
            .child(
                text("引入到右侧助手")
                    .font(TextStyle::new(11.5, 500.0))
                    .color(tokens.terminal_fg)
                    .single_line(),
            );
        if let Some(handler) = on_attach {
            attach_btn = attach_btn.on_press(handler);
        }

        let actions = row()
            .w_full()
            .min_w(0.0)
            .gap(8.0)
            .items_center()
            .child(mode_group)
            .child(attach_btn);

        let mut body = col()
            .key(AI_SELECTION_POPOVER_BODY_KEY)
            .w_full()
            .min_w(0.0)
            .gap(9.0)
            .px(12.0)
            .py(11.0)
            .child(header_row)
            .child(actions);

        if state.redacted {
            body = body.child(
                row()
                    .key(AI_SELECTION_REDACTED_BADGE_KEY)
                    .w_full()
                    .gap(6.0)
                    .items_center()
                    .px(7.0)
                    .py(4.0)
                    .radius(5.0)
                    .fill(tokens.warn_bg)
                    .border(1.0, tokens.warn_fg.alpha(0.25))
                    .child(icon(&icons::SHIELD, 11.0).color(tokens.warn_fg))
                    .child(
                        text("生产环境上下文已脱敏")
                            .font(TextStyle::new(10.0, 600.0))
                            .color(tokens.warn_fg)
                            .single_line(),
                    ),
            );
        }
        if state.loading {
            body = body.child(
                row()
                    .w_full()
                    .gap(8.0)
                    .items_center()
                    .px(9.0)
                    .py(7.0)
                    .radius(6.0)
                    .fill(tokens.chrome_bg)
                    .child(rune_kit::Spinner::new().size(12.0).build(&tokens.kit))
                    .child(
                        text(format!(
                            "正在生成{}建议…",
                            state
                                .active_mode
                                .unwrap_or(AiSelectionMode::Explain)
                                .label()
                        ))
                        .font(TextStyle::new(11.5, 400.0))
                        .color(tokens.fg_secondary),
                    ),
            );
        }
        if let Some(error) = state.error.as_deref() {
            body = body.child(
                row()
                    .key(AI_SELECTION_ERROR_KEY)
                    .w_full()
                    .px(9.0)
                    .py(7.0)
                    .radius(6.0)
                    .fill(tokens.err_bg)
                    .border(1.0, tokens.err_fg.alpha(0.25))
                    .child(
                        text(error.to_owned())
                            .font(TextStyle::new(11.0, 500.0).lh(16.0))
                            .color(tokens.err_fg)
                            .w(0.0)
                            .grow(1.0)
                            .min_w(0.0)
                            .wrap(),
                    ),
            );
        }
        if !state.response.is_empty() {
            let mut resp_box = col()
                .key(AI_SELECTION_RESPONSE_KEY)
                .w_full()
                .min_w(0.0)
                .max_h(180.0)
                .px(10.0)
                .py(8.0)
                .gap(4.0)
                .radius(6.0)
                .fill(tokens.chrome_bg)
                .border(1.0, tokens.border_hairline)
                .scroll(ScrollSpec { stick_bottom: true })
                .child(
                    text(state.response.clone())
                        .font(TextStyle::new(11.5, 400.0).lh(17.5))
                        .color(tokens.terminal_fg)
                        .w_full()
                        .wrap(),
                );
            if state.truncated {
                resp_box = resp_box.child(
                    text("（回复已达到显示长度上限，后续内容已截断）")
                        .font(TextStyle::new(10.5, 500.0).lh(15.0))
                        .color(tokens.warn_fg)
                        .w_full()
                        .wrap(),
                );
            }
            body = body.child(resp_box);
        }
        if !state.commands.is_empty() {
            let mut commands_col = col()
                .key("terminal-ai-selection-commands")
                .w_full()
                .min_w(0.0)
                .gap(6.0);
            for (idx, command) in state.commands.iter().enumerate() {
                let handler = fill_command_handlers
                    .iter()
                    .position(|(cmd, _)| cmd == command)
                    .map(|pos| fill_command_handlers.remove(pos).1);
                let mut row_el = row()
                    .w_full()
                    .min_w(0.0)
                    .gap(8.0)
                    .items_center()
                    .px(8.0)
                    .py(6.0)
                    .radius(6.0)
                    .fill(tokens.chrome_bg)
                    .border(1.0, tokens.border_hairline)
                    .child(
                        text(command.clone())
                            .font(TextStyle::new(10.5, 400.0).mono())
                            .color(tokens.terminal_fg)
                            .w(0.0)
                            .grow(1.0)
                            .min_w(0.0)
                            .truncate(),
                    );
                if let Some(handler) = handler {
                    row_el = row_el.child(
                        el().key(ai_selection_fill_command_btn_key(idx))
                            .role("button")
                            .label("填入命令行")
                            .h(24.0)
                            .px(9.0)
                            .radius(5.0)
                            .items_center()
                            .justify_center()
                            .fill(tokens.active_bg)
                            .border(1.0, tokens.border_strong)
                            .hover_fill(tokens.hover_bg)
                            .on_press(handler)
                            .child(
                                text("填入命令行")
                                    .font(TextStyle::new(10.5, 600.0))
                                    .color(tokens.terminal_fg)
                                    .single_line(),
                            ),
                    );
                }
                commands_col = commands_col.child(row_el);
            }
            body = body.child(commands_col).child(
                text("仅填入命令行，不会自动执行")
                    .key(AI_SELECTION_HINT_KEY)
                    .font(TextStyle::new(10.0, 400.0))
                    .color(tokens.fg_muted),
            );
        }

        rune_kit::Popover::new(AI_SELECTION_POPOVER_KEY)
            .content_key(AI_SELECTION_POPOVER_KEY)
            .anchor_rect(anchor_rect)
            .boundary(pane_viewport_key(self.pane_id))
            .placement(rune_kit::Placement::Bottom)
            .gutter(8.0)
            .arrow(true)
            .arrow_size(6.0)
            .padding(0.0)
            .min_width(320.0)
            .max_width(420.0)
            .width(360.0)
            .surface_fill(tokens.elevated_bg)
            .open(true)
            .label("终端选区 AI 操作")
            .child(body)
            .build_overlay(&tokens.kit, overlay_layer);
    }

    /// Composes the complete flush Pane frame (27px micro-header + viewport) styled with
    /// `EnvironmentTokens`.
    pub fn build_pane_frame(
        &self,
        summary: &PaneSummary,
        tokens: &EnvironmentTokens,
        viewport: El,
    ) -> El {
        self.build_pane_frame_with_chrome(
            summary,
            tokens,
            viewport,
            PaneHeaderActions::default(),
            None,
        )
    }

    /// Builds a compact status/folding pill for long completed OSC 133 command output blocks
    /// (`>= 12` lines or actively folded) with one-click copy and fold/expand toggles.
    pub fn build_command_block_bar(
        &self,
        tokens: &EnvironmentTokens,
        on_copy_output: Option<TxHandler>,
        on_toggle_fold: Option<TxHandler>,
    ) -> Option<El> {
        let block = self.snapshot.last_command_block.as_ref()?;
        if block.output_lines == 0 || (!block.folded && block.output_lines < 12) {
            return None;
        }
        let exit_ok = block.exit_code.is_none_or(|c| c == 0);
        let (badge_bg, badge_fg, badge_text) = match block.exit_code {
            Some(0) => (tokens.ok_bg, tokens.ok_fg, "退出 0".to_owned()),
            Some(code) => (tokens.err_bg, tokens.err_fg, format!("退出 {code}")),
            None => (tokens.active_bg, tokens.fg_secondary, "已完成".to_owned()),
        };

        let trunc_note = if block.truncated { " · 已截断" } else { "" };
        let summary_text = if block.folded {
            match block.preview_line.as_deref() {
                Some(preview) => format!(
                    "已折叠上次命令输出（{} 行{trunc_note}）：{preview}",
                    block.output_lines
                ),
                None => format!(
                    "已折叠上次命令输出（{} 行{trunc_note}）",
                    block.output_lines
                ),
            }
        } else {
            format!("上次命令输出 {} 行{trunc_note}", block.output_lines)
        };

        let mut bar = row()
            .key(format!("pane-{}-cmd-block-bar", self.pane_id.0))
            .w_full()
            .h(26.0)
            .px(10.0)
            .gap(8.0)
            .items_center()
            .fill(tokens.elevated_bg)
            .child(
                el().px(5.0).py(1.0).radius(3.0).fill(badge_bg).child(
                    text(badge_text)
                        .font(TextStyle::new(9.5, 600.0).mono())
                        .color(badge_fg)
                        .single_line(),
                ),
            )
            .child(
                text(summary_text)
                    .font(TextStyle::new(10.5, 400.0).mono())
                    .color(if exit_ok {
                        tokens.fg_secondary
                    } else {
                        tokens.err_fg
                    })
                    .truncate()
                    .shrink(),
            );

        if let Some(on_copy) = on_copy_output {
            bar = bar.child(
                el().key(format!("pane-{}-cmd-block-copy-btn", self.pane_id.0))
                    .role("button")
                    .label("复制上一条命令输出")
                    .h(19.0)
                    .px(7.0)
                    .radius(4.0)
                    .items_center()
                    .justify_center()
                    .fill(tokens.chrome_bg)
                    .border(1.0, tokens.border_hairline)
                    .hover_fill(tokens.hover_bg)
                    .on_press(on_copy)
                    .child(
                        text("复制输出")
                            .font(TextStyle::new(10.0, 500.0))
                            .color(tokens.terminal_fg)
                            .single_line(),
                    ),
            );
        }
        if let Some(on_fold) = on_toggle_fold {
            bar = bar.child(
                el().key(format!("pane-{}-cmd-block-fold-btn", self.pane_id.0))
                    .role("button")
                    .label(if block.folded {
                        "展开上次命令输出"
                    } else {
                        "折叠上次命令输出"
                    })
                    .h(19.0)
                    .px(7.0)
                    .radius(4.0)
                    .items_center()
                    .justify_center()
                    .fill(if block.folded {
                        tokens.active_bg
                    } else {
                        Color::TRANSPARENT
                    })
                    .border(1.0, tokens.border_hairline)
                    .hover_fill(tokens.hover_bg)
                    .on_press(on_fold)
                    .child(
                        text(if block.folded { "展开" } else { "折叠" })
                            .font(TextStyle::new(10.0, 500.0))
                            .color(tokens.fg_secondary)
                            .single_line(),
                    ),
            );
        }

        Some(
            col()
                .w_full()
                .child(bar)
                .child(el().w_full().h(1.0).fill(tokens.border_hairline)),
        )
    }

    /// Composes the complete flush Pane frame with header actions, optional in-terminal find bar,
    /// and optional top inline banner (e.g. reconnecting / auto-expect / connected-fresh).
    pub fn build_pane_frame_with_chrome(
        &self,
        summary: &PaneSummary,
        tokens: &EnvironmentTokens,
        viewport: El,
        mut actions: PaneHeaderActions,
        inline_banner: Option<El>,
    ) -> El {
        let is_split = actions.is_split;
        let on_copy_last_command_output = actions.on_copy_last_command_output.take();
        let on_toggle_last_command_fold = actions.on_toggle_last_command_fold.take();
        let find_actions = FindBarActions {
            on_prev: actions.on_find_prev.take(),
            on_next: actions.on_find_next.take(),
            on_toggle_case: actions.on_find_toggle_case.take(),
            on_toggle_regex: actions.on_find_toggle_regex.take(),
            on_close: actions.on_find_close.take(),
            find_input_el: actions.find_input_el.take(),
        };

        let pane_badge = EnvironmentTokens::badge_for(summary.environment, tokens.dark);
        let (border_w, border_color) = if actions.broadcast_selected {
            if actions.broadcast_has_prod {
                (2.0, Color::srgb(0xEF4444))
            } else {
                (2.0, tokens.switch_on_bg)
            }
        } else if self.focused {
            match summary.environment {
                Environment::Prod => (tokens.focused_pane_border_width, tokens.focused_pane_border),
                Environment::Staging => {
                    (tokens.focused_pane_border_width, tokens.focused_pane_border)
                }
                Environment::Dev if is_split => (1.0, tokens.border_strong),
                Environment::Dev => (0.0, Color::TRANSPARENT),
            }
        } else {
            (1.0, tokens.unfocused_pane_border)
        };

        let highlight_focus_ring = actions.broadcast_selected
            || (self.focused
                && matches!(
                    summary.environment,
                    Environment::Prod | Environment::Staging
                ));

        let mut frame = col()
            .key(pane_frame_key(self.pane_id))
            .w_full()
            .h_full()
            .min_w(0.0)
            .min_h(0.0)
            .fill(if highlight_focus_ring {
                border_color
            } else {
                tokens.terminal_bg
            })
            .clip_soft(0.0);

        if border_w > 0.0 {
            frame = frame.border(border_w, border_color);
        }
        if highlight_focus_ring {
            frame = frame.px(border_w).py(border_w);
        }

        let mut inner = col()
            .key(format!("pane-{}-inner", self.pane_id.0))
            .w_full()
            .grow(1.0)
            .min_w(0.0)
            .min_h(0.0)
            .fill(tokens.terminal_bg)
            .clip_soft(0.0);

        // Subtle 2px top red tint on unfocused Prod split panes so production stays recognizable.
        if is_split && !self.focused && summary.environment == Environment::Prod {
            inner = inner.child(
                el().key(format!("pane-{}-unfocused-prod-stripe", self.pane_id.0))
                    .w_full()
                    .h(2.0)
                    .fill(pane_badge.dot.alpha(0.35)),
            );
        }

        inner = inner.child(self.build_header_with_actions(summary, tokens, actions));

        if let Some(find_bar) = self.build_find_bar(tokens, find_actions) {
            inner = inner.child(find_bar);
        }
        if let Some(cmd_block_bar) = self.build_command_block_bar(
            tokens,
            on_copy_last_command_output,
            on_toggle_last_command_fold,
        ) {
            inner = inner.child(cmd_block_bar);
        }
        if let Some(banner) = inline_banner {
            inner = inner.child(banner);
        }
        frame.child(inner.child(viewport))
    }
}
