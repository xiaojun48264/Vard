//! Tier-2 terminal surface feature crate.
//!
//! Enforces ADR-0003:
//! - Zero horizontal Cargo dependencies on other `features/*` crates.
//! - Privately owns `TerminalSurfaceState`.
//! - Calls host capabilities exclusively through `&mut dyn TerminalHost` (non-generic).

#![forbid(unsafe_code)]

use app_kernel::{AppCommand, AppEvent, BindAction, PaneId, PaneSummary, TerminalHost, resolve_bind};
use app_kit::EnvironmentTokens;
use rune::{
    Color, El, LineCap, Shape, Span, TextStyle, canvas, col, el, rich, row, spacer, text,
};
use vt_core::{
    CellWidth, CursorShape, CursorSnapshot, KeyEncoder, RenderSnapshot, Rgb, TerminalKey,
    TerminalModifiers, UnderlineStyle, VtEffectEvent,
};

pub const VIEWPORT_KEY: &str = "terminal-viewport";
pub const HEADER_KEY: &str = "terminal-header";
pub const GRID_KEY: &str = "terminal-grid";

const TERMINAL_FONT_SIZE: f32 = 13.0;
const DEFAULT_CELL_H: f32 = 18.0;
const VIEWPORT_PAD_X: f32 = 12.0;
const VIEWPORT_PAD_Y: f32 = 10.0;

fn terminal_mono_style(cell_h: f32) -> TextStyle {
    TextStyle::new(TERMINAL_FONT_SIZE, 400.0).mono().lh(cell_h)
}

fn measure_cell_width(cell_h: f32) -> f32 {
    rune::text::advance("M", terminal_mono_style(cell_h)).max(4.0)
}

struct BgSpan {
    start_col: usize,
    end_col: usize,
    color: Color,
}

/// Private UI state slice owned by `feature-terminal-surface` for one Pane.
#[derive(Debug)]
pub struct TerminalSurfaceState {
    pane_id: PaneId,
    focused: bool,
    visible: bool,
    snapshot: RenderSnapshot,
    cell_w: f32,
    cell_h: f32,
    requested_cols: u16,
    requested_rows: u16,
    requested_pixel_w: u16,
    requested_pixel_h: u16,
    scroll_offset: usize,
    bell_count: u64,
    backpressure_drops: u64,
}

impl TerminalSurfaceState {
    pub fn new(pane_id: PaneId) -> Self {
        let cell_h = DEFAULT_CELL_H;
        let cell_w = measure_cell_width(cell_h);
        Self {
            pane_id,
            focused: true,
            visible: true,
            snapshot: RenderSnapshot {
                cols: 80,
                rows: 24,
                ..RenderSnapshot::default()
            },
            cell_w,
            cell_h,
            requested_cols: 80,
            requested_rows: 24,
            requested_pixel_w: 0,
            requested_pixel_h: 0,
            scroll_offset: 0,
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
    }

    pub fn visible(&self) -> bool {
        self.visible
    }

    pub fn snapshot(&self) -> &RenderSnapshot {
        &self.snapshot
    }

    pub fn scroll_offset(&self) -> usize {
        self.scroll_offset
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
                VtEffectEvent::OutputLine(_) => {}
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
        host.push_command(AppCommand::SetPaneVisibility {
            pane_id: self.pane_id,
            visible,
        });
        true
    }

    /// Phase 3 (`React`): handles a logical key press while respecting `Bind` (`takes_from_pane`)
    /// so terminal keys such as `Ctrl+C` and `Ctrl+R` pass losslessly to the remote PTY while
    /// focused, and unfocused Panes do not leak keystrokes to the PTY.
    pub fn react_key(
        &mut self,
        key: &TerminalKey,
        mods: TerminalModifiers,
        host: &mut dyn TerminalHost,
    ) -> bool {
        if let Some(action) = resolve_bind(key, mods, self.focused) {
            let page = usize::from(self.snapshot.rows.max(1)).saturating_sub(1).max(1);
            match action {
                BindAction::ScrollPageUp => {
                    return self.react_scroll_lines(page as i32, host);
                }
                BindAction::ScrollPageDown => {
                    return self.react_scroll_lines(-(page as i32), host);
                }
                BindAction::ScrollToBottom => {
                    return self.scroll_to_bottom(host);
                }
                BindAction::QuickConnect => return false,
            }
        }

        if !self.focused {
            return false;
        }

        let Some(bytes) = KeyEncoder::encode(key, mods) else {
            return false;
        };

        let _ = self.scroll_to_bottom(host);

        host.push_command(AppCommand::SendPtyBytes {
            pane_id: self.pane_id,
            bytes,
        });
        true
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

        if cols == self.requested_cols
            && rows == self.requested_rows
            && pixel_w == self.requested_pixel_w
            && pixel_h == self.requested_pixel_h
        {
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
    pub fn build_header(&self, summary: &PaneSummary, tokens: &EnvironmentTokens) -> El {
        let header_style = TextStyle::new(12.0, 500.0);
        let badge_style = TextStyle::new(10.5, 700.0).mono();
        let meta_style = TextStyle::new(11.5, 400.0).mono();

        let environment_badge = el()
            .key("pane-environment-badge")
            .px(6.0)
            .py(2.0)
            .radius(4.0)
            .fill(tokens.badge_bg)
            .child(
                text(tokens.badge_label)
                    .font(badge_style)
                    .color(tokens.badge_fg),
            );

        let title_label = text(format!("{} — {}", summary.host_label, summary.title))
            .key("pane-title")
            .font(header_style)
            .color(tokens.terminal_fg);

        let cwd_text = summary.cwd.as_deref().unwrap_or("~");
        let scroll_text = if self.scroll_offset > 0 {
            format!(
                " · SCROLL -{}/{}",
                self.scroll_offset, self.snapshot.scrollback_len
            )
        } else {
            String::new()
        };
        let dims_text = format!(
            "{cwd_text} · {}×{}{scroll_text}",
            self.snapshot.cols, self.snapshot.rows
        );
        let meta_label = text(dims_text)
            .key("pane-meta")
            .font(meta_style)
            .color(tokens.status_fg);

        row()
            .key(HEADER_KEY)
            .w_full()
            .h(32.0)
            .px(12.0)
            .gap(8.0)
            .items_center()
            .fill(tokens.header_bg)
            .child(environment_badge)
            .child(title_label)
            .child(spacer())
            .child(meta_label)
    }

    /// Builds the Rune GPU terminal viewport element from the cached `RenderSnapshot`.
    ///
    /// Returns the viewport `El` (keyed as `VIEWPORT_KEY`) so `apps/desktop` can attach
    /// platform layout/wheel/focus handlers without introducing generics in Tier 2.
    pub fn build_viewport(&self, tokens: &EnvironmentTokens) -> El {
        let mono_style = terminal_mono_style(self.cell_h);
        let default_bg = self.snapshot.grid.default_bg;
        let bg_fill = if default_bg == Rgb::default() {
            tokens.terminal_bg
        } else {
            rgb_to_color(default_bg)
        };

        let mut rows_col = col().key(GRID_KEY).w_full().grow(1.0).min_h(0.0);

        for (row_idx, vrow) in self.snapshot.grid.rows.iter().enumerate() {
            rows_col = rows_col.child(render_terminal_row(
                row_idx,
                vrow,
                self.cell_w,
                self.cell_h,
                default_bg,
                mono_style,
                tokens.terminal_fg,
            ));
        }

        let mut surface = el()
            .key("terminal-surface-canvas")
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
                cursor,
                self.cell_w,
                self.cell_h,
                self.focused,
                cursor_color,
            ));
        }

        col()
            .key(VIEWPORT_KEY)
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

    /// Composes the complete Pane frame (header + viewport) styled with `EnvironmentTokens`.
    pub fn build_pane_frame(
        &self,
        summary: &PaneSummary,
        tokens: &EnvironmentTokens,
        viewport: El,
    ) -> El {
        col()
            .key("terminal-pane-frame")
            .w_full()
            .h_full()
            .min_h(0.0)
            .radius(8.0)
            .border(1.5, tokens.accent_border)
            .fill(tokens.terminal_bg)
            .clip_soft(8.0)
            .child(self.build_header(summary, tokens))
            .child(viewport)
    }
}

fn render_terminal_row(
    row_idx: usize,
    vrow: &vt_core::ViewportRow,
    cell_w: f32,
    cell_h: f32,
    default_bg: Rgb,
    mono_style: TextStyle,
    fallback_fg: Color,
) -> El {
    let mut line_text = String::with_capacity(vrow.cells.len());
    let mut spans = Vec::new();
    let mut bg_spans: Vec<BgSpan> = Vec::new();

    for (col_idx, cell) in vrow.cells.iter().enumerate() {
        if cell.style.bg != default_bg {
            let color = rgb_to_color(cell.style.bg);
            if let Some(last) = bg_spans.last_mut()
                && last.end_col == col_idx
                && last.color == color
            {
                last.end_col = col_idx + 1;
            } else {
                bg_spans.push(BgSpan {
                    start_col: col_idx,
                    end_col: col_idx + 1,
                    color,
                });
            }
        }

        if matches!(cell.width, CellWidth::WideTail | CellWidth::SpacerHead) {
            continue;
        }

        let start = line_text.len();
        if cell.text.is_empty() || cell.style.invisible {
            line_text.push(' ');
        } else {
            line_text.push_str(&cell.text);
        }
        let end = line_text.len();

        let fg = if cell.style.fg == Rgb::default() {
            fallback_fg
        } else {
            let c = rgb_to_color(cell.style.fg);
            if cell.style.faint { c.alpha(0.6) } else { c }
        };

        let mut span = Span::new(start, end).color(fg);
        if cell.style.bold {
            span = span.bold();
        }
        if cell.style.italic {
            span = span.italic();
        }
        if cell.style.underline != UnderlineStyle::None {
            span.underline = Some(fg);
        }
        spans.push(span);
    }

    // Trim trailing default-background spaces to avoid unnecessary shaping work.
    let trimmed_len = line_text.trim_end().len();
    line_text.truncate(trimmed_len);
    spans.retain_mut(|s| {
        if (s.start as usize) >= trimmed_len {
            false
        } else {
            if (s.end as usize) > trimmed_len {
                s.end = trimmed_len as u32;
            }
            s.start < s.end
        }
    });

    let mut row_el = el()
        .key(format!("vt-row-{row_idx}"))
        .w_full()
        .h(cell_h)
        .clip_soft(0.0);

    for (idx, span) in bg_spans.into_iter().enumerate() {
        row_el = row_el.child(
            el().key(format!("vt-bg-{row_idx}-{idx}"))
                .absolute(span.start_col as f32 * cell_w, 0.0)
                .size((span.end_col - span.start_col) as f32 * cell_w, cell_h)
                .fill(span.color)
                .inert(),
        );
    }

    if !line_text.is_empty() {
        row_el = row_el.child(
            rich(line_text, spans)
                .key(format!("vt-text-{row_idx}"))
                .font(mono_style)
                .color(fallback_fg),
        );
    }

    row_el
}

fn render_cursor(
    cursor: CursorSnapshot,
    cell_w: f32,
    cell_h: f32,
    focused: bool,
    color: Color,
) -> El {
    let x = f32::from(cursor.col) * cell_w;
    let y = f32::from(cursor.row) * cell_h;
    let w = if cursor.wide_tail {
        cell_w * 2.0
    } else {
        cell_w
    };

    let shape = if !focused || cursor.shape == CursorShape::HollowBlock {
        Shape::new().stroke_with(
            vec![
                [0.5, 0.5],
                [w - 0.5, 0.5],
                [w - 0.5, cell_h - 0.5],
                [0.5, cell_h - 0.5],
            ],
            true,
            1.0,
            LineCap::Butt,
            color.alpha(0.85),
        )
    } else {
        match cursor.shape {
            CursorShape::Bar => Shape::new().fill(
                vec![[0.0, 0.0], [2.0, 0.0], [2.0, cell_h], [0.0, cell_h]],
                color,
            ),
            CursorShape::Underline => {
                let uy = (cell_h - 2.0).max(0.0);
                Shape::new().fill(
                    vec![[0.0, uy], [w, uy], [w, cell_h], [0.0, cell_h]],
                    color,
                )
            }
            CursorShape::Block | CursorShape::HollowBlock => Shape::new().fill(
                vec![[0.0, 0.0], [w, 0.0], [w, cell_h], [0.0, cell_h]],
                color.alpha(0.45),
            ),
        }
    };

    canvas(shape)
        .key("terminal-cursor")
        .absolute(x, y)
        .size(w, cell_h)
        .inert()
}

fn rgb_to_color(rgb: Rgb) -> Color {
    Color::srgb_u8(rgb.r, rgb.g, rgb.b)
}
