//! GPU rendering helpers for `feature-terminal-surface` (TrueColor, grid-aligned CJK wide chars,
//! selection highlight, inline IME composition preedit, and `rune_kit::HoverCard` link overlays).

use app_kernel::{PaneId, PluginHoverCardProjection, RowHighlightSpan};
use app_kit::EnvironmentTokens;
use rune::{
    Color, El, ImePurpose, LineCap, Shape, Span, TextStyle, TxHandler, canvas, col, el, rich, row,
    text,
};
use rune_kit::{HoverCard, Placement};
use vt_core::{
    CellWidth, CursorShape, CursorSnapshot, Rgb, SearchMatchSpan, UnderlineStyle, ViewportRow,
};

use crate::ImeComposition;
use crate::links::{DetectedLink, LinkKind};

pub const HOVER_CARD_KEY: &str = "terminal-link-hover-card";
pub const PLUGIN_HOVER_CARD_BODY_KEY: &str = "plugin-hover-card-body";
pub const IME_PREEDIT_KEY: &str = "terminal-ime-preedit";

pub fn plugin_hover_action_btn_key(action_id: &str) -> String {
    format!("plugin-hover-action-{action_id}")
}

struct BgSpan {
    start_col: usize,
    end_col: usize,
    color: Color,
}

struct LineOverlaySpan {
    start_col: usize,
    end_col: usize,
    color: Color,
}

/// Shared per-viewport style parameters for rendering terminal rows.
#[derive(Clone, Copy, Debug)]
pub struct RowRenderStyle {
    pub cell_w: f32,
    pub cell_h: f32,
    pub default_bg: Rgb,
    pub has_grid_palette: bool,
    pub is_light_surface: bool,
    pub mono_style: TextStyle,
    pub fallback_fg: Color,
    pub accent_color: Color,
}

/// Optional row-level overlay metadata (selection column range, hovered link column range,
/// cached `log-highlighter` column spans, and active terminal search match spans).
#[derive(Clone, Copy, Debug, Default)]
pub struct RowOverlays<'a> {
    pub selection_cols: Option<(usize, usize)>,
    pub hovered_link_cols: Option<(usize, usize)>,
    pub highlight_spans: &'a [RowHighlightSpan],
    pub search_spans: &'a [SearchMatchSpan],
}

/// Pre-erased `TxHandler` callbacks wired by Tier 4 for `HoverCard` quick actions (ADR-0003).
#[derive(Default)]
pub struct HoverCardHandlers {
    pub on_copy: Option<TxHandler>,
    pub on_open_url: Option<TxHandler>,
    pub on_insert_path: Option<TxHandler>,
    /// Pre-erased `(action_id, handler)` pairs wired by Tier 4 for plugin `HoverCard` buttons.
    pub plugin_action_handlers: Vec<(String, TxHandler)>,
}

/// Renders one terminal row with TrueColor fg/bg, grid-aligned CJK wide characters, selection
/// highlighting, strikethrough bars, and hovered link underlines.
pub fn render_terminal_row(
    pane_id: PaneId,
    row_idx: usize,
    vrow: &ViewportRow,
    style: &RowRenderStyle,
    overlays: RowOverlays<'_>,
) -> El {
    let pid = pane_id.0;
    let cell_w = style.cell_w;
    let cell_h = style.cell_h;
    let default_bg = style.default_bg;
    let has_grid_palette = style.has_grid_palette;
    let is_light_surface = style.is_light_surface;
    let mono_style = style.mono_style;
    let fallback_fg = style.fallback_fg;
    let accent_color = style.accent_color;
    let mut bg_spans: Vec<BgSpan> = Vec::new();
    let mut strike_spans: Vec<LineOverlaySpan> = Vec::new();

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

        if cell.style.strikethrough
            && !matches!(cell.width, CellWidth::WideTail | CellWidth::SpacerHead)
        {
            let fg = resolve_cell_fg(
                cell.style.fg,
                cell.style.faint,
                has_grid_palette,
                fallback_fg,
            );
            let span_width = if cell.width == CellWidth::Wide { 2 } else { 1 };
            let end_col = col_idx + span_width;
            if let Some(last) = strike_spans.last_mut()
                && last.end_col == col_idx
                && last.color == fg
            {
                last.end_col = end_col;
            } else {
                strike_spans.push(LineOverlaySpan {
                    start_col: col_idx,
                    end_col,
                    color: fg,
                });
            }
        }
    }

    let mut row_el = el()
        .key(format!("p{pid}-vt-row-{row_idx}"))
        .w_full()
        .h(cell_h)
        .clip_soft(0.0);

    // 1. Cell background fills.
    for (idx, span) in bg_spans.into_iter().enumerate() {
        row_el = row_el.child(
            el().key(format!("p{pid}-vt-bg-{row_idx}-{idx}"))
                .absolute(span.start_col as f32 * cell_w, 0.0)
                .size((span.end_col - span.start_col) as f32 * cell_w, cell_h)
                .fill(span.color)
                .inert(),
        );
    }

    // 1b. Cached `log-highlighter` column-bounded highlight overlays (clamped to row width).
    let row_cols = vrow.cells.len();
    for (idx, hl) in overlays.highlight_spans.iter().enumerate() {
        let start_col = usize::from(hl.start_col).min(row_cols);
        let end_col = usize::from(hl.end_col).min(row_cols);
        if end_col <= start_col {
            continue;
        }
        let fill_color = if let Some(bg_rgb) = hl.bg {
            rgb_to_color(bg_rgb).alpha(if is_light_surface { 0.22 } else { 0.36 })
        } else if let Some(fg_rgb) = hl.fg {
            rgb_to_color(fg_rgb).alpha(if is_light_surface { 0.16 } else { 0.14 })
        } else {
            accent_color.alpha(0.14)
        };
        row_el = row_el.child(
            el().key(format!("p{pid}-vt-hl-{row_idx}-{idx}"))
                .absolute(start_col as f32 * cell_w, 0.0)
                .size((end_col - start_col) as f32 * cell_w, cell_h)
                .radius(2.0)
                .fill(fill_color)
                .inert(),
        );
    }

    // 1c. Terminal Find match highlights (active match emphasized distinctly from other matches).
    for (idx, span) in overlays.search_spans.iter().enumerate() {
        let start_col = usize::from(span.start_col).min(row_cols);
        let end_col = usize::from(span.end_col).min(row_cols);
        if end_col <= start_col {
            continue;
        }
        let (key, fill_color, border_color) = if span.is_active {
            let fill = if is_light_surface {
                Color::srgb_u8(249, 115, 22).alpha(0.50)
            } else {
                Color::srgb_u8(249, 115, 22).alpha(0.65)
            };
            let border = if is_light_surface {
                Color::srgb_u8(234, 88, 12)
            } else {
                Color::srgb_u8(251, 146, 60)
            };
            (
                format!("p{pid}-vt-find-active-{row_idx}-{idx}"),
                fill,
                Some(border),
            )
        } else {
            let fill = if is_light_surface {
                Color::srgb_u8(245, 196, 66).alpha(0.42)
            } else {
                Color::srgb_u8(245, 196, 66).alpha(0.30)
            };
            (format!("p{pid}-vt-find-{row_idx}-{idx}"), fill, None)
        };
        let mut hl_el = el()
            .key(key)
            .absolute(start_col as f32 * cell_w, 0.0)
            .size((end_col - start_col) as f32 * cell_w, cell_h)
            .radius(2.0)
            .fill(fill_color)
            .inert();
        if let Some(border) = border_color {
            hl_el = hl_el.border(1.0, border);
        }
        row_el = row_el.child(hl_el);
    }

    // 2. Selection highlight bar.
    if let Some((sel_start, sel_end)) = overlays.selection_cols
        && sel_end >= sel_start
    {
        row_el = row_el.child(
            el().key(format!("p{pid}-vt-sel-{row_idx}"))
                .absolute(sel_start as f32 * cell_w, 0.0)
                .size((sel_end - sel_start + 1) as f32 * cell_w, cell_h)
                .fill(accent_color.alpha(0.32))
                .inert(),
        );
    }

    // 3. Grid-aligned text segments:
    // Contiguous narrow runs are grouped into one `rich` run anchored at `seg_start_col * cell_w`,
    // while each wide CJK/emoji cell is anchored explicitly at `col_idx * cell_w` (`w = 2*cell_w`)
    // so mixed ASCII+CJK rows never drift off the terminal cell grid.
    let mut seg_idx = 0usize;
    let mut seg_start_col: Option<usize> = None;
    let mut seg_text = String::new();
    let mut seg_spans: Vec<Span> = Vec::new();

    let flush_narrow_segment = |row_el: &mut El,
                                seg_idx: &mut usize,
                                seg_start_col: &mut Option<usize>,
                                seg_text: &mut String,
                                seg_spans: &mut Vec<Span>| {
        let Some(start_col) = seg_start_col.take() else {
            return;
        };
        let trimmed_len = seg_text.trim_end().len();
        if trimmed_len > 0 {
            seg_text.truncate(trimmed_len);
            seg_spans.retain_mut(|s| {
                if (s.start as usize) >= trimmed_len {
                    false
                } else {
                    if (s.end as usize) > trimmed_len {
                        s.end = trimmed_len as u32;
                    }
                    s.start < s.end
                }
            });
            let text_owned = std::mem::take(seg_text);
            let spans_owned = std::mem::take(seg_spans);
            let mut rich_el = rich(text_owned, spans_owned)
                .key(format!("p{pid}-vt-text-{row_idx}-{}", *seg_idx))
                .font(mono_style)
                .color(fallback_fg);
            if start_col > 0 {
                rich_el = rich_el.absolute(start_col as f32 * cell_w, 0.0);
            }
            let current = std::mem::replace(row_el, el());
            *row_el = current.child(rich_el);
            *seg_idx += 1;
        } else {
            seg_text.clear();
            seg_spans.clear();
        }
    };

    for (col_idx, cell) in vrow.cells.iter().enumerate() {
        if matches!(cell.width, CellWidth::WideTail | CellWidth::SpacerHead) {
            continue;
        }

        let hl_override = overlays
            .highlight_spans
            .iter()
            .find(|hl| col_idx >= usize::from(hl.start_col) && col_idx < usize::from(hl.end_col));
        let base_fg = resolve_cell_fg(
            cell.style.fg,
            cell.style.faint,
            has_grid_palette,
            fallback_fg,
        );
        let fg = hl_override
            .and_then(|hl| {
                hl.fg.map(|rgb| {
                    if is_light_surface {
                        Color::srgb_u8(
                            (f32::from(rgb.r) * 0.48) as u8,
                            (f32::from(rgb.g) * 0.48) as u8,
                            (f32::from(rgb.b) * 0.48) as u8,
                        )
                    } else {
                        rgb_to_color(rgb)
                    }
                })
            })
            .unwrap_or(base_fg);
        let is_bold = cell.style.bold || hl_override.is_some_and(|hl| hl.bold);

        if cell.width == CellWidth::Wide {
            flush_narrow_segment(
                &mut row_el,
                &mut seg_idx,
                &mut seg_start_col,
                &mut seg_text,
                &mut seg_spans,
            );
            if !cell.text.is_empty() && !cell.style.invisible {
                let mut span = Span::new(0, cell.text.len()).color(fg);
                if is_bold {
                    span = span.bold();
                }
                if cell.style.italic {
                    span = span.italic();
                }
                if cell.style.underline != UnderlineStyle::None {
                    span.underline = Some(fg);
                }
                row_el = row_el.child(
                    rich(cell.text.clone(), vec![span])
                        .key(format!("p{pid}-vt-wide-{row_idx}-{col_idx}"))
                        .font(mono_style)
                        .color(fg)
                        .absolute(col_idx as f32 * cell_w, 0.0)
                        .size(cell_w * 2.0, cell_h),
                );
            }
            continue;
        }

        if seg_start_col.is_none() {
            seg_start_col = Some(col_idx);
        }
        let start = seg_text.len();
        if cell.text.is_empty() || cell.style.invisible {
            seg_text.push(' ');
        } else {
            seg_text.push_str(&cell.text);
        }
        let end = seg_text.len();

        let mut span = Span::new(start, end).color(fg);
        if is_bold {
            span = span.bold();
        }
        if cell.style.italic {
            span = span.italic();
        }
        if cell.style.underline != UnderlineStyle::None {
            span.underline = Some(fg);
        }
        seg_spans.push(span);
    }

    flush_narrow_segment(
        &mut row_el,
        &mut seg_idx,
        &mut seg_start_col,
        &mut seg_text,
        &mut seg_spans,
    );

    // 4. Strikethrough bars.
    for (idx, span) in strike_spans.into_iter().enumerate() {
        row_el = row_el.child(
            el().key(format!("p{pid}-vt-strike-{row_idx}-{idx}"))
                .absolute(span.start_col as f32 * cell_w, (cell_h * 0.55).round())
                .size((span.end_col - span.start_col) as f32 * cell_w, 1.0)
                .fill(span.color)
                .inert(),
        );
    }

    // 5. Hovered interactive link underline.
    if let Some((link_start, link_end)) = overlays.hovered_link_cols
        && link_end >= link_start
    {
        row_el = row_el.child(
            el().key(format!("p{pid}-vt-link-underline-{row_idx}"))
                .absolute(link_start as f32 * cell_w, (cell_h - 1.5).max(0.0))
                .size((link_end - link_start + 1) as f32 * cell_w, 1.5)
                .fill(accent_color)
                .inert(),
        );
    }

    row_el
}

/// Renders the terminal cursor and marks it as Rune's `.ime_cursor()` while focused so the OS
/// positions the system IME candidate window at the exact caret cell.
pub fn render_cursor(
    pane_id: PaneId,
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
                Shape::new().fill(vec![[0.0, uy], [w, uy], [w, cell_h], [0.0, cell_h]], color)
            }
            CursorShape::Block | CursorShape::HollowBlock => Shape::new().fill(
                vec![[0.0, 0.0], [w, 0.0], [w, cell_h], [0.0, cell_h]],
                color.alpha(0.45),
            ),
        }
    };

    let shape_label = if !focused || cursor.shape == CursorShape::HollowBlock {
        "terminal-cursor-hollow"
    } else {
        match cursor.shape {
            CursorShape::Bar => "terminal-cursor-bar",
            CursorShape::Underline => "terminal-cursor-underline",
            CursorShape::Block | CursorShape::HollowBlock => "terminal-cursor-block",
        }
    };

    let mut cursor_el = canvas(shape)
        .key(format!("p{}-terminal-cursor", pane_id.0))
        .label(shape_label)
        .absolute(x, y)
        .size(w, cell_h)
        .inert();
    if focused {
        cursor_el = cursor_el.ime_cursor().ime_purpose(ImePurpose::Terminal);
    }
    cursor_el
}

/// Renders an inline IME composition overlay directly at the active terminal cursor position.
pub fn render_ime_preedit(
    preedit: &ImeComposition,
    cursor: CursorSnapshot,
    cell_w: f32,
    cell_h: f32,
    mono_style: TextStyle,
    tokens: &EnvironmentTokens,
) -> El {
    let x = f32::from(cursor.col) * cell_w;
    let y = f32::from(cursor.row) * cell_h;
    let mut span = Span::new(0, preedit.text.len()).color(tokens.terminal_fg);
    span.underline = Some(tokens.accent_border);

    el().key(IME_PREEDIT_KEY)
        .absolute(x, y)
        .h(cell_h)
        .px(2.0)
        .radius(3.0)
        .fill(tokens.header_bg)
        .border(1.0, tokens.accent_border)
        .child(
            rich(preedit.text.clone(), vec![span])
                .font(mono_style)
                .color(tokens.terminal_fg),
        )
        .inert()
}

/// Builds a `rune_kit::HoverCard` overlay for a hovered link and/or trusted external plugin
/// `HoverCard` projection, anchored to the hovered token's window-point rect `[x, y, w, h]`.
pub fn build_link_hover_card_overlay(
    link: Option<&DetectedLink>,
    plugin_card: Option<&PluginHoverCardProjection>,
    anchor_rect: [f32; 4],
    boundary_key: String,
    tokens: &EnvironmentTokens,
    mut handlers: HoverCardHandlers,
    layer: &mut Vec<El>,
) {
    if link.is_none() && plugin_card.is_none() {
        return;
    }

    let badge_style = TextStyle::new(10.0, 700.0).mono();
    let target_style = TextStyle::new(12.0, 500.0).mono();
    let detail_style = TextStyle::new(11.0, 400.0);
    let action_style = TextStyle::new(11.5, 600.0);

    let make_action_btn = |key: String, label: String, handler: Option<TxHandler>| {
        let mut btn = el()
            .key(key)
            .role("button")
            .label(label.clone())
            .px(7.0)
            .py(3.0)
            .radius(4.0)
            .fill(tokens.active_bg)
            .border(1.0, tokens.border_strong)
            .hover_fill(tokens.hover_bg)
            .child(text(label).font(action_style).color(tokens.terminal_fg));
        if let Some(h) = handler {
            btn = btn.on_press(h);
        }
        btn
    };

    let mut body = col().key("hover-card-body").gap(6.0);

    if let Some(link) = link {
        let badge = el()
            .key("hover-card-kind-badge")
            .px(5.0)
            .py(1.5)
            .radius(4.0)
            .fill(tokens.badge_bg)
            .child(
                text(link.kind.badge_label())
                    .font(badge_style)
                    .color(tokens.badge_fg),
            );

        let target_label = text(link.display.clone())
            .key("hover-card-target")
            .font(target_style)
            .color(tokens.terminal_fg);

        let mut actions_row = row().key("hover-card-actions").gap(6.0).items_center();

        match link.kind {
            LinkKind::Url => {
                actions_row = actions_row
                    .child(make_action_btn(
                        "hover-action-open".to_owned(),
                        "打开链接".to_owned(),
                        handlers.on_open_url.take(),
                    ))
                    .child(make_action_btn(
                        "hover-action-copy".to_owned(),
                        "复制链接".to_owned(),
                        handlers.on_copy.take(),
                    ));
            }
            LinkKind::ErrorLocation => {
                actions_row = actions_row
                    .child(make_action_btn(
                        "hover-action-copy".to_owned(),
                        "复制位置".to_owned(),
                        handlers.on_copy.take(),
                    ))
                    .child(make_action_btn(
                        "hover-action-insert".to_owned(),
                        "插入路径".to_owned(),
                        handlers.on_insert_path.take(),
                    ));
            }
            LinkKind::FilePath => {
                actions_row = actions_row
                    .child(make_action_btn(
                        "hover-action-copy".to_owned(),
                        "复制路径".to_owned(),
                        handlers.on_copy.take(),
                    ))
                    .child(make_action_btn(
                        "hover-action-insert".to_owned(),
                        "插入路径".to_owned(),
                        handlers.on_insert_path.take(),
                    ));
            }
        }

        body = body
            .child(
                row()
                    .gap(6.0)
                    .items_center()
                    .child(badge)
                    .child(target_label),
            )
            .child(actions_row);
    }

    if link.is_some() && plugin_card.is_some() {
        body = body.child(el().w_full().h(1.0).fill(tokens.border_hairline));
    }

    if let Some(card) = plugin_card {
        let mut plugin_section = col().key(PLUGIN_HOVER_CARD_BODY_KEY).gap(5.0);
        let plugin_badge = el()
            .key("plugin-hover-card-badge")
            .px(5.0)
            .py(1.5)
            .radius(4.0)
            .fill(tokens.badge_bg)
            .child(
                text(card.badge.clone())
                    .font(badge_style)
                    .color(tokens.badge_fg),
            );
        let plugin_title = text(card.title.clone())
            .key("plugin-hover-card-title")
            .font(target_style)
            .color(tokens.terminal_fg)
            .truncate()
            .shrink();
        plugin_section = plugin_section.child(
            row()
                .gap(6.0)
                .items_center()
                .min_w(0.0)
                .child(plugin_badge)
                .child(plugin_title),
        );

        if !card.details.is_empty() {
            let mut details_col = col().key("plugin-hover-card-details").gap(2.0).min_w(0.0);
            for (idx, line) in card.details.iter().enumerate() {
                details_col = details_col.child(
                    text(line.clone())
                        .key(format!("plugin-hover-card-detail-{idx}"))
                        .font(detail_style)
                        .color(tokens.fg_secondary)
                        .w_full()
                        .wrap(),
                );
            }
            plugin_section = plugin_section.child(details_col);
        }

        if !card.actions.is_empty() {
            let mut actions_row = row()
                .key("plugin-hover-card-actions")
                .gap(6.0)
                .items_center();
            for act in &card.actions {
                let handler = handlers
                    .plugin_action_handlers
                    .iter()
                    .position(|(id, _)| id == &act.id)
                    .map(|idx| handlers.plugin_action_handlers.remove(idx).1);
                actions_row = actions_row.child(make_action_btn(
                    plugin_hover_action_btn_key(&act.id),
                    act.label.clone(),
                    handler,
                ));
            }
            plugin_section = plugin_section.child(actions_row);
        }

        body = body.child(plugin_section);
    }

    HoverCard::new(HOVER_CARD_KEY)
        .anchor_rect(anchor_rect)
        .boundary(boundary_key)
        .placement(Placement::Top)
        .gutter(6.0)
        .min_width(180.0)
        .max_width(420.0)
        .open(true)
        .label("Terminal hover actions")
        .child(body)
        .build_overlay(&tokens.kit, layer);
}

fn resolve_cell_fg(fg: Rgb, faint: bool, has_grid_palette: bool, fallback_fg: Color) -> Color {
    // Only substitute fallback_fg when the snapshot has no initialized palette (default placeholder);
    // once Ghostty has populated the grid palette, genuine TrueColor `Rgb(0, 0, 0)` stays black!
    let base = if !has_grid_palette && fg == Rgb::default() {
        fallback_fg
    } else {
        rgb_to_color(fg)
    };
    if faint { base.alpha(0.6) } else { base }
}

pub fn rgb_to_color(rgb: Rgb) -> Color {
    Color::srgb_u8(rgb.r, rgb.g, rgb.b)
}

/// Returns `true` when `color` has perceived sRGB luminance >= 50%, ensuring highlight and search
/// overlays adapt contrast to the effective terminal background rather than app chrome theme.
pub fn is_light_color(color: Color) -> bool {
    let lum = 0.2126 * color.r + 0.7152 * color.g + 0.0722 * color.b;
    lum >= 0.5
}
