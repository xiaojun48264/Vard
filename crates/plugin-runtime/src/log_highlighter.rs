//! Dirty-row incremental `log-highlighter` Psychoscript plugin and line-level cache (Milestone 4).
//!
//! Enforces `docs/architecture.md` §5 Phase 2 (`Derive`) & Red Line #4:
//! - Evaluates ONLY rows marked dirty in `RenderSnapshot.dirty_rows` when viewport geometry and
//!   plugin generation are unchanged (0 plugin calls / 100% cache hit on clean frames).
//! - Precisely invalidates cached rows on Resize (`cols`/`rows`), Scroll (`viewport_offset` /
//!   `scrollback_len`), screen switch (`is_alt_screen`), or `--plugin-hot` rule reload.

use std::collections::BTreeMap;

use app_kernel::{BuiltInRuleSummary, CustomLogHighlightRule, RowHighlightSpan};
use regex::{Regex, RegexBuilder};
use rune_psychoscript::Data;
use vt_core::{CellWidth, RenderSnapshot, Rgb, ViewportRow};

use crate::vm::{SyncPluginVm, VmLimits};
use crate::{PluginError, PluginRuntime};

/// Bundled default Tier-1 Psychoscript Log Highlighter plugin (`plugins/log-highlighter/index.js`).
pub const DEFAULT_LOG_HIGHLIGHTER_JS: &str =
    include_str!("../../../plugins/log-highlighter/index.js");

/// Maximum character length permitted for a user-defined log highlight keyword.
pub const MAX_CUSTOM_LOG_KEYWORD_CHARS: usize = 128;
const CUSTOM_LOG_REGEX_SIZE_LIMIT: usize = 64 * 1024;

const BUILT_IN_LOG_RULES: &[BuiltInRuleSummary] = &[
    BuiltInRuleSummary {
        id: "error",
        label: "严重错误关键字",
        pattern_hint: "ERROR / FATAL / PANIC / CRITICAL / EMERG",
        badge: "ERROR",
    },
    BuiltInRuleSummary {
        id: "exception",
        label: "异常栈与崩溃信号",
        pattern_hint: "*Exception / *Error / Traceback / OOMKilled / SIGSEGV",
        badge: "EXC",
    },
    BuiltInRuleSummary {
        id: "http_5xx",
        label: "HTTP 5xx 服务端错误状态码",
        pattern_hint: "HTTP/1.1 5xx / status=5xx / code=5xx",
        badge: "5xx",
    },
    BuiltInRuleSummary {
        id: "http_4xx",
        label: "HTTP 4xx 客户端错误状态码",
        pattern_hint: "HTTP/1.1 4xx / status=4xx / code=4xx",
        badge: "4xx",
    },
    BuiltInRuleSummary {
        id: "warn",
        label: "警告级别关键字",
        pattern_hint: "WARN / WARNING",
        badge: "WARN",
    },
    BuiltInRuleSummary {
        id: "ipv4",
        label: "IPv4 地址",
        pattern_hint: "0.0.0.0 – 255.255.255.255",
        badge: "IP",
    },
    BuiltInRuleSummary {
        id: "info",
        label: "常规信息级别关键字",
        pattern_hint: "INFO",
        badge: "INFO",
    },
];

/// Returns read-only summaries of the built-in `log-highlighter` rules for Settings inspection.
pub const fn built_in_log_highlighter_rules() -> &'static [BuiltInRuleSummary] {
    BUILT_IN_LOG_RULES
}

/// Validates and normalizes a user-defined `log-highlighter` keyword.
pub fn validate_custom_log_keyword(keyword: &str) -> Result<String, String> {
    let trimmed = keyword.trim();
    if trimmed.is_empty() {
        return Err("高亮关键字不能为空。".to_owned());
    }
    if trimmed.chars().count() > MAX_CUSTOM_LOG_KEYWORD_CHARS {
        return Err(format!(
            "高亮关键字不能超过 {MAX_CUSTOM_LOG_KEYWORD_CHARS} 个字符。"
        ));
    }
    Ok(trimmed.to_owned())
}

#[derive(Debug)]
pub(crate) struct CompiledLogHighlightRule {
    pub(crate) kind: String,
    pub(crate) regex: Regex,
    pub(crate) fg: Option<Rgb>,
    pub(crate) bg: Option<Rgb>,
    pub(crate) bold: bool,
}

pub(crate) fn compile_custom_log_rules(
    rules: &[CustomLogHighlightRule],
) -> Vec<CompiledLogHighlightRule> {
    rules
        .iter()
        .filter_map(|rule| {
            let trimmed = validate_custom_log_keyword(&rule.keyword).ok()?;
            let regex = RegexBuilder::new(&regex::escape(&trimmed))
                .case_insensitive(!rule.case_sensitive)
                .size_limit(CUSTOM_LOG_REGEX_SIZE_LIMIT)
                .dfa_size_limit(CUSTOM_LOG_REGEX_SIZE_LIMIT)
                .build()
                .ok()?;
            let (fg, bg) = rule.color.rgb_pair();
            Some(CompiledLogHighlightRule {
                kind: format!("custom:{}", rule.id),
                regex,
                fg: Some(fg),
                bg,
                bold: rule.bold,
            })
        })
        .collect()
}

/// Observable cache metrics for verifying incremental dirty-row caching and invalidation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HighlightCacheStats {
    /// Total number of synchronous `log-highlighter` row evaluations performed.
    pub eval_count: u64,
    /// Total number of row lookups satisfied from cache without invoking the JS VM.
    pub cache_hits: u64,
    /// Total number of full-viewport cache invalidations (cold start, scroll, resize, hot reload).
    pub invalidations: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct CachedViewportMeta {
    cols: u16,
    rows: u16,
    grid_rows: usize,
    viewport_offset: usize,
    scrollback_len: usize,
    is_alt_screen: bool,
    plugin_generation: u64,
}

/// Per-**Pane** line-level highlight cache driven in Phase 2 (`Derive`).
#[derive(Clone, Debug, Default)]
pub struct PaneHighlightCache {
    meta: Option<CachedViewportMeta>,
    last_snapshot_revision: Option<u64>,
    rows: Vec<Vec<RowHighlightSpan>>,
    stats: HighlightCacheStats,
    last_error: Option<String>,
}

impl PaneHighlightCache {
    pub fn stats(&self) -> HighlightCacheStats {
        self.stats
    }

    pub fn last_error(&self) -> Option<&str> {
        self.last_error.as_deref()
    }

    pub fn row_spans(&self, row_idx: usize) -> &[RowHighlightSpan] {
        self.rows.get(row_idx).map_or(&[], Vec::as_slice)
    }

    pub fn rows(&self) -> &[Vec<RowHighlightSpan>] {
        &self.rows
    }

    pub fn rows_cloned(&self) -> Vec<Vec<RowHighlightSpan>> {
        self.rows.clone()
    }

    /// Explicitly invalidates this cache (e.g. if a Pane resets).
    pub fn invalidate(&mut self) {
        self.meta = None;
        self.last_snapshot_revision = None;
        self.rows.clear();
    }

    /// Incrementally updates cached highlight spans for `snapshot`, returning `true` if any row's
    /// highlight spans were recomputed or invalidated.
    pub fn update(&mut self, runtime: &mut PluginRuntime, snapshot: &RenderSnapshot) -> bool {
        let next_meta = CachedViewportMeta {
            cols: snapshot.cols,
            rows: snapshot.rows,
            grid_rows: snapshot.grid.rows.len(),
            viewport_offset: snapshot.viewport_offset,
            scrollback_len: snapshot.scrollback_len,
            is_alt_screen: snapshot.is_alt_screen,
            plugin_generation: runtime.log_highlighter_generation(),
        };

        if self.meta != Some(next_meta) {
            self.stats.invalidations = self.stats.invalidations.saturating_add(1);
            self.rows.clear();
            self.rows.resize_with(next_meta.grid_rows, Vec::new);
            self.last_error = None;

            for (row_idx, vrow) in snapshot.grid.rows.iter().enumerate() {
                self.stats.eval_count = self.stats.eval_count.saturating_add(1);
                match runtime.highlight_viewport_row(vrow) {
                    Ok(spans) => self.rows[row_idx] = spans,
                    Err(err) => {
                        self.last_error = Some(err.to_string());
                        self.rows[row_idx].clear();
                    }
                }
            }
            self.meta = Some(next_meta);
            return true;
        }

        let mut any_evaluated = false;
        for (row_idx, vrow) in snapshot.grid.rows.iter().enumerate() {
            let is_dirty = snapshot.dirty_rows.get(row_idx).copied().unwrap_or(false);
            if is_dirty {
                self.stats.eval_count = self.stats.eval_count.saturating_add(1);
                match runtime.highlight_viewport_row(vrow) {
                    Ok(spans) => self.rows[row_idx] = spans,
                    Err(err) => {
                        self.last_error = Some(err.to_string());
                        self.rows[row_idx].clear();
                    }
                }
                any_evaluated = true;
            } else {
                self.stats.cache_hits = self.stats.cache_hits.saturating_add(1);
            }
        }
        any_evaluated
    }

    /// Surface-aware `Derive` entry point: if neither `snapshot_revision` nor the runtime's
    /// `log_highlighter_generation` changed since the previous frame, records a 100% cache hit
    /// with ZERO JS invocations even when `snapshot.dirty_rows` retains flags from the prior swap.
    pub fn update_for_surface(
        &mut self,
        runtime: &mut PluginRuntime,
        snapshot: &RenderSnapshot,
        snapshot_revision: u64,
    ) -> bool {
        let current_gen = runtime.log_highlighter_generation();
        if let Some(meta) = self.meta
            && self.last_snapshot_revision == Some(snapshot_revision)
            && meta.plugin_generation == current_gen
            && meta.grid_rows == snapshot.grid.rows.len()
        {
            self.stats.cache_hits = self
                .stats
                .cache_hits
                .saturating_add(snapshot.grid.rows.len() as u64);
            return false;
        }

        let changed = self.update(runtime, snapshot);
        self.last_snapshot_revision = Some(snapshot_revision);
        changed
    }
}

/// Loaded `log-highlighter` Psychoscript plugin instance.
#[derive(Debug)]
pub(crate) struct LogHighlighterPlugin {
    vm: SyncPluginVm,
}

impl LogHighlighterPlugin {
    pub(crate) fn load(source: &str, limits: VmLimits) -> Result<Self, PluginError> {
        let vm = SyncPluginVm::load(
            "plugins/log-highlighter/index.js",
            source,
            limits,
            &["highlightRow"],
        )?;
        Ok(Self { vm })
    }

    pub(crate) fn highlight_extracted(
        &mut self,
        text: &str,
        utf16_to_col: &[u16],
        max_col: u16,
    ) -> Result<Vec<RowHighlightSpan>, PluginError> {
        if text.is_empty() {
            return Ok(Vec::new());
        }
        let arg = build_highlight_row_arg(text, max_col);
        let raw = self.vm.call_export_data("highlightRow", &arg)?;
        decode_highlight_spans(&raw, utf16_to_col, max_col)
    }
}

pub(crate) fn build_highlight_row_arg(text: &str, max_col: u16) -> Data {
    let mut arg_map = BTreeMap::new();
    arg_map.insert("text".to_owned(), Data::String(text.to_owned()));
    arg_map.insert("cols".to_owned(), Data::Integer(i64::from(max_col)));
    Data::Map(arg_map)
}

pub(crate) fn collect_custom_log_spans(
    text: &str,
    utf16_to_col: &[u16],
    max_col: u16,
    custom_rules: &[CompiledLogHighlightRule],
) -> Vec<RowHighlightSpan> {
    if custom_rules.is_empty() || text.is_empty() {
        return Vec::new();
    }
    let max_utf16 = utf16_to_col.len().saturating_sub(1);
    let mut accepted: Vec<RowHighlightSpan> = Vec::new();

    for rule in custom_rules {
        for m in rule.regex.find_iter(text) {
            if m.start() >= m.end() {
                continue;
            }
            let start_u = text[..m.start()].encode_utf16().count();
            let end_u = text[..m.end()].encode_utf16().count().min(max_utf16);
            if end_u <= start_u || start_u >= max_utf16 {
                continue;
            }
            let start_col = utf16_to_col[start_u].min(max_col);
            let end_col = utf16_to_col[end_u].min(max_col);
            if end_col <= start_col {
                continue;
            }
            let overlaps = accepted
                .iter()
                .any(|ex| start_col < ex.end_col && ex.start_col < end_col);
            if !overlaps {
                accepted.push(RowHighlightSpan {
                    start_col,
                    end_col,
                    fg: rule.fg,
                    bg: rule.bg,
                    bold: rule.bold,
                    kind: rule.kind.clone(),
                });
            }
        }
    }
    accepted
}

pub(crate) fn merge_non_overlapping_spans(
    accepted: &mut Vec<RowHighlightSpan>,
    candidates: Vec<RowHighlightSpan>,
) {
    for span in candidates {
        let overlaps = accepted
            .iter()
            .any(|ex| span.start_col < ex.end_col && ex.start_col < span.end_col);
        if !overlaps {
            accepted.push(span);
        }
    }
}

pub(crate) fn extract_row_text_and_col_map(vrow: &ViewportRow) -> (String, Vec<u16>) {
    let mut text = String::with_capacity(vrow.cells.len());
    let mut utf16_to_col: Vec<u16> = Vec::with_capacity(vrow.cells.len() + 1);
    let mut last_end_col: u16 = 0;

    for (col_idx, cell) in vrow.cells.iter().enumerate() {
        if matches!(cell.width, CellWidth::WideTail | CellWidth::SpacerHead) {
            continue;
        }
        let col_u16 = col_idx.min(usize::from(u16::MAX)) as u16;
        let span_cols: u16 = if cell.width == CellWidth::Wide { 2 } else { 1 };
        let piece: &str = if cell.text.is_empty() {
            " "
        } else {
            &cell.text
        };
        let utf16_len = piece.encode_utf16().count();
        for _ in 0..utf16_len {
            utf16_to_col.push(col_u16);
        }
        text.push_str(piece);
        last_end_col = col_u16.saturating_add(span_cols);
    }

    let trimmed_bytes = text.trim_end().len();
    if trimmed_bytes < text.len() {
        text.truncate(trimmed_bytes);
        let trimmed_utf16 = text.encode_utf16().count();
        utf16_to_col.truncate(trimmed_utf16);
        last_end_col = utf16_to_col
            .last()
            .map(|&c| {
                let w = vrow.cells.get(usize::from(c)).map_or(1u16, |cell| {
                    if cell.width == CellWidth::Wide { 2 } else { 1 }
                });
                c.saturating_add(w)
            })
            .unwrap_or(0);
    }
    utf16_to_col.push(last_end_col);
    (text, utf16_to_col)
}

pub(crate) fn decode_highlight_spans(
    val: &Data,
    utf16_to_col: &[u16],
    max_col: u16,
) -> Result<Vec<RowHighlightSpan>, PluginError> {
    match val {
        Data::Nil => Ok(Vec::new()),
        Data::List(items) => {
            let mut spans = Vec::with_capacity(items.len());
            let max_utf16 = utf16_to_col.len().saturating_sub(1);
            for item in items {
                let Some(start_u) = data_to_usize(item.get("startCol"))
                    .or_else(|| data_to_usize(item.get("start_col")))
                else {
                    continue;
                };
                let Some(end_u) = data_to_usize(item.get("endCol"))
                    .or_else(|| data_to_usize(item.get("end_col")))
                else {
                    continue;
                };
                if end_u <= start_u || start_u >= max_utf16 {
                    continue;
                }
                let clamped_end_u = end_u.min(max_utf16);
                let start_col = utf16_to_col[start_u].min(max_col);
                let end_col = utf16_to_col[clamped_end_u].min(max_col);
                if end_col <= start_col {
                    continue;
                }
                let fg = decode_rgb(item.get("fg"));
                let bg = decode_rgb(item.get("bg"));
                let bold = item.get("bold").as_bool().unwrap_or(false);
                let kind = item.get("kind").as_str().unwrap_or("highlight").to_owned();
                spans.push(RowHighlightSpan {
                    start_col,
                    end_col,
                    fg,
                    bg,
                    bold,
                    kind,
                });
            }
            spans.sort_by_key(|s| (s.start_col, s.end_col));
            Ok(spans)
        }
        other => Err(PluginError::RuntimeError(format!(
            "log-highlighter highlightRow returned unexpected value: {other:?}"
        ))),
    }
}

fn data_to_usize(val: &Data) -> Option<usize> {
    match val {
        Data::Integer(i) if *i >= 0 => usize::try_from(*i).ok(),
        Data::Number(f) if f.is_finite() && *f >= 0.0 => Some(*f as usize),
        _ => None,
    }
}

fn data_to_u8(val: &Data) -> Option<u8> {
    match val {
        Data::Integer(i) => Some((*i).clamp(0, 255) as u8),
        Data::Number(f) if f.is_finite() => Some(f.clamp(0.0, 255.0).round() as u8),
        _ => None,
    }
}

fn decode_rgb(val: &Data) -> Option<Rgb> {
    match val {
        Data::List(items) if items.len() >= 3 => Some(Rgb::new(
            data_to_u8(&items[0])?,
            data_to_u8(&items[1])?,
            data_to_u8(&items[2])?,
        )),
        Data::Map(_) => Some(Rgb::new(
            data_to_u8(val.get("r"))?,
            data_to_u8(val.get("g"))?,
            data_to_u8(val.get("b"))?,
        )),
        _ => None,
    }
}
