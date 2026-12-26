//! Full-scrollback terminal search engine owned exclusively by the VT Worker thread.
//!
//! Uses Rust's linear-time `regex` crate with explicit memory/DFA limits so arbitrary user
//! patterns can never cause catastrophic backtracking or stall the VT Worker.

use regex::{Error as RegexError, Regex, RegexBuilder};

use crate::{CellWidth, SearchMatchSpan, SearchSnapshot, ViewportRow};

/// Maximum compiled NFA size (1 MiB) for user-supplied regex patterns.
const REGEX_SIZE_LIMIT_BYTES: usize = 1 << 20;
/// Maximum compiled DFA cache size (1 MiB) for user-supplied regex patterns.
const REGEX_DFA_SIZE_LIMIT_BYTES: usize = 1 << 20;
/// Hard cap on stored matches to keep memory bounded even on pathological single-character queries.
const MAX_SEARCH_MATCHES: usize = 100_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ScreenMatch {
    screen_row: usize,
    byte_start: usize,
    byte_end: usize,
}

#[derive(Debug)]
enum CompiledPattern {
    Ready(Regex),
    Invalid(String),
}

#[derive(Debug, Default)]
pub(crate) struct ScrollbackSearchState {
    active: bool,
    query: String,
    case_sensitive: bool,
    regex: bool,
    compiled: Option<CompiledPattern>,
    matches: Vec<ScreenMatch>,
    active_index: Option<usize>,
}

impl ScrollbackSearchState {
    pub fn is_active(&self) -> bool {
        self.active
    }

    pub fn clear(&mut self) -> bool {
        let was_active = self.active;
        self.active = false;
        self.query.clear();
        self.case_sensitive = false;
        self.regex = false;
        self.compiled = None;
        self.matches.clear();
        self.active_index = None;
        was_active
    }

    /// Configures a new query/flags, compiles the bounded pattern, scans all scrollback + active
    /// screen lines, and returns the screen row of the newly focused match (if any).
    pub fn set_query(
        &mut self,
        query: String,
        case_sensitive: bool,
        regex_mode: bool,
        lines: &[String],
    ) -> Option<usize> {
        if query.is_empty() {
            self.clear();
            return None;
        }

        self.active = true;
        self.query = query;
        self.case_sensitive = case_sensitive;
        self.regex = regex_mode;
        self.compiled = Some(compile_pattern(
            &self.query,
            self.case_sensitive,
            self.regex,
        ));
        self.scan_lines(lines);
        self.active_index = (!self.matches.is_empty()).then_some(0);
        self.active_screen_row()
    }

    /// Re-evaluates the current pattern after PTY writes or terminal resize while preserving
    /// `active_index` clamped to the new match count.
    pub fn rescan(&mut self, lines: &[String]) {
        if !self.active {
            return;
        }
        self.scan_lines(lines);
        if self.matches.is_empty() {
            self.active_index = None;
        } else {
            let next = self
                .active_index
                .map_or(0, |idx| idx.min(self.matches.len().saturating_sub(1)));
            self.active_index = Some(next);
        }
    }

    /// Advances (`delta > 0`) or rewinds (`delta < 0`) the active match index with wrap-around
    /// and returns the newly focused match's screen row (if any).
    pub fn step(&mut self, delta: i32) -> Option<usize> {
        if !self.active || self.matches.is_empty() || delta == 0 {
            return None;
        }
        let len = self.matches.len() as isize;
        let current = self.active_index.unwrap_or(0) as isize;
        let next = (current + delta as isize).rem_euclid(len) as usize;
        self.active_index = Some(next);
        self.active_screen_row()
    }

    pub fn active_screen_row(&self) -> Option<usize> {
        self.active_index
            .and_then(|idx| self.matches.get(idx))
            .map(|m| m.screen_row)
    }

    /// Computes a viewport scroll offset from bottom (`0` = live bottom) that keeps `screen_row`
    /// visible, leaving `current_offset` unchanged if `screen_row` is already in view and
    /// vertically centering it otherwise.
    pub fn target_scroll_offset_for_row(
        screen_row: usize,
        scrollback_len: usize,
        viewport_rows: usize,
        current_offset: usize,
    ) -> usize {
        let view_h = viewport_rows.max(1);
        let viewport_top = scrollback_len.saturating_sub(current_offset);
        let viewport_bottom_exclusive = viewport_top.saturating_add(view_h);
        if screen_row >= viewport_top && screen_row < viewport_bottom_exclusive {
            return current_offset.min(scrollback_len);
        }
        let desired_top = screen_row.saturating_sub(view_h / 2).min(scrollback_len);
        scrollback_len.saturating_sub(desired_top)
    }

    /// Builds the thread-safe `SearchSnapshot` aligned with `viewport_rows`.
    pub fn build_snapshot(
        &self,
        viewport_rows: &[ViewportRow],
        scrollback_len: usize,
        viewport_offset: usize,
        viewport_height: usize,
    ) -> Option<SearchSnapshot> {
        if !self.active {
            return None;
        }

        let error = match self.compiled.as_ref() {
            Some(CompiledPattern::Invalid(msg)) => Some(msg.clone()),
            _ => None,
        };

        let target_scroll_offset = self.active_screen_row().map(|row| {
            Self::target_scroll_offset_for_row(
                row,
                scrollback_len,
                viewport_height,
                viewport_offset,
            )
        });

        let viewport_top = scrollback_len.saturating_sub(viewport_offset);
        let mut visible_row_matches = Vec::with_capacity(viewport_rows.len());

        for (vrow_idx, vrow) in viewport_rows.iter().enumerate() {
            let screen_row = viewport_top + vrow_idx;
            let first = self.matches.partition_point(|m| m.screen_row < screen_row);
            if first >= self.matches.len() || self.matches[first].screen_row != screen_row {
                visible_row_matches.push(Vec::new());
                continue;
            }

            let mut end = first;
            while end < self.matches.len() && self.matches[end].screen_row == screen_row {
                end += 1;
            }

            let cell_map = build_row_byte_col_map(vrow);
            let mut row_spans = Vec::with_capacity(end - first);
            for match_idx in first..end {
                let m = self.matches[match_idx];
                if let Some((start_col, end_col)) =
                    map_byte_range_to_cols(&cell_map, m.byte_start, m.byte_end)
                {
                    row_spans.push(SearchMatchSpan {
                        start_col,
                        end_col,
                        is_active: self.active_index == Some(match_idx),
                    });
                }
            }
            visible_row_matches.push(row_spans);
        }

        Some(SearchSnapshot {
            total_matches: self.matches.len(),
            active_index: self.active_index,
            target_scroll_offset,
            error,
            visible_row_matches,
        })
    }

    fn scan_lines(&mut self, lines: &[String]) {
        self.matches.clear();
        let Some(CompiledPattern::Ready(re)) = self.compiled.as_ref() else {
            return;
        };
        for (screen_row, line) in lines.iter().enumerate() {
            if line.is_empty() {
                continue;
            }
            for m in re.find_iter(line) {
                if m.start() == m.end() {
                    continue;
                }
                self.matches.push(ScreenMatch {
                    screen_row,
                    byte_start: m.start(),
                    byte_end: m.end(),
                });
                if self.matches.len() >= MAX_SEARCH_MATCHES {
                    return;
                }
            }
        }
    }
}

fn compile_pattern(query: &str, case_sensitive: bool, regex_mode: bool) -> CompiledPattern {
    let pattern = if regex_mode {
        query.to_owned()
    } else {
        regex::escape(query)
    };
    match RegexBuilder::new(&pattern)
        .case_insensitive(!case_sensitive)
        .size_limit(REGEX_SIZE_LIMIT_BYTES)
        .dfa_size_limit(REGEX_DFA_SIZE_LIMIT_BYTES)
        .build()
    {
        Ok(re) => CompiledPattern::Ready(re),
        Err(RegexError::CompiledTooBig(_)) => {
            CompiledPattern::Invalid("正则表达式过于复杂".to_owned())
        }
        Err(_) => CompiledPattern::Invalid("正则表达式语法无效".to_owned()),
    }
}

#[derive(Clone, Copy)]
struct CellByteSpan {
    byte_start: usize,
    byte_end: usize,
    col_start: u16,
    col_end: u16,
}

fn build_row_byte_col_map(vrow: &ViewportRow) -> Vec<CellByteSpan> {
    let mut map = Vec::with_capacity(vrow.cells.len());
    let mut byte_cursor = 0usize;
    for (col_idx, cell) in vrow.cells.iter().enumerate() {
        if matches!(cell.width, CellWidth::WideTail | CellWidth::SpacerHead) {
            continue;
        }
        let byte_len = if cell.text.is_empty() {
            1
        } else {
            cell.text.len()
        };
        let col_w: u16 = if cell.width == CellWidth::Wide { 2 } else { 1 };
        let col_start = col_idx as u16;
        let col_end = col_start.saturating_add(col_w);
        map.push(CellByteSpan {
            byte_start: byte_cursor,
            byte_end: byte_cursor + byte_len,
            col_start,
            col_end,
        });
        byte_cursor += byte_len;
    }
    map
}

fn map_byte_range_to_cols(
    cells: &[CellByteSpan],
    byte_start: usize,
    byte_end: usize,
) -> Option<(u16, u16)> {
    if byte_end <= byte_start || cells.is_empty() {
        return None;
    }
    let mut start_col: Option<u16> = None;
    let mut end_col: u16 = 0;
    for cell in cells {
        if cell.byte_end <= byte_start {
            continue;
        }
        if cell.byte_start >= byte_end {
            break;
        }
        if start_col.is_none() {
            start_col = Some(cell.col_start);
        }
        end_col = cell.col_end;
    }
    start_col.filter(|&s| end_col > s).map(|s| (s, end_col))
}
