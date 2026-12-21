//! Interactive link detection (URLs, file paths, compiler/runtime error locations) over
//! `vt_core::ViewportRow` grids with exact CJK wide-character column mapping.

use vt_core::{CellWidth, ViewportRow};

/// Category of an interactive token detected in a terminal row.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LinkKind {
    Url,
    ErrorLocation,
    FilePath,
}

impl LinkKind {
    pub const fn badge_label(self) -> &'static str {
        match self {
            Self::Url => "URL",
            Self::ErrorLocation => "ERROR",
            Self::FilePath => "PATH",
        }
    }
}

/// Quick actions offered by the link `HoverCard` (all safe; never auto-executes commands).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HoverLinkAction {
    OpenUrl,
    CopyTarget,
    InsertPath,
}

/// A detected interactive link mapped to exact terminal cell columns in a viewport row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DetectedLink {
    pub kind: LinkKind,
    pub target: String,
    pub display: String,
    pub row: usize,
    /// Inclusive starting terminal column.
    pub start_col: u16,
    /// Inclusive ending terminal column.
    pub end_col: u16,
    pub line: Option<u32>,
    pub col: Option<u32>,
}

/// Scans a `ViewportRow` and returns all detected URLs, error locations, and file paths with exact
/// terminal grid column spans (preserving column indices after wide CJK/emoji cells).
pub fn detect_links_in_row(row_idx: usize, vrow: &ViewportRow) -> Vec<DetectedLink> {
    // Build row plain text alongside a byte-index -> (start_col, end_col) table so CJK wide cells
    // map accurately to grid columns.
    let mut text = String::with_capacity(vrow.cells.len());
    let mut byte_to_start_col: Vec<u16> = Vec::with_capacity(vrow.cells.len());
    let mut byte_to_end_col: Vec<u16> = Vec::with_capacity(vrow.cells.len());

    for (col_idx, cell) in vrow.cells.iter().enumerate() {
        if matches!(cell.width, CellWidth::WideTail | CellWidth::SpacerHead) {
            continue;
        }
        let start_col = col_idx as u16;
        let end_col = if cell.width == CellWidth::Wide {
            start_col.saturating_add(1)
        } else {
            start_col
        };
        let slice = if cell.text.is_empty() {
            " "
        } else {
            cell.text.as_str()
        };
        for _ in 0..slice.len() {
            byte_to_start_col.push(start_col);
            byte_to_end_col.push(end_col);
        }
        text.push_str(slice);
    }

    let mut out = Vec::new();
    let bytes = text.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let tok_start = i;
        while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let tok_end = i;

        if let Some(classified) = classify_token(&text[tok_start..tok_end], tok_start)
            && classified.start < classified.end
            && classified.end <= byte_to_end_col.len()
        {
            let start_col = byte_to_start_col[classified.start];
            let end_col = byte_to_end_col[classified.end - 1];
            let matched = text[classified.start..classified.end].to_owned();
            out.push(DetectedLink {
                kind: classified.kind,
                display: matched.clone(),
                target: matched,
                row: row_idx,
                start_col,
                end_col,
                line: classified.line,
                col: classified.col,
            });
        }
    }

    out
}

/// Returns the detected link covering `(row_idx, col)` if any.
pub fn link_at_col(row_idx: usize, vrow: &ViewportRow, col: u16) -> Option<DetectedLink> {
    detect_links_in_row(row_idx, vrow)
        .into_iter()
        .find(|link| col >= link.start_col && col <= link.end_col)
}

struct ClassifiedToken {
    start: usize,
    end: usize,
    kind: LinkKind,
    line: Option<u32>,
    col: Option<u32>,
}

fn classify_token(raw: &str, base_offset: usize) -> Option<ClassifiedToken> {
    // Trim common enclosing quotes/brackets around tokens.
    let mut lead = 0usize;
    let mut tail = raw.len();
    let b = raw.as_bytes();

    while lead < tail && matches!(b[lead], b'(' | b'[' | b'{' | b'<' | b'"' | b'\'' | b'`') {
        lead += 1;
    }
    while tail > lead
        && matches!(
            b[tail - 1],
            b'.' | b',' | b';' | b')' | b']' | b'}' | b'>' | b'"' | b'\'' | b'`' | b'!' | b'?'
        )
    {
        // Keep balanced ')' inside URLs such as Wikipedia links.
        if b[tail - 1] == b')' {
            let slice = &raw[lead..tail];
            let opens = slice.bytes().filter(|&c| c == b'(').count();
            let closes = slice.bytes().filter(|&c| c == b')').count();
            if closes <= opens {
                break;
            }
        }
        tail -= 1;
    }

    if lead >= tail {
        return None;
    }
    let token = &raw[lead..tail];
    let abs_start = base_offset + lead;
    let abs_end = base_offset + tail;

    // 1. URLs: http://, https://, ssh://
    if let Some(rest) = token
        .strip_prefix("https://")
        .or_else(|| token.strip_prefix("http://"))
        .or_else(|| token.strip_prefix("ssh://"))
    {
        if !rest.is_empty() && rest.bytes().any(|c| c.is_ascii_alphanumeric()) {
            return Some(ClassifiedToken {
                start: abs_start,
                end: abs_end,
                kind: LinkKind::Url,
                line: None,
                col: None,
            });
        }
        return None;
    }

    // 2. Compiler/runtime error location: `<path>:<line>` or `<path>:<line>:<col>`
    if let Some((path_part, line, col)) = split_error_location(token)
        && looks_like_path_or_source_file(path_part)
    {
        return Some(ClassifiedToken {
            start: abs_start,
            end: abs_end,
            kind: LinkKind::ErrorLocation,
            line: Some(line),
            col,
        });
    }

    // 3. Explicit file paths: `/...`, `~/...`, `./...`, `../...`
    if is_explicit_file_path(token) {
        return Some(ClassifiedToken {
            start: abs_start,
            end: abs_end,
            kind: LinkKind::FilePath,
            line: None,
            col: None,
        });
    }

    None
}

/// Strips trailing `:line` / `:line:col` from a compiler/runtime error location using
/// `rsplit_once(':')`, preserving any colons inside the path itself (e.g. drive letters or names).
pub(crate) fn error_location_path(target: &str) -> &str {
    split_error_location(target)
        .map(|(path, _, _)| path)
        .unwrap_or(target)
}

fn split_error_location(token: &str) -> Option<(&str, u32, Option<u32>)> {
    // Strip trailing ':' if present (e.g. "src/main.rs:42:")
    let trimmed = token.strip_suffix(':').unwrap_or(token);
    let (head, last) = trimmed.rsplit_once(':')?;
    let last_num = last.parse::<u32>().ok()?;
    if last_num == 0 {
        return None;
    }
    if let Some((path, mid)) = head.rsplit_once(':')
        && let Ok(line_num) = mid.parse::<u32>()
        && line_num > 0
        && !path.is_empty()
    {
        return Some((path, line_num, Some(last_num)));
    }
    (!head.is_empty()).then_some((head, last_num, None))
}

fn looks_like_path_or_source_file(s: &str) -> bool {
    if is_explicit_file_path(s) {
        return true;
    }
    // Relative source path containing '/' or a file extension like `main.rs`, `app.ts`, `error.log`.
    if s.contains('/') && s.bytes().all(is_valid_path_byte) {
        return true;
    }
    if let Some((stem, ext)) = s.rsplit_once('.') {
        return !stem.is_empty()
            && !ext.is_empty()
            && ext.len() <= 8
            && ext.bytes().all(|c| c.is_ascii_alphanumeric())
            && s.bytes().all(is_valid_path_byte);
    }
    false
}

fn is_explicit_file_path(s: &str) -> bool {
    let rest = if let Some(r) = s.strip_prefix('/') {
        r
    } else if let Some(r) = s.strip_prefix("~/") {
        r
    } else if let Some(r) = s.strip_prefix("./") {
        r
    } else if let Some(r) = s.strip_prefix("../") {
        r
    } else {
        return false;
    };

    !rest.is_empty()
        && rest.bytes().any(|c| c.is_ascii_alphanumeric())
        && !s.contains("://")
        && s.bytes().all(is_valid_path_byte)
}

fn is_valid_path_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-' | b'~' | b'+' | b'@' | b':')
}
