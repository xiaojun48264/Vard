//! Synchronous extension-point evaluation and strict host validation for external plugins:
//! - `commands`: `listCommands(ctx)` returning validated [`PluginCommandContribution`] entries for
//!   `Cmd/Ctrl+K` quick palette search.
//! - `terminal-hover`: `recognizeHover(ctx)` returning a validated [`PluginHoverCardProjection`]
//!   under tight microsecond-scale VM step/CPU budgets.

use std::collections::{BTreeMap, HashSet};

use app_kernel::{
    Environment, MAX_PLUGIN_COMMAND_ID_LEN, MAX_PLUGIN_COMMANDS_PER_PLUGIN,
    MAX_PLUGIN_HOVER_ACTION_LABEL_LEN, MAX_PLUGIN_HOVER_ACTIONS, MAX_PLUGIN_HOVER_BADGE_LEN,
    MAX_PLUGIN_HOVER_DETAIL_LEN, MAX_PLUGIN_HOVER_DETAILS, MAX_PLUGIN_KEYWORD_LEN,
    MAX_PLUGIN_KEYWORDS, MAX_PLUGIN_SUBTITLE_LEN, MAX_PLUGIN_TITLE_LEN, PluginCommandContribution,
    PluginHoverAction, PluginHoverCardProjection, PluginSafeAction,
};
use rune_psychoscript::Data;
use vt_core::{CellWidth, ViewportRow};

use crate::PluginError;

const MAX_HOVER_LINE_BYTES: usize = 2048;

/// Context passed into a plugin's optional `listCommands(ctx)` export.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PluginCommandContext {
    pub host_label: Option<String>,
    pub environment: Option<Environment>,
    pub cwd: Option<String>,
    pub connected: bool,
}

impl PluginCommandContext {
    pub(crate) fn to_data(&self) -> Data {
        let mut map = BTreeMap::new();
        map.insert(
            "hostLabel".to_owned(),
            self.host_label
                .as_ref()
                .map_or(Data::Nil, |s| Data::String(s.clone())),
        );
        map.insert(
            "environment".to_owned(),
            self.environment
                .map_or(Data::Nil, |env| Data::String(env_to_js(env).to_owned())),
        );
        map.insert(
            "cwd".to_owned(),
            self.cwd
                .as_ref()
                .map_or(Data::Nil, |s| Data::String(s.clone())),
        );
        map.insert("connected".to_owned(), Data::Bool(self.connected));
        Data::Map(map)
    }
}

/// Context passed into a plugin's optional `recognizeHover(ctx)` export.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TerminalHoverContext {
    pub line: String,
    pub token: String,
    pub col: u16,
    pub token_start_col: u16,
    pub token_end_col: u16,
    pub host_label: Option<String>,
    pub environment: Environment,
}

impl TerminalHoverContext {
    pub(crate) fn to_data(&self) -> Data {
        let mut map = BTreeMap::new();
        map.insert("line".to_owned(), Data::String(self.line.clone()));
        map.insert("token".to_owned(), Data::String(self.token.clone()));
        map.insert("col".to_owned(), Data::Integer(i64::from(self.col)));
        map.insert(
            "tokenStartCol".to_owned(),
            Data::Integer(i64::from(self.token_start_col)),
        );
        map.insert(
            "tokenEndCol".to_owned(),
            Data::Integer(i64::from(self.token_end_col)),
        );
        map.insert(
            "hostLabel".to_owned(),
            self.host_label
                .as_ref()
                .map_or(Data::Nil, |s| Data::String(s.clone())),
        );
        map.insert(
            "environment".to_owned(),
            Data::String(env_to_js(self.environment).to_owned()),
        );
        Data::Map(map)
    }
}

/// Extracts `(line_text, token, token_start_col, token_end_col)` at viewport column `col` with
/// exact CJK wide-character column mapping. Returns `None` when hovering whitespace or empty space.
pub fn extract_hover_token_from_row(
    vrow: &ViewportRow,
    col: u16,
) -> Option<(String, String, u16, u16)> {
    let mut text = String::with_capacity(vrow.cells.len());
    let mut byte_to_start_col: Vec<u16> = Vec::with_capacity(vrow.cells.len());
    let mut byte_to_end_col: Vec<u16> = Vec::with_capacity(vrow.cells.len());

    for (col_idx, cell) in vrow.cells.iter().enumerate() {
        if matches!(cell.width, CellWidth::WideTail | CellWidth::SpacerHead) {
            continue;
        }
        let start_col = col_idx.min(usize::from(u16::MAX)) as u16;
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
        if text.len() + slice.len() > MAX_HOVER_LINE_BYTES {
            break;
        }
        for _ in 0..slice.len() {
            byte_to_start_col.push(start_col);
            byte_to_end_col.push(end_col);
        }
        text.push_str(slice);
    }

    let trimmed_len = text.trim_end().len();
    if trimmed_len == 0 {
        return None;
    }
    text.truncate(trimmed_len);
    byte_to_start_col.truncate(trimmed_len);
    byte_to_end_col.truncate(trimmed_len);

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

        let (lead, tail) = trim_enclosing_punctuation(&text[tok_start..tok_end]);
        let abs_start = tok_start + lead;
        let abs_end = tok_start + tail;
        if abs_start >= abs_end || abs_end > byte_to_end_col.len() {
            continue;
        }
        let start_col = byte_to_start_col[abs_start];
        let end_col = byte_to_end_col[abs_end - 1];
        if col >= start_col && col <= end_col {
            let token = text[abs_start..abs_end].to_owned();
            return Some((text, token, start_col, end_col));
        }
    }

    None
}

fn trim_enclosing_punctuation(raw: &str) -> (usize, usize) {
    let b = raw.as_bytes();
    let mut lead = 0usize;
    let mut tail = b.len();

    while lead < tail && matches!(b[lead], b'(' | b'[' | b'{' | b'<' | b'"' | b'\'' | b'`') {
        lead += 1;
    }
    while tail > lead
        && matches!(
            b[tail - 1],
            b'.' | b',' | b';' | b')' | b']' | b'}' | b'>' | b'"' | b'\'' | b'`' | b'!' | b'?'
        )
    {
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
    (lead, tail)
}

/// Decodes and strictly validates `listCommands(ctx)` output from an external plugin.
///
/// - Rejects non-array outputs and arrays exceeding [`MAX_PLUGIN_COMMANDS_PER_PLUGIN`].
/// - Rejects individual malformed items, unsafe URL schemes, or oversized strings while returning
///   a diagnostic message so valid sibling items and plugins remain unaffected.
pub(crate) fn decode_command_contributions(
    val: &Data,
    plugin_id: &str,
) -> Result<(Vec<PluginCommandContribution>, Option<String>), PluginError> {
    match val {
        Data::Nil => Ok((Vec::new(), None)),
        Data::List(items) => {
            if items.len() > MAX_PLUGIN_COMMANDS_PER_PLUGIN {
                return Err(PluginError::RuntimeError(format!(
                    "plugin `{plugin_id}` listCommands returned {} items (max {})",
                    items.len(),
                    MAX_PLUGIN_COMMANDS_PER_PLUGIN
                )));
            }
            let mut out = Vec::with_capacity(items.len());
            let mut seen_ids = HashSet::new();
            let mut first_item_error: Option<String> = None;

            for (idx, item) in items.iter().enumerate() {
                match decode_single_command(item, plugin_id, &mut seen_ids) {
                    Ok(cmd) => out.push(cmd),
                    Err(err) => {
                        if first_item_error.is_none() {
                            first_item_error = Some(format!(
                                "plugin `{plugin_id}` listCommands[{idx}] rejected: {err}"
                            ));
                        }
                    }
                }
            }
            Ok((out, first_item_error))
        }
        other => Err(PluginError::RuntimeError(format!(
            "plugin `{plugin_id}` listCommands must return an array or null, got {other:?}"
        ))),
    }
}

fn decode_single_command(
    item: &Data,
    plugin_id: &str,
    seen_ids: &mut HashSet<String>,
) -> Result<PluginCommandContribution, String> {
    if !matches!(item, Data::Map(_)) {
        return Err("command entry must be an object".to_owned());
    }

    let raw_id = item
        .get("id")
        .as_str()
        .or_else(|| item.get("commandId").as_str())
        .or_else(|| item.get("command_id").as_str())
        .ok_or_else(|| "missing string `id`".to_owned())?;
    let command_id = validate_identifier(raw_id, "command id")?;
    if !seen_ids.insert(command_id.clone()) {
        return Err(format!("duplicate command id `{command_id}`"));
    }

    let raw_title = item
        .get("title")
        .as_str()
        .ok_or_else(|| "missing string `title`".to_owned())?;
    let title = validate_single_line_text(raw_title, "title", MAX_PLUGIN_TITLE_LEN, true)?;

    let subtitle = match item.get("subtitle") {
        Data::Nil => String::new(),
        Data::String(s) => {
            validate_single_line_text(s, "subtitle", MAX_PLUGIN_SUBTITLE_LEN, false)?
        }
        _ => return Err("`subtitle` must be a string".to_owned()),
    };

    let keywords = match item.get("keywords") {
        Data::Nil => Vec::new(),
        Data::List(list) => {
            if list.len() > MAX_PLUGIN_KEYWORDS {
                return Err(format!(
                    "`keywords` exceeds maximum of {MAX_PLUGIN_KEYWORDS} items"
                ));
            }
            let mut kws = Vec::with_capacity(list.len());
            for kw in list {
                let raw_kw = kw
                    .as_str()
                    .ok_or_else(|| "`keywords` entries must be strings".to_owned())?;
                let cleaned =
                    validate_single_line_text(raw_kw, "keyword", MAX_PLUGIN_KEYWORD_LEN, true)?;
                kws.push(cleaned);
            }
            kws
        }
        _ => return Err("`keywords` must be an array of strings".to_owned()),
    };

    let action = decode_safe_action(item.get("action"))?;

    Ok(PluginCommandContribution {
        plugin_id: plugin_id.to_owned(),
        command_id,
        title,
        subtitle,
        keywords,
        action,
    })
}

/// Decodes and strictly validates `recognizeHover(ctx)` output from an external plugin.
pub(crate) fn decode_hover_card(
    val: &Data,
    plugin_id: &str,
    default_start_col: u16,
    default_end_col: u16,
) -> Result<Option<PluginHoverCardProjection>, PluginError> {
    match val {
        Data::Nil => Ok(None),
        Data::Map(_) => {
            let raw_title = val.get("title").as_str().ok_or_else(|| {
                PluginError::RuntimeError(format!(
                    "plugin `{plugin_id}` recognizeHover missing string `title`"
                ))
            })?;
            let title = validate_single_line_text(raw_title, "title", MAX_PLUGIN_TITLE_LEN, true)
                .map_err(|e| {
                PluginError::RuntimeError(format!("plugin `{plugin_id}` recognizeHover: {e}"))
            })?;

            let badge = match val.get("badge") {
                Data::Nil => "PLUGIN".to_owned(),
                Data::String(s) => {
                    validate_single_line_text(s, "badge", MAX_PLUGIN_HOVER_BADGE_LEN, true)
                        .map_err(|e| {
                            PluginError::RuntimeError(format!(
                                "plugin `{plugin_id}` recognizeHover: {e}"
                            ))
                        })?
                }
                _ => {
                    return Err(PluginError::RuntimeError(format!(
                        "plugin `{plugin_id}` recognizeHover `badge` must be a string"
                    )));
                }
            };

            let details = match val.get("details") {
                Data::Nil => Vec::new(),
                Data::List(list) => {
                    if list.len() > MAX_PLUGIN_HOVER_DETAILS {
                        return Err(PluginError::RuntimeError(format!(
                            "plugin `{plugin_id}` recognizeHover `details` exceeds maximum of {MAX_PLUGIN_HOVER_DETAILS} lines"
                        )));
                    }
                    let mut out = Vec::with_capacity(list.len());
                    for entry in list {
                        let raw = entry.as_str().ok_or_else(|| {
                            PluginError::RuntimeError(format!(
                                "plugin `{plugin_id}` recognizeHover `details` entries must be strings"
                            ))
                        })?;
                        let cleaned = validate_single_line_text(
                            raw,
                            "detail",
                            MAX_PLUGIN_HOVER_DETAIL_LEN,
                            true,
                        )
                        .map_err(|e| {
                            PluginError::RuntimeError(format!(
                                "plugin `{plugin_id}` recognizeHover: {e}"
                            ))
                        })?;
                        out.push(cleaned);
                    }
                    out
                }
                _ => {
                    return Err(PluginError::RuntimeError(format!(
                        "plugin `{plugin_id}` recognizeHover `details` must be an array"
                    )));
                }
            };

            let actions = match val.get("actions") {
                Data::Nil => Vec::new(),
                Data::List(list) => {
                    if list.len() > MAX_PLUGIN_HOVER_ACTIONS {
                        return Err(PluginError::RuntimeError(format!(
                            "plugin `{plugin_id}` recognizeHover `actions` exceeds maximum of {MAX_PLUGIN_HOVER_ACTIONS} items"
                        )));
                    }
                    let mut seen_ids = HashSet::new();
                    let mut out = Vec::with_capacity(list.len());
                    for entry in list {
                        let act = decode_hover_action(entry, &mut seen_ids).map_err(|e| {
                            PluginError::RuntimeError(format!(
                                "plugin `{plugin_id}` recognizeHover action rejected: {e}"
                            ))
                        })?;
                        out.push(act);
                    }
                    out
                }
                _ => {
                    return Err(PluginError::RuntimeError(format!(
                        "plugin `{plugin_id}` recognizeHover `actions` must be an array"
                    )));
                }
            };

            let start_col = decode_optional_u16(val.get("startCol"), val.get("start_col"))
                .unwrap_or(default_start_col);
            let end_col = decode_optional_u16(val.get("endCol"), val.get("end_col"))
                .unwrap_or(default_end_col);
            let (start_col, end_col) = if start_col <= end_col {
                (start_col, end_col)
            } else {
                (default_start_col, default_end_col)
            };

            Ok(Some(PluginHoverCardProjection {
                plugin_id: plugin_id.to_owned(),
                badge,
                title,
                details,
                actions,
                start_col,
                end_col,
            }))
        }
        other => Err(PluginError::RuntimeError(format!(
            "plugin `{plugin_id}` recognizeHover must return an object or null, got {other:?}"
        ))),
    }
}

fn decode_hover_action(
    entry: &Data,
    seen_ids: &mut HashSet<String>,
) -> Result<PluginHoverAction, String> {
    if !matches!(entry, Data::Map(_)) {
        return Err("hover action entry must be an object".to_owned());
    }
    let raw_id = entry
        .get("id")
        .as_str()
        .ok_or_else(|| "missing string `id`".to_owned())?;
    let id = validate_identifier(raw_id, "hover action id")?;
    if !seen_ids.insert(id.clone()) {
        return Err(format!("duplicate hover action id `{id}`"));
    }
    let raw_label = entry
        .get("label")
        .as_str()
        .ok_or_else(|| "missing string `label`".to_owned())?;
    let label =
        validate_single_line_text(raw_label, "label", MAX_PLUGIN_HOVER_ACTION_LABEL_LEN, true)?;
    let action = decode_safe_action(entry.get("action"))?;
    Ok(PluginHoverAction { id, label, action })
}

fn decode_safe_action(val: &Data) -> Result<PluginSafeAction, String> {
    if !matches!(val, Data::Map(_)) {
        return Err("missing `action` object".to_owned());
    }
    let action_type = val
        .get("type")
        .as_str()
        .ok_or_else(|| "missing string `action.type`".to_owned())?;
    let raw = match action_type {
        "insert_snippet_draft" | "insertSnippetDraft" => {
            let text = val
                .get("text")
                .as_str()
                .ok_or_else(|| "missing string `action.text`".to_owned())?;
            PluginSafeAction::InsertSnippetDraft {
                text: text.to_owned(),
            }
        }
        "copy_text" | "copyText" => {
            let text = val
                .get("text")
                .as_str()
                .ok_or_else(|| "missing string `action.text`".to_owned())?;
            PluginSafeAction::CopyText {
                text: text.to_owned(),
            }
        }
        "open_url" | "openUrl" => {
            let url = val
                .get("url")
                .as_str()
                .ok_or_else(|| "missing string `action.url`".to_owned())?;
            PluginSafeAction::OpenUrl {
                url: url.to_owned(),
            }
        }
        other => return Err(format!("unsupported action type `{other}`")),
    };
    raw.validate_and_sanitize().map_err(|err| err.to_string())
}

fn validate_identifier(raw: &str, field_name: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(format!("`{field_name}` must not be empty"));
    }
    if trimmed.len() > MAX_PLUGIN_COMMAND_ID_LEN {
        return Err(format!(
            "`{field_name}` exceeds maximum length of {MAX_PLUGIN_COMMAND_ID_LEN} bytes"
        ));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(format!(
            "`{field_name}` `{trimmed}` contains invalid characters"
        ));
    }
    Ok(trimmed.to_owned())
}

fn validate_single_line_text(
    raw: &str,
    field_name: &str,
    max_len: usize,
    required: bool,
) -> Result<String, String> {
    if raw.len() > max_len {
        return Err(format!(
            "`{field_name}` exceeds maximum length of {max_len} bytes"
        ));
    }
    if raw.chars().any(char::is_control) {
        return Err(format!(
            "`{field_name}` must not contain control characters"
        ));
    }
    let trimmed = raw.trim();
    if required && trimmed.is_empty() {
        return Err(format!("`{field_name}` must not be empty"));
    }
    Ok(trimmed.to_owned())
}

fn decode_optional_u16(primary: &Data, fallback: &Data) -> Option<u16> {
    data_to_u16(primary).or_else(|| data_to_u16(fallback))
}

fn data_to_u16(val: &Data) -> Option<u16> {
    match val {
        Data::Integer(i) if *i >= 0 => u16::try_from(*i).ok(),
        Data::Number(f) if f.is_finite() && *f >= 0.0 && *f <= f64::from(u16::MAX) => {
            Some(f.round() as u16)
        }
        _ => None,
    }
}

fn env_to_js(env: Environment) -> &'static str {
    match env {
        Environment::Dev => "dev",
        Environment::Staging => "staging",
        Environment::Prod => "prod",
    }
}
