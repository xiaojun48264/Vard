//! Deterministic `{{var}}` placeholder parser, renderer, and native `rune::Mark::Pill` builder
//! for parameterized **Snippets** (`GLOSSARY.md`).

use std::collections::BTreeMap;
use std::ops::Range;

use rune::{Mark, MarkRange, TextEdit};

/// One distinct placeholder variable discovered in a **Snippet** body, ordered by first appearance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TemplateVariable {
    pub name: String,
    pub default_value: Option<String>,
}

/// One concrete `{{...}}` placeholder occurrence in source order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlaceholderSpan {
    pub range: Range<usize>,
    pub name: String,
    pub default_value: Option<String>,
    /// Index into [`ParsedTemplate::variables`] so repeated variable names share one value slot.
    pub var_index: usize,
}

/// Result of parsing `{{var}}` / `{{var=default}}` placeholders from a **Snippet** body.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ParsedTemplate {
    pub variables: Vec<TemplateVariable>,
    pub occurrences: Vec<PlaceholderSpan>,
}

/// Parses `{{var}}` and `{{var=default}}` placeholders from `body`.
///
/// Edge-case guarantees:
/// - Repeated variable names share a single entry in [`ParsedTemplate::variables`] (in
///   first-appearance order) while every occurrence is recorded in [`ParsedTemplate::occurrences`].
/// - Malformed, empty (`{{}}`), multiline, or unclosed braces (`{{foo`) and single braces
///   (`{1..5}`) are left strictly literal.
/// - Nested openers like `{{a{{b}}` treat the outer unclosed prefix literally and still parse
///   the inner valid `{{b}}`.
pub fn parse_template(body: &str) -> ParsedTemplate {
    let bytes = body.as_bytes();
    let len = bytes.len();
    let mut cursor = 0usize;
    let mut variables: Vec<TemplateVariable> = Vec::new();
    let mut var_indices: BTreeMap<String, usize> = BTreeMap::new();
    let mut occurrences: Vec<PlaceholderSpan> = Vec::new();

    while cursor + 1 < len {
        if bytes[cursor] != b'{' || bytes[cursor + 1] != b'{' {
            cursor += 1;
            continue;
        }

        let open = cursor;
        let mut scan = open + 2;
        let mut found_close = None;
        let mut nested_open = None;

        while scan < len {
            let b = bytes[scan];
            if b == b'\n' || b == b'\r' {
                break;
            }
            if scan + 1 < len && b == b'{' && bytes[scan + 1] == b'{' {
                nested_open = Some(scan);
                break;
            }
            if scan + 1 < len && b == b'}' && bytes[scan + 1] == b'}' {
                found_close = Some(scan);
                break;
            }
            scan += 1;
        }

        if let Some(inner_open) = nested_open {
            // Outer `{{` was unclosed before another `{{`; keep outer prefix literal and retry at inner `{{`.
            cursor = inner_open;
            continue;
        }

        let Some(close) = found_close else {
            // Unclosed `{{` before newline or EOF — leave literal and continue scanning past `{{`.
            cursor = open + 2;
            continue;
        };

        let interior = &body[open + 2..close];
        if let Some((name, default_value)) = parse_placeholder_interior(interior) {
            let var_index = match var_indices.get(&name).copied() {
                Some(idx) => {
                    if variables[idx].default_value.is_none() && default_value.is_some() {
                        variables[idx].default_value = default_value.clone();
                    }
                    idx
                }
                None => {
                    let idx = variables.len();
                    var_indices.insert(name.clone(), idx);
                    variables.push(TemplateVariable {
                        name: name.clone(),
                        default_value: default_value.clone(),
                    });
                    idx
                }
            };
            occurrences.push(PlaceholderSpan {
                range: open..close + 2,
                name,
                default_value,
                var_index,
            });
            cursor = close + 2;
        } else {
            // Invalid placeholder interior (empty, whitespace-only, illegal chars) — leave literal.
            cursor = open + 2;
        }
    }

    ParsedTemplate {
        variables,
        occurrences,
    }
}

fn parse_placeholder_interior(interior: &str) -> Option<(String, Option<String>)> {
    let (raw_name, default_value) = match interior.split_once('=') {
        Some((lhs, rhs)) => {
            if rhs.contains('{') || rhs.contains('}') || rhs.contains('\n') || rhs.contains('\r') {
                return None;
            }
            (lhs, Some(rhs.to_owned()))
        }
        None => (interior, None),
    };
    let name = raw_name.trim();
    if name.is_empty() || !is_valid_var_name(name) {
        return None;
    }
    Some((name.to_owned(), default_value))
}

fn is_valid_var_name(name: &str) -> bool {
    name.chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

/// Renders `body` deterministically by substituting every valid `{{var}}` placeholder using
/// `values`, falling back to any inline `{{var=default}}` default (and empty string if unset).
///
/// Explicit entries in `values` (including `""`) always override inline defaults.
pub fn render_template(body: &str, values: &BTreeMap<String, String>) -> String {
    let parsed = parse_template(body);
    render_parsed_template(body, &parsed, values)
}

/// Renders an already-parsed template using `values`.
pub fn render_parsed_template(
    body: &str,
    parsed: &ParsedTemplate,
    values: &BTreeMap<String, String>,
) -> String {
    if parsed.occurrences.is_empty() {
        return body.to_owned();
    }

    let mut out = String::with_capacity(body.len());
    let mut last = 0usize;
    for occ in &parsed.occurrences {
        out.push_str(&body[last..occ.range.start]);
        let resolved = values
            .get(&occ.name)
            .map(String::as_str)
            .or_else(|| parsed.variables[occ.var_index].default_value.as_deref())
            .or(occ.default_value.as_deref())
            .unwrap_or("");
        out.push_str(resolved);
        last = occ.range.end;
    }
    out.push_str(&body[last..]);
    out
}

/// Builds a rich `rune::TextEdit` representing `body` with every `{{var}}` placeholder marked as a
/// native [`Mark::Pill`] chip keyed by its canonical variable name.
pub fn build_pill_preview_edit(
    body: &str,
    parsed: &ParsedTemplate,
    values: &BTreeMap<String, String>,
) -> TextEdit {
    let mut display = String::with_capacity(body.len() + parsed.occurrences.len() * 8);
    let mut marks = Vec::with_capacity(parsed.occurrences.len());
    let mut last = 0usize;

    for occ in &parsed.occurrences {
        display.push_str(&body[last..occ.range.start]);
        let pill_start = display.len();
        let resolved = values
            .get(&occ.name)
            .map(String::as_str)
            .or_else(|| parsed.variables[occ.var_index].default_value.as_deref())
            .or(occ.default_value.as_deref())
            .unwrap_or("");
        let label = if resolved.is_empty() {
            format!("{{{{{}}}}}", occ.name)
        } else {
            let single_line: String = resolved
                .chars()
                .map(|c| if c.is_control() { ' ' } else { c })
                .collect();
            format!("{}: {}", occ.name, single_line)
        };
        display.push_str(&label);
        let pill_end = display.len();
        marks.push(MarkRange::new(
            pill_start..pill_end,
            Mark::Pill(occ.name.clone()),
        ));
        last = occ.range.end;
    }
    display.push_str(&body[last..]);

    let mut edit = TextEdit::new(display)
        .rich()
        .allow_marks([Mark::Pill(String::new())]);
    edit.set_marks(marks);
    edit
}
