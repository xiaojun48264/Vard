//! Streaming parser and outbound input encoders for `tmux -CC` control mode.
//!
//! Protocol-agnostic (`vt-core` has zero `russh` dependency). The parser accepts arbitrary
//! chunk boundaries, retains only a bounded partial-line tail, discards oversized/malformed
//! lines safely, and decodes tmux's octal-escaped `%output` payloads back into raw terminal
//! bytes. It never allocates unbounded buffers.

use crate::PtySignal;

/// Maximum retained bytes for a single partial/complete control-mode line.
pub const TMUX_CONTROL_MAX_LINE_BYTES: usize = 16 * 1024;
/// Maximum `send-keys -H` payload bytes encoded into one control command line.
pub const TMUX_CONTROL_SEND_KEYS_CHUNK_BYTES: usize = 512;

/// Parsed `tmux -CC` control-mode notification or command-block event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TmuxControlEvent {
    /// Start of a command response block (`%begin <number> <flags>`).
    Begin { number: u32, flags: u32 },
    /// End of a successful command response block (`%end <number> <flags>`).
    End { number: u32, flags: u32 },
    /// End of a failed command response block (`%error <number> <flags>`).
    Error { number: u32, flags: u32 },
    /// A plain response line inside the active `%begin`..`%end`/`%error` block.
    BlockLine { number: u32, line: String },
    /// Escaped pane output (`%output %<pane_id> <octal-escaped data>`), decoded to raw bytes.
    Output { pane_id: u32, bytes: Vec<u8> },
    /// A tmux window was added (`%window-add @<id>` / `%unlinked-window-add @<id>`).
    WindowAdd { window_id: u32 },
    /// A tmux window was closed (`%window-close @<id>` / `%unlinked-window-close @<id>`).
    WindowClose { window_id: u32 },
    /// A tmux window was renamed (`%window-renamed @<id> <name>`).
    WindowRenamed { window_id: u32, name: String },
    /// The active pane of a tmux window changed (`%window-pane-changed @<id> %<pane>`).
    WindowPaneChanged { window_id: u32, pane_id: u32 },
    /// Window layout changed (`%layout-change @<id> <layout> ...`).
    LayoutChange { window_id: u32, layout: String },
    /// Attached tmux session changed (`%session-changed $<id> <name>`).
    SessionChanged { session_id: u32, name: String },
    /// Attached tmux session renamed (`%session-renamed <name>`).
    SessionRenamed { name: String },
    /// Active window of a tmux session changed (`%session-window-changed $<id> @<window>`).
    SessionWindowChanged { session_id: u32, window_id: u32 },
    /// A tmux pane exited (`%pane-died %<pane>`).
    PaneDied { pane_id: u32 },
    /// A tmux pane changed mode (`%pane-mode-changed %<pane>`).
    PaneModeChanged { pane_id: u32 },
    /// The control-mode client exited/detached (`%exit [reason]`).
    Exit { reason: Option<String> },
    /// The client detached (`%client-detached <client>`).
    ClientDetached { client: String },
    /// A non-protocol line observed outside a command block (e.g. shell output before attach or
    /// after `%exit`), used for clean fallback to normal PTY rendering.
    PlainLine(String),
}

/// DCS prefix emitted by `tmux -CC` when entering control mode.
const TMUX_CONTROL_DCS_PREFIX: &[u8] = b"\x1bP1000p";

/// Split orientation decoded from a tmux layout string (`{...}` horizontal, `[...]` vertical).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TmuxSplitDirection {
    Horizontal,
    Vertical,
}

/// Bounded streaming `tmux -CC` control-mode parser.
#[derive(Clone, Debug, Default)]
pub struct TmuxControlParser {
    partial: Vec<u8>,
    overflow: bool,
    active_block: Option<u32>,
    saw_dcs_prefix: bool,
}

impl TmuxControlParser {
    pub fn new() -> Self {
        Self::default()
    }

    /// Discards any retained partial line and command-block state (e.g. after reconnect re-attach).
    pub fn reset(&mut self) {
        self.partial.clear();
        self.overflow = false;
        self.active_block = None;
        self.saw_dcs_prefix = false;
    }

    /// Returns `true` if a `tmux -CC` DCS control prefix (`\x1bP1000p`) has been observed.
    pub fn saw_dcs_prefix(&self) -> bool {
        self.saw_dcs_prefix
    }

    /// Returns `true` while inside a `%begin`..`%end`/`%error` command response block.
    pub fn in_command_block(&self) -> bool {
        self.active_block.is_some()
    }

    /// Returns the retained partial-line byte length (always `<= TMUX_CONTROL_MAX_LINE_BYTES`).
    pub fn pending_len(&self) -> usize {
        self.partial.len()
    }

    /// Returns the current unterminated partial bytes without consuming them.
    pub fn pending_bytes(&self) -> &[u8] {
        &self.partial
    }

    /// Consumes and returns any retained unterminated partial bytes (used for immediate PTY
    /// pass-through of interactive prompts before control mode begins).
    pub fn take_partial(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.partial)
    }

    /// Feeds a raw byte chunk and returns all complete events parsed from it.
    pub fn feed(&mut self, chunk: &[u8]) -> Vec<TmuxControlEvent> {
        let mut events = Vec::new();
        for &byte in chunk {
            if byte == b'\n' {
                if self.overflow {
                    self.overflow = false;
                    self.partial.clear();
                    continue;
                }
                if self.partial.last() == Some(&b'\r') {
                    self.partial.pop();
                }
                if !self.partial.is_empty() {
                    let line = std::mem::take(&mut self.partial);
                    if let Some(event) = self.parse_line(&line) {
                        events.push(event);
                    }
                } else {
                    self.partial.clear();
                }
                continue;
            }
            if self.overflow {
                continue;
            }
            if self.partial.len() >= TMUX_CONTROL_MAX_LINE_BYTES {
                // Oversized line: drop it safely and resynchronize at the next newline.
                self.overflow = true;
                self.partial.clear();
                continue;
            }
            self.partial.push(byte);
        }
        events
    }

    /// Flushes a trailing unterminated line (e.g. on stream close) as a plain/pass-through line.
    pub fn finish(&mut self) -> Vec<TmuxControlEvent> {
        let mut events = Vec::new();
        if self.overflow {
            self.overflow = false;
            self.partial.clear();
            return events;
        }
        if self.partial.last() == Some(&b'\r') {
            self.partial.pop();
        }
        if !self.partial.is_empty() {
            let line = std::mem::take(&mut self.partial);
            if let Some(event) = self.parse_line(&line) {
                events.push(event);
            }
        }
        self.active_block = None;
        events
    }

    fn parse_line(&mut self, raw: &[u8]) -> Option<TmuxControlEvent> {
        let mut raw = raw;
        if let Some(rest) = raw.strip_prefix(TMUX_CONTROL_DCS_PREFIX) {
            self.saw_dcs_prefix = true;
            raw = rest;
            if raw.is_empty() {
                return None;
            }
        }
        // Strip trailing ST (`\x1b\\`) emitted right after `%exit` on some tmux builds.
        if let Some(rest) = raw.strip_suffix(b"\x1b\\") {
            raw = rest;
            if raw.is_empty() {
                return None;
            }
        }
        if raw.first() == Some(&b'%') {
            let text = String::from_utf8_lossy(raw);
            if let Some(number) = self.active_block {
                let name = text.split_once(' ').map_or(text.as_ref(), |(n, _)| n);
                if !matches!(name, "%begin" | "%end" | "%error" | "%exit") {
                    return Some(TmuxControlEvent::BlockLine {
                        number,
                        line: text.into_owned(),
                    });
                }
            }
            return self.parse_notification(&text);
        }
        let line = String::from_utf8_lossy(raw).into_owned();
        if let Some(number) = self.active_block {
            return Some(TmuxControlEvent::BlockLine { number, line });
        }
        Some(TmuxControlEvent::PlainLine(line))
    }

    fn parse_notification(&mut self, line: &str) -> Option<TmuxControlEvent> {
        let (name, rest) = match line.split_once(' ') {
            Some((name, rest)) => (name, rest),
            None => (line, ""),
        };
        match name {
            "%begin" => {
                let (number, flags) = parse_block_header(rest)?;
                self.active_block = Some(number);
                Some(TmuxControlEvent::Begin { number, flags })
            }
            "%end" => {
                let (number, flags) = parse_block_header(rest)?;
                if self.active_block == Some(number) {
                    self.active_block = None;
                }
                Some(TmuxControlEvent::End { number, flags })
            }
            "%error" => {
                let (number, flags) = parse_block_header(rest)?;
                if self.active_block == Some(number) {
                    self.active_block = None;
                }
                Some(TmuxControlEvent::Error { number, flags })
            }
            "%output" => {
                let (pane_token, payload) = rest.split_once(' ')?;
                let pane_id = parse_prefixed_u32(pane_token, '%')?;
                let bytes = unescape_tmux_output(payload.as_bytes());
                Some(TmuxControlEvent::Output { pane_id, bytes })
            }
            "%window-add" | "%unlinked-window-add" => {
                let window_id = parse_prefixed_u32(rest.trim(), '@')?;
                Some(TmuxControlEvent::WindowAdd { window_id })
            }
            "%window-close" | "%unlinked-window-close" => {
                let window_id = parse_prefixed_u32(rest.trim(), '@')?;
                Some(TmuxControlEvent::WindowClose { window_id })
            }
            "%window-renamed" => {
                let (window_token, name) = rest.split_once(' ').unwrap_or((rest, ""));
                let window_id = parse_prefixed_u32(window_token.trim(), '@')?;
                Some(TmuxControlEvent::WindowRenamed {
                    window_id,
                    name: name.to_owned(),
                })
            }
            "%window-pane-changed" => {
                let (window_token, pane_token) = rest.split_once(' ')?;
                let window_id = parse_prefixed_u32(window_token.trim(), '@')?;
                let pane_id = parse_prefixed_u32(pane_token.trim(), '%')?;
                Some(TmuxControlEvent::WindowPaneChanged { window_id, pane_id })
            }
            "%layout-change" => {
                let (window_token, tail) = rest.split_once(' ')?;
                let window_id = parse_prefixed_u32(window_token.trim(), '@')?;
                let layout = tail.split_whitespace().next().unwrap_or("").to_owned();
                Some(TmuxControlEvent::LayoutChange { window_id, layout })
            }
            "%session-changed" => {
                let (session_token, name) = rest.split_once(' ').unwrap_or((rest, ""));
                let session_id = parse_prefixed_u32(session_token.trim(), '$')?;
                Some(TmuxControlEvent::SessionChanged {
                    session_id,
                    name: name.to_owned(),
                })
            }
            "%session-renamed" => Some(TmuxControlEvent::SessionRenamed {
                name: rest.to_owned(),
            }),
            "%session-window-changed" => {
                let (session_token, window_token) = rest.split_once(' ')?;
                let session_id = parse_prefixed_u32(session_token.trim(), '$')?;
                let window_id = parse_prefixed_u32(window_token.trim(), '@')?;
                Some(TmuxControlEvent::SessionWindowChanged {
                    session_id,
                    window_id,
                })
            }
            "%pane-died" => {
                let pane_id = parse_prefixed_u32(rest.trim(), '%')?;
                Some(TmuxControlEvent::PaneDied { pane_id })
            }
            "%pane-mode-changed" => {
                let pane_id = parse_prefixed_u32(rest.trim(), '%')?;
                Some(TmuxControlEvent::PaneModeChanged { pane_id })
            }
            "%exit" => {
                let reason = rest.trim();
                Some(TmuxControlEvent::Exit {
                    reason: (!reason.is_empty()).then(|| reason.to_owned()),
                })
            }
            "%client-detached" => Some(TmuxControlEvent::ClientDetached {
                client: rest.trim().to_owned(),
            }),
            // Unknown or malformed notifications are ignored safely for forward compatibility.
            _ => None,
        }
    }
}

/// Decodes tmux control-mode octal escapes (`\ooo`) back into raw bytes.
///
/// Non-escape bytes are copied verbatim. A backslash followed by three octal digits `0..=7`
/// producing a value `<= 0xFF` decodes to that byte; `\\` decodes to a single backslash; any
/// other/malformed escape is preserved literally.
pub fn unescape_tmux_output(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0usize;
    while i < raw.len() {
        let byte = raw[i];
        if byte != b'\\' {
            out.push(byte);
            i += 1;
            continue;
        }
        if i + 3 < raw.len()
            && raw[i + 1].is_ascii_digit()
            && raw[i + 2].is_ascii_digit()
            && raw[i + 3].is_ascii_digit()
        {
            let d1 = raw[i + 1] - b'0';
            let d2 = raw[i + 2] - b'0';
            let d3 = raw[i + 3] - b'0';
            if d1 < 8 && d2 < 8 && d3 < 8 {
                let value = u32::from(d1) * 64 + u32::from(d2) * 8 + u32::from(d3);
                if value <= 0xFF {
                    out.push(value as u8);
                    i += 4;
                    continue;
                }
            }
        }
        if i + 1 < raw.len() && raw[i + 1] == b'\\' {
            out.push(b'\\');
            i += 2;
            continue;
        }
        out.push(b'\\');
        i += 1;
    }
    out
}

/// Parses `%begin`/`%end`/`%error` arguments.
///
/// Real `tmux -CC` emits 3 numeric fields (`<unix_time> <command_number> <flags>`), where
/// `<unix_time>` may advance across seconds between `%begin` and `%end`; we therefore return
/// `(command_number, flags)` when 3+ numeric fields are present, while preserving 2-field
/// `(number, flags)` fallback compatibility.
fn parse_block_header(rest: &str) -> Option<(u32, u32)> {
    let mut parts = rest.split_whitespace();
    let first = parts.next()?.parse::<u32>().ok()?;
    let second = parts.next()?.parse::<u32>().ok()?;
    if let Some(third_raw) = parts.next()
        && let Ok(third) = third_raw.parse::<u32>()
    {
        return Some((second, third));
    }
    Some((first, second))
}

fn parse_prefixed_u32(token: &str, prefix: char) -> Option<u32> {
    let digits = token.strip_prefix(prefix)?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse::<u32>().ok()
}

/// Parsed tmux layout AST (`checksum,WxH,X,Y,id` / nested `{...}` horizontal / `[...]` vertical).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TmuxLayoutNode {
    Pane(u32),
    Split {
        direction: TmuxSplitDirection,
        children: Vec<TmuxLayoutNode>,
    },
}

/// One sequential split operation reconstructing a nested tmux layout tree inside Vard's binary
/// `PaneTree`. Emitted container-first so arbitrary nested layouts (`{[0,1],[2,3]}`, `{0,[1,2]}`)
/// reproduce the exact parent and axis hierarchy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TmuxLayoutSplitStep {
    pub pane_id: u32,
    pub parent_pane_id: Option<u32>,
    pub direction: Option<TmuxSplitDirection>,
}

/// Parses the tmux layout cell grammar (`checksum,WxH,X,Y,id` / nested `{...}`/`[...]`) and
/// returns all leaf pane ids in layout order.
pub fn parse_tmux_layout_pane_ids(layout: &str) -> Vec<u32> {
    parse_tmux_layout_splits(layout)
        .into_iter()
        .map(|(pane_id, _)| pane_id)
        .collect()
}

/// Parses the tmux layout cell grammar and returns each leaf pane id along with its enclosing
/// container split orientation (`{...}` -> `Horizontal`, `[...]` -> `Vertical`).
pub fn parse_tmux_layout_splits(layout: &str) -> Vec<(u32, Option<TmuxSplitDirection>)> {
    let Some(root) = parse_tmux_layout_tree(layout) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    collect_layout_leaves(&root, None, &mut out);
    out
}

/// Parses the tmux layout cell grammar into a nested [`TmuxLayoutNode`] AST.
pub fn parse_tmux_layout_tree(layout: &str) -> Option<TmuxLayoutNode> {
    let bytes = layout.as_bytes();
    let mut i = 0usize;
    parse_layout_ast_node(bytes, &mut i, true)
}

/// Plans container-first split operations that reconstruct an arbitrary nested tmux layout tree
/// using sequential binary `split_pane(parent, axis)` calls.
pub fn plan_tmux_layout_splits(layout: &str) -> Vec<TmuxLayoutSplitStep> {
    let Some(root) = parse_tmux_layout_tree(layout) else {
        return Vec::new();
    };
    let Some(root_leaf) = layout_first_leaf(&root) else {
        return Vec::new();
    };
    let mut steps = vec![TmuxLayoutSplitStep {
        pane_id: root_leaf,
        parent_pane_id: None,
        direction: None,
    }];
    emit_layout_split_steps(&root, &mut steps);
    steps
}

fn layout_first_leaf(node: &TmuxLayoutNode) -> Option<u32> {
    match node {
        TmuxLayoutNode::Pane(id) => Some(*id),
        TmuxLayoutNode::Split { children, .. } => children.iter().find_map(layout_first_leaf),
    }
}

fn collect_layout_leaves(
    node: &TmuxLayoutNode,
    direction: Option<TmuxSplitDirection>,
    out: &mut Vec<(u32, Option<TmuxSplitDirection>)>,
) {
    match node {
        TmuxLayoutNode::Pane(id) => out.push((*id, direction)),
        TmuxLayoutNode::Split {
            direction,
            children,
        } => {
            for child in children {
                collect_layout_leaves(child, Some(*direction), out);
            }
        }
    }
}

fn emit_layout_split_steps(node: &TmuxLayoutNode, out: &mut Vec<TmuxLayoutSplitStep>) {
    let TmuxLayoutNode::Split {
        direction,
        children,
    } = node
    else {
        return;
    };
    // Emit sibling splits at this container level FIRST so outer containers split before inner
    // sub-containers subdivide their own representative leaves (e.g. `{[0,1],[2,3]}`).
    let mut prev_rep = children.first().and_then(layout_first_leaf);
    for child in children.iter().skip(1) {
        if let Some(child_rep) = layout_first_leaf(child) {
            if let Some(parent) = prev_rep {
                out.push(TmuxLayoutSplitStep {
                    pane_id: child_rep,
                    parent_pane_id: Some(parent),
                    direction: Some(*direction),
                });
            }
            prev_rep = Some(child_rep);
        }
    }
    for child in children {
        emit_layout_split_steps(child, out);
    }
}

fn parse_layout_ast_node(bytes: &[u8], i: &mut usize, top: bool) -> Option<TmuxLayoutNode> {
    let fields = if top { 4 } else { 3 };
    for field in 0..fields {
        let start = *i;
        while *i < bytes.len() && !matches!(bytes[*i], b',' | b'{' | b'[' | b'}' | b']') {
            *i += 1;
        }
        if *i == start {
            return None;
        }
        if field + 1 < fields {
            if bytes.get(*i) == Some(&b',') {
                *i += 1;
            } else {
                return None;
            }
        }
    }
    match bytes.get(*i) {
        Some(b',') => {
            *i += 1;
            let start = *i;
            while *i < bytes.len() && bytes[*i].is_ascii_digit() {
                *i += 1;
            }
            if *i > start
                && let Ok(id) = std::str::from_utf8(&bytes[start..*i])
                    .map_err(|_| ())
                    .and_then(|s| s.parse::<u32>().map_err(|_| ()))
            {
                return Some(TmuxLayoutNode::Pane(id));
            }
            None
        }
        Some(&open) if open == b'{' || open == b'[' => {
            let (close, child_dir) = if open == b'{' {
                (b'}', TmuxSplitDirection::Horizontal)
            } else {
                (b']', TmuxSplitDirection::Vertical)
            };
            *i += 1;
            let mut children = Vec::new();
            loop {
                if let Some(child) = parse_layout_ast_node(bytes, i, false) {
                    children.push(child);
                }
                match bytes.get(*i) {
                    Some(b',') => {
                        *i += 1;
                    }
                    Some(&b) if b == close => {
                        *i += 1;
                        break;
                    }
                    _ => break,
                }
            }
            if children.is_empty() {
                None
            } else {
                Some(TmuxLayoutNode::Split {
                    direction: child_dir,
                    children,
                })
            }
        }
        _ => None,
    }
}

/// Encodes arbitrary raw bytes as a lossless `tmux` control-mode `send-keys -H` command.
///
/// Returns an empty string for empty input. Large payloads are split into bounded command lines.
pub fn encode_send_keys_bytes(pane_id: u32, bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    let mut out = String::new();
    for chunk in bytes.chunks(TMUX_CONTROL_SEND_KEYS_CHUNK_BYTES) {
        out.push_str("send-keys -t %");
        out.push_str(&pane_id.to_string());
        out.push_str(" -H");
        for &byte in chunk {
            out.push(' ');
            use std::fmt::Write as _;
            let _ = write!(out, "{byte:02x}");
        }
        out.push('\n');
    }
    out
}

/// Encodes a pane resize request as a tmux control command.
pub fn encode_resize_pane(pane_id: u32, cols: u16, rows: u16) -> String {
    format!(
        "resize-pane -t %{pane_id} -x {} -y {}\n",
        cols.max(1),
        rows.max(1)
    )
}

/// Encodes an outbound signal as a tmux control command where tmux supports a key equivalent.
pub fn encode_send_signal(pane_id: u32, signal: PtySignal) -> Option<String> {
    let key = match signal {
        PtySignal::Int => "C-c",
        PtySignal::Quit => "C-\\",
        PtySignal::Term | PtySignal::Kill | PtySignal::Hup | PtySignal::Winch => return None,
    };
    Some(format!("send-keys -t %{pane_id} {key}\n"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unescapes_octal_output_payloads() {
        assert_eq!(
            unescape_tmux_output(b"hello\\015\\012\\033[31mred\\033[0m"),
            b"hello\r\n\x1b[31mred\x1b[0m".to_vec()
        );
        assert_eq!(unescape_tmux_output(b"a\\134b"), b"a\\b".to_vec());
        assert_eq!(unescape_tmux_output(b"bad\\09x"), b"bad\\09x".to_vec());
    }

    #[test]
    fn parses_layout_pane_ids() {
        assert_eq!(parse_tmux_layout_pane_ids("b25d,80x24,0,0,0"), vec![0]);
        assert_eq!(
            parse_tmux_layout_pane_ids("bb62,159x48,0,0{79x48,0,0,0,79x48,80,0,1}"),
            vec![0, 1]
        );
    }

    #[test]
    fn plans_nested_three_and_four_pane_layout_splits_preserving_parents() {
        // Right side vertically split: {0, [1, 2]}
        let three = plan_tmux_layout_splits(
            "abcd,160x48,0,0{80x48,0,0,0,79x48,81,0[79x24,81,0,1,79x23,81,25,2]}",
        );
        assert_eq!(
            three,
            vec![
                TmuxLayoutSplitStep {
                    pane_id: 0,
                    parent_pane_id: None,
                    direction: None,
                },
                TmuxLayoutSplitStep {
                    pane_id: 1,
                    parent_pane_id: Some(0),
                    direction: Some(TmuxSplitDirection::Horizontal),
                },
                TmuxLayoutSplitStep {
                    pane_id: 2,
                    parent_pane_id: Some(1),
                    direction: Some(TmuxSplitDirection::Vertical),
                },
            ]
        );

        // 2x2 grid: {[0, 1], [2, 3]} -> outer H(0, 2), then V(0, 1) and V(2, 3)
        let grid = plan_tmux_layout_splits(
            "1234,160x48,0,0{80x48,0,0[80x24,0,0,0,80x23,0,25,1],79x48,81,0[79x24,81,0,2,79x23,81,25,3]}",
        );
        assert_eq!(
            grid,
            vec![
                TmuxLayoutSplitStep {
                    pane_id: 0,
                    parent_pane_id: None,
                    direction: None,
                },
                TmuxLayoutSplitStep {
                    pane_id: 2,
                    parent_pane_id: Some(0),
                    direction: Some(TmuxSplitDirection::Horizontal),
                },
                TmuxLayoutSplitStep {
                    pane_id: 1,
                    parent_pane_id: Some(0),
                    direction: Some(TmuxSplitDirection::Vertical),
                },
                TmuxLayoutSplitStep {
                    pane_id: 3,
                    parent_pane_id: Some(2),
                    direction: Some(TmuxSplitDirection::Vertical),
                },
            ]
        );
    }
}
