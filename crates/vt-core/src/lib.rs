//! Terminal emulation core backed by prebuilt `libghostty-vt` C ABI.
//!
//! Enforces ADR-0001:
//! - Each active Pane spawns an exclusive VT Worker OS thread that owns `!Send + !Sync`
//!   `GhosttyTerminal` with zero `unsafe impl Send` / `unsafe impl Sync`.
//! - Publishes thread-safe `RenderSnapshot` into a `FairMutex` slot with coalesced `AtomicBool`
//!   waking so the Rune UI thread swaps snapshots in microseconds during `Ingest`.
//! - Protocol-agnostic (`PtyOutbound` / `PtySignal`) with zero dependency on `russh`.

mod control_mode;
mod ffi;
mod keys;
mod mouse;
pub mod replay;
mod search;
mod worker;

pub use control_mode::{
    TMUX_CONTROL_MAX_LINE_BYTES, TMUX_CONTROL_SEND_KEYS_CHUNK_BYTES, TmuxControlEvent,
    TmuxControlParser, TmuxLayoutNode, TmuxLayoutSplitStep, TmuxSplitDirection, encode_resize_pane,
    encode_send_keys_bytes, encode_send_signal, parse_tmux_layout_pane_ids,
    parse_tmux_layout_splits, parse_tmux_layout_tree, plan_tmux_layout_splits,
    unescape_tmux_output,
};
pub use ffi::{encode_paste, is_paste_safe};
pub use keys::{KeyEncoder, TerminalKey, TerminalModifiers};
pub use mouse::{
    MouseButton, MouseEncoder, MouseEncodingFormat, MouseEvent, MouseEventKind, MouseModeState,
    MouseTrackingMode,
};

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;

use bytes::Bytes;
use crossbeam_channel::{Receiver, Sender};
use parking_lot::FairMutex;
use tokio::sync::mpsc;

/// Bounded output channel capacity between `ssh-core` and a Pane's VT Worker (`64 x 16 KiB`).
pub const PTY_OUTPUT_CHANNEL_CAPACITY: usize = 64;
/// Maximum byte chunk size per message on the bounded output channel.
pub const PTY_OUTPUT_CHUNK_MAX_BYTES: usize = 16 * 1024;
/// Maximum decoded UTF-8 byte length accepted from an OSC 52 clipboard write request.
pub const MAX_OSC52_CLIPBOARD_BYTES: usize = 256 * 1024;
/// Maximum UTF-8 byte length retained for the last completed OSC 133 command output block.
pub const MAX_COMMAND_OUTPUT_BYTES: usize = 256 * 1024;

/// RGB color tuple used across terminal snapshots.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Rgb {
    pub r: u8,
    pub g: u8,
    pub b: u8,
}

impl Rgb {
    pub const fn new(r: u8, g: u8, b: u8) -> Self {
        Self { r, g, b }
    }
}

/// Visual cursor style reported by `libghostty-vt`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CursorShape {
    Bar,
    #[default]
    Block,
    Underline,
    HollowBlock,
}

/// Cursor state in viewport coordinates.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CursorSnapshot {
    pub col: u16,
    pub row: u16,
    pub visible: bool,
    pub blinking: bool,
    pub in_viewport: bool,
    pub wide_tail: bool,
    pub shape: CursorShape,
}

/// Underline decoration style for a cell.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum UnderlineStyle {
    #[default]
    None,
    Single,
    Double,
    Curly,
    Dotted,
    Dashed,
}

/// Cell width classification.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CellWidth {
    #[default]
    Narrow,
    Wide,
    WideTail,
    SpacerHead,
}

/// Visual style resolved for a terminal cell.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CellStyle {
    pub fg: Rgb,
    pub bg: Rgb,
    pub bold: bool,
    pub italic: bool,
    pub faint: bool,
    pub inverse: bool,
    pub invisible: bool,
    pub strikethrough: bool,
    pub underline: UnderlineStyle,
}

/// Single rendered cell in a viewport row.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Cell {
    pub text: String,
    pub width: CellWidth,
    pub style: CellStyle,
}

impl Cell {
    /// Appends this cell's printable representation to `out`, skipping wide-character spacers.
    pub fn push_plain_text(&self, out: &mut String) {
        if matches!(self.width, CellWidth::WideTail | CellWidth::SpacerHead) {
            return;
        }
        if self.text.is_empty() {
            out.push(' ');
        } else {
            out.push_str(&self.text);
        }
    }
}

/// Single row of rendered cells in the viewport.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ViewportRow {
    pub cells: Vec<Cell>,
    pub wrapped: bool,
}

impl ViewportRow {
    /// Returns the plain text of this row with trailing spaces trimmed.
    pub fn plain_text(&self) -> String {
        let mut out = String::with_capacity(self.cells.len());
        for cell in &self.cells {
            cell.push_plain_text(&mut out);
        }
        out.trim_end().to_owned()
    }
}

/// Thread-safe snapshot of the visible terminal grid.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ViewportGrid {
    pub rows: Vec<ViewportRow>,
    pub cursor: CursorSnapshot,
    pub default_fg: Rgb,
    pub default_bg: Rgb,
    pub cursor_color: Option<Rgb>,
}

impl ViewportGrid {
    /// Returns the trimmed plain text of row `y`, if present.
    pub fn row_text(&self, y: usize) -> Option<String> {
        self.rows.get(y).map(ViewportRow::plain_text)
    }

    /// Returns all viewport rows joined by `\n`.
    pub fn plain_text(&self) -> String {
        self.rows
            .iter()
            .map(ViewportRow::plain_text)
            .collect::<Vec<_>>()
            .join("\n")
    }
}

/// Highlight span for a terminal search match on a visible viewport row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SearchMatchSpan {
    /// Inclusive 0-indexed viewport column start.
    pub start_col: u16,
    /// Exclusive 0-indexed viewport column end (`end_col > start_col`).
    pub end_col: u16,
    /// Whether this span is the currently focused/active match.
    pub is_active: bool,
}

/// Thread-safe full-scrollback terminal search state published inside `RenderSnapshot`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SearchSnapshot {
    /// Total number of matches across the entire scrollback and active screen.
    pub total_matches: usize,
    /// 0-indexed active match index within `0..total_matches`, if any match exists.
    pub active_index: Option<usize>,
    /// Target scroll offset from bottom (`0` = live bottom) for keeping the active match visible.
    pub target_scroll_offset: Option<usize>,
    /// Concise Simplified Chinese error when regex compilation fails.
    pub error: Option<String>,
    /// Visible viewport row match spans aligned with `grid.rows`.
    pub visible_row_matches: Vec<Vec<SearchMatchSpan>>,
}

/// Summary of the most recently completed OSC 133 command output block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommandBlockSummary {
    /// Command line text if reported by OSC 133 or observed at prompt input.
    pub command_line: Option<String>,
    /// Exit code reported by OSC 133 `D`, if any.
    pub exit_code: Option<i32>,
    /// Duration of the command in milliseconds.
    pub duration_ms: u64,
    /// Number of output lines captured in the last command block.
    pub output_lines: usize,
    /// Byte size of the captured output text.
    pub output_bytes: usize,
    /// Whether the captured output was truncated at [`MAX_COMMAND_OUTPUT_BYTES`].
    pub truncated: bool,
    /// Whether the user has toggled folded display mode for this command block.
    pub folded: bool,
    /// Concise preview (first non-empty output line) shown in compact status/fold pills.
    pub preview_line: Option<String>,
}

/// Thread-safe snapshot published by a Pane's VT Worker for microsecond UI swap during `Ingest`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RenderSnapshot {
    pub cols: u16,
    pub rows: u16,
    pub viewport_offset: usize,
    pub scrollback_len: usize,
    /// Whether the terminal is currently on the Alternate Screen (`vim`/`htop`/`tmux`).
    pub is_alt_screen: bool,
    /// Whether DEC private mode 2004 (Bracketed Paste Mode) is currently enabled.
    pub bracketed_paste_mode: bool,
    /// Active mouse reporting and alternate-scroll modes (DEC private modes 9/1000/1002/1003/1006/1007).
    pub mouse_mode: MouseModeState,
    /// Current command line text (OSC 133 input zone preferred, fallback to cursor logical line).
    pub current_command_line: Option<String>,
    /// Whether OSC 133 semantic prompt/input markers are active on the cursor's logical line
    /// (enables Danger Guard Enter inspection even on Alternate Screen via OSC 133 passthrough).
    pub osc133_command_active: bool,
    /// Dirty row mask aligned with `grid.rows`.
    pub dirty_rows: Vec<bool>,
    pub grid: ViewportGrid,
    /// Active full-scrollback search state and visible row highlight spans.
    pub search: Option<SearchSnapshot>,
    /// Summary of the most recently completed OSC 133 command output block, if any.
    pub last_command_block: Option<CommandBlockSummary>,
}

/// Grid coordinate in full-screen space (0-indexed row from top of scrollback) for selection copy.
///
/// For any visible viewport cell `(viewport_row, col)` in a `RenderSnapshot`, its screen row is
/// `snapshot.scrollback_len.saturating_sub(snapshot.viewport_offset) + viewport_row`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct GridPos {
    pub row: usize,
    pub col: u16,
}

/// The encoded payload is never printed by Debug or routed through recorded user input, and is
/// zeroized on drop.
pub struct Osc52Response {
    pub request_id: u64,
    pub base64: String,
}
impl Drop for Osc52Response {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.base64.zeroize();
    }
}
impl std::fmt::Debug for Osc52Response {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Osc52Response([redacted])")
    }
}

/// Control messages sent from the UI thread to a Pane's VT Worker.
#[derive(Debug)]
pub enum VtControl {
    Resize {
        cols: u16,
        rows: u16,
        pixel_w: u16,
        pixel_h: u16,
    },
    SetScrollOffset(usize),
    CopySelection {
        start: GridPos,
        end: GridPos,
        reply: Sender<String>,
    },
    SetVisible(bool),
    /// Gates emission of `VtEffectEvent::OutputLine` (defaults to `false` so normal logged-in
    /// shells incur zero extra parsing or UI wake overhead; enabled only for `auto-expect`
    /// bastion interaction or explicitly bound **Hosts**).
    SetOutputLineEnabled(bool),
    /// Searches the entire scrollback buffer and active screen on the VT Worker thread.
    SearchScrollback {
        query: String,
        case_sensitive: bool,
        regex: bool,
    },
    /// Cycles the active search match (`delta > 0` next, `delta < 0` previous) and scrolls the
    /// viewport to keep the target match visible.
    SearchStep {
        delta: i32,
    },
    /// Clears the active scrollback search and removes highlight spans.
    ClearSearch,
    /// Applies updated terminal foreground/background/cursor/palette colors and default cursor
    /// style/blink live without recreating the VT Worker or losing scrollback.
    ApplyAppearance(Box<VtAppearanceConfig>),
    /// Clears both scrollback history and the active viewport screen (`ED 3` + `ED 2` + `CUP`).
    ClearBuffer,
    /// Scrolls the viewport relative to OSC 133 prompt markers (`delta < 0` previous prompt,
    /// `delta > 0` next prompt).
    ScrollByPrompt {
        delta: isize,
    },
    /// Extracts the bounded text of the last completed OSC 133 command output block without
    /// blocking the UI thread (`wake()` is invoked even when `visual_change == false`).
    CopyLastCommandOutput {
        reply: Sender<Option<String>>,
    },
    /// Toggles the folded display flag on `RenderSnapshot::last_command_block`.
    ToggleLastCommandFold,
    /// Updates whether OSC 52 clipboard read queries (`OSC 52;c;?`) are allowed for this Pane
    /// (defaults to `false` — fail-closed).
    SetOsc52ReadAllowed(bool),
    ReplyOsc52(Osc52Response),
}

/// Live terminal appearance configuration applied to a VT Worker (`ADR-0001`, zero `russh` deps).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VtAppearanceConfig {
    pub default_fg: Rgb,
    pub default_bg: Rgb,
    pub cursor_color: Option<Rgb>,
    pub palette: Option<[Rgb; 256]>,
    pub cursor_style: CursorShape,
    pub cursor_blink: bool,
}

impl Default for VtAppearanceConfig {
    fn default() -> Self {
        Self {
            default_fg: Rgb::new(0xE6, 0xED, 0xF3),
            default_bg: Rgb::new(0x0D, 0x11, 0x17),
            cursor_color: None,
            palette: None,
            cursor_style: CursorShape::Block,
            cursor_blink: false,
        }
    }
}

/// Protocol-agnostic outbound traffic sent from UI or VT Worker toward `ssh-core`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PtyOutbound {
    Bytes(Bytes),
    Resize {
        cols: u16,
        rows: u16,
        pixel_w: u16,
        pixel_h: u16,
    },
    Signal(PtySignal),
}

/// Protocol-agnostic POSIX signal enum mapped to `russh::Sig` at the `ssh-core` boundary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PtySignal {
    Int,
    Term,
    Kill,
    Hup,
    Quit,
    Winch,
}

/// Semantic terminal events emitted from VT Worker to UI `Ingest`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VtEffectEvent {
    CwdChanged(String),
    TitleChanged(String),
    Bell,
    /// Plain output line emitted only when explicitly enabled (e.g. `auto-expect` in M4).
    OutputLine(String),
    /// Emitted when OSC 133 `D` reports a command finished running.
    CommandFinished {
        exit_code: Option<i32>,
        duration_ms: u64,
        command_line: Option<String>,
    },
    /// Emitted when a remote program requests writing text to the local clipboard via OSC 52.
    ClipboardWriteRequested {
        text: String,
        truncated: bool,
    },
    /// Emitted when a remote program requests reading the local clipboard (`OSC 52;c;?`) and the
    /// Pane's VT-level read gate is allowed (subject to host-level per-Environment policy).
    ClipboardReadRequested {
        request_id: u64,
    },
    /// Emitted when a remote OSC 52 clipboard read query (`OSC 52;c;?`) was denied by VT policy.
    ClipboardReadBlocked,
}

/// Bridge held by the UI thread for one terminal Pane.
#[derive(Debug)]
pub struct TerminalBridge {
    /// Read-only snapshot slot swapped in microseconds during `Ingest`.
    pub snapshot: Arc<FairMutex<RenderSnapshot>>,
    /// Coalescing dirty flag: multiple worker writes trigger only one UI wake.
    pub dirty: Arc<AtomicBool>,
    /// UI -> VT Worker control channel.
    pub tx_vt_ctrl: Sender<VtControl>,
    /// UI / VT Worker -> `ssh-core` outbound channel (UI must only use non-blocking `try_send`).
    pub tx_pty_input: mpsc::Sender<PtyOutbound>,
    /// VT Worker -> UI semantic event channel.
    pub rx_vt_events: Receiver<VtEffectEvent>,
}

impl TerminalBridge {
    /// Atomically takes the latest dirty `RenderSnapshot` without deep-cloning under the lock
    /// (ADR-0001).
    ///
    /// Performs a lock-free fast path when clean, then clears `dirty` while holding `snapshot`
    /// so a concurrent worker publish can never leave `dirty == true` over an emptied
    /// `RenderSnapshot::default()` slot.
    pub fn take_dirty_snapshot(&self) -> Option<RenderSnapshot> {
        if !self.dirty.load(Ordering::Acquire) {
            return None;
        }
        let mut guard = self.snapshot.lock();
        if !self.dirty.swap(false, Ordering::AcqRel) {
            return None;
        }
        let snap = std::mem::take(&mut *guard);
        if snap.cols == 0 || snap.rows == 0 || snap.grid.rows.is_empty() {
            return None;
        }
        Some(snap)
    }
}

/// Initial geometry and palette configuration for a VT Worker.
#[derive(Clone, Copy, Debug)]
pub struct VtWorkerConfig {
    pub cols: u16,
    pub rows: u16,
    pub cell_width_px: u32,
    pub cell_height_px: u32,
    pub default_fg: Rgb,
    pub default_bg: Rgb,
    pub cursor_color: Option<Rgb>,
    pub palette: Option<[Rgb; 256]>,
    pub cursor_style: CursorShape,
    pub cursor_blink: bool,
    pub visible: bool,
}

impl Default for VtWorkerConfig {
    fn default() -> Self {
        Self {
            cols: 80,
            rows: 24,
            cell_width_px: 8,
            cell_height_px: 16,
            default_fg: Rgb::new(0xE6, 0xED, 0xF3),
            default_bg: Rgb::new(0x0D, 0x11, 0x17),
            cursor_color: None,
            palette: None,
            cursor_style: CursorShape::Block,
            cursor_blink: false,
            visible: true,
        }
    }
}

/// Running VT Worker OS thread handle and its UI-side `TerminalBridge`.
pub struct VtWorkerHandle {
    pub bridge: TerminalBridge,
    thread: Option<JoinHandle<()>>,
}

impl VtWorkerHandle {
    /// Drops the UI bridge channels and waits for the VT Worker thread to exit cleanly.
    pub fn join(mut self) {
        let thread = self.thread.take();
        drop(self.bridge);
        if let Some(handle) = thread {
            let _ = handle.join();
        }
    }
}

/// Spawns a dedicated VT Worker OS thread for one Pane.
pub fn spawn_vt_worker<W>(
    config: VtWorkerConfig,
    rx_pty_output: mpsc::Receiver<Bytes>,
    tx_pty_input: mpsc::Sender<PtyOutbound>,
    wake: W,
) -> VtWorkerHandle
where
    W: Fn() + Send + 'static,
{
    worker::spawn(config, rx_pty_output, tx_pty_input, wake)
}
