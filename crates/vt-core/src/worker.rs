//! Exclusive VT Worker OS thread owning `!Send + !Sync` `GhosttyTerminal` (ADR-0001).

use std::cell::RefCell;
use std::ffi::c_void;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, Wake, Waker};
use std::thread::{self, Thread};
use std::time::{Duration, Instant};

use bytes::Bytes;
use crossbeam_channel::{Receiver, Sender, TryRecvError};
use parking_lot::FairMutex;
use tokio::sync::mpsc;

use crate::ffi::{
    GHOSTTY_CLIPBOARD_WRITE_RESULT_SUCCESS, GHOSTTY_SEMANTIC_PROMPT_COMMAND_END,
    GHOSTTY_SEMANTIC_PROMPT_OUTPUT_START, GHOSTTY_SEMANTIC_PROMPT_PROMPT_START,
    GhosttyClipboardRead, GhosttyClipboardReadReply, GhosttyClipboardWrite,
    GhosttyClipboardWriteReply, GhosttyTerminal, GhosttyTerminalRaw, GhosttyTerminalSemanticPrompt,
    TerminalCallbacks,
};
use crate::search::ScrollbackSearchState;
use crate::{
    CommandBlockSummary, GridPos, MAX_COMMAND_OUTPUT_BYTES, MAX_OSC52_CLIPBOARD_BYTES, PtyOutbound,
    RenderSnapshot, TerminalBridge, VtControl, VtEffectEvent, VtWorkerConfig, VtWorkerHandle,
};

const IDLE_POLL_INTERVAL: Duration = Duration::from_millis(4);
/// Bounded capacity for UI -> VT Worker control commands (Red Line #3).
const VT_CTRL_CHANNEL_CAPACITY: usize = 256;
/// Bounded capacity for VT Worker -> UI semantic events to prevent OOM under remote BEL/OSC floods.
const VT_EVENTS_CHANNEL_CAPACITY: usize = 256;
/// Maximum byte length buffered for a single `VtEffectEvent::OutputLine` emission.
const MAX_OUTPUT_LINE_BYTES: usize = 2048;
/// Maximum `VtEffectEvent::OutputLine` messages emitted per worker drain iteration.
const MAX_OUTPUT_LINES_PER_BATCH: usize = 64;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum AnsiStripState {
    #[default]
    Ground,
    Esc,
    Charset,
    Csi,
    Osc,
    OscEsc,
    StringTerm,
    StringTermEsc,
}

/// Lightweight, bounded ANSI-stripping line extractor active ONLY when `SetOutputLineEnabled(true)`.
#[derive(Debug, Default)]
struct OutputLineExtractor {
    enabled: bool,
    ansi: AnsiStripState,
    buf: Vec<u8>,
    cr_pending: bool,
}

impl OutputLineExtractor {
    fn set_enabled(&mut self, enabled: bool) {
        if self.enabled != enabled {
            self.enabled = enabled;
            self.ansi = AnsiStripState::Ground;
            self.buf.clear();
            self.cr_pending = false;
        }
    }

    fn feed(&mut self, chunk: &[u8], out: &mut Vec<String>) {
        if !self.enabled {
            return;
        }
        for &b in chunk {
            match self.ansi {
                AnsiStripState::Ground => match b {
                    0x1b => self.ansi = AnsiStripState::Esc,
                    b'\r' => {
                        self.cr_pending = true;
                    }
                    b'\n' => {
                        self.cr_pending = false;
                        self.flush_line(out);
                    }
                    0x08 => {
                        self.cr_pending = false;
                        self.buf.pop();
                    }
                    b'\t' => {
                        if self.cr_pending {
                            self.buf.clear();
                            self.cr_pending = false;
                        }
                        if self.buf.len() < MAX_OUTPUT_LINE_BYTES {
                            self.buf.push(b' ');
                        }
                    }
                    0x00..=0x1f | 0x7f => {}
                    byte => {
                        if self.cr_pending {
                            self.buf.clear();
                            self.cr_pending = false;
                        }
                        if self.buf.len() < MAX_OUTPUT_LINE_BYTES {
                            self.buf.push(byte);
                        }
                    }
                },
                AnsiStripState::Esc => match b {
                    b'[' => self.ansi = AnsiStripState::Csi,
                    b']' => self.ansi = AnsiStripState::Osc,
                    b'P' | b'X' | b'^' | b'_' => self.ansi = AnsiStripState::StringTerm,
                    // Charset designation / two-byte intermediate sequences consume exactly 1 byte.
                    b'(' | b')' | b'*' | b'+' | b'#' => self.ansi = AnsiStripState::Charset,
                    _ => self.ansi = AnsiStripState::Ground,
                },
                AnsiStripState::Charset => {
                    self.ansi = AnsiStripState::Ground;
                }
                AnsiStripState::Csi => {
                    if (0x40..=0x7e).contains(&b) {
                        self.ansi = AnsiStripState::Ground;
                    }
                }
                AnsiStripState::Osc => match b {
                    0x07 => self.ansi = AnsiStripState::Ground,
                    0x1b => self.ansi = AnsiStripState::OscEsc,
                    _ => {}
                },
                AnsiStripState::OscEsc => {
                    self.ansi = AnsiStripState::Ground;
                }
                AnsiStripState::StringTerm => {
                    if b == 0x1b {
                        self.ansi = AnsiStripState::StringTermEsc;
                    }
                }
                AnsiStripState::StringTermEsc => {
                    self.ansi = if b == b'\\' {
                        AnsiStripState::Ground
                    } else {
                        AnsiStripState::StringTerm
                    };
                }
            }
        }
    }

    fn flush_line(&mut self, out: &mut Vec<String>) {
        if !self.enabled || self.buf.is_empty() {
            self.buf.clear();
            return;
        }
        let raw = String::from_utf8_lossy(&self.buf);
        let trimmed = raw.trim();
        if !trimmed.is_empty() && out.len() < MAX_OUTPUT_LINES_PER_BATCH {
            out.push(trimmed.to_owned());
        }
        self.buf.clear();
    }

    fn flush_trailing_prompt(&mut self, out: &mut Vec<String>) {
        if self.enabled && self.ansi == AnsiStripState::Ground && !self.buf.is_empty() {
            self.cr_pending = false;
            self.flush_line(out);
        }
    }
}

struct ThreadUnparker(Thread);

impl Wake for ThreadUnparker {
    fn wake(self: Arc<Self>) {
        self.0.unpark();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.unpark();
    }
}

#[derive(Default)]
struct CommandLifecycleState {
    last_observed_command_line: Option<String>,
    active_command_start: Option<Instant>,
    active_command_line: Option<String>,
    active_output_start_pos: Option<GridPos>,
    last_command_output: Option<String>,
    last_command_block: Option<CommandBlockSummary>,
    // Full screen coordinates, excluding partial prompt/input rows.
    output_rows: std::ops::Range<usize>,
    emitted_command_finished: bool,
    emitted_clipboard_event: bool,
    osc52_read_allowed: bool,
    pending_read: Option<(u64, Instant)>,
}

/// Compact only the immutable viewport projection. The underlying grid, scrollback,
/// and complete command output stay intact for expansion, search and explicit copy.
fn project_command_fold(
    snap: &mut RenderSnapshot,
    rows: &std::ops::Range<usize>,
) -> Option<std::ops::Range<usize>> {
    if snap.is_alt_screen
        || snap.mouse_mode.is_mouse_reporting_active()
        || snap.viewport_offset != 0
        || snap.search.is_some()
    {
        return None;
    }
    let top = snap.scrollback_len;
    let start = rows.start.saturating_sub(top);
    let end = rows.end.saturating_sub(top).min(snap.grid.rows.len());
    if end <= start || usize::from(snap.grid.cursor.row) < end {
        return None;
    }
    let n = end - start;
    snap.grid.rows[start..].rotate_left(n);
    let tail = snap.grid.rows.len() - n;
    for row in &mut snap.grid.rows[tail..] {
        row.wrapped = false;
        for cell in &mut row.cells {
            *cell = crate::Cell::default();
            cell.style.fg = snap.grid.default_fg;
            cell.style.bg = snap.grid.default_bg;
        }
    }
    snap.grid.cursor.row -= n as u16;
    snap.dirty_rows[start..].fill(true);
    Some(top + start..top + end)
}

/// Translate projected coordinates before asking Ghostty to extract a normal
/// selection. A drag across the folded region must not copy the hidden lines.
fn copy_visible_selection(
    terminal: &GhosttyTerminal,
    start: GridPos,
    end: GridPos,
    fold: Option<&std::ops::Range<usize>>,
) -> String {
    let Some(fold) = fold else {
        return terminal.extract_selection(start, end);
    };
    let (a, b) = (start.min(end), start.max(end));
    if b.row < fold.start {
        return terminal.extract_selection(a, b);
    }
    let unproject = |p: GridPos| GridPos {
        row: p.row.saturating_add(fold.len()),
        ..p
    };
    if a.row >= fold.start {
        return terminal.extract_selection(unproject(a), unproject(b));
    }
    let before = terminal.extract_selection(
        a,
        GridPos {
            row: fold.start - 1,
            col: u16::MAX, // extract_selection clamps this to the last grid column.
        },
    );
    let after = terminal.extract_selection(
        GridPos {
            row: fold.end,
            col: 0,
        },
        unproject(b),
    );
    format!("{before}\n{after}")
}

struct CallbackState {
    tx_pty_input: mpsc::Sender<PtyOutbound>,
    tx_vt_events: Sender<VtEffectEvent>,
    cmd: RefCell<CommandLifecycleState>,
}

fn truncate_utf8_bytes(input: &str, max_bytes: usize) -> (String, bool) {
    if input.len() <= max_bytes {
        return (input.to_owned(), false);
    }
    let mut end = max_bytes;
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    (input[..end].to_owned(), true)
}

fn normalize_command_output_text(raw: String, start_col: u16) -> Option<(String, bool)> {
    let mut slice = raw.as_str();
    if start_col > 0 {
        if let Some(rest) = slice.strip_prefix("\r\n") {
            slice = rest;
        } else if let Some(rest) = slice.strip_prefix('\n') {
            slice = rest;
        }
    }
    slice = slice.trim_end_matches(['\r', '\n']);
    if slice.is_empty() {
        return None;
    }
    Some(truncate_utf8_bytes(slice, MAX_COMMAND_OUTPUT_BYTES))
}

unsafe extern "C" fn on_clipboard_write(
    _terminal: GhosttyTerminalRaw,
    userdata: *mut c_void,
    write: *const GhosttyClipboardWrite,
) {
    if userdata.is_null() || write.is_null() {
        return;
    }
    // SAFETY: `userdata` belongs exclusively to this VT Worker thread and `write` is valid
    // for the duration of this synchronous callback.
    let state = unsafe { &*(userdata.cast::<CallbackState>()) };
    let req = unsafe { &*write };

    if !req.contents.is_null() && req.contents_len > 0 {
        // SAFETY: `req.contents` points to `req.contents_len` contiguous entries during callback.
        let contents = unsafe { std::slice::from_raw_parts(req.contents, req.contents_len) };
        let chosen = contents
            .iter()
            .find(|entry| {
                if entry.mime.ptr.is_null() || entry.mime.len == 0 {
                    return true;
                }
                // SAFETY: Borrowed MIME slice valid during callback.
                let mime = unsafe { std::slice::from_raw_parts(entry.mime.ptr, entry.mime.len) };
                mime == b"text/plain" || mime.starts_with(b"text/")
            })
            .or_else(|| contents.first());

        if let Some(entry) = chosen
            && !entry.data.ptr.is_null()
            && entry.data.len > 0
        {
            let truncated_raw = entry.data.len > MAX_OSC52_CLIPBOARD_BYTES;
            let capped_len = entry.data.len.min(MAX_OSC52_CLIPBOARD_BYTES);
            // SAFETY: `entry.data.ptr` is valid for `entry.data.len >= capped_len` bytes.
            let slice = unsafe { std::slice::from_raw_parts(entry.data.ptr, capped_len) };
            let decoded = String::from_utf8_lossy(slice);
            let (text, truncated_utf8) = truncate_utf8_bytes(&decoded, MAX_OSC52_CLIPBOARD_BYTES);
            let truncated = truncated_raw || truncated_utf8;
            if state
                .tx_vt_events
                .try_send(VtEffectEvent::ClipboardWriteRequested { text, truncated })
                .is_ok()
            {
                state.cmd.borrow_mut().emitted_clipboard_event = true;
            }
        }
    }

    if let Some(reply_fn) = req.reply {
        let reply = GhosttyClipboardWriteReply::new(GHOSTTY_CLIPBOARD_WRITE_RESULT_SUCCESS);
        // SAFETY: `req` and `reply` are valid for the synchronous `reply_fn` call per terminal.h.
        unsafe { reply_fn(write, &reply) };
    }
}

unsafe extern "C" fn on_clipboard_read(
    _terminal: GhosttyTerminalRaw,
    userdata: *mut c_void,
    read: *const GhosttyClipboardRead,
) {
    if userdata.is_null() || read.is_null() {
        return;
    }
    // SAFETY: `userdata` belongs exclusively to this VT Worker thread and `read` is valid
    // for the duration of this synchronous callback.
    let state = unsafe { &*(userdata.cast::<CallbackState>()) };
    let req = unsafe { &*read };

    // Never retain C pointers. A consented response goes to this worker's own PTY.
    static NEXT_REQUEST: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let mut cmd = state.cmd.borrow_mut();
    cmd.pending_read = None;
    let event = if cmd.osc52_read_allowed
        && req.location == 0
        && !req.list
        && req.mimes_len == 1
        && !req.can_remember
        && req.name.len == 0
    {
        let request_id = NEXT_REQUEST.fetch_add(1, Ordering::Relaxed);
        cmd.pending_read = Some((request_id, Instant::now()));
        VtEffectEvent::ClipboardReadRequested { request_id }
    } else {
        if let Some(reply_fn) = req.reply {
            let reply = GhosttyClipboardReadReply::denied();
            // SAFETY: both parameters live for this synchronous invocation.
            unsafe { reply_fn(read, &reply) };
        }
        VtEffectEvent::ClipboardReadBlocked
    };
    drop(cmd);
    if state.tx_vt_events.try_send(event).is_ok() {
        state.cmd.borrow_mut().emitted_clipboard_event = true;
    }
}

struct WorkerEndpoints {
    rx_pty_output: mpsc::Receiver<Bytes>,
    rx_vt_ctrl: Receiver<VtControl>,
    tx_pty_input: mpsc::Sender<PtyOutbound>,
    tx_vt_events: Sender<VtEffectEvent>,
    snapshot_slot: Arc<FairMutex<RenderSnapshot>>,
    dirty_flag: Arc<AtomicBool>,
}

unsafe extern "C" fn on_write_pty(
    _terminal: GhosttyTerminalRaw,
    userdata: *mut c_void,
    data: *const u8,
    len: usize,
) {
    if userdata.is_null() || data.is_null() || len == 0 {
        return;
    }
    // SAFETY: `userdata` points to the pinned `Box<CallbackState>` owned by this VT Worker thread.
    let state = unsafe { &*(userdata.cast::<CallbackState>()) };
    let slice = unsafe { std::slice::from_raw_parts(data, len) };
    // libghostty answers unanswered synchronous reads with an empty OSC 52 frame.
    // Defer just that response until the one-time consent flow finishes. Never
    // suppress unrelated PTY output, including replies to other terminal queries.
    if matches!(slice, b"\x1b]52;c;\x07" | b"\x1b]52;c;\x1b\\")
        && state
            .cmd
            .try_borrow()
            .is_ok_and(|cmd| cmd.pending_read.is_some())
    {
        return;
    }
    let _ = state
        .tx_pty_input
        .try_send(PtyOutbound::Bytes(Bytes::copy_from_slice(slice)));
}

unsafe extern "C" fn on_bell(_terminal: GhosttyTerminalRaw, userdata: *mut c_void) {
    if userdata.is_null() {
        return;
    }
    // SAFETY: `userdata` points to the pinned `Box<CallbackState>` owned by this VT Worker thread.
    let state = unsafe { &*(userdata.cast::<CallbackState>()) };
    let _ = state.tx_vt_events.try_send(VtEffectEvent::Bell);
}

unsafe extern "C" fn on_title_changed(terminal: GhosttyTerminalRaw, userdata: *mut c_void) {
    if userdata.is_null() {
        return;
    }
    // SAFETY: `userdata` and `terminal` belong exclusively to this VT Worker thread.
    let state = unsafe { &*(userdata.cast::<CallbackState>()) };
    if let Some(title) = unsafe { GhosttyTerminal::read_title_raw(terminal) } {
        let _ = state
            .tx_vt_events
            .try_send(VtEffectEvent::TitleChanged(title));
    }
}

unsafe extern "C" fn on_pwd_changed(terminal: GhosttyTerminalRaw, userdata: *mut c_void) {
    if userdata.is_null() {
        return;
    }
    // SAFETY: `userdata` and `terminal` belong exclusively to this VT Worker thread.
    let state = unsafe { &*(userdata.cast::<CallbackState>()) };
    if let Some(raw_pwd) = unsafe { GhosttyTerminal::read_pwd_raw(terminal) } {
        let cwd = decode_osc7_pwd(&raw_pwd);
        let _ = state.tx_vt_events.try_send(VtEffectEvent::CwdChanged(cwd));
    }
}

unsafe extern "C" fn on_semantic_prompt(
    terminal: GhosttyTerminalRaw,
    userdata: *mut c_void,
    event: *const GhosttyTerminalSemanticPrompt,
) {
    if userdata.is_null() || event.is_null() {
        return;
    }
    // SAFETY: `userdata`, `terminal`, and `event` belong exclusively to this VT Worker thread
    // during `vt_write`.
    let state = unsafe { &*(userdata.cast::<CallbackState>()) };
    let ev = unsafe { &*event };
    let mut cmd = state.cmd.borrow_mut();

    match ev.kind {
        GHOSTTY_SEMANTIC_PROMPT_PROMPT_START => {
            cmd.last_observed_command_line = None;
        }
        GHOSTTY_SEMANTIC_PROMPT_OUTPUT_START => {
            cmd.output_rows = 0..0;
            cmd.active_command_start = Some(Instant::now());
            let (start_pos, _) = unsafe { GhosttyTerminal::cursor_screen_pos_raw(terminal) };
            cmd.active_output_start_pos = Some(start_pos);
            let from_event = if !ev.command.ptr.is_null() && ev.command.len > 0 {
                // SAFETY: `ev.command` points to `ev.command.len` bytes valid during callback.
                let slice = unsafe { std::slice::from_raw_parts(ev.command.ptr, ev.command.len) };
                let s = String::from_utf8_lossy(slice).trim().to_owned();
                (!s.is_empty()).then_some(s)
            } else {
                None
            };
            cmd.active_command_line = from_event.or_else(|| cmd.last_observed_command_line.take());
        }
        GHOSTTY_SEMANTIC_PROMPT_COMMAND_END => {
            let duration_ms = cmd.active_command_start.take().map_or(0, |start| {
                start.elapsed().as_millis().min(u128::from(u64::MAX)) as u64
            });
            let command_line = cmd.active_command_line.take();
            let exit_code = ev.has_exit_code.then_some(ev.exit_code);

            if let Some(start_pos) = cmd.active_output_start_pos.take() {
                cmd.last_command_output = None;
                cmd.last_command_block = None;
                let (end_cursor, cols) =
                    unsafe { GhosttyTerminal::cursor_screen_pos_raw(terminal) };
                let inclusive_end = if end_cursor.row > start_pos.row && end_cursor.col == 0 {
                    Some(GridPos {
                        row: end_cursor.row.saturating_sub(1),
                        col: cols.saturating_sub(1),
                    })
                } else if end_cursor.row > start_pos.row
                    || (end_cursor.row == start_pos.row && end_cursor.col > start_pos.col)
                {
                    Some(GridPos {
                        row: end_cursor.row,
                        col: end_cursor.col.saturating_sub(1),
                    })
                } else {
                    None
                };

                if let Some(end_pos) = inclusive_end {
                    let raw = unsafe {
                        GhosttyTerminal::extract_selection_raw(terminal, start_pos, end_pos)
                    };
                    if let Some((output_text, truncated)) =
                        normalize_command_output_text(raw, start_pos.col)
                    {
                        let output_lines = output_text.lines().count();
                        let output_bytes = output_text.len();
                        let preview_line = output_text
                            .lines()
                            .map(str::trim)
                            .find(|l| !l.is_empty())
                            .map(|l| {
                                let preview: String = l.chars().take(96).collect();
                                if l.chars().count() > 96 {
                                    format!("{preview}…")
                                } else {
                                    preview
                                }
                            });
                        cmd.output_rows =
                            start_pos.row + usize::from(start_pos.col > 0)..end_cursor.row;
                        cmd.last_command_output = Some(output_text);
                        cmd.last_command_block = Some(CommandBlockSummary {
                            command_line: command_line.clone(),
                            exit_code,
                            duration_ms,
                            output_lines,
                            output_bytes,
                            truncated,
                            folded: false,
                            preview_line,
                        });
                    }
                }
            }

            let _ = state.tx_vt_events.try_send(VtEffectEvent::CommandFinished {
                exit_code,
                duration_ms,
                command_line,
            });
            cmd.emitted_command_finished = true;
        }
        _ => {}
    }
}

unsafe extern "C" fn on_reset(_terminal: GhosttyTerminalRaw, userdata: *mut c_void) {
    if userdata.is_null() {
        return;
    }
    // SAFETY: `userdata` belongs exclusively to this VT Worker thread.
    let state = unsafe { &*(userdata.cast::<CallbackState>()) };
    let mut cmd = state.cmd.borrow_mut();
    cmd.last_observed_command_line = None;
    cmd.active_command_start = None;
    cmd.active_command_line = None;
    cmd.active_output_start_pos = None;
    cmd.last_command_output = None;
    cmd.last_command_block = None;
    cmd.pending_read = None;
}

/// Decodes an OSC 7 `file://host/path` URI into a plain path, preserving bare paths unchanged.
fn decode_osc7_pwd(raw: &str) -> String {
    let path_part = if let Some(rest) = raw.strip_prefix("file://") {
        match rest.find('/') {
            Some(idx) => &rest[idx..],
            None => "",
        }
    } else {
        raw
    };
    percent_decode(path_part)
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub fn spawn<W>(
    config: VtWorkerConfig,
    rx_pty_output: mpsc::Receiver<Bytes>,
    tx_pty_input: mpsc::Sender<PtyOutbound>,
    wake: W,
) -> VtWorkerHandle
where
    W: Fn() + Send + 'static,
{
    let snapshot = Arc::new(FairMutex::new(RenderSnapshot {
        cols: config.cols.max(1),
        rows: config.rows.max(1),
        ..RenderSnapshot::default()
    }));
    let dirty = Arc::new(AtomicBool::new(false));
    let (tx_vt_ctrl, rx_vt_ctrl) = crossbeam_channel::bounded(VT_CTRL_CHANNEL_CAPACITY);
    let (tx_vt_events, rx_vt_events) = crossbeam_channel::bounded(VT_EVENTS_CHANNEL_CAPACITY);

    let endpoints = WorkerEndpoints {
        rx_pty_output,
        rx_vt_ctrl,
        tx_pty_input: tx_pty_input.clone(),
        tx_vt_events,
        snapshot_slot: Arc::clone(&snapshot),
        dirty_flag: Arc::clone(&dirty),
    };

    let handle = thread::Builder::new()
        .name("vard-vt-worker".to_owned())
        .spawn(move || {
            run_worker_loop(config, endpoints, wake);
        })
        .expect("failed to spawn VT Worker OS thread");

    VtWorkerHandle {
        bridge: TerminalBridge {
            snapshot,
            dirty,
            tx_vt_ctrl,
            tx_pty_input,
            rx_vt_events,
        },
        thread: Some(handle),
    }
}

fn run_worker_loop<W>(config: VtWorkerConfig, mut endpoints: WorkerEndpoints, wake: W)
where
    W: Fn() + Send + 'static,
{
    let mut terminal =
        GhosttyTerminal::new(&config).expect("libghostty-vt failed to initialize GhosttyTerminal");

    let tx_vt_events_loop = endpoints.tx_vt_events.clone();
    let mut cb_state = Box::new(CallbackState {
        tx_pty_input: endpoints.tx_pty_input,
        tx_vt_events: endpoints.tx_vt_events,
        cmd: RefCell::new(CommandLifecycleState::default()),
    });
    // SAFETY: `cb_state` is heap-allocated and stays alive & unmoved until after `terminal`
    // clears callbacks and drops at the end of this function.
    unsafe {
        terminal.set_callbacks(TerminalCallbacks {
            userdata: (&raw mut *cb_state).cast(),
            write_pty: on_write_pty,
            bell: on_bell,
            title_changed: on_title_changed,
            pwd_changed: on_pwd_changed,
            semantic_prompt: on_semantic_prompt,
            reset: on_reset,
            clipboard_write: on_clipboard_write,
            clipboard_read: on_clipboard_read,
        });
    }

    let waker = Waker::from(Arc::new(ThreadUnparker(thread::current())));
    let mut visible = config.visible;
    let mut force_full_snapshot = false;
    let mut pty_closed = false;
    let mut ctrl_closed = false;
    let mut output_extractor = OutputLineExtractor::default();
    let mut extracted_lines = Vec::new();
    let mut search_state = ScrollbackSearchState::default();
    let mut visible_fold = None;

    loop {
        let mut did_work = false;
        let mut visual_change = false;
        let mut content_changed = false;

        // 1. Drain pending control commands (Resize, Scroll, CopySelection, Visibility, Search).
        loop {
            match endpoints.rx_vt_ctrl.try_recv() {
                Ok(ctrl) => {
                    did_work = true;
                    match ctrl {
                        VtControl::Resize {
                            cols,
                            rows,
                            pixel_w,
                            pixel_h,
                        } => {
                            let cell_w = if cols > 0 && pixel_w > 0 {
                                u32::from(pixel_w / cols).max(1)
                            } else {
                                config.cell_width_px
                            };
                            let cell_h = if rows > 0 && pixel_h > 0 {
                                u32::from(pixel_h / rows).max(1)
                            } else {
                                config.cell_height_px
                            };
                            terminal.resize(cols, rows, cell_w, cell_h);
                            force_full_snapshot = true;
                            visual_change = true;
                            content_changed = true;
                        }
                        VtControl::SetScrollOffset(offset) => {
                            terminal.set_scroll_offset_from_bottom(offset);
                            force_full_snapshot = true;
                            visual_change = true;
                        }
                        VtControl::CopySelection { start, end, reply } => {
                            let text = copy_visible_selection(
                                &terminal,
                                start,
                                end,
                                visible_fold.as_ref(),
                            );
                            let _ = reply.try_send(text);
                            // Wake an idle UI immediately so `pending_copy_replies` drains without
                            // requiring a snapshot rebuild (`dirty` remains untouched).
                            wake();
                        }
                        VtControl::SetVisible(next_visible) => {
                            let became_visible = !visible && next_visible;
                            visible = next_visible;
                            if became_visible {
                                force_full_snapshot = true;
                                visual_change = true;
                            }
                        }
                        VtControl::SetOutputLineEnabled(enabled) => {
                            output_extractor.set_enabled(enabled);
                        }
                        VtControl::SearchScrollback {
                            query,
                            case_sensitive,
                            regex,
                        } => {
                            let lines = if query.is_empty() {
                                Vec::new()
                            } else {
                                terminal.extract_full_scrollback_lines()
                            };
                            if let Some(target_row) =
                                search_state.set_query(query, case_sensitive, regex, &lines)
                            {
                                scroll_terminal_to_search_row(&mut terminal, target_row);
                            }
                            force_full_snapshot = true;
                            visual_change = true;
                            content_changed = false;
                        }
                        VtControl::SearchStep { delta } => {
                            if let Some(target_row) = search_state.step(delta) {
                                scroll_terminal_to_search_row(&mut terminal, target_row);
                            }
                            force_full_snapshot = true;
                            visual_change = true;
                        }
                        VtControl::ClearSearch => {
                            if search_state.clear() {
                                force_full_snapshot = true;
                                visual_change = true;
                            }
                        }
                        VtControl::ApplyAppearance(appearance) => {
                            terminal.apply_appearance(&appearance);
                            force_full_snapshot = true;
                            visual_change = true;
                        }
                        VtControl::ClearBuffer => {
                            terminal.clear_buffer();
                            search_state.clear();
                            {
                                let mut cmd = cb_state.cmd.borrow_mut();
                                cmd.active_output_start_pos = None;
                                cmd.last_command_output = None;
                                cmd.last_command_block = None;
                                cmd.pending_read = None;
                            }
                            force_full_snapshot = true;
                            visual_change = true;
                            content_changed = false;
                        }
                        VtControl::ScrollByPrompt { delta } => {
                            terminal.scroll_by_prompt(delta);
                            force_full_snapshot = true;
                            visual_change = true;
                        }
                        VtControl::CopyLastCommandOutput { reply } => {
                            let output = cb_state.cmd.borrow().last_command_output.clone();
                            let _ = reply.try_send(output);
                            // Non-visual VT Worker replies must wake the UI even when
                            // `visual_change == false` (CODING_STANDARDS.md §2).
                            wake();
                        }
                        VtControl::ToggleLastCommandFold => {
                            if let Some(block) =
                                cb_state.cmd.borrow_mut().last_command_block.as_mut()
                            {
                                block.folded = !block.folded;
                                force_full_snapshot = true;
                                visual_change = true;
                            }
                        }
                        VtControl::SetOsc52ReadAllowed(allowed) => {
                            let mut cmd = cb_state.cmd.borrow_mut();
                            cmd.osc52_read_allowed = allowed;
                            if !allowed {
                                cmd.pending_read = None;
                            }
                        }
                        VtControl::ReplyOsc52(response) => {
                            let mut cmd = cb_state.cmd.borrow_mut();
                            if cmd.osc52_read_allowed
                                && cmd.pending_read.is_some_and(|(id, start)| {
                                    id == response.request_id
                                        && start.elapsed() < Duration::from_secs(5)
                                })
                            {
                                cmd.pending_read = None;
                                if response.base64.len()
                                    <= MAX_OSC52_CLIPBOARD_BYTES.div_ceil(3) * 4
                                    && response
                                        .base64
                                        .bytes()
                                        .all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b))
                                {
                                    let bytes =
                                        Bytes::from(format!("\x1b]52;c;{}\x07", response.base64));
                                    let _ =
                                        cb_state.tx_pty_input.try_send(PtyOutbound::Bytes(bytes));
                                }
                            }
                        }
                    }
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    ctrl_closed = true;
                    break;
                }
            }
        }

        // 2. Drain bounded PTY output chunks (backpressure applies naturally when we're busy).
        extracted_lines.clear();
        if !pty_closed {
            let mut cx = Context::from_waker(&waker);
            let mut drained_chunks = 0usize;
            while drained_chunks < 32 {
                match endpoints.rx_pty_output.poll_recv(&mut cx) {
                    Poll::Ready(Some(chunk)) => {
                        did_work = true;
                        visual_change = true;
                        content_changed = true;
                        drained_chunks += 1;
                        output_extractor.feed(&chunk, &mut extracted_lines);
                        terminal.vt_write(&chunk);
                    }
                    Poll::Ready(None) => {
                        pty_closed = true;
                        break;
                    }
                    Poll::Pending => break,
                }
            }
            if drained_chunks > 0 {
                output_extractor.flush_trailing_prompt(&mut extracted_lines);
            }
        }

        if content_changed && search_state.is_active() {
            let lines = terminal.extract_full_scrollback_lines();
            search_state.rescan(&lines);
            force_full_snapshot = true;
        }

        let mut emitted_output_line = false;
        for line in extracted_lines.drain(..) {
            if tx_vt_events_loop
                .try_send(VtEffectEvent::OutputLine(line))
                .is_ok()
            {
                emitted_output_line = true;
            }
        }
        let (emitted_command_finished, emitted_clipboard_event) = {
            let mut cmd = cb_state.cmd.borrow_mut();
            (
                std::mem::replace(&mut cmd.emitted_command_finished, false),
                std::mem::replace(&mut cmd.emitted_clipboard_event, false),
            )
        };
        if (emitted_output_line || emitted_command_finished || emitted_clipboard_event) && !visible
        {
            wake();
        }
        if emitted_clipboard_event && visible {
            wake();
        }

        // 3. Publish `RenderSnapshot` only when visible (ADR-0001 / zero hidden-tab overhead).
        if visible && (visual_change || force_full_snapshot) {
            if let Some(mut snap) = terminal.extract_snapshot(force_full_snapshot) {
                force_full_snapshot = false;
                {
                    let mut cmd = cb_state.cmd.borrow_mut();
                    if let Some(cmd_line) = snap.current_command_line.as_ref() {
                        let trimmed = cmd_line.trim();
                        if !trimmed.is_empty() {
                            cmd.last_observed_command_line = Some(trimmed.to_owned());
                        }
                    }
                    snap.last_command_block = cmd.last_command_block.clone();
                }
                snap.search = search_state.build_snapshot(
                    &snap.grid.rows,
                    snap.scrollback_len,
                    snap.viewport_offset,
                    usize::from(snap.rows),
                );
                visible_fold = None;
                if snap.last_command_block.as_ref().is_some_and(|b| b.folded) {
                    let mut cmd = cb_state.cmd.borrow_mut();
                    visible_fold = project_command_fold(&mut snap, &cmd.output_rows);
                    if visible_fold.is_none()
                        && let Some(block) = cmd.last_command_block.as_mut()
                    {
                        block.folded = false;
                        snap.last_command_block = Some(block.clone());
                    }
                }
                let (prev_snapshot, should_wake) = {
                    let mut guard = endpoints.snapshot_slot.lock();
                    // Hold `snapshot_slot` while flipping `dirty_flag` so a UI consumer can never
                    // `std::mem::take` a newer snapshot and then observe a stale `dirty = true`
                    // pointing at `RenderSnapshot::default()`.
                    let was_dirty = endpoints.dirty_flag.swap(true, Ordering::AcqRel);
                    // Preserve unconsumed dirty_rows when coalescing multiple worker snapshots
                    // before the UI thread runs `Ingest`.
                    if was_dirty {
                        merge_unconsumed_dirty_rows(&mut snap, &guard);
                    }
                    let prev = std::mem::replace(&mut *guard, snap);
                    (prev, !was_dirty)
                };
                // Drop replaced snapshot heap buffers outside `FairMutex` to keep lock microsecond-short.
                drop(prev_snapshot);

                // Coalesce wakeups: only wake the UI when transitioning dirty false -> true.
                if should_wake {
                    wake();
                }
            } else {
                force_full_snapshot = false;
            }
        }

        // Exit immediately once the UI drops `TerminalBridge` (`ctrl_closed`), which also drops
        // `cb_state.tx_pty_input` so upstream PTY writers shut down cleanly without a cycle.
        if ctrl_closed {
            break;
        }

        if !did_work {
            thread::park_timeout(IDLE_POLL_INTERVAL);
        }
    }

    terminal.clear_callbacks();
    drop(terminal);
    drop(cb_state);
}

fn scroll_terminal_to_search_row(terminal: &mut GhosttyTerminal, screen_row: usize) {
    let sb = terminal.scrollbar();
    let scrollback_len = terminal.scrollback_rows();
    let viewport_rows = (sb.len as usize).max(1);
    let max_top = sb.total.saturating_sub(sb.len);
    let current_offset = max_top.saturating_sub(sb.offset) as usize;
    let target_offset = ScrollbackSearchState::target_scroll_offset_for_row(
        screen_row,
        scrollback_len,
        viewport_rows,
        current_offset,
    );
    if target_offset != current_offset {
        terminal.set_scroll_offset_from_bottom(target_offset);
    }
}

fn merge_unconsumed_dirty_rows(next: &mut RenderSnapshot, prev: &RenderSnapshot) {
    if next.cols == prev.cols
        && next.rows == prev.rows
        && next.viewport_offset == prev.viewport_offset
        && next.is_alt_screen == prev.is_alt_screen
        && next.dirty_rows.len() == prev.dirty_rows.len()
    {
        for (dst, &src) in next.dirty_rows.iter_mut().zip(&prev.dirty_rows) {
            *dst |= src;
        }
    } else {
        next.dirty_rows.fill(true);
    }
}
