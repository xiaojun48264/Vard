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
    GHOSTTY_SEMANTIC_PROMPT_COMMAND_END, GHOSTTY_SEMANTIC_PROMPT_OUTPUT_START,
    GHOSTTY_SEMANTIC_PROMPT_PROMPT_START, GhosttyTerminal, GhosttyTerminalRaw,
    GhosttyTerminalSemanticPrompt, TerminalCallbacks,
};
use crate::search::ScrollbackSearchState;
use crate::{
    PtyOutbound, RenderSnapshot, TerminalBridge, VtControl, VtEffectEvent, VtWorkerConfig,
    VtWorkerHandle,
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
    emitted_command_finished: bool,
}

struct CallbackState {
    tx_pty_input: mpsc::Sender<PtyOutbound>,
    tx_vt_events: Sender<VtEffectEvent>,
    cmd: RefCell<CommandLifecycleState>,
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
    _terminal: GhosttyTerminalRaw,
    userdata: *mut c_void,
    event: *const GhosttyTerminalSemanticPrompt,
) {
    if userdata.is_null() || event.is_null() {
        return;
    }
    // SAFETY: `userdata` and `event` belong exclusively to this VT Worker thread during `vt_write`.
    let state = unsafe { &*(userdata.cast::<CallbackState>()) };
    let ev = unsafe { &*event };
    let mut cmd = state.cmd.borrow_mut();

    match ev.kind {
        GHOSTTY_SEMANTIC_PROMPT_PROMPT_START => {
            cmd.last_observed_command_line = None;
        }
        GHOSTTY_SEMANTIC_PROMPT_OUTPUT_START => {
            cmd.active_command_start = Some(Instant::now());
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
                            let text = terminal.extract_selection(start, end);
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
                            force_full_snapshot = true;
                            visual_change = true;
                            content_changed = false;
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
        let emitted_command_finished = {
            let mut cmd = cb_state.cmd.borrow_mut();
            std::mem::replace(&mut cmd.emitted_command_finished, false)
        };
        if (emitted_output_line || emitted_command_finished) && !visible {
            wake();
        }

        // 3. Publish `RenderSnapshot` only when visible (ADR-0001 / zero hidden-tab overhead).
        if visible && (visual_change || force_full_snapshot) {
            if let Some(mut snap) = terminal.extract_snapshot(force_full_snapshot) {
                force_full_snapshot = false;
                if let Some(cmd_line) = snap.current_command_line.as_ref() {
                    let trimmed = cmd_line.trim();
                    if !trimmed.is_empty() {
                        cb_state.cmd.borrow_mut().last_observed_command_line =
                            Some(trimmed.to_owned());
                    }
                }
                snap.search = search_state.build_snapshot(
                    &snap.grid.rows,
                    snap.scrollback_len,
                    snap.viewport_offset,
                    usize::from(snap.rows),
                );
                let prev_snapshot = {
                    let mut guard = endpoints.snapshot_slot.lock();
                    // Preserve unconsumed dirty_rows when coalescing multiple worker snapshots
                    // before the UI thread runs `Ingest`.
                    if endpoints.dirty_flag.load(Ordering::Acquire) {
                        merge_unconsumed_dirty_rows(&mut snap, &guard);
                    }
                    std::mem::replace(&mut *guard, snap)
                };
                // Drop replaced snapshot heap buffers outside `FairMutex` to keep lock microsecond-short.
                drop(prev_snapshot);

                // Coalesce wakeups: only wake the UI when transitioning dirty false -> true.
                if !endpoints.dirty_flag.swap(true, Ordering::AcqRel) {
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
