//! Desktop-side `tmux -CC` control-mode mapping state.
//!
//! Maps remote `tmux` windows/panes into native Vard **Tabs**/**Panes** while keeping every
//! mapped Pane's `vt-core` VT Worker exclusive (ADR-0001) and routing outbound input losslessly
//! through tmux `send-keys -H` control commands (Red Line #5).

use std::collections::{HashMap, VecDeque};

use app_kernel::{Environment, HostId, PaneId, TabId};
use bytes::Bytes;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

/// Bounded queue capacity for parsed `tmux -CC` control events forwarded to desktop `Ingest`.
pub const TMUX_CONTROL_EVENT_CAPACITY: usize = 128;
/// Bounded pending output queue capacity **per mapped Pane** when that Pane's VT feed is full
/// (isolating backpressure per Pane so one stalled Pane can never starve sibling Panes).
pub const TMUX_PENDING_OUTPUT_CAPACITY: usize = 128;
/// Maximum control events applied per Pane per tick (keeps UI frames responsive).
pub const TMUX_CONTROL_MAX_EVENTS_PER_TICK: usize = 256;

/// Outcome of attempting to push or flush `%output` bytes for a single mapped tmux Pane.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TmuxPaneFlushOutcome {
    pub progressed: bool,
    pub backpressured: bool,
    pub dropped_chunks: u64,
    pub dropped_bytes: u64,
    pub channel_closed: bool,
}

/// One mapped remote `tmux` window backed by a native Vard **Tab**.
#[derive(Clone, Debug)]
pub struct TmuxWindowState {
    pub window_id: u32,
    pub tab_id: TabId,
    pub title: String,
    pub panes: Vec<u32>,
}

/// One mapped remote `tmux` pane backed by a native Vard **Pane** and its own VT Worker.
pub struct TmuxPaneBinding {
    pub tmux_pane_id: u32,
    pub pane_id: PaneId,
    pub window_id: Option<u32>,
    /// Bounded (`64 x 16 KiB`) byte feed into the mapped Pane's VT Worker.
    pub tx_output: mpsc::Sender<Bytes>,
    /// Background task translating Vard outbound input/resize/signals into tmux control commands.
    pub input_task: Option<JoinHandle<()>>,
    /// Per-Pane bounded deferred `%output` FIFO queue when this Pane's VT feed is full.
    pub pending_output: VecDeque<Bytes>,
    /// Set while this Pane's queue overflowed; stays active until `pending_output` drains
    /// completely so tail chunks are dropped contiguously without mid-stream UTF-8/CSI holes.
    pub overflow_active: bool,
    /// Per-Pane count of dropped `%output` chunks under sustained backpressure.
    pub dropped_output_chunks: u64,
    /// Per-Pane count of dropped `%output` bytes under sustained backpressure.
    pub dropped_output_bytes: u64,
}

impl TmuxPaneBinding {
    pub fn new(
        tmux_pane_id: u32,
        pane_id: PaneId,
        window_id: Option<u32>,
        tx_output: mpsc::Sender<Bytes>,
        input_task: Option<JoinHandle<()>>,
    ) -> Self {
        Self {
            tmux_pane_id,
            pane_id,
            window_id,
            tx_output,
            input_task,
            pending_output: VecDeque::new(),
            overflow_active: false,
            dropped_output_chunks: 0,
            dropped_output_bytes: 0,
        }
    }

    /// Flushes queued `%output` chunks for this Pane in strict FIFO order without blocking.
    pub fn flush_pending(&mut self) -> TmuxPaneFlushOutcome {
        let mut out = TmuxPaneFlushOutcome::default();
        while let Some(front) = self.pending_output.pop_front() {
            match self.tx_output.try_send(front) {
                Ok(()) => out.progressed = true,
                Err(mpsc::error::TrySendError::Full(chunk)) => {
                    self.pending_output.push_front(chunk);
                    break;
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    self.pending_output.clear();
                    self.overflow_active = false;
                    out.channel_closed = true;
                    break;
                }
            }
        }
        if self.pending_output.is_empty() && !out.channel_closed {
            self.overflow_active = false;
        }
        out
    }

    /// Delivers `bytes` to this Pane's VT feed in strict FIFO order, isolating backpressure to
    /// this Pane alone and dropping contiguously on overflow until the queue drains cleanly.
    pub fn push_output(&mut self, bytes: Bytes) -> TmuxPaneFlushOutcome {
        let mut out = TmuxPaneFlushOutcome::default();
        if self.overflow_active {
            let n = bytes.len() as u64;
            self.dropped_output_chunks = self.dropped_output_chunks.saturating_add(1);
            self.dropped_output_bytes = self.dropped_output_bytes.saturating_add(n);
            out.dropped_chunks = 1;
            out.dropped_bytes = n;
            return out;
        }
        if self.pending_output.is_empty() {
            match self.tx_output.try_send(bytes) {
                Ok(()) => {
                    out.progressed = true;
                    return out;
                }
                Err(mpsc::error::TrySendError::Full(chunk)) => {
                    self.pending_output.push_back(chunk);
                    return out;
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    out.channel_closed = true;
                    return out;
                }
            }
        }
        if self.pending_output.len() < TMUX_PENDING_OUTPUT_CAPACITY {
            self.pending_output.push_back(bytes);
        } else {
            let n = bytes.len() as u64;
            self.overflow_active = true;
            self.dropped_output_chunks = self.dropped_output_chunks.saturating_add(1);
            self.dropped_output_bytes = self.dropped_output_bytes.saturating_add(n);
            out.backpressured = true;
            out.dropped_chunks = 1;
            out.dropped_bytes = n;
        }
        out
    }
}

impl Drop for TmuxPaneBinding {
    fn drop(&mut self) {
        if let Some(task) = self.input_task.take() {
            task.abort();
        }
    }
}

/// Per-control-pane `tmux -CC` mapping state owned by `DesktopHost`.
pub struct TmuxControlState {
    pub control_pane: PaneId,
    pub host_id: HostId,
    pub host_label: String,
    pub environment: Environment,
    pub control_tab_id: TabId,
    pub session_name: Option<String>,
    pub active_window: Option<u32>,
    pub windows: HashMap<u32, TmuxWindowState>,
    /// Freshly allocated first PaneId of a just-created Tab awaiting its first tmux pane id.
    pub window_first_pane: HashMap<u32, PaneId>,
    /// Titles learned from `%window-renamed` before the window's first pane is known.
    pub pending_window_titles: HashMap<u32, String>,
    /// tmux pane id (`%N`) -> mapped Vard Pane binding.
    pub panes: HashMap<u32, TmuxPaneBinding>,
    /// Reverse lookup Vard PaneId -> tmux pane id (`%N`).
    pub pane_to_tmux: HashMap<PaneId, u32>,
    /// Total count of `%output` chunks dropped across Panes due to sustained VT backpressure.
    pub dropped_output_chunks: u64,
    /// Total bytes dropped across Panes due to sustained VT backpressure.
    pub dropped_output_bytes: u64,
}

impl TmuxControlState {
    pub fn new(
        control_pane: PaneId,
        control_tab_id: TabId,
        host_id: HostId,
        host_label: String,
        environment: Environment,
        session_name: Option<String>,
    ) -> Self {
        Self {
            control_pane,
            host_id,
            host_label,
            environment,
            control_tab_id,
            session_name,
            active_window: None,
            windows: HashMap::new(),
            window_first_pane: HashMap::new(),
            pending_window_titles: HashMap::new(),
            panes: HashMap::new(),
            pane_to_tmux: HashMap::new(),
            dropped_output_chunks: 0,
            dropped_output_bytes: 0,
        }
    }

    pub fn mapped_pane_ids(&self) -> Vec<PaneId> {
        self.pane_to_tmux.keys().copied().collect()
    }

    pub fn window_title(&self, window_id: u32) -> String {
        if let Some(title) = self.pending_window_titles.get(&window_id) {
            return title.clone();
        }
        if let Some(window) = self.windows.get(&window_id) {
            return window.title.clone();
        }
        format!("tmux @{window_id}")
    }
}
