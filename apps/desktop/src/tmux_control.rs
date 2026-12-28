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
/// Bounded pending output queue capacity per control session when a mapped Pane's VT feed is full.
pub const TMUX_PENDING_OUTPUT_CAPACITY: usize = 128;
/// Maximum control events applied per Pane per tick (keeps UI frames responsive).
pub const TMUX_CONTROL_MAX_EVENTS_PER_TICK: usize = 256;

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
    /// Bounded deferred `%output` chunks when a mapped Pane's VT feed is momentarily full.
    pub pending_output: VecDeque<(PaneId, Bytes)>,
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
            pending_output: VecDeque::new(),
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
