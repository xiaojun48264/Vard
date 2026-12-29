//! Tier-2 agentless lightweight monitoring panel (`feature-metrics-bar`).
//!
//! Architecture invariants:
//! - Red Line #1 / ADR-0003: Zero horizontal Cargo dependencies on any sibling `features/*` crate;
//!   owns its rolling history, table sort/selection state, and enabled toggle privately.
//! - Red Line #2 / ADR-0003: Interacts with host capabilities exclusively through
//!   `&mut dyn MetricsHost` and `AppCommand`.
//! - Red Line #4: Pure UI projection & `Ingest`/`React` logic with zero blocking I/O and
//!   `#![forbid(unsafe_code)]`.

#![forbid(unsafe_code)]

use std::borrow::Cow;
use std::collections::VecDeque;
use std::fmt;

use app_kernel::{
    AppCommand, AppEvent, DiskUsageSample, MetricsHost, MetricsSample, MetricsStatus,
    MetricsTarget, ProcessSample,
};
use app_kit::{EnvironmentTokens, icons};
use rune::{Align, Color, El, TextStyle, TxHandler, col, el, icon, row, spacer, text};
use rune_kit::{BarChart, Cell, LineChart, SortDir, Table, TableColumn, TableState};

/// Maximum number of rolling telemetry points retained for the CPU/Memory `LineChart`.
pub const MAX_HISTORY_POINTS: usize = 60;
/// Maximum number of disk mount bars displayed in the compact `BarChart`.
pub const MAX_DISK_BARS: usize = 4;

/// Stable Rune element keys for layout verification and headless UI tests.
pub const METRICS_BAR_KEY: &str = "vard-metrics-bar";
pub const METRICS_HEADER_KEY: &str = "vard-metrics-header";
pub const METRICS_STATUS_BADGE_KEY: &str = "vard-metrics-status-badge";
pub const METRICS_TOGGLE_BTN_KEY: &str = "vard-metrics-toggle-btn";
pub const METRICS_CPU_MEM_CHART_KEY: &str = "vard-metrics-cpu-mem-chart";
pub const METRICS_DISK_CHART_KEY: &str = "vard-metrics-disk-chart";
pub const METRICS_PROCESS_TABLE_KEY: &str = "vard-metrics-process-table";
pub const METRICS_FOOTER_BTN_KEY: &str = "vard-metrics-footer-btn";
pub const METRICS_CLOSE_BTN_KEY: &str = "vard-metrics-close-btn";

/// One rolling sample point rendered by the CPU / Memory `LineChart`.
#[derive(Clone, Debug, PartialEq)]
pub struct MetricsHistoryPoint {
    pub label: String,
    /// Aggregate CPU usage (`0.0..=100.0`), or `f32::NAN` when unavailable (leaves a clean gap).
    pub cpu_pct: f32,
    /// Aggregate Memory usage (`0.0..=100.0`), or `f32::NAN` when unavailable.
    pub mem_pct: f32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ProcessSortColumn {
    Pid,
    User,
    Cpu,
    Mem,
    Rss,
    Command,
}

impl ProcessSortColumn {
    fn from_col_id(id: &str) -> Self {
        match id {
            "pid" => Self::Pid,
            "user" => Self::User,
            "mem" => Self::Mem,
            "rss" => Self::Rss,
            "cmd" => Self::Command,
            _ => Self::Cpu,
        }
    }
}

/// Private Tier-2 UI state owned exclusively by `feature-metrics-bar` (`ADR-0003`).
pub struct MetricsBarState {
    enabled: bool,
    target: Option<MetricsTarget>,
    status: MetricsStatus,
    history: VecDeque<MetricsHistoryPoint>,
    latest_cpu_pct: Option<f32>,
    latest_mem_used_kib: u64,
    latest_mem_total_kib: u64,
    disks: Vec<DiskUsageSample>,
    processes: Vec<ProcessSample>,
    sort_col: ProcessSortColumn,
    sort_dir: SortDir,
    process_table: TableState,
    hovered_trend: Option<usize>,
    hovered_disk: Option<usize>,
    /// Events computed during Phase 2 (`Derive`) and emitted only during Phase 3 (`React`).
    pending_events: Vec<AppEvent>,
}

impl fmt::Debug for MetricsBarState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MetricsBarState")
            .field("enabled", &self.enabled)
            .field("target", &self.target)
            .field("status", &self.status)
            .field("history_len", &self.history.len())
            .field("latest_cpu_pct", &self.latest_cpu_pct)
            .field("latest_mem_used_kib", &self.latest_mem_used_kib)
            .field("latest_mem_total_kib", &self.latest_mem_total_kib)
            .field("disks_len", &self.disks.len())
            .field("processes_len", &self.processes.len())
            .finish()
    }
}

impl Default for MetricsBarState {
    fn default() -> Self {
        Self::new()
    }
}

impl MetricsBarState {
    pub fn new() -> Self {
        Self::with_enabled(true)
    }

    pub fn with_enabled(enabled: bool) -> Self {
        Self {
            enabled,
            target: None,
            status: if enabled {
                MetricsStatus::Idle
            } else {
                MetricsStatus::Disabled
            },
            history: VecDeque::with_capacity(MAX_HISTORY_POINTS),
            latest_cpu_pct: None,
            latest_mem_used_kib: 0,
            latest_mem_total_kib: 0,
            disks: Vec::new(),
            processes: Vec::new(),
            sort_col: ProcessSortColumn::Cpu,
            sort_dir: SortDir::Descending,
            process_table: TableState::new().key(METRICS_PROCESS_TABLE_KEY),
            hovered_trend: None,
            hovered_disk: None,
            pending_events: Vec::new(),
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub fn target(&self) -> Option<&MetricsTarget> {
        self.target.as_ref()
    }

    pub fn status(&self) -> &MetricsStatus {
        &self.status
    }

    pub fn history(&self) -> &VecDeque<MetricsHistoryPoint> {
        &self.history
    }

    pub fn latest_cpu_percent(&self) -> Option<f32> {
        self.latest_cpu_pct
    }

    pub fn latest_mem_used_kib(&self) -> u64 {
        self.latest_mem_used_kib
    }

    pub fn latest_mem_total_kib(&self) -> u64 {
        self.latest_mem_total_kib
    }

    pub fn latest_mem_percent(&self) -> Option<f32> {
        if self.latest_mem_total_kib == 0 {
            return None;
        }
        Some(
            ((self.latest_mem_used_kib as f64 / self.latest_mem_total_kib as f64) * 100.0)
                .clamp(0.0, 100.0) as f32,
        )
    }

    pub fn disks(&self) -> &[DiskUsageSample] {
        &self.disks
    }

    pub fn processes(&self) -> &[ProcessSample] {
        &self.processes
    }

    pub fn process_table(&self) -> &TableState {
        &self.process_table
    }

    pub fn process_table_mut(&mut self) -> &mut TableState {
        &mut self.process_table
    }

    pub fn set_hovered_trend(&mut self, idx: Option<usize>) {
        self.hovered_trend = idx;
    }

    pub fn set_hovered_disk(&mut self, idx: Option<usize>) {
        self.hovered_disk = idx;
    }

    /// Phase 2 (`Derive`): pure projection synchronizing the monitoring target with the focused
    /// **Pane**.
    ///
    /// Switching to a different **Host** clears the previous **Host**'s rolling series and tables
    /// so cross-host telemetry never mixes on one chart. The observable `MetricsTargetChanged`
    /// event is queued and emitted only in Phase 3 via [`Self::react_sync_target`].
    pub fn sync_target(&mut self, host: &dyn MetricsHost) -> bool {
        let next = host.focused_metrics_target();
        if self.target == next {
            return false;
        }
        let host_changed =
            self.target.as_ref().map(|t| t.host_id) != next.as_ref().map(|t| t.host_id);
        let pane_id = next.as_ref().map(|t| t.pane_id);
        let host_id = next.as_ref().map(|t| t.host_id);
        self.target = next;

        if host_changed {
            self.clear_samples();
            self.status = if self.enabled {
                MetricsStatus::Idle
            } else {
                MetricsStatus::Disabled
            };
        }

        self.pending_events
            .push(AppEvent::MetricsTargetChanged { pane_id, host_id });
        true
    }

    /// Phase 3 (`React`): flushes events queued by Phase 2 (`Derive`) through the narrow
    /// `MetricsHost` seam.
    pub fn react_sync_target(&mut self, host: &mut dyn MetricsHost) -> bool {
        let mut changed = false;
        for event in self.pending_events.drain(..) {
            host.emit_metrics_event(event);
            changed = true;
        }
        changed
    }

    /// Phase 1 (`Ingest`): non-blockingly drains collected [`MetricsSample`]s from `host`.
    ///
    /// Discards any samples received while disabled or belonging to a stale previously-focused
    /// **Host** / **Pane**.
    pub fn ingest(&mut self, host: &mut dyn MetricsHost) -> bool {
        let samples = host.drain_metrics_samples();
        if samples.is_empty() {
            return false;
        }
        if !self.enabled {
            return false;
        }

        let mut changed = false;
        for sample in samples {
            if let Some(target) = self.target.as_ref() {
                if sample.host_id != target.host_id {
                    continue;
                }
                if let Some(sample_pane) = sample.pane_id
                    && sample_pane != target.pane_id
                {
                    continue;
                }
            }
            self.apply_sample(&sample);
            host.emit_metrics_event(AppEvent::MetricsSampleIngested {
                host_id: sample.host_id,
                status: sample.status,
            });
            changed = true;
        }
        changed
    }

    /// Applies one already-validated [`MetricsSample`] directly (also useful for deterministic UI
    /// projections).
    pub fn apply_sample(&mut self, sample: &MetricsSample) {
        if !self.enabled {
            return;
        }

        self.status = sample.status.clone();

        match &sample.status {
            MetricsStatus::Unsupported { .. } => {
                self.latest_cpu_pct = None;
                self.latest_mem_used_kib = 0;
                self.latest_mem_total_kib = 0;
                self.disks.clear();
                self.processes.clear();
            }
            MetricsStatus::Disabled => {
                self.clear_samples();
            }
            MetricsStatus::Idle => {}
            MetricsStatus::Active | MetricsStatus::Degraded { .. } => {
                let cpu_pct = sample.cpu_percent();
                let mem_pct = sample.mem_percent();

                if let Some(cpu) = cpu_pct {
                    self.latest_cpu_pct = Some(cpu);
                }
                if sample.mem_total_kib > 0 {
                    self.latest_mem_used_kib = sample.mem_used_kib.min(sample.mem_total_kib);
                    self.latest_mem_total_kib = sample.mem_total_kib;
                }

                if cpu_pct.is_some() || mem_pct.is_some() {
                    if self.history.len() >= MAX_HISTORY_POINTS {
                        self.history.pop_front();
                    }
                    self.history.push_back(MetricsHistoryPoint {
                        label: format!("#{}", sample.sample_seq),
                        cpu_pct: cpu_pct.unwrap_or(f32::NAN),
                        mem_pct: mem_pct.unwrap_or(f32::NAN),
                    });
                }

                if matches!(sample.status, MetricsStatus::Active) || !sample.disks.is_empty() {
                    self.disks = sample.disks.clone();
                }
                if matches!(sample.status, MetricsStatus::Active) || !sample.processes.is_empty() {
                    self.processes = sample.processes.clone();
                    self.apply_process_sort();
                }
            }
        }
    }

    /// Phase 3 (`React`): one-click enable/disable toggle routing `AppCommand::SetMetricsEnabled`
    /// through the narrow `&mut dyn MetricsHost` seam.
    pub fn react_toggle_enabled(&mut self, host: &mut dyn MetricsHost) -> bool {
        let next = !self.enabled;
        self.apply_enabled_state(next);
        host.queue_metrics_command(AppCommand::SetMetricsEnabled(next));
        host.emit_metrics_event(AppEvent::MetricsEnabledChanged { enabled: next });
        true
    }

    /// Synchronizes local enabled state when `AppCommand::SetMetricsEnabled` is routed directly.
    pub fn set_enabled(&mut self, enabled: bool) -> bool {
        if self.enabled == enabled {
            return false;
        }
        self.apply_enabled_state(enabled);
        true
    }

    /// Re-sorts the live process table in place (invoked by `rune_kit::Table::on_sort`).
    pub fn sort_processes(&mut self, col_id: &str, dir: SortDir) {
        self.sort_col = ProcessSortColumn::from_col_id(col_id);
        self.sort_dir = dir;
        self.apply_process_sort();
    }

    fn apply_enabled_state(&mut self, enabled: bool) {
        self.enabled = enabled;
        if enabled {
            self.status = MetricsStatus::Idle;
        } else {
            self.clear_samples();
            self.status = MetricsStatus::Disabled;
        }
    }

    fn clear_samples(&mut self) {
        self.history.clear();
        self.latest_cpu_pct = None;
        self.latest_mem_used_kib = 0;
        self.latest_mem_total_kib = 0;
        self.disks.clear();
        self.processes.clear();
        self.hovered_trend = None;
        self.hovered_disk = None;
    }

    fn apply_process_sort(&mut self) {
        let col = self.sort_col;
        let dir = self.sort_dir;
        self.processes.sort_by(|a, b| {
            let ord = match col {
                ProcessSortColumn::Pid => a.pid.cmp(&b.pid),
                ProcessSortColumn::User => a.user.cmp(&b.user),
                ProcessSortColumn::Cpu => a
                    .cpu_tenths
                    .cmp(&b.cpu_tenths)
                    .then_with(|| a.rss_kib.cmp(&b.rss_kib)),
                ProcessSortColumn::Mem => a
                    .mem_tenths
                    .cmp(&b.mem_tenths)
                    .then_with(|| a.rss_kib.cmp(&b.rss_kib)),
                ProcessSortColumn::Rss => a.rss_kib.cmp(&b.rss_kib),
                ProcessSortColumn::Command => a.command.cmp(&b.command),
            };
            let ord = match dir {
                SortDir::Ascending => ord,
                SortDir::Descending => ord.reverse(),
            };
            ord.then_with(|| a.pid.cmp(&b.pid))
        });
    }
}

/// Builds the ultra-compact inline metrics readout for the 26px bottom status bar
/// (`CPU 18%  MEM 6.4G  DISK 42%` / `Metrics Idle` / `Metrics OFF`).
pub fn build_metrics_footer_summary(
    state: &MetricsBarState,
    tokens: &EnvironmentTokens,
    on_press: TxHandler,
) -> El {
    let mut content = row().gap(8.0).items_center();

    if !state.is_enabled() {
        content = content.child(
            text("监控已关闭")
                .font(TextStyle::new(11.0, 400.0))
                .color(tokens.fg_muted),
        );
    } else if state.latest_cpu_pct.is_none() && state.latest_mem_total_kib == 0 {
        content = content.child(
            text("监控空闲")
                .font(TextStyle::new(11.0, 400.0))
                .color(tokens.fg_muted),
        );
    } else {
        if let Some(cpu) = state.latest_cpu_pct {
            content = content.child(
                row()
                    .gap(3.0)
                    .items_center()
                    .child(
                        text("CPU")
                            .font(TextStyle::new(10.5, 400.0).mono())
                            .color(tokens.fg_muted),
                    )
                    .child(
                        text(format!("{cpu:.0}%"))
                            .font(TextStyle::new(10.5, 600.0).mono())
                            .color(tokens.terminal_fg),
                    ),
            );
        }
        if state.latest_mem_total_kib > 0 {
            content = content.child(
                row()
                    .gap(3.0)
                    .items_center()
                    .child(
                        text("MEM")
                            .font(TextStyle::new(10.5, 400.0).mono())
                            .color(tokens.fg_muted),
                    )
                    .child(
                        text(format_kib_short(state.latest_mem_used_kib))
                            .font(TextStyle::new(10.5, 600.0).mono())
                            .color(tokens.terminal_fg),
                    ),
            );
        }
        if let Some(root_disk) = state.disks.first() {
            content = content.child(
                row()
                    .gap(3.0)
                    .items_center()
                    .child(
                        text("DISK")
                            .font(TextStyle::new(10.5, 400.0).mono())
                            .color(tokens.fg_muted),
                    )
                    .child(
                        text(format!("{:.0}%", root_disk.usage_percent()))
                            .font(TextStyle::new(10.5, 600.0).mono())
                            .color(tokens.terminal_fg),
                    ),
            );
        }
    }

    el().key(METRICS_FOOTER_BTN_KEY)
        .role("button")
        .label("Toggle Agentless Metrics Popover")
        .px(6.0)
        .py(2.0)
        .radius(4.0)
        .hover_fill(tokens.hover_bg)
        .on_press(on_press)
        .child(content)
}

/// Builds the 388px floating agentless monitoring popover card using real `rune-kit` `LineChart`,
/// `BarChart`, and `Table` (`TableState`) widgets matching `ref_09_metrics_popover_dark.png`.
pub fn build_metrics_panel<S: 'static>(
    app: &S,
    get: impl Fn(&S) -> &MetricsBarState + Copy + 'static,
    get_mut: impl Fn(&mut S) -> &mut MetricsBarState + Copy + 'static,
    tokens: &EnvironmentTokens,
    on_toggle: TxHandler,
) -> El {
    build_metrics_popover(app, get, get_mut, tokens, on_toggle, None)
}

/// Builds the 388px floating agentless monitoring popover with an optional close button callback.
pub fn build_metrics_popover<S: 'static>(
    app: &S,
    get: impl Fn(&S) -> &MetricsBarState + Copy + 'static,
    get_mut: impl Fn(&mut S) -> &mut MetricsBarState + Copy + 'static,
    tokens: &EnvironmentTokens,
    on_toggle: TxHandler,
    on_close: Option<TxHandler>,
) -> El {
    let state = get(app);
    let header = build_header_row(state, tokens, on_toggle, on_close);

    if !state.is_enabled() {
        return col()
            .key(METRICS_BAR_KEY)
            .w(388.0)
            .px(12.0)
            .py(10.0)
            .gap(6.0)
            .radius(8.0)
            .fill(tokens.elevated_bg)
            .border(1.0, tokens.border_strong)
            .clip_soft(8.0)
            .child(header)
            .child(
                text("指标采集已关闭 · 零远端 Exec 开销")
                    .font(TextStyle::new(11.0, 400.0))
                    .color(tokens.fg_muted),
            );
    }

    let trend_card = build_cpu_mem_chart(state, get_mut, tokens);
    let disk_card = build_disk_bar_chart(state, get_mut, tokens);
    let proc_card = build_process_table(app, get, get_mut, tokens);

    col()
        .key(METRICS_BAR_KEY)
        .w(388.0)
        .px(12.0)
        .py(12.0)
        .gap(10.0)
        .radius(8.0)
        .fill(tokens.elevated_bg)
        .border(1.0, tokens.border_strong)
        .clip_soft(8.0)
        .child(header)
        .child(trend_card)
        .child(disk_card)
        .child(proc_card)
}

fn build_header_row(
    state: &MetricsBarState,
    tokens: &EnvironmentTokens,
    on_toggle: TxHandler,
    on_close: Option<TxHandler>,
) -> El {
    let (badge_bg, badge_fg) = status_badge_colors(&state.status, tokens);
    let status_badge = el()
        .key(METRICS_STATUS_BADGE_KEY)
        .px(5.0)
        .py(1.5)
        .radius(3.0)
        .fill(badge_bg)
        .child(
            text(state.status.short_label())
                .font(TextStyle::new(9.5, 600.0).mono())
                .color(badge_fg)
                .single_line(),
        );

    let host_label = state
        .target()
        .map(|t| t.host_label.as_str())
        .unwrap_or("无主机");

    let toggle_label = if state.is_enabled() {
        "关闭指标采集"
    } else {
        "开启指标采集"
    };

    let toggle_btn = app_kit::square_switch(state.is_enabled(), tokens)
        .key(METRICS_TOGGLE_BTN_KEY)
        .label(toggle_label)
        .hide_label()
        .build(&tokens.kit)
        .on_press(on_toggle);

    let mut header = row()
        .key(METRICS_HEADER_KEY)
        .w_full()
        .h(22.0)
        .gap(6.0)
        .items_center()
        .child(
            text("系统监控")
                .font(TextStyle::new(12.0, 600.0))
                .color(tokens.terminal_fg)
                .single_line(),
        )
        .child(
            text(host_label)
                .font(TextStyle::new(11.0, 400.0).mono())
                .color(tokens.fg_muted)
                .truncate()
                .shrink(),
        )
        .child(status_badge)
        .child(spacer())
        .child(toggle_btn);

    if let Some(close_h) = on_close {
        header = header.child(
            el().key(METRICS_CLOSE_BTN_KEY)
                .role("button")
                .label("Close Metrics")
                .size(20.0, 20.0)
                .radius(4.0)
                .items_center()
                .justify_center()
                .hover_fill(tokens.hover_bg)
                .on_press(close_h)
                .child(icon(&icons::CLOSE, 11.0).color(tokens.fg_muted)),
        );
    }

    header
}

fn build_cpu_mem_chart<S: 'static>(
    state: &MetricsBarState,
    get_mut: impl Fn(&mut S) -> &mut MetricsBarState + Copy + 'static,
    tokens: &EnvironmentTokens,
) -> El {
    let (labels, cpu_vals, mem_vals) = if state.history.is_empty() {
        (vec!["--".to_owned()], vec![f32::NAN], vec![f32::NAN])
    } else {
        let mut labels = Vec::with_capacity(state.history.len());
        let mut cpu = Vec::with_capacity(state.history.len());
        let mut mem = Vec::with_capacity(state.history.len());
        for pt in &state.history {
            labels.push(pt.label.clone());
            cpu.push(pt.cpu_pct);
            mem.push(pt.mem_pct);
        }
        (labels, cpu, mem)
    };

    let chart = LineChart::new(METRICS_CPU_MEM_CHART_KEY)
        .label("CPU 与内存趋势")
        .labels(labels)
        .series("CPU", cpu_vals)
        .series("内存", mem_vals)
        .range(0.0, 100.0)
        .height(68.0)
        .max_x_labels(4)
        .format(|v| format!("{v:.0}%"))
        .hovered(state.hovered_trend)
        .on_hover(move |s: &mut S, idx| {
            get_mut(s).set_hovered_trend(idx);
        })
        .build(&tokens.kit);

    let summary_text = format_header_summary(state);

    col()
        .key("vard-metrics-trend-card")
        .w_full()
        .px(10.0)
        .py(8.0)
        .gap(5.0)
        .radius(6.0)
        .fill(tokens.surface_bg)
        .border(1.0, tokens.border_hairline)
        .clip_soft(6.0)
        .child(
            text(summary_text)
                .font(TextStyle::new(10.5, 500.0).mono())
                .color(tokens.fg_secondary)
                .truncate(),
        )
        .child(chart)
}

fn build_disk_bar_chart<S: 'static>(
    state: &MetricsBarState,
    get_mut: impl Fn(&mut S) -> &mut MetricsBarState + Copy + 'static,
    tokens: &EnvironmentTokens,
) -> El {
    let mut bar = BarChart::new(METRICS_DISK_CHART_KEY)
        .label("Disk Usage")
        .horizontal()
        .range(0.0, 100.0)
        .format(|v| format!("{v:.0}%"))
        .hovered(state.hovered_disk)
        .on_hover(move |s: &mut S, idx| {
            get_mut(s).set_hovered_disk(idx);
        });

    if state.disks.is_empty() {
        bar = bar.bar("暂无挂载", f32::NAN);
    } else {
        for disk in state.disks.iter().take(MAX_DISK_BARS) {
            bar = bar.bar(truncate_label(&disk.mount, 16), disk.usage_percent());
        }
    }

    col()
        .key("vard-metrics-disk-card")
        .w_full()
        .px(10.0)
        .py(8.0)
        .gap(4.0)
        .radius(6.0)
        .fill(tokens.surface_bg)
        .border(1.0, tokens.border_hairline)
        .clip_soft(6.0)
        .child(
            text("磁盘挂载")
                .font(TextStyle::new(10.5, 500.0))
                .color(tokens.fg_muted)
                .single_line(),
        )
        .child(bar.build(&tokens.kit))
}

fn build_process_table<S: 'static>(
    app: &S,
    get: impl Fn(&S) -> &MetricsBarState + Copy + 'static,
    get_mut: impl Fn(&mut S) -> &mut MetricsBarState + Copy + 'static,
    tokens: &EnvironmentTokens,
) -> El {
    let table = Table::new(
        move |s: &S| get(s).process_table(),
        move |s: &mut S| get_mut(s).process_table_mut(),
        move |s: &S| get(s).processes().len(),
        move |s: &S, idx: usize| {
            get(s)
                .processes()
                .get(idx)
                .map(|p| Cow::Owned(p.pid.to_string()))
                .unwrap_or(Cow::Borrowed("0"))
        },
    )
    .key(METRICS_PROCESS_TABLE_KEY)
    .column(
        TableColumn::new("pid", "PID")
            .width(48.0)
            .min(40.0)
            .align(Align::End)
            .sortable(),
    )
    .column(
        TableColumn::new("cmd", "进程命令")
            .flex(1.4)
            .min(96.0)
            .sortable(),
    )
    .column(
        TableColumn::new("cpu", "CPU")
            .width(62.0)
            .min(54.0)
            .align(Align::End)
            .sortable(),
    )
    .column(
        TableColumn::new("rss", "RSS")
            .width(76.0)
            .min(64.0)
            .align(Align::End)
            .sortable(),
    )
    .cell(move |s: &S, idx: usize, col_id: &str| {
        let Some(proc_row) = get(s).processes().get(idx) else {
            return Cell::text("");
        };
        match col_id {
            "pid" => Cell::text(proc_row.pid.to_string()).muted().mono(),
            "cpu" => Cell::text(format!("{:.1}%", proc_row.cpu_percent())).mono(),
            "rss" => Cell::text(format_kib_compact(proc_row.rss_kib)).mono(),
            _ => Cell::text(proc_row.command.clone()).mono(),
        }
    })
    .on_sort(move |s: &mut S, col_id: &str, dir: SortDir, _| {
        get_mut(s).sort_processes(col_id, dir);
    })
    .build(app, &tokens.kit)
    .w_full()
    .h(120.0);

    col()
        .key("vard-metrics-process-card")
        .w_full()
        .radius(6.0)
        .fill(tokens.surface_bg)
        .border(1.0, tokens.border_hairline)
        .clip_soft(6.0)
        .child(table)
}

fn status_badge_colors(status: &MetricsStatus, tokens: &EnvironmentTokens) -> (Color, Color) {
    match status {
        MetricsStatus::Active => (tokens.ok_bg, tokens.ok_fg),
        MetricsStatus::Idle => (tokens.chrome_bg, tokens.fg_muted),
        MetricsStatus::Disabled => (tokens.chrome_bg, tokens.fg_muted),
        MetricsStatus::Degraded { .. } => (tokens.warn_bg, tokens.warn_fg),
        MetricsStatus::Unsupported { .. } => (tokens.chrome_bg, tokens.fg_secondary),
    }
}

fn format_kib_short(kib: u64) -> String {
    if kib >= 1024 * 1024 {
        format!("{:.1}G", kib as f64 / (1024.0 * 1024.0))
    } else if kib >= 1024 {
        format!("{:.0}M", kib as f64 / 1024.0)
    } else {
        format!("{kib}K")
    }
}

fn format_header_summary(state: &MetricsBarState) -> String {
    match state.status() {
        MetricsStatus::Disabled => "已关闭 · 0 远端 Exec 开销".to_owned(),
        MetricsStatus::Idle => "等待采样（无 Agent SSH Exec）".to_owned(),
        MetricsStatus::Unsupported { reason } => reason.clone(),
        MetricsStatus::Degraded { reason } => {
            if let Some(mem_pct) = state.latest_mem_percent() {
                format!("降级 ({reason}) · MEM {mem_pct:.1}%")
            } else {
                format!("降级：{reason}")
            }
        }
        MetricsStatus::Active => {
            let cpu = state
                .latest_cpu_percent()
                .map(|v| format!("{v:.1}%"))
                .unwrap_or_else(|| "--".to_owned());
            let mem = match state.latest_mem_percent() {
                Some(pct) => format!(
                    "{}/{} ({pct:.1}%)",
                    format_kib_compact(state.latest_mem_used_kib),
                    format_kib_compact(state.latest_mem_total_kib),
                ),
                None => "--".to_owned(),
            };
            format!("CPU {cpu} · MEM {mem}")
        }
    }
}

fn format_kib_compact(kib: u64) -> String {
    if kib >= 1024 * 1024 {
        format!("{:.1} GiB", kib as f64 / (1024.0 * 1024.0))
    } else if kib >= 1024 {
        format!("{:.0} MiB", kib as f64 / 1024.0)
    } else {
        format!("{kib} KiB")
    }
}

fn truncate_label(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_owned();
    }
    let keep = max_chars.saturating_sub(1);
    let prefix: String = s.chars().take(keep).collect();
    format!("{prefix}…")
}
