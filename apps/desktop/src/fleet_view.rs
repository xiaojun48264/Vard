//! Fleet Batch Run view model and background report/diff adapters.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::time::Duration;

use app_kernel::{
    DEFAULT_FLEET_OUTPUT_LIMIT, DEFAULT_FLEET_TIMEOUT, Environment, FleetHostResult,
    FleetHostSelector, GroupId, HostId, HostSummary, MAX_FLEET_MAX_CONCURRENCY, SnippetId,
    SnippetSummary, expand_snippet_variables, extract_snippet_variables, fleet_results_csv,
    fleet_results_json, fleet_results_markdown,
};
use crossbeam_channel::{Receiver, bounded};
use rune::TextEdit;
use rune_kit::TableState;
use rune_kit::diff::{DiffMode, DiffState, FileDiff};
use zeroize::Zeroize;

pub struct FleetResultsModel {
    rows: Vec<FleetHostResult>,
    expanded: BTreeSet<HostId>,
    diff_anchor: Option<HostId>,
    diff_pair: Option<(HostId, HostId)>,
    diff_mode: DiffMode,
    diff_state: DiffState,
    table: TableState,
}

impl std::fmt::Debug for FleetResultsModel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FleetResultsModel")
            .field("rows", &self.rows.len())
            .field("expanded", &self.expanded)
            .field("diff_anchor", &self.diff_anchor)
            .field("diff_pair", &self.diff_pair)
            .finish()
    }
}

impl Default for FleetResultsModel {
    fn default() -> Self {
        Self {
            rows: Vec::new(),
            expanded: std::collections::BTreeSet::new(),
            diff_anchor: None,
            diff_pair: None,
            diff_mode: DiffMode::Split,
            diff_state: DiffState::default(),
            table: TableState::new().key("vard-fleet-results-table"),
        }
    }
}

impl FleetResultsModel {
    /// Resets all results, expanded outputs, and diff state for a fresh Fleet batch run.
    pub fn clear(&mut self) {
        self.rows.clear();
        self.expanded.clear();
        self.diff_anchor = None;
        self.diff_pair = None;
        self.diff_state = DiffState::default();
        self.table = TableState::new().key("vard-fleet-results-table");
    }

    pub fn apply_result(&mut self, result: FleetHostResult) {
        if let Some(row) = self
            .rows
            .iter_mut()
            .find(|row| row.host_id == result.host_id)
        {
            *row = result;
        } else {
            self.rows.push(result);
        }
    }
    pub fn rows(&self) -> &[FleetHostResult] {
        &self.rows
    }
    pub fn toggle_output(&mut self, host_id: HostId) {
        if !self.expanded.insert(host_id) {
            self.expanded.remove(&host_id);
        }
    }
    pub fn output_expanded(&self, host_id: HostId) -> bool {
        self.expanded.contains(&host_id)
    }
    pub fn set_diff_pair(&mut self, left: HostId, right: HostId) {
        self.diff_anchor = None;
        self.diff_pair = Some((left, right));
        if let (Some(left), Some(right)) = (
            self.rows.iter().find(|row| row.host_id == left),
            self.rows.iter().find(|row| row.host_id == right),
        ) {
            let file = FileDiff::from_texts(
                format!("{} ↔ {}", left.host_label, right.host_label),
                &left.stdout,
                &right.stdout,
            );
            let mut state = DiffState::new(vec![file]);
            state.set_mode(self.diff_mode);
            self.diff_state = state;
        }
    }

    pub fn choose_diff_host(&mut self, host_id: HostId) {
        if let Some(anchor) = self.diff_anchor {
            if anchor != host_id {
                self.set_diff_pair(anchor, host_id);
            } else {
                self.diff_anchor = None;
            }
            return;
        }
        self.diff_anchor = Some(host_id);
    }

    pub fn diff_anchor(&self) -> Option<HostId> {
        self.diff_anchor
    }
    pub fn diff_text(&self) -> Option<(String, String)> {
        let (left, right) = self.diff_pair?;
        Some((
            self.rows
                .iter()
                .find(|row| row.host_id == left)?
                .stdout
                .clone(),
            self.rows
                .iter()
                .find(|row| row.host_id == right)?
                .stdout
                .clone(),
        ))
    }

    pub fn diff_state(&self) -> &DiffState {
        &self.diff_state
    }

    pub fn diff_state_mut(&mut self) -> &mut DiffState {
        &mut self.diff_state
    }

    pub fn diff_pair(&self) -> Option<(HostId, HostId)> {
        self.diff_pair
    }

    pub fn diff_mode(&self) -> DiffMode {
        self.diff_mode
    }

    pub fn toggle_diff_mode(&mut self) {
        self.diff_mode = match self.diff_mode {
            DiffMode::Split => DiffMode::Unified,
            DiffMode::Unified => DiffMode::Split,
        };
        self.diff_state.set_mode(self.diff_mode);
    }

    pub fn table(&self) -> &TableState {
        &self.table
    }

    pub fn table_mut(&mut self) -> &mut TableState {
        &mut self.table
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FleetFocusedInput {
    Filter,
    Command,
    Concurrency,
    Timeout,
    OutputKib,
    SnippetVar(usize),
}

#[derive(Debug)]
pub struct FleetUiState {
    pub filter_edit: TextEdit,
    pub command_edit: TextEdit,
    pub concurrency_edit: TextEdit,
    pub timeout_secs_edit: TextEdit,
    pub output_kib_edit: TextEdit,
    pub focused_input: Option<FleetFocusedInput>,
    pub environment_filter: Option<Environment>,
    pub group_filter: Option<GroupId>,
    pub selected_hosts: BTreeSet<HostId>,
    pub selected_snippet: Option<SnippetId>,
    pub snippet_variables: Vec<(String, TextEdit)>,
    pub stale_edit_sink: TextEdit,
    pub pending_request: Option<ssh_core::FleetBatchRequest>,
    pub export: Option<FleetReportExport>,
    pub notice: Option<String>,
}

impl Default for FleetUiState {
    fn default() -> Self {
        Self {
            filter_edit: TextEdit::default(),
            command_edit: TextEdit::default(),
            concurrency_edit: TextEdit::new("4"),
            timeout_secs_edit: TextEdit::new(DEFAULT_FLEET_TIMEOUT.as_secs().to_string()),
            output_kib_edit: TextEdit::new((DEFAULT_FLEET_OUTPUT_LIMIT / 1024).to_string()),
            focused_input: None,
            environment_filter: None,
            group_filter: None,
            selected_hosts: BTreeSet::new(),
            selected_snippet: None,
            snippet_variables: Vec::new(),
            stale_edit_sink: TextEdit::default(),
            pending_request: None,
            export: None,
            notice: None,
        }
    }
}

impl FleetUiState {
    /// Zeroizes command/filter/variable inputs and clears all transient Fleet UI state on
    /// **Vault** lock so sensitive commands or host selections never linger across lock/unlock.
    pub fn reset_on_vault_lock(&mut self) {
        self.filter_edit.text.zeroize();
        self.command_edit.text.zeroize();
        self.stale_edit_sink.text.zeroize();
        for (_, edit) in &mut self.snippet_variables {
            edit.text.zeroize();
        }
        *self = Self::default();
    }

    pub fn captures_input(&self) -> bool {
        self.focused_input.is_some()
    }

    pub fn set_input_focused(&mut self, field: FleetFocusedInput, focused: bool) {
        if focused {
            self.focused_input = Some(field);
        } else if self.focused_input == Some(field) {
            self.focused_input = None;
        }
    }

    pub fn build_request_settings(&self) -> Result<(usize, Duration, usize), String> {
        let concurrency = self
            .concurrency_edit
            .text
            .trim()
            .parse::<usize>()
            .map_err(|_| "并发数必须是正整数。".to_owned())?;
        if !(1..=MAX_FLEET_MAX_CONCURRENCY).contains(&concurrency) {
            return Err(format!("并发数需在 1–{MAX_FLEET_MAX_CONCURRENCY} 之间。"));
        }
        let timeout_secs = self
            .timeout_secs_edit
            .text
            .trim()
            .parse::<u64>()
            .map_err(|_| "单主机超时时间必须是正整数（秒）。".to_owned())?;
        if !(1..=3600).contains(&timeout_secs) {
            return Err("单主机超时时间需在 1–3600 秒之间。".to_owned());
        }
        let output_kib = self
            .output_kib_edit
            .text
            .trim()
            .parse::<usize>()
            .map_err(|_| "输出上限必须是正整数（KiB）。".to_owned())?;
        if !(1..=10_240).contains(&output_kib) {
            return Err("输出上限需在 1–10240 KiB 之间。".to_owned());
        }
        Ok((
            concurrency,
            Duration::from_secs(timeout_secs),
            output_kib * 1024,
        ))
    }

    pub fn selected(&self, host_id: HostId) -> bool {
        self.selected_hosts.contains(&host_id)
    }

    pub fn toggle(&mut self, host_id: HostId) {
        if !self.selected_hosts.insert(host_id) {
            self.selected_hosts.remove(&host_id);
        }
    }

    pub fn selector(&self, search: impl Into<String>) -> FleetHostSelector {
        FleetHostSelector {
            group_id: self.group_filter,
            environment: self.environment_filter,
            search: Some(search.into()),
        }
    }

    pub fn visible_hosts<'a>(&self, hosts: &'a [HostSummary]) -> Vec<&'a HostSummary> {
        let selector = self.selector(self.filter_edit.text.clone());
        hosts.iter().filter(|host| selector.matches(host)).collect()
    }

    pub fn select_all(&mut self, visible: &[HostId]) {
        for host_id in visible {
            self.selected_hosts.insert(*host_id);
        }
    }

    pub fn clear_selection(&mut self) {
        self.selected_hosts.clear();
    }

    pub fn select_snippet(&mut self, snippet: &SnippetSummary) {
        self.selected_snippet = Some(snippet.id);
        self.command_edit = TextEdit::new(&snippet.body);
        self.snippet_variables = extract_snippet_variables(&snippet.body)
            .into_iter()
            .map(|name| (name, TextEdit::default()))
            .collect();
        if matches!(self.focused_input, Some(FleetFocusedInput::SnippetVar(_))) {
            self.focused_input = None;
        }
        self.notice = None;
    }

    pub fn clear_snippet(&mut self) {
        self.selected_snippet = None;
        self.snippet_variables.clear();
        if matches!(self.focused_input, Some(FleetFocusedInput::SnippetVar(_))) {
            self.focused_input = None;
        }
    }

    pub fn resolved_command(&self, snippets: &[SnippetSummary]) -> Result<String, String> {
        if let Some(snippet_id) = self.selected_snippet {
            let snippet = snippets
                .iter()
                .find(|snippet| snippet.id == snippet_id)
                .ok_or_else(|| "选中的片段已不存在，请重新选择。".to_owned())?;
            let variables = self
                .snippet_variables
                .iter()
                .map(|(name, edit)| (name.clone(), edit.text.trim().to_owned()))
                .collect::<Vec<_>>();
            if let Some((name, _)) = variables.iter().find(|(_, value)| value.is_empty()) {
                return Err(format!("请填写片段变量：{name}"));
            }
            return expand_snippet_variables(&snippet.body, &variables);
        }
        let command = self.command_edit.text.trim().to_owned();
        if command.is_empty() {
            Err("请输入要执行的命令。".to_owned())
        } else {
            Ok(command)
        }
    }
}

#[derive(Debug)]
pub struct FleetReportExport {
    pub rx: Receiver<Result<PathBuf, String>>,
}

impl FleetReportExport {
    pub fn export(
        rows: &[FleetHostResult],
        path: PathBuf,
        format: FleetReportFormat,
        wake: impl Fn() + Send + 'static,
    ) -> Self {
        let rows = rows.to_vec();
        let (tx, rx) = bounded(1);
        let _ = std::thread::Builder::new()
            .name("vard-fleet-report".to_owned())
            .spawn(move || {
                let text = match format {
                    FleetReportFormat::Json => {
                        fleet_results_json(&rows).map_err(|_| "报告 JSON 序列化失败".to_owned())
                    }
                    FleetReportFormat::Csv => Ok(fleet_results_csv(&rows)),
                    FleetReportFormat::Markdown => Ok(fleet_results_markdown(&rows)),
                };
                let result = text.and_then(|text| {
                    atomic_write_text(&path, &text)
                        .map(|_| path)
                        .map_err(|err| zh_fleet_io_error(&err).to_owned())
                });
                let _ = tx.send(result);
                wake();
            });
        Self { rx }
    }
}

fn zh_fleet_io_error(err: &std::io::Error) -> &'static str {
    match err.kind() {
        std::io::ErrorKind::NotFound => "目标目录不存在",
        std::io::ErrorKind::PermissionDenied => "无写入权限",
        std::io::ErrorKind::AlreadyExists => "目标路径已存在且无法覆盖",
        std::io::ErrorKind::InvalidInput => "导出路径无效",
        _ => "写入报告文件失败",
    }
}

fn atomic_write_text(path: &std::path::Path, text: &str) -> std::io::Result<()> {
    let parent = path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    use std::io::Write as _;
    tmp.write_all(text.as_bytes())?;
    tmp.as_file().sync_all()?;
    tmp.persist(path).map_err(|err| err.error)?;
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FleetReportFormat {
    Json,
    Csv,
    Markdown,
}

use std::borrow::Cow;

use app_kernel::{AppCommand, VaultHost};
use app_kit::{EnvironmentTokens, icons};
use rune::{Color, El, ScrollSpec, TextStyle, Tx, TxHandler, col, el, icon, row, spacer, text};
use rune_kit::diff::DiffView;
use rune_kit::{Cell, Table, TableColumn, TextInput};

use crate::tick::TickInput;
use crate::{DesktopApp, ui_overlays};
fn fleet_filter_chip(
    key: String,
    label: &str,
    active: bool,
    tokens: &EnvironmentTokens,
    on_press: impl Fn(&mut DesktopApp, &mut Tx) + 'static,
) -> El {
    el().key(key)
        .role("button")
        .label(format!("筛选 {label}"))
        .h(22.0)
        .px(7.0)
        .shrink()
        .min_w(0.0)
        .radius(5.0)
        .items_center()
        .justify_center()
        .fill(if active {
            tokens.active_bg
        } else {
            Color::TRANSPARENT
        })
        .border(
            1.0,
            if active {
                tokens.border_strong
            } else {
                Color::TRANSPARENT
            },
        )
        .hover_fill(tokens.hover_bg)
        .on_press(on_press)
        .child(
            text(label.to_owned())
                .font(TextStyle::new(10.5, if active { 600.0 } else { 400.0 }))
                .color(if active {
                    tokens.terminal_fg
                } else {
                    tokens.fg_secondary
                })
                .truncate()
                .single_line(),
        )
}

fn fleet_config_input(
    key: &'static str,
    placeholder: &'static str,
    focus_field: FleetFocusedInput,
    edit: &rune::TextEdit,
    field: fn(&mut DesktopApp) -> &mut rune::TextEdit,
    tokens: &EnvironmentTokens,
) -> El {
    let input = TextInput::new(edit)
        .placeholder(placeholder)
        .plain()
        .width(None)
        .height(22.0)
        .text_style(TextStyle::new(11.0, 400.0).mono().lh(15.0))
        .on_edit(field)
        .on_focus_change(move |app: &mut DesktopApp, focused: bool, _tx: &mut Tx| {
            app.app_state
                .fleet_ui
                .set_input_focused(focus_field, focused);
        })
        .build(&tokens.kit);
    row()
        .key(key)
        .w_full()
        .h(26.0)
        .px(7.0)
        .items_center()
        .radius(5.0)
        .fill(tokens.chrome_bg)
        .border(1.0, tokens.border_hairline)
        .child(el().w(0.0).grow(1.0).min_w(0.0).child(input))
}

fn fleet_host_badge(environment: Environment) -> (&'static str, &'static str) {
    match environment {
        Environment::Dev => ("开发", "DEV"),
        Environment::Staging => ("预发", "STAGING"),
        Environment::Prod => ("生产", "PROD"),
    }
}

pub(crate) fn build_fleet_results_panel(app: &DesktopApp, tokens: &EnvironmentTokens) -> El {
    let all_hosts = app.host.host_summaries();
    let groups = app.host.group_summaries();
    let hosts = app
        .app_state
        .fleet_ui
        .visible_hosts(&all_hosts)
        .into_iter()
        .cloned()
        .collect::<Vec<_>>();
    let visible_ids = hosts.iter().map(|host| host.host_id).collect::<Vec<_>>();
    let selected_count = app.app_state.fleet_ui.selected_hosts.len();

    let filter_input = TextInput::new(&app.app_state.fleet_ui.filter_edit)
        .placeholder("按名称、地址或标签搜索主机")
        .plain()
        .width(None)
        .height(24.0)
        .text_style(TextStyle::new(11.5, 400.0).lh(18.0))
        .on_edit(|app: &mut DesktopApp| &mut app.app_state.fleet_ui.filter_edit)
        .on_change(|_app: &mut DesktopApp, tx: &mut Tx| tx.instant())
        .on_focus_change(|app: &mut DesktopApp, focused: bool, _tx: &mut Tx| {
            app.app_state
                .fleet_ui
                .set_input_focused(FleetFocusedInput::Filter, focused);
        })
        .build(&tokens.kit)
        .key("vard-fleet-filter-input");
    let filter_box = row()
        .w_full()
        .h(28.0)
        .px(8.0)
        .items_center()
        .radius(6.0)
        .fill(tokens.chrome_bg)
        .border(1.0, tokens.border_hairline)
        .child(el().w(0.0).grow(1.0).min_w(0.0).child(filter_input));

    let mut env_row = row().w_full().gap(2.0).items_center().child(
        text("环境")
            .font(TextStyle::new(10.5, 500.0))
            .color(tokens.fg_muted),
    );
    for (env, label, suffix) in [
        (None, "全部", "all"),
        (Some(Environment::Dev), "开发", "dev"),
        (Some(Environment::Staging), "预发", "staging"),
        (Some(Environment::Prod), "生产", "prod"),
    ] {
        let active = app.app_state.fleet_ui.environment_filter == env;
        env_row = env_row.child(fleet_filter_chip(
            format!("vard-fleet-env-filter-{suffix}"),
            label,
            active,
            tokens,
            move |app, tx| {
                app.app_state.fleet_ui.environment_filter = env;
                tx.instant();
            },
        ));
    }

    let all_groups_active = app.app_state.fleet_ui.group_filter.is_none();
    let mut group_chips: Vec<El> = Vec::with_capacity(groups.len() + 1);
    group_chips.push(fleet_filter_chip(
        "vard-fleet-group-filter-all".to_owned(),
        "全部",
        all_groups_active,
        tokens,
        |app, tx| {
            app.app_state.fleet_ui.group_filter = None;
            tx.instant();
        },
    ));
    for group in &groups {
        let group_id = group.id;
        let active = app.app_state.fleet_ui.group_filter == Some(group_id);
        group_chips.push(fleet_filter_chip(
            format!("vard-fleet-group-filter-{}", group_id.0),
            &group.name,
            active,
            tokens,
            move |app, tx| {
                app.app_state.fleet_ui.group_filter = Some(group_id);
                tx.instant();
            },
        ));
    }
    let mut group_rows = col().w(0.0).grow(1.0).min_w(0.0).gap(3.0);
    let mut chip_iter = group_chips.into_iter().peekable();
    while chip_iter.peek().is_some() {
        let mut line = row().w_full().gap(2.0).items_center();
        for chip in chip_iter.by_ref().take(5) {
            line = line.child(chip);
        }
        group_rows = group_rows.child(line);
    }
    if groups.len() >= 5 {
        group_rows = group_rows.max_h(54.0).scroll(ScrollSpec {
            stick_bottom: false,
        });
    }
    let group_row = row()
        .w_full()
        .gap(4.0)
        .items_start()
        .child(
            el().pt(3.0).child(
                text("分组")
                    .font(TextStyle::new(10.5, 500.0))
                    .color(tokens.fg_muted),
            ),
        )
        .child(group_rows);

    let mut host_list = col().w_full().gap(1.0).max_h(107.0).scroll(ScrollSpec {
        stick_bottom: false,
    });
    for host in &hosts {
        let host_id = host.host_id;
        let selected = app.app_state.fleet_ui.selected(host_id);
        let env_badge = EnvironmentTokens::badge_for(host.environment, tokens.dark);
        let (env_label, _) = fleet_host_badge(host.environment);
        host_list = host_list.child(
            row()
                .key(format!("vard-fleet-target-{}", host_id.0))
                .role("checkbox")
                .label(format!("选择主机 {}", host.label))
                .w_full()
                .h(26.0)
                .px(6.0)
                .gap(7.0)
                .items_center()
                .radius(5.0)
                .fill(if selected {
                    tokens.active_bg
                } else {
                    Color::TRANSPARENT
                })
                .hover_fill(tokens.hover_bg)
                .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                    app.dispatch_input(
                        TickInput::Command(AppCommand::ToggleFleetHost(host_id)),
                        tx,
                    );
                })
                .child(
                    el().size(16.0, 16.0)
                        .radius(4.0)
                        .fill(if selected {
                            tokens.switch_on_bg
                        } else {
                            tokens.chrome_bg
                        })
                        .border(
                            1.0,
                            if selected {
                                tokens.switch_on_bg
                            } else {
                                tokens.border_strong
                            },
                        )
                        .items_center()
                        .justify_center()
                        .child(if selected {
                            icon(&icons::CHECK, 9.0).color(Color::srgb(0xFFFFFF))
                        } else {
                            el().size(0.0, 0.0)
                        }),
                )
                .child(
                    text(host.label.clone())
                        .key(format!("vard-fleet-target-label-{}", host_id.0))
                        .font(TextStyle::new(11.5, if selected { 500.0 } else { 400.0 }))
                        .color(tokens.terminal_fg)
                        .grow(1.0)
                        .min_w(0.0)
                        .truncate()
                        .shrink(),
                )
                .child(
                    el().px(5.0).py(1.5).radius(4.0).fill(env_badge.bg).child(
                        text(env_label)
                            .font(TextStyle::new(9.5, 500.0))
                            .color(env_badge.fg)
                            .single_line(),
                    ),
                ),
        );
    }

    let select_all_ids = visible_ids.clone();
    let selection_row = row()
        .w_full()
        .gap(4.0)
        .items_center()
        .child(
            el().key("vard-fleet-select-all")
                .role("button")
                .label("全选当前筛选主机")
                .h(22.0)
                .px(8.0)
                .radius(5.0)
                .items_center()
                .fill(tokens.chrome_bg)
                .border(1.0, tokens.border_hairline)
                .hover_fill(tokens.hover_bg)
                .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                    app.app_state.fleet_ui.select_all(&select_all_ids);
                    tx.instant();
                })
                .child(
                    text("全选")
                        .font(TextStyle::new(10.5, 500.0))
                        .color(tokens.fg_secondary),
                ),
        )
        .child(
            el().key("vard-fleet-clear-selection")
                .role("button")
                .label("清除主机选择")
                .h(22.0)
                .px(8.0)
                .radius(5.0)
                .items_center()
                .fill(tokens.chrome_bg)
                .border(1.0, tokens.border_hairline)
                .hover_fill(tokens.hover_bg)
                .on_press(|app: &mut DesktopApp, tx: &mut Tx| {
                    app.app_state.fleet_ui.clear_selection();
                    tx.instant();
                })
                .child(
                    text("清除")
                        .font(TextStyle::new(10.5, 500.0))
                        .color(tokens.fg_secondary),
                ),
        )
        .child(spacer())
        .child(
            el().px(7.0)
                .py(2.0)
                .radius(4.0)
                .fill(if selected_count > 0 {
                    tokens.active_bg
                } else {
                    tokens.chrome_bg
                })
                .child(
                    text(format!("已选 {selected_count} 台"))
                        .font(TextStyle::new(
                            10.0,
                            if selected_count > 0 { 600.0 } else { 400.0 },
                        ))
                        .color(if selected_count > 0 {
                            tokens.terminal_fg
                        } else {
                            tokens.fg_muted
                        }),
                ),
        );

    let mut host_section = col()
        .w_full()
        .gap(5.0)
        .px(10.0)
        .py(7.0)
        .radius(8.0)
        .fill(tokens.surface_bg)
        .border(1.0, tokens.border_hairline)
        .child(
            row()
                .w_full()
                .items_center()
                .gap(6.0)
                .child(
                    text("选择主机")
                        .font(TextStyle::new(12.0, 600.0))
                        .color(tokens.terminal_fg),
                )
                .child(spacer())
                .child(
                    text(format!("{} 台可选", hosts.len()))
                        .font(TextStyle::new(10.0, 400.0))
                        .color(tokens.fg_muted),
                ),
        )
        .child(filter_box)
        .child(env_row);
    if !groups.is_empty() {
        host_section = host_section.child(group_row);
    }
    host_section = host_section.child(host_list).child(selection_row);

    let snippets = app.host.snippet_summaries();
    let mut snippet_chips: Vec<El> = Vec::with_capacity(snippets.len());
    for snippet in &snippets {
        let snippet_id = snippet.id;
        let active = app.app_state.fleet_ui.selected_snippet == Some(snippet_id);
        snippet_chips.push(
            el().key(format!("vard-fleet-snippet-{}", snippet_id.0))
                .role("button")
                .label(format!("使用片段 {}", snippet.name))
                .h(24.0)
                .px(7.0)
                .radius(5.0)
                .items_center()
                .fill(if active {
                    tokens.active_bg
                } else {
                    tokens.chrome_bg
                })
                .border(
                    1.0,
                    if active {
                        tokens.border_strong
                    } else {
                        tokens.border_hairline
                    },
                )
                .hover_fill(tokens.hover_bg)
                .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                    let snippets = app.host.snippet_summaries();
                    if let Some(snippet) = snippets.iter().find(|s| s.id == snippet_id) {
                        app.app_state.fleet_ui.select_snippet(snippet);
                    }
                    tx.instant();
                })
                .shrink()
                .min_w(0.0)
                .child(
                    text(snippet.name.clone())
                        .font(TextStyle::new(10.5, if active { 500.0 } else { 400.0 }))
                        .color(if active {
                            tokens.terminal_fg
                        } else {
                            tokens.fg_secondary
                        })
                        .truncate()
                        .single_line(),
                ),
        );
    }
    let mut snippet_rows = col().w(0.0).grow(1.0).min_w(0.0).gap(3.0);
    let mut snippet_iter = snippet_chips.into_iter().peekable();
    while snippet_iter.peek().is_some() {
        let mut line = row().w_full().gap(4.0).items_center();
        for chip in snippet_iter.by_ref().take(4) {
            line = line.child(chip);
        }
        snippet_rows = snippet_rows.child(line);
    }
    if snippets.len() > 4 {
        snippet_rows = snippet_rows.max_h(54.0).scroll(ScrollSpec {
            stick_bottom: false,
        });
    }
    let snippet_row = row()
        .w_full()
        .gap(4.0)
        .items_start()
        .child(
            el().pt(3.0).child(
                text("片段")
                    .font(TextStyle::new(10.5, 500.0))
                    .color(tokens.fg_muted),
            ),
        )
        .child(snippet_rows);

    let variable_inputs = app
        .app_state
        .fleet_ui
        .snippet_variables
        .iter()
        .enumerate()
        .map(|(var_idx, (name, edit))| {
            let variable_name = name.clone();
            let input = TextInput::new(edit)
                .placeholder(format!("输入变量 {name} 的值"))
                .plain()
                .width(None)
                .height(24.0)
                .text_style(TextStyle::new(11.5, 400.0).lh(18.0))
                .on_edit(move |app: &mut DesktopApp| {
                    let index = app
                        .app_state
                        .fleet_ui
                        .snippet_variables
                        .iter()
                        .position(|(key, _)| key == &variable_name);
                    match index {
                        Some(idx) => &mut app.app_state.fleet_ui.snippet_variables[idx].1,
                        None => &mut app.app_state.fleet_ui.stale_edit_sink,
                    }
                })
                .on_focus_change(move |app: &mut DesktopApp, focused: bool, _tx: &mut Tx| {
                    app.app_state
                        .fleet_ui
                        .set_input_focused(FleetFocusedInput::SnippetVar(var_idx), focused);
                })
                .build(&tokens.kit);
            row()
                .key(format!("vard-fleet-snippet-var-{var_idx}"))
                .w_full()
                .h(28.0)
                .px(8.0)
                .items_center()
                .radius(6.0)
                .fill(tokens.chrome_bg)
                .border(1.0, tokens.border_hairline)
                .child(el().w(0.0).grow(1.0).min_w(0.0).child(input))
        })
        .collect::<Vec<_>>();

    let command_input = TextInput::new(&app.app_state.fleet_ui.command_edit)
        .placeholder("输入要在选中主机上执行的命令")
        .plain()
        .width(None)
        .height(24.0)
        .text_style(TextStyle::new(11.5, 400.0).mono().lh(18.0))
        .on_edit(|app: &mut DesktopApp| &mut app.app_state.fleet_ui.command_edit)
        .on_change(|app: &mut DesktopApp, tx: &mut Tx| {
            app.app_state.fleet_ui.clear_snippet();
            tx.instant();
        })
        .on_focus_change(|app: &mut DesktopApp, focused: bool, _tx: &mut Tx| {
            app.app_state
                .fleet_ui
                .set_input_focused(FleetFocusedInput::Command, focused);
        })
        .build(&tokens.kit);
    let command_box = row()
        .key("vard-fleet-command-input")
        .w_full()
        .h(30.0)
        .px(8.0)
        .items_center()
        .radius(6.0)
        .fill(tokens.chrome_bg)
        .border(1.0, tokens.border_hairline)
        .child(el().w(0.0).grow(1.0).min_w(0.0).child(command_input));

    let concurrency_input = fleet_config_input(
        "vard-fleet-concurrency-input",
        "4",
        FleetFocusedInput::Concurrency,
        &app.app_state.fleet_ui.concurrency_edit,
        |app| &mut app.app_state.fleet_ui.concurrency_edit,
        tokens,
    );
    let timeout_input = fleet_config_input(
        "vard-fleet-timeout-input",
        "30",
        FleetFocusedInput::Timeout,
        &app.app_state.fleet_ui.timeout_secs_edit,
        |app| &mut app.app_state.fleet_ui.timeout_secs_edit,
        tokens,
    );
    let output_limit_input = fleet_config_input(
        "vard-fleet-output-limit-input",
        "256",
        FleetFocusedInput::OutputKib,
        &app.app_state.fleet_ui.output_kib_edit,
        |app| &mut app.app_state.fleet_ui.output_kib_edit,
        tokens,
    );
    let execution_settings_row = row()
        .w_full()
        .gap(6.0)
        .items_end()
        .child(
            col()
                .w(0.0)
                .grow(1.0)
                .min_w(0.0)
                .gap(2.0)
                .child(
                    text("并发")
                        .font(TextStyle::new(10.0, 500.0))
                        .color(tokens.fg_muted),
                )
                .child(concurrency_input),
        )
        .child(
            col()
                .w(0.0)
                .grow(1.0)
                .min_w(0.0)
                .gap(2.0)
                .child(
                    text("超时(秒)")
                        .font(TextStyle::new(10.0, 500.0))
                        .color(tokens.fg_muted),
                )
                .child(timeout_input),
        )
        .child(
            col()
                .w(0.0)
                .grow(1.0)
                .min_w(0.0)
                .gap(2.0)
                .child(
                    text("输出上限(KiB)")
                        .font(TextStyle::new(10.0, 500.0))
                        .color(tokens.fg_muted),
                )
                .child(output_limit_input),
        );

    let selected_ids = app
        .app_state
        .fleet_ui
        .selected_hosts
        .iter()
        .copied()
        .collect::<Vec<_>>();
    let run_button = el()
        .key("vard-fleet-run")
        .role("button")
        .label("启动批量执行")
        .h(28.0)
        .px(12.0)
        .radius(6.0)
        .items_center()
        .justify_center()
        .fill(tokens.btn_primary_bg)
        .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
            let snippets = app.host.snippet_summaries();
            let command = match app.app_state.fleet_ui.resolved_command(&snippets) {
                Ok(command) => command,
                Err(err) => {
                    app.app_state.fleet_ui.notice = Some(err);
                    tx.instant();
                    return;
                }
            };
            app.dispatch_input(
                TickInput::Command(AppCommand::StartFleetBatch {
                    command,
                    host_ids: selected_ids.clone(),
                }),
                tx,
            );
        })
        .child(
            text("启动批量执行")
                .font(TextStyle::new(11.5, 600.0))
                .color(tokens.btn_primary_fg)
                .single_line(),
        );
    let cancel_run_button = el()
        .key("vard-fleet-cancel-run")
        .role("button")
        .label("取消全部批量任务")
        .h(28.0)
        .px(10.0)
        .radius(6.0)
        .items_center()
        .justify_center()
        .fill(tokens.chrome_bg)
        .border(1.0, tokens.border_hairline)
        .hover_fill(tokens.hover_bg)
        .on_press(TxHandler::new(|app: &mut DesktopApp, tx: &mut Tx| {
            app.dispatch_input(TickInput::Command(AppCommand::CancelFleetRun), tx);
        }))
        .child(
            text("取消全部")
                .font(TextStyle::new(11.0, 500.0))
                .color(tokens.fg_secondary)
                .single_line(),
        );
    let export_button = |label: &'static str, format: FleetReportFormat| {
        el().key(format!("vard-fleet-export-{}", label))
            .role("button")
            .label(label)
            .h(22.0)
            .px(7.0)
            .radius(5.0)
            .items_center()
            .justify_center()
            .fill(tokens.chrome_bg)
            .border(1.0, tokens.border_hairline)
            .hover_fill(tokens.hover_bg)
            .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                open_fleet_export_save_dialog(app, format, tx);
            })
            .child(
                text(label)
                    .font(TextStyle::new(10.5, 500.0))
                    .color(tokens.fg_secondary)
                    .single_line(),
            )
    };

    let mut command_section = col()
        .w_full()
        .gap(6.0)
        .px(10.0)
        .py(7.0)
        .radius(8.0)
        .fill(tokens.surface_bg)
        .border(1.0, tokens.border_hairline)
        .child(
            row()
                .w_full()
                .items_center()
                .gap(6.0)
                .child(
                    text("执行命令")
                        .font(TextStyle::new(12.0, 600.0))
                        .color(tokens.terminal_fg),
                )
                .child(spacer())
                .child(
                    text("高危防护已启用")
                        .font(TextStyle::new(10.0, 400.0))
                        .color(tokens.fg_muted),
                ),
        );
    if !snippets.is_empty() {
        command_section = command_section.child(snippet_row);
    }
    command_section = command_section.child(command_box);
    for variable_input in variable_inputs {
        command_section = command_section.child(variable_input);
    }
    command_section = command_section
        .child(execution_settings_row)
        .child(
            row()
                .w_full()
                .gap(6.0)
                .items_center()
                .child(el().w(0.0).grow(1.0).min_w(0.0).child(run_button))
                .child(cancel_run_button),
        )
        .child(
            row()
                .w_full()
                .gap(4.0)
                .items_center()
                .child(
                    text("导出脱敏报告")
                        .font(TextStyle::new(10.5, 500.0))
                        .color(tokens.fg_muted),
                )
                .child(spacer())
                .child(export_button("JSON", FleetReportFormat::Json))
                .child(export_button("CSV", FleetReportFormat::Csv))
                .child(export_button("Markdown", FleetReportFormat::Markdown)),
        );
    if let Some(notice) = &app.app_state.fleet_ui.notice {
        command_section = command_section.child(
            el().w_full()
                .px(8.0)
                .py(6.0)
                .radius(5.0)
                .fill(tokens.active_bg)
                .child(
                    text(notice.clone())
                        .font(TextStyle::new(10.5, 400.0).lh(15.0))
                        .color(tokens.fg_secondary)
                        .w_full()
                        .wrap(),
                ),
        );
    }

    let controls = col()
        .w_full()
        .gap(6.0)
        .px(10.0)
        .py(8.0)
        .child(host_section)
        .child(command_section);

    let results_area = if app.app_state.fleet_results.rows().is_empty() {
        col().w_full().grow(1.0).min_h(0.0).px(10.0).pb(8.0).child(
            col()
                .w_full()
                .grow(1.0)
                .min_h(120.0)
                .gap(4.0)
                .items_center()
                .justify_center()
                .radius(8.0)
                .fill(tokens.surface_bg)
                .border(1.0, tokens.border_hairline)
                .child(
                    text("暂无执行结果")
                        .font(TextStyle::new(12.0, 500.0))
                        .color(tokens.fg_secondary),
                )
                .child(
                    text("选择主机并运行命令后，结果会显示在这里。")
                        .font(TextStyle::new(10.5, 400.0))
                        .color(tokens.fg_muted),
                ),
        )
    } else {
        let table_tokens = tokens.clone();
        let cell_tokens = tokens.clone();
        let results_table = Table::new(
            |app: &DesktopApp| app.app_state.fleet_results.table(),
            |app: &mut DesktopApp| app.app_state.fleet_results.table_mut(),
            |app: &DesktopApp| app.app_state.fleet_results.rows().len(),
            |app: &DesktopApp, index| {
                Cow::Owned(
                    app.app_state.fleet_results.rows()[index]
                        .host_id
                        .0
                        .to_string(),
                )
            },
        )
        .key("vard-fleet-results-table")
        .column(TableColumn::new("host", "主机").flex(1.0).min(130.0))
        .column(TableColumn::new("status", "状态").width(52.0).min(48.0))
        .column(TableColumn::new("exit", "退出").width(52.0).min(48.0))
        .column(TableColumn::new("elapsed", "耗时").width(52.0).min(48.0))
        .column(TableColumn::new("action", "操作").width(56.0).min(52.0))
        .cell(move |app: &DesktopApp, index, col_id| {
            let Some(result) = app.app_state.fleet_results.rows().get(index) else {
                return Cell::text("");
            };
            match col_id {
                "host" => {
                    let env_badge =
                        EnvironmentTokens::badge_for(result.environment, cell_tokens.dark);
                    Cell::el(
                        row()
                            .w_full()
                            .min_w(0.0)
                            .gap(5.0)
                            .items_center()
                            .child(el().size(6.0, 6.0).radius(3.0).fill(env_badge.dot))
                            .child(
                                text(result.host_label.clone())
                                    .key(format!("vard-fleet-result-host-{}", result.host_id.0))
                                    .font(TextStyle::new(11.0, 500.0))
                                    .color(cell_tokens.terminal_fg)
                                    .truncate()
                                    .shrink(),
                            ),
                    )
                }
                "status" => {
                    let (label, color) = match result.status {
                        app_kernel::FleetRunStatus::Queued => ("排队", cell_tokens.fg_muted),
                        app_kernel::FleetRunStatus::Running => ("执行", cell_tokens.fg_secondary),
                        app_kernel::FleetRunStatus::Succeeded => ("成功", cell_tokens.ok_fg),
                        app_kernel::FleetRunStatus::Failed => ("失败", cell_tokens.err_fg),
                        app_kernel::FleetRunStatus::TimedOut => ("超时", cell_tokens.warn_fg),
                        app_kernel::FleetRunStatus::Cancelled => ("取消", cell_tokens.fg_muted),
                    };
                    Cell::text(label).color(color)
                }
                "exit" => {
                    let (label, color) = match result.exit_code {
                        Some(0) => ("0".to_owned(), cell_tokens.fg_secondary),
                        Some(code) => (code.to_string(), cell_tokens.err_fg),
                        None => ("—".to_owned(), cell_tokens.fg_muted),
                    };
                    Cell::text(label).mono().color(color)
                }
                "elapsed" => Cell::text(if result.elapsed_ms >= 1_000 {
                    format!("{:.1}s", result.elapsed_ms as f64 / 1_000.0)
                } else {
                    format!("{}ms", result.elapsed_ms)
                })
                .mono()
                .color(cell_tokens.fg_muted),
                "action"
                    if matches!(
                        result.status,
                        app_kernel::FleetRunStatus::Queued | app_kernel::FleetRunStatus::Running
                    ) =>
                {
                    let host_id = result.host_id;
                    Cell::el(
                        el().key(format!("vard-fleet-cancel-{}", host_id.0))
                            .role("button")
                            .label("取消该主机")
                            .h(22.0)
                            .px(6.0)
                            .radius(4.0)
                            .items_center()
                            .justify_center()
                            .fill(cell_tokens.chrome_bg)
                            .border(1.0, cell_tokens.border_hairline)
                            .hover_fill(cell_tokens.hover_bg)
                            .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                                app.dispatch_input(
                                    TickInput::Command(AppCommand::CancelFleetHost { host_id }),
                                    tx,
                                );
                            })
                            .child(
                                text("取消")
                                    .font(TextStyle::new(10.5, 500.0))
                                    .color(cell_tokens.fg_secondary),
                            ),
                    )
                }
                "action" => {
                    let host_id = result.host_id;
                    Cell::el(
                        el().key(format!("vard-fleet-diff-select-{}", host_id.0))
                            .role("button")
                            .label("选择对比主机")
                            .h(22.0)
                            .px(6.0)
                            .radius(4.0)
                            .items_center()
                            .justify_center()
                            .fill(cell_tokens.chrome_bg)
                            .border(1.0, cell_tokens.border_hairline)
                            .hover_fill(cell_tokens.hover_bg)
                            .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                                app.app_state.fleet_results.choose_diff_host(host_id);
                                tx.instant();
                            })
                            .child(
                                text("对比")
                                    .font(TextStyle::new(10.5, 600.0))
                                    .color(cell_tokens.switch_on_bg),
                            ),
                    )
                }
                _ => Cell::text(""),
            }
        })
        .on_select(|app: &mut DesktopApp, row_id, tx| {
            if let Ok(id) = row_id.parse::<u64>() {
                app.app_state
                    .fleet_results
                    .toggle_output(app_kernel::HostId(id));
                tx.instant();
            }
        })
        .build(app, &table_tokens.kit)
        .grow(1.0)
        .min_h(118.0);
        let table_frame = col()
            .w_full()
            .grow(1.0)
            .min_h(118.0)
            .radius(8.0)
            .fill(tokens.surface_bg)
            .border(1.0, tokens.border_hairline)
            .clip_soft(8.0)
            .child(results_table);

        let rows = app.app_state.fleet_results.rows();
        let mut list = col()
            .w_full()
            .grow(1.0)
            .min_h(0.0)
            .gap(6.0)
            .px(10.0)
            .pb(8.0)
            .child(
                row()
                    .w_full()
                    .items_center()
                    .gap(6.0)
                    .child(
                        text("执行结果")
                            .font(TextStyle::new(12.0, 600.0))
                            .color(tokens.terminal_fg),
                    )
                    .child(spacer())
                    .child(
                        text(format!("{} 台", rows.len()))
                            .font(TextStyle::new(10.0, 400.0))
                            .color(tokens.fg_muted),
                    ),
            )
            .child(table_frame);

        let mut extras: Vec<El> = Vec::new();
        for result in rows {
            if !app.app_state.fleet_results.output_expanded(result.host_id) {
                continue;
            }
            let env_badge = EnvironmentTokens::badge_for(result.environment, tokens.dark);
            let mut output_card = col()
                .key(format!("vard-fleet-output-{}", result.host_id.0))
                .w_full()
                .gap(3.0)
                .px(9.0)
                .py(7.0)
                .radius(6.0)
                .fill(tokens.chrome_bg)
                .border(1.0, tokens.border_hairline)
                .child(
                    row()
                        .w_full()
                        .gap(5.0)
                        .items_center()
                        .child(el().size(6.0, 6.0).radius(3.0).fill(env_badge.dot))
                        .child(
                            text(result.host_label.clone())
                                .font(TextStyle::new(11.0, 500.0))
                                .color(tokens.terminal_fg),
                        )
                        .child(spacer())
                        .child(
                            text(if result.stdout_truncated {
                                "标准输出 · 已截断"
                            } else {
                                "标准输出"
                            })
                            .font(TextStyle::new(9.5, 400.0))
                            .color(tokens.fg_muted),
                        ),
                )
                .child(
                    text(if result.stdout.is_empty() {
                        "（无输出）".to_owned()
                    } else {
                        result.stdout.clone()
                    })
                    .font(TextStyle::new(10.0, 400.0).mono().lh(15.0))
                    .color(tokens.terminal_fg)
                    .w_full()
                    .wrap(),
                );
            if !result.stderr.is_empty() {
                output_card = output_card.child(
                    text(if result.stderr_truncated {
                        "错误输出 · 已截断"
                    } else {
                        "错误输出"
                    })
                    .font(TextStyle::new(9.5, 500.0))
                    .color(tokens.fg_muted),
                );
                output_card = output_card.child(
                    text(result.stderr.clone())
                        .font(TextStyle::new(10.0, 400.0).mono().lh(15.0))
                        .color(tokens.err_fg)
                        .w_full()
                        .wrap(),
                );
            }
            extras.push(output_card);
        }
        let mut has_diff = false;
        if let Some(anchor) = app.app_state.fleet_results.diff_anchor() {
            let anchor_label = rows
                .iter()
                .find(|row| row.host_id == anchor)
                .map(|row| row.host_label.clone())
                .unwrap_or_else(|| format!("主机 #{}", anchor.0));
            extras.push(
                row()
                    .key("vard-fleet-diff-anchor-hint")
                    .w_full()
                    .items_center()
                    .gap(6.0)
                    .px(9.0)
                    .py(6.0)
                    .radius(6.0)
                    .fill(tokens.chrome_bg)
                    .border(1.0, tokens.border_hairline)
                    .child(
                        text(format!(
                            "已选定对比基准：{anchor_label}，请点击另一台主机的「对比」完成差异对比"
                        ))
                        .font(TextStyle::new(10.5, 400.0))
                        .color(tokens.fg_secondary)
                        .grow(1.0)
                        .min_w(0.0)
                        .wrap(),
                    ),
            );
        }
        if let Some((left, right)) = app.app_state.fleet_results.diff_pair()
            && left != right
        {
            has_diff = true;
            let left_label = rows
                .iter()
                .find(|row| row.host_id == left)
                .map(|row| row.host_label.clone())
                .unwrap_or_else(|| format!("主机 #{}", left.0));
            let right_label = rows
                .iter()
                .find(|row| row.host_id == right)
                .map(|row| row.host_label.clone())
                .unwrap_or_else(|| format!("主机 #{}", right.0));
            let diff_view = DiffView::new(
                |app: &DesktopApp| app.app_state.fleet_results.diff_state(),
                |app: &mut DesktopApp| app.app_state.fleet_results.diff_state_mut(),
            )
            .key("vard-fleet-diff-view")
            .build(app, &tokens.kit);
            let diff_mode = app.app_state.fleet_results.diff_mode();
            extras.push(
                col()
                    .w_full()
                    .h(220.0)
                    .gap(6.0)
                    .px(9.0)
                    .py(8.0)
                    .radius(6.0)
                    .fill(tokens.chrome_bg)
                    .border(1.0, tokens.border_hairline)
                    .child(
                        row()
                            .w_full()
                            .items_center()
                            .gap(6.0)
                            .child(
                                text(format!("差异对比 · {left_label} 与 {right_label}"))
                                    .font(TextStyle::new(11.0, 500.0))
                                    .color(tokens.terminal_fg)
                                    .grow(1.0)
                                    .min_w(0.0)
                                    .truncate(),
                            )
                            .child(
                                el().key("vard-fleet-diff-mode")
                                    .role("button")
                                    .label("切换差异视图")
                                    .h(24.0)
                                    .px(7.0)
                                    .radius(5.0)
                                    .items_center()
                                    .fill(tokens.active_bg)
                                    .border(1.0, tokens.border_strong)
                                    .hover_fill(tokens.hover_bg)
                                    .on_press(|app: &mut DesktopApp, tx: &mut Tx| {
                                        app.app_state.fleet_results.toggle_diff_mode();
                                        tx.instant();
                                    })
                                    .child(
                                        text(match diff_mode {
                                            rune_kit::diff::DiffMode::Split => "并排",
                                            rune_kit::diff::DiffMode::Unified => "统一",
                                        })
                                        .font(TextStyle::new(10.5, 500.0))
                                        .color(tokens.terminal_fg),
                                    ),
                            ),
                    )
                    .child(diff_view),
            );
        }
        if !extras.is_empty() {
            let mut extras_col = col()
                .key("vard-fleet-results-details")
                .w_full()
                .max_h(if has_diff { 230.0 } else { 140.0 })
                .gap(6.0)
                .scroll(ScrollSpec {
                    stick_bottom: false,
                });
            for extra in extras {
                extras_col = extras_col.child(extra);
            }
            list = list.child(extras_col);
        }
        list
    };

    col()
        .w_full()
        .h_full()
        .min_w(0.0)
        .min_h(0.0)
        .fill(tokens.chrome_bg)
        .child(controls)
        .child(results_area)
}

pub(crate) fn build_fleet_confirm_overlay(
    app: &DesktopApp,
    tokens: &EnvironmentTokens,
    overlays: &mut Vec<El>,
) {
    let Some(request) = app.app_state.fleet_ui.pending_request.as_ref() else {
        return;
    };
    let mut host_rows = col().w_full().gap(3.0);
    for target in &request.targets {
        let is_prod = target.environment == Environment::Prod;
        let is_protected = target.protected && !is_prod;
        let affected = request
            .preflight
            .affected_hosts
            .iter()
            .any(|label| label == &target.host_label);
        let bg = if is_prod {
            tokens.err_bg
        } else if is_protected || affected {
            tokens.warn_bg
        } else {
            tokens.surface_bg
        };
        let fg = if is_prod {
            tokens.err_fg
        } else if is_protected || affected {
            tokens.warn_fg
        } else {
            tokens.fg_secondary
        };
        let env_label = match target.environment {
            Environment::Dev => "开发环境",
            Environment::Staging => "预发环境",
            Environment::Prod => "生产环境 · 高危",
        };
        host_rows = host_rows.child(
            row()
                .key(format!("vard-fleet-confirm-host-{}", target.host_id.0))
                .w_full()
                .px(8.0)
                .py(5.0)
                .radius(4.0)
                .gap(8.0)
                .items_center()
                .fill(bg)
                .child(
                    text(target.host_label.clone())
                        .grow(1.0)
                        .min_w(0.0)
                        .color(fg),
                )
                .child(text(env_label).color(fg)),
        );
    }
    let card = col()
        .key("vard-fleet-confirm-modal")
        .w(520.0)
        .max_w(520.0)
        .max_h(620.0)
        .radius(12.0)
        .fill(tokens.elevated_bg)
        .border(1.0, tokens.border_strong)
        .clip_soft(12.0)
        .child(
            col()
                .w_full()
                .shrink()
                .gap(6.0)
                .px(16.0)
                .py(14.0)
                .child(
                    text("批量执行需要二次确认")
                        .font(TextStyle::new(14.0, 600.0))
                        .color(tokens.terminal_fg),
                )
                .child(
                    text(format!(
                        "高危防护检测到风险：{}",
                        request
                            .preflight
                            .reason
                            .as_deref()
                            .unwrap_or("批次包含生产或受保护主机")
                    ))
                    .color(tokens.fg_secondary)
                    .w_full()
                    .wrap(),
                ),
        )
        .child(el().w_full().h(1.0).fill(tokens.border_hairline))
        .child(
            col()
                .key("vard-fleet-confirm-body")
                .w_full()
                .max_h(360.0)
                .gap(8.0)
                .px(16.0)
                .py(10.0)
                .scroll(ScrollSpec {
                    stick_bottom: false,
                })
                .child(
                    text(format!(
                        "将向全部 {} 台主机发送同一命令，生产与受保护主机已高亮：",
                        request.targets.len()
                    ))
                    .color(tokens.fg_secondary)
                    .w_full()
                    .wrap(),
                )
                .child(host_rows)
                .child(
                    text(format!("命令：{}", request.command))
                        .font(TextStyle::new(11.0, 400.0).mono())
                        .color(tokens.terminal_fg)
                        .w_full()
                        .wrap(),
                ),
        )
        .child(el().w_full().h(1.0).fill(tokens.border_hairline))
        .child(
            row()
                .w_full()
                .shrink()
                .gap(8.0)
                .justify_end()
                .px(16.0)
                .py(12.0)
                .child(
                    el().key("vard-fleet-confirm-cancel")
                        .role("button")
                        .label("取消批量执行")
                        .px(10.0)
                        .py(6.0)
                        .radius(5.0)
                        .fill(tokens.chrome_bg)
                        .on_press(TxHandler::new(|app: &mut DesktopApp, tx: &mut Tx| {
                            app.dispatch_input(
                                TickInput::Command(AppCommand::CancelFleetBatch),
                                tx,
                            );
                        }))
                        .child(text("取消").color(tokens.fg_secondary)),
                )
                .child(
                    el().key("vard-fleet-confirm-ok")
                        .role("button")
                        .label("确认并启动批量执行")
                        .px(10.0)
                        .py(6.0)
                        .radius(5.0)
                        .fill(tokens.err_bg)
                        .on_press(TxHandler::new(|app: &mut DesktopApp, tx: &mut Tx| {
                            app.dispatch_input(
                                TickInput::Command(AppCommand::ConfirmFleetBatch),
                                tx,
                            );
                        }))
                        .child(text("确认并启动").color(tokens.err_fg)),
                ),
        );
    ui_overlays::push_centered_modal_opts(
        "vard-fleet-confirm",
        card,
        tokens,
        false,
        |app: &mut DesktopApp, tx: &mut Tx| {
            app.dispatch_input(TickInput::Command(AppCommand::CancelFleetBatch), tx);
        },
        overlays,
    );
}

fn open_fleet_export_save_dialog(app: &mut DesktopApp, format: FleetReportFormat, tx: &mut Tx) {
    let (extension, title) = match format {
        FleetReportFormat::Json => ("json", "导出批量执行 JSON 报告"),
        FleetReportFormat::Csv => ("csv", "导出批量执行 CSV 报告"),
        FleetReportFormat::Markdown => ("md", "导出批量执行 Markdown 报告"),
    };
    let options = rune::FileDialogOptions {
        title: title.to_owned(),
        file_name: Some(format!("vard-fleet-report.{extension}")),
        ..Default::default()
    }
    .filter("批量执行报告", &[extension])
    .add_to_recent(false);
    let rows = app.app_state.fleet_results.rows().to_vec();
    tx.save_file::<DesktopApp>(options, move |app, result, tx| {
        if !app.app_state.vault_status.lock_state.is_unlocked() {
            return;
        }
        match result {
            Ok(Some(mut path)) => {
                if path.extension().and_then(|ext| ext.to_str()) != Some(extension) {
                    path.set_extension(extension);
                }
                let wake = app.host.wake_callback();
                app.app_state.fleet_ui.export =
                    Some(FleetReportExport::export(&rows, path, format, wake));
                app.app_state.fleet_ui.notice = Some("正在后台导出批量执行报告…".to_owned());
                tx.instant();
            }
            Ok(None) => {}
            Err(_) => {
                app.app_state.fleet_ui.notice = Some("无法打开保存对话框，请稍后重试。".to_owned());
                tx.instant();
            }
        }
    });
}
