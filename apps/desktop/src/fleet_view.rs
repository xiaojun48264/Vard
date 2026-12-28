//! Fleet Batch Run view model and background report/diff adapters.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::time::Duration;

use app_kernel::{
    DEFAULT_FLEET_OUTPUT_LIMIT, DEFAULT_FLEET_TIMEOUT, Environment, FleetHostResult,
    FleetHostSelector, GroupId, HostId, HostSummary, MAX_FLEET_MAX_CONCURRENCY, SnippetId,
    SnippetSummary, expand_snippet_variables, fleet_results_csv, fleet_results_json,
    fleet_results_markdown,
};
use crossbeam_channel::{Receiver, bounded};
use rune::TextEdit;
use rune_kit::TableState;
use rune_kit::diff::{DiffMode, DiffState, FileDiff};

pub struct FleetResultsModel {
    rows: Vec<FleetHostResult>,
    expanded: std::collections::BTreeSet<u64>,
    diff_pair: Option<(u64, u64)>,
    diff_mode: DiffMode,
    diff_state: DiffState,
    table: TableState,
}

impl std::fmt::Debug for FleetResultsModel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FleetResultsModel")
            .field("rows", &self.rows.len())
            .field("expanded", &self.expanded)
            .field("diff_pair", &self.diff_pair)
            .finish()
    }
}

impl Default for FleetResultsModel {
    fn default() -> Self {
        Self {
            rows: Vec::new(),
            expanded: std::collections::BTreeSet::new(),
            diff_pair: None,
            diff_mode: DiffMode::Split,
            diff_state: DiffState::default(),
            table: TableState::new().key("vard-fleet-results-table"),
        }
    }
}

impl FleetResultsModel {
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
    pub fn toggle_output(&mut self, host_id: u64) {
        if !self.expanded.insert(host_id) {
            self.expanded.remove(&host_id);
        }
    }
    pub fn output_expanded(&self, host_id: u64) -> bool {
        self.expanded.contains(&host_id)
    }
    pub fn set_diff_pair(&mut self, left: u64, right: u64) {
        self.diff_pair = Some((left, right));
        if let (Some(left), Some(right)) = (
            self.rows.iter().find(|row| row.host_id.0 == left),
            self.rows.iter().find(|row| row.host_id.0 == right),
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
        match self.diff_pair {
            Some((left, _)) if left != host_id.0 => self.set_diff_pair(left, host_id.0),
            _ => self.diff_pair = Some((host_id.0, host_id.0)),
        }
    }
    pub fn diff_text(&self) -> Option<(String, String)> {
        let (left, right) = self.diff_pair?;
        Some((
            self.rows
                .iter()
                .find(|row| row.host_id.0 == left)?
                .stdout
                .clone(),
            self.rows
                .iter()
                .find(|row| row.host_id.0 == right)?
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

    pub fn diff_pair(&self) -> Option<(u64, u64)> {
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

#[derive(Debug)]
pub struct FleetUiState {
    pub filter_edit: TextEdit,
    pub command_edit: TextEdit,
    pub concurrency_edit: TextEdit,
    pub timeout_secs_edit: TextEdit,
    pub output_kib_edit: TextEdit,
    pub environment_filter: Option<Environment>,
    pub group_filter: Option<GroupId>,
    pub selected_hosts: BTreeSet<HostId>,
    pub selected_snippet: Option<SnippetId>,
    pub snippet_variables: Vec<(String, TextEdit)>,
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
            environment_filter: None,
            group_filter: None,
            selected_hosts: BTreeSet::new(),
            selected_snippet: None,
            snippet_variables: Vec::new(),
            pending_request: None,
            export: None,
            notice: None,
        }
    }
}

impl FleetUiState {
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
            .map_err(|_| "单 Host 超时时间必须是正整数（秒）。".to_owned())?;
        if !(1..=3600).contains(&timeout_secs) {
            return Err("单 Host 超时时间需在 1–3600 秒之间。".to_owned());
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
        self.snippet_variables = template_variables(&snippet.body)
            .into_iter()
            .map(|name| (name, TextEdit::default()))
            .collect();
        self.notice = None;
    }

    pub fn clear_snippet(&mut self) {
        self.selected_snippet = None;
        self.snippet_variables.clear();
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

fn template_variables(body: &str) -> Vec<String> {
    let mut names = Vec::new();
    let mut cursor = 0;
    while let Some(relative) = body[cursor..].find("{{") {
        let start = cursor + relative;
        let Some(end_relative) = body[start + 2..].find("}}") else {
            break;
        };
        let end = start + 2 + end_relative;
        let name = body[start + 2..end].trim();
        if !name.is_empty() && !names.iter().any(|existing| existing == name) {
            names.push(name.to_owned());
        }
        cursor = end + 2;
    }
    names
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
                        fleet_results_json(&rows).map_err(|err| err.to_string())
                    }
                    FleetReportFormat::Csv => Ok(fleet_results_csv(&rows)),
                    FleetReportFormat::Markdown => Ok(fleet_results_markdown(&rows)),
                };
                let result = text.and_then(|text| {
                    std::fs::write(&path, text)
                        .map(|_| path)
                        .map_err(|err| err.to_string())
                });
                let _ = tx.send(result);
                wake();
            });
        Self { rx }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FleetReportFormat {
    Json,
    Csv,
    Markdown,
}
