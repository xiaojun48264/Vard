//! Fleet Batch Run view model and background report/diff adapters.

use std::path::PathBuf;

use app_kernel::{FleetHostResult, fleet_results_csv, fleet_results_json, fleet_results_markdown};
use crossbeam_channel::{Receiver, bounded};

#[derive(Clone, Debug, Default)]
pub struct FleetResultsModel {
    rows: Vec<FleetHostResult>,
    expanded: std::collections::BTreeSet<u64>,
    diff_pair: Option<(u64, u64)>,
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
}

pub struct FleetReportExport {
    pub rx: Receiver<Result<PathBuf, String>>,
}

impl FleetReportExport {
    pub fn export(rows: &[FleetHostResult], path: PathBuf, format: FleetReportFormat) -> Self {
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
