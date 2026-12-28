//! Headless multi-Host Fleet Batch Run domain contracts.
//!
//! The module is deliberately UI and transport independent.  It owns selection,
//! Snippet expansion, result projections, and report formatting so the desktop
//! shell can keep network and file work outside the Rune thread.

use std::collections::BTreeSet;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::{Environment, GroupId, HostId, HostSummary, SnippetSummary};

pub const DEFAULT_FLEET_MAX_CONCURRENCY: usize = 8;
pub const MAX_FLEET_MAX_CONCURRENCY: usize = 16;
pub const DEFAULT_FLEET_TIMEOUT: Duration = Duration::from_secs(30);
pub const DEFAULT_FLEET_OUTPUT_LIMIT: usize = 256 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FleetDangerPreflight {
    pub requires_confirmation: bool,
    pub confirmed: bool,
    pub affected_hosts: Vec<String>,
    pub reason: Option<String>,
}

impl FleetDangerPreflight {
    /// Conservative transport-layer fallback preflight. It intentionally does not duplicate the
    /// **Danger Guard** rule engine: headless/transport callers that have not run the shared
    /// plugin-backed Danger Guard pipeline (`apps/desktop`) fail closed and require explicit human
    /// confirmation listing every selected **Host**.
    pub fn evaluate(
        command: &str,
        targets: impl IntoIterator<Item = (String, Environment, bool)>,
    ) -> Self {
        let mut affected_hosts = Vec::new();
        for (label, _environment, _is_protected) in targets {
            if !affected_hosts.contains(&label) {
                affected_hosts.push(label);
            }
        }
        let requires_confirmation = !command.trim().is_empty() && !affected_hosts.is_empty();
        Self {
            requires_confirmation,
            confirmed: false,
            affected_hosts,
            reason: requires_confirmation
                .then(|| "批量执行需先完成命令防护检查并由人工确认".to_owned()),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FleetHostSelector {
    pub group_id: Option<GroupId>,
    pub environment: Option<Environment>,
    pub search: Option<String>,
}

impl FleetHostSelector {
    pub fn matches(&self, host: &HostSummary) -> bool {
        if self.group_id.is_some() && self.group_id != host.group_id {
            return false;
        }
        if self.environment.is_some() && self.environment != Some(host.environment) {
            return false;
        }
        let Some(search) = self
            .search
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return true;
        };
        let needle = search.to_ascii_lowercase();
        [
            host.alias.as_str(),
            host.label.as_str(),
            host.hostname.as_str(),
            host.user.as_deref().unwrap_or_default(),
        ]
        .into_iter()
        .any(|value| value.to_ascii_lowercase().contains(&needle))
            || host
                .tags
                .iter()
                .any(|tag| tag.to_ascii_lowercase().contains(&needle))
            || host
                .jump_chain
                .iter()
                .any(|hop| hop.to_ascii_lowercase().contains(&needle))
    }
}

pub fn select_fleet_hosts<'a>(
    hosts: &'a [HostSummary],
    selector: &FleetHostSelector,
) -> Vec<&'a HostSummary> {
    hosts.iter().filter(|host| selector.matches(host)).collect()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FleetCommand {
    pub command: String,
    pub snippet_id: Option<crate::SnippetId>,
}

impl FleetCommand {
    pub fn ad_hoc(command: impl Into<String>) -> Self {
        Self {
            command: command.into(),
            snippet_id: None,
        }
    }

    pub fn from_snippet(
        snippet: &SnippetSummary,
        variables: &[(String, String)],
    ) -> Result<Self, String> {
        let command = expand_snippet_variables(&snippet.body, variables)?;
        Ok(Self {
            command,
            snippet_id: Some(snippet.id),
        })
    }
}

pub fn expand_snippet_variables(
    body: &str,
    variables: &[(String, String)],
) -> Result<String, String> {
    let mut output = body.to_owned();
    let known: BTreeSet<&str> = variables.iter().map(|(key, _)| key.as_str()).collect();
    let mut cursor = 0;
    while let Some(relative) = output[cursor..].find("{{") {
        let start = cursor + relative;
        let Some(end_relative) = output[start + 2..].find("}}") else {
            return Err("Snippet 变量缺少结束标记".to_owned());
        };
        let end = start + 2 + end_relative;
        let key = output[start + 2..end].trim();
        if key.is_empty() || !known.contains(key) {
            return Err(format!("缺少 Snippet 变量：{key}"));
        }
        let value = variables
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value.as_str())
            .unwrap_or_default();
        output.replace_range(start..end + 2, value);
        cursor = start + value.len();
    }
    Ok(output)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum FleetRunStatus {
    Queued,
    Running,
    Succeeded,
    Failed,
    TimedOut,
    Cancelled,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetHostResult {
    pub host_id: HostId,
    pub host_label: String,
    pub environment: Environment,
    pub status: FleetRunStatus,
    pub exit_code: Option<u32>,
    pub elapsed_ms: u128,
    pub stdout: String,
    pub stderr: String,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
}

impl FleetHostResult {
    pub fn redacted(mut self) -> Self {
        self.stdout = redact_report_text(&self.stdout);
        self.stderr = redact_report_text(&self.stderr);
        self
    }
}

pub fn redact_report_text(value: &str) -> String {
    value
        .lines()
        .map(|line| {
            let lower = line.to_ascii_lowercase();
            if [
                "password",
                "passphrase",
                "token",
                "secret",
                "private_key",
                "authorization",
            ]
            .iter()
            .any(|key| lower.contains(key))
            {
                "[已脱敏]".to_owned()
            } else {
                line.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

pub fn fleet_results_json(results: &[FleetHostResult]) -> Result<String, serde_json::Error> {
    serde_json::to_string_pretty(
        &results
            .iter()
            .cloned()
            .map(FleetHostResult::redacted)
            .collect::<Vec<_>>(),
    )
}

pub fn fleet_results_csv(results: &[FleetHostResult]) -> String {
    let mut out = String::from("host,environment,status,exit_code,elapsed_ms,stdout,stderr\n");
    for result in results.iter().cloned().map(FleetHostResult::redacted) {
        out.push_str(&format!(
            "{},{:?},{:?},{},{},\"{}\",\"{}\"\n",
            csv_escape(&result.host_label),
            result.environment,
            result.status,
            result
                .exit_code
                .map_or_else(String::new, |code| code.to_string()),
            result.elapsed_ms,
            csv_escape(&result.stdout),
            csv_escape(&result.stderr),
        ));
    }
    out
}

pub fn fleet_results_markdown(results: &[FleetHostResult]) -> String {
    let redacted: Vec<FleetHostResult> = results
        .iter()
        .cloned()
        .map(FleetHostResult::redacted)
        .collect();
    let mut out =
        String::from("| Host | Environment | 状态 | 退出码 | 耗时 |\n|---|---|---|---:|---:|\n");
    for result in &redacted {
        out.push_str(&format!(
            "| {} | {:?} | {:?} | {} | {} ms |\n",
            result.host_label,
            result.environment,
            result.status,
            result
                .exit_code
                .map_or_else(|| "—".to_owned(), |code| code.to_string()),
            result.elapsed_ms,
        ));
    }
    for result in &redacted {
        out.push_str(&format!("\n### {}\n\n", result.host_label));
        out.push_str("```text\n");
        out.push_str(&result.stdout);
        if !result.stdout.ends_with('\n') && !result.stdout.is_empty() {
            out.push('\n');
        }
        out.push_str("```\n");
        if !result.stderr.is_empty() {
            out.push_str("\n**stderr**\n\n```text\n");
            out.push_str(&result.stderr);
            if !result.stderr.ends_with('\n') {
                out.push('\n');
            }
            out.push_str("```\n");
        }
    }
    out
}

fn csv_escape(value: &str) -> String {
    value.replace('"', "\"\"").replace(['\r', '\n'], " ")
}
