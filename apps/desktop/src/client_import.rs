//! Local one-click importer UI state, off-UI-thread parser worker, and preview modal for
//! migrating **Hosts** / groups / **Tunnels** from **Xshell** and **FinalShell** into the **Vault**.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread::{self, JoinHandle};

use app_kit::{EnvironmentTokens, icons};
use crossbeam_channel::{Receiver, Sender, TrySendError, bounded};
use parking_lot::Mutex;
use rune::{El, ScrollSpec, TextStyle, Tx, col, el, icon, row, spacer, text};
use rune_kit::Spinner;
use vault_core::{
    ClientImportApplySummary, ClientImportConflictPolicy, ClientImportReport, ClientImportSource,
    ImportCredentialStatus, ImportedHost, TunnelKind, parse_client_import_directory,
};

use crate::DesktopApp;

const CLIENT_IMPORT_JOB_QUEUE_CAPACITY: usize = 4;
const CLIENT_IMPORT_RESULT_QUEUE_CAPACITY: usize = 8;

pub const CLIENT_IMPORT_MODAL_KEY: &str = "vard-client-import-modal";
pub const CLIENT_IMPORT_BODY_SCROLL_KEY: &str = "vard-client-import-body-scroll";
pub const CLIENT_IMPORT_BUSY_KEY: &str = "vard-client-import-busy";
pub const CLIENT_IMPORT_ERROR_KEY: &str = "vard-client-import-error";
pub const CLIENT_IMPORT_SUMMARY_KEY: &str = "vard-client-import-summary";
pub const CLIENT_IMPORT_EMPTY_KEY: &str = "vard-client-import-empty";
pub const CLIENT_IMPORT_DUPLICATES_KEY: &str = "vard-client-import-duplicates";
pub const CLIENT_IMPORT_CANCEL_BTN_KEY: &str = "vard-client-import-cancel-btn";
pub const CLIENT_IMPORT_CONFIRM_BTN_KEY: &str = "vard-client-import-confirm-btn";
pub const CLIENT_IMPORT_POLICY_SKIP_KEY: &str = "vard-client-import-policy-skip";
pub const CLIENT_IMPORT_POLICY_RENAME_KEY: &str = "vard-client-import-policy-rename";
pub const CLIENT_IMPORT_POLICY_MERGE_KEY: &str = "vard-client-import-policy-merge";
pub const SETTINGS_CLIENT_IMPORT_XSHELL_BTN_KEY: &str = "settings-client-import-xshell-btn";
pub const SETTINGS_CLIENT_IMPORT_FINALSHELL_BTN_KEY: &str = "settings-client-import-finalshell-btn";
pub const SETTINGS_CLIENT_IMPORT_CARD_KEY: &str = "settings-client-import-card";

pub fn client_import_host_row_key(index: usize) -> String {
    format!("vard-client-import-host-{index}")
}

pub fn client_import_policy_key(policy: ClientImportConflictPolicy) -> &'static str {
    match policy {
        ClientImportConflictPolicy::SkipDuplicate => CLIENT_IMPORT_POLICY_SKIP_KEY,
        ClientImportConflictPolicy::RenameImported => CLIENT_IMPORT_POLICY_RENAME_KEY,
        ClientImportConflictPolicy::MergeUpdate => CLIENT_IMPORT_POLICY_MERGE_KEY,
    }
}

/// Result delivered from the background parser thread to UI `Ingest`.
#[derive(Clone, Debug)]
pub struct ClientImportParseOutcome {
    pub source: ClientImportSource,
    pub root_dir: PathBuf,
    pub report: Option<ClientImportReport>,
    pub error: Option<String>,
}

enum ClientImportJob {
    Parse {
        source: ClientImportSource,
        root_dir: PathBuf,
    },
    Shutdown,
}

struct ClientImportWorker {
    tx_jobs: Option<Sender<ClientImportJob>>,
    rx_outcomes: Receiver<ClientImportParseOutcome>,
    handle: Option<JoinHandle<()>>,
}

impl ClientImportWorker {
    fn spawn(waker_slot: Arc<Mutex<Option<rune::Waker>>>) -> Self {
        let (tx_jobs, rx_jobs) = bounded::<ClientImportJob>(CLIENT_IMPORT_JOB_QUEUE_CAPACITY);
        let (tx_outcomes, rx_outcomes) =
            bounded::<ClientImportParseOutcome>(CLIENT_IMPORT_RESULT_QUEUE_CAPACITY);
        let handle = thread::Builder::new()
            .name("vard-client-import".to_owned())
            .spawn(move || {
                while let Ok(job) = rx_jobs.recv() {
                    match job {
                        ClientImportJob::Parse { source, root_dir } => {
                            let report = parse_client_import_directory(source, &root_dir);
                            let outcome = ClientImportParseOutcome {
                                source,
                                root_dir,
                                report: Some(report),
                                error: None,
                            };
                            let _ = tx_outcomes.try_send(outcome);
                            if let Some(waker) = waker_slot.lock().as_ref() {
                                waker();
                            }
                        }
                        ClientImportJob::Shutdown => break,
                    }
                }
            })
            .expect("failed to spawn vard-client-import thread");
        Self {
            tx_jobs: Some(tx_jobs),
            rx_outcomes,
            handle: Some(handle),
        }
    }
}

impl Drop for ClientImportWorker {
    fn drop(&mut self) {
        if let Some(tx) = self.tx_jobs.take() {
            let _ = tx.try_send(ClientImportJob::Shutdown);
            drop(tx);
        }
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

/// Off-UI-thread local legacy client parser runtime owned by `DesktopHost`.
pub struct ClientImportRuntime {
    worker: ClientImportWorker,
}

impl ClientImportRuntime {
    pub fn new(waker_slot: Arc<Mutex<Option<rune::Waker>>>) -> Self {
        Self {
            worker: ClientImportWorker::spawn(waker_slot),
        }
    }

    /// Submits a non-blocking background parse request (bounded queue, never blocks UI thread).
    pub fn submit_parse(
        &self,
        source: ClientImportSource,
        root_dir: PathBuf,
    ) -> Result<(), String> {
        let Some(tx) = self.worker.tx_jobs.as_ref() else {
            return Err("本地导入解析线程已停止。".to_owned());
        };
        match tx.try_send(ClientImportJob::Parse { source, root_dir }) {
            Ok(()) => Ok(()),
            Err(TrySendError::Full(_)) => Err("已有导入解析任务正在排队，请稍后重试。".to_owned()),
            Err(TrySendError::Disconnected(_)) => Err("本地导入解析线程已停止。".to_owned()),
        }
    }

    /// Non-blocking drain of completed parse outcomes for `phase_ingest`.
    pub fn drain_outcomes(&self) -> Vec<ClientImportParseOutcome> {
        let mut outcomes = Vec::new();
        while let Ok(outcome) = self.worker.rx_outcomes.try_recv() {
            outcomes.push(outcome);
        }
        outcomes
    }
}

/// Tick input for the local client import modal workflow.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClientImportInput {
    StartParse {
        source: ClientImportSource,
        root_dir: PathBuf,
    },
    SetPolicy(ClientImportConflictPolicy),
    ConfirmApply,
    Cancel,
}

/// UI state for the local client importer preview / conflict-resolution modal.
#[derive(Debug, Default)]
pub struct ClientImportUiState {
    pub open: bool,
    pub busy: bool,
    pub source: Option<ClientImportSource>,
    pub root_dir: Option<String>,
    pub policy: ClientImportConflictPolicy,
    pub report: Option<ClientImportReport>,
    pub existing_aliases: HashSet<String>,
    pub error: Option<String>,
    pub notice: Option<String>,
    pub last_summary: Option<ClientImportApplySummary>,
}

impl ClientImportUiState {
    pub fn is_open(&self) -> bool {
        self.open
    }

    pub fn open_scanning(&mut self, source: ClientImportSource, root_dir: &Path) {
        *self = Self {
            open: true,
            busy: true,
            source: Some(source),
            root_dir: Some(root_dir.to_string_lossy().into_owned()),
            ..Self::default()
        };
    }

    pub fn close(&mut self) {
        self.open = false;
        self.busy = false;
        self.report = None;
        self.error = None;
    }

    /// Clears all import modal state, cached Vault aliases, and notices on **Vault** lock.
    pub fn reset_on_vault_lock(&mut self) {
        *self = Self::default();
    }

    pub fn set_policy(&mut self, policy: ClientImportConflictPolicy) -> bool {
        if self.policy == policy {
            return false;
        }
        self.policy = policy;
        true
    }

    pub fn set_existing_aliases(&mut self, aliases: HashSet<String>) -> bool {
        if self.existing_aliases == aliases {
            return false;
        }
        self.existing_aliases = aliases;
        true
    }

    pub fn complete_outcome(&mut self, outcome: ClientImportParseOutcome) -> bool {
        if !self.open || !self.busy {
            return false;
        }
        let matches_current = self.source == Some(outcome.source)
            && self.root_dir.as_deref() == Some(outcome.root_dir.to_string_lossy().as_ref());
        if !matches_current {
            return false;
        }
        self.busy = false;
        if let Some(error) = outcome.error {
            self.error = Some(error);
            self.report = None;
            return true;
        }
        self.error = None;
        self.report = outcome.report;
        true
    }

    pub fn duplicate_count(&self) -> usize {
        let Some(report) = &self.report else {
            return 0;
        };
        report
            .hosts
            .iter()
            .filter(|host| {
                self.existing_aliases
                    .contains(&host.alias.trim().to_ascii_lowercase())
            })
            .count()
    }

    pub fn has_importable_hosts(&self) -> bool {
        self.report
            .as_ref()
            .is_some_and(|report| !report.hosts.is_empty())
    }
}

fn credential_badge(
    status: ImportCredentialStatus,
    tokens: &EnvironmentTokens,
) -> Option<(&'static str, rune::Color, rune::Color)> {
    match status {
        ImportCredentialStatus::None => None,
        ImportCredentialStatus::NeedsUserInput => {
            Some(("需补充凭据", tokens.warn_bg, tokens.warn_fg))
        }
        ImportCredentialStatus::UnsupportedEncryptedBlob => {
            Some(("旧版加密凭据", tokens.warn_bg, tokens.warn_fg))
        }
    }
}

fn tunnel_summary(tunnel: &vault_core::ImportedTunnel) -> String {
    tunnel.name()
}

fn host_row(index: usize, host: &ImportedHost, duplicate: bool, tokens: &EnvironmentTokens) -> El {
    let mut title_row = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .items_center()
        .child(
            text(host.alias.clone())
                .font(TextStyle::new(11.5, 600.0).mono())
                .color(tokens.terminal_fg)
                .truncate()
                .shrink(),
        )
        .child(
            text(format!("{}:{}", host.hostname, host.port))
                .font(TextStyle::new(10.5, 400.0).mono())
                .color(tokens.fg_secondary)
                .truncate()
                .shrink(),
        );
    if let Some(user) = host.user.as_deref() {
        title_row = title_row.child(
            text(format!("@{user}"))
                .font(TextStyle::new(10.0, 400.0).mono())
                .color(tokens.fg_muted)
                .single_line(),
        );
    }
    if duplicate {
        title_row = title_row.child(
            el().px(5.0).py(1.5).radius(4.0).fill(tokens.warn_bg).child(
                text("已存在")
                    .font(TextStyle::new(9.5, 600.0))
                    .color(tokens.warn_fg)
                    .single_line(),
            ),
        );
    }
    if let Some((label, bg, fg)) = credential_badge(host.credential_status, tokens) {
        title_row = title_row.child(
            el().px(5.0).py(1.5).radius(4.0).fill(bg).child(
                text(label)
                    .font(TextStyle::new(9.5, 600.0))
                    .color(fg)
                    .single_line(),
            ),
        );
    }

    let mut card = col()
        .key(client_import_host_row_key(index))
        .w_full()
        .min_w(0.0)
        .px(10.0)
        .py(8.0)
        .gap(4.0)
        .radius(7.0)
        .fill(tokens.surface_bg)
        .border(1.0, tokens.border_hairline)
        .child(title_row);

    let mut meta = Vec::new();
    if let Some(group) = host.group_path.as_deref() {
        meta.push(format!("分组：{group}"));
    }
    if !host.tunnels.is_empty() {
        meta.push(format!("隧道 {} 条", host.tunnels.len()));
    }
    if !meta.is_empty() {
        card = card.child(
            text(meta.join(" · "))
                .font(TextStyle::new(10.0, 400.0))
                .color(tokens.fg_muted)
                .w_full()
                .wrap(),
        );
    }
    if !host.tunnels.is_empty() {
        let tunnel_text = host
            .tunnels
            .iter()
            .map(tunnel_summary)
            .collect::<Vec<_>>()
            .join(" · ");
        card = card.child(
            text(tunnel_text)
                .font(TextStyle::new(9.5, 400.0).mono())
                .color(tokens.fg_secondary)
                .w_full()
                .wrap(),
        );
    }
    card
}

fn policy_description(policy: ClientImportConflictPolicy) -> &'static str {
    match policy {
        ClientImportConflictPolicy::SkipDuplicate => {
            "遇到与现有主机同名的主机时跳过，不修改现有条目。"
        }
        ClientImportConflictPolicy::RenameImported => {
            "为同名主机生成唯一别名（如 -imported / -imported-2）后作为新条目导入。"
        }
        ClientImportConflictPolicy::MergeUpdate => {
            "更新同名主机的地址、端口、用户与分组，保留原有凭据与隧道并补充新隧道。"
        }
    }
}

/// Builds the local legacy-client import preview / conflict-resolution modal
/// (`click_outside = false`, `Escape` cancels, `Enter` never auto-confirms).
pub fn build_client_import_modal(
    state: &ClientImportUiState,
    tokens: &EnvironmentTokens,
    on_set_policy: impl Fn(&mut DesktopApp, ClientImportConflictPolicy, &mut Tx) + Copy + 'static,
    on_confirm: impl Fn(&mut DesktopApp, &mut Tx) + Copy + 'static,
    on_cancel: impl Fn(&mut DesktopApp, &mut Tx) + Copy + 'static,
    overlays: &mut Vec<El>,
) {
    let source_label = state
        .source
        .map(ClientImportSource::label)
        .unwrap_or("Xshell / FinalShell");

    let header = col()
        .w_full()
        .min_w(0.0)
        .px(20.0)
        .pt(16.0)
        .pb(12.0)
        .gap(6.0)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .items_center()
                .child(
                    el().px(6.0)
                        .py(2.0)
                        .radius(4.0)
                        .fill(tokens.chrome_bg)
                        .border(1.0, tokens.border_hairline)
                        .child(
                            text(format!("来源：{source_label}"))
                                .font(TextStyle::new(9.5, 600.0))
                                .color(tokens.fg_secondary)
                                .single_line(),
                        ),
                )
                .child(spacer())
                .child(
                    el().role("button")
                        .label("关闭客户端导入弹窗")
                        .size(24.0, 24.0)
                        .radius(4.0)
                        .items_center()
                        .justify_center()
                        .hover_fill(tokens.hover_bg)
                        .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                            on_cancel(app, tx);
                        })
                        .child(icon(&icons::CLOSE, 12.0).color(tokens.fg_muted)),
                ),
        )
        .child(
            text("从其他客户端导入（Xshell / FinalShell）")
                .font(TextStyle::new(14.0, 600.0))
                .color(tokens.terminal_fg)
                .w_full()
                .wrap(),
        )
        .child(
            text(
                "本地离线解析会话配置，导入前预览分组、主机与隧道；不会读取或修改 ~/.ssh/config。",
            )
            .font(TextStyle::new(11.0, 400.0).lh(16.0))
            .color(tokens.fg_secondary)
            .w_full()
            .wrap(),
        );

    let mut body_content = col().w_full().min_w(0.0).px(20.0).py(12.0).gap(10.0);

    if let Some(root) = state.root_dir.as_deref() {
        body_content = body_content.child(
            text(format!("目录：{root}"))
                .font(TextStyle::new(10.0, 400.0).mono())
                .color(tokens.fg_muted)
                .w_full()
                .wrap(),
        );
    }

    if state.busy {
        body_content = body_content.child(
            row()
                .key(CLIENT_IMPORT_BUSY_KEY)
                .w_full()
                .gap(8.0)
                .py(12.0)
                .items_center()
                .justify_center()
                .child(Spinner::new().size(14.0).build(&tokens.kit))
                .child(
                    text("正在后台解析本地会话配置...")
                        .font(TextStyle::new(11.5, 500.0))
                        .color(tokens.fg_secondary),
                ),
        );
    }

    if let Some(error) = state.error.as_deref() {
        body_content = body_content.child(
            el().key(CLIENT_IMPORT_ERROR_KEY)
                .w_full()
                .px(10.0)
                .py(7.0)
                .radius(6.0)
                .fill(tokens.err_bg)
                .child(
                    text(error)
                        .font(TextStyle::new(11.0, 500.0).lh(16.0))
                        .color(tokens.err_fg)
                        .w_full()
                        .wrap(),
                ),
        );
    }

    if let Some(report) = state.report.as_ref() {
        let groups = report.group_paths();
        let duplicates = state.duplicate_count();
        body_content = body_content.child(
            row()
                .key(CLIENT_IMPORT_SUMMARY_KEY)
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .items_center()
                .child(
                    text(format!(
                        "检测到 {} 个分组 · {} 台主机 · {} 条隧道",
                        groups.len(),
                        report.hosts.len(),
                        report.tunnel_count()
                    ))
                    .font(TextStyle::new(11.5, 600.0))
                    .color(tokens.terminal_fg)
                    .wrap(),
                ),
        );
        if !groups.is_empty() {
            body_content = body_content.child(
                text(format!("分组：{}", groups.join(" / ")))
                    .font(TextStyle::new(10.5, 400.0))
                    .color(tokens.fg_secondary)
                    .w_full()
                    .wrap(),
            );
        }
        if duplicates > 0 {
            body_content = body_content.child(
                text(format!(
                    "其中 {duplicates} 台主机与现有主机重名，将按下方冲突策略处理。"
                ))
                .key(CLIENT_IMPORT_DUPLICATES_KEY)
                .font(TextStyle::new(10.5, 500.0))
                .color(tokens.warn_fg)
                .w_full()
                .wrap(),
            );
        }
        if report.hosts.is_empty() {
            body_content = body_content.child(
                el().key(CLIENT_IMPORT_EMPTY_KEY)
                    .w_full()
                    .px(10.0)
                    .py(12.0)
                    .radius(7.0)
                    .fill(tokens.chrome_bg)
                    .border(1.0, tokens.border_hairline)
                    .child(
                        text("未发现可导入的主机配置。请确认所选目录包含 Xshell .xsh 会话或 FinalShell conn/*.json 文件。")
                            .font(TextStyle::new(11.0, 400.0).lh(16.0))
                            .color(tokens.fg_secondary)
                            .w_full()
                            .wrap(),
                    ),
            );
        } else {
            let mut host_list = col().w_full().min_w(0.0).gap(6.0);
            for (index, host) in report.hosts.iter().enumerate() {
                let duplicate = state
                    .existing_aliases
                    .contains(&host.alias.trim().to_ascii_lowercase());
                host_list = host_list.child(host_row(index, host, duplicate, tokens));
            }
            body_content = body_content.child(host_list);
        }

        let mut policy_row = row().w_full().min_w(0.0).gap(6.0).items_center().child(
            text("重复主机处理")
                .font(TextStyle::new(11.0, 600.0))
                .color(tokens.fg_secondary),
        );
        for (policy, label) in [
            (ClientImportConflictPolicy::SkipDuplicate, "跳过重复"),
            (ClientImportConflictPolicy::RenameImported, "重命名导入"),
            (ClientImportConflictPolicy::MergeUpdate, "合并更新"),
        ] {
            let active = state.policy == policy;
            policy_row = policy_row.child(
                el().key(client_import_policy_key(policy))
                    .role("button")
                    .label(label)
                    .h(26.0)
                    .px(10.0)
                    .radius(5.0)
                    .items_center()
                    .justify_center()
                    .fill(if active {
                        tokens.btn_primary_bg
                    } else {
                        tokens.chrome_bg
                    })
                    .border(1.0, tokens.border_strong)
                    .hover_fill(if active {
                        tokens.btn_primary_bg
                    } else {
                        tokens.hover_bg
                    })
                    .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                        on_set_policy(app, policy, tx);
                    })
                    .child(
                        text(label)
                            .font(TextStyle::new(10.5, if active { 600.0 } else { 500.0 }))
                            .color(if active {
                                tokens.btn_primary_fg
                            } else {
                                tokens.terminal_fg
                            })
                            .single_line(),
                    ),
            );
        }
        body_content = body_content.child(policy_row).child(
            text(policy_description(state.policy))
                .font(TextStyle::new(10.5, 400.0).lh(15.0))
                .color(tokens.fg_muted)
                .w_full()
                .wrap(),
        );

        if !report.warnings.is_empty() {
            let warning_text = report
                .warnings
                .iter()
                .take(4)
                .cloned()
                .collect::<Vec<_>>()
                .join("\n");
            let more = report.warnings.len().saturating_sub(4);
            body_content = body_content.child(
                el().w_full()
                    .px(10.0)
                    .py(7.0)
                    .radius(6.0)
                    .fill(tokens.chrome_bg)
                    .border(1.0, tokens.border_hairline)
                    .child(
                        text(if more > 0 {
                            format!("解析提示：\n{warning_text}\n…另有 {more} 条提示")
                        } else {
                            format!("解析提示：\n{warning_text}")
                        })
                        .font(TextStyle::new(10.0, 400.0).lh(15.0))
                        .color(tokens.fg_muted)
                        .w_full()
                        .wrap(),
                    ),
            );
        }
    }

    if let Some(notice) = state.notice.as_deref() {
        body_content = body_content.child(
            text(notice)
                .font(TextStyle::new(11.0, 500.0))
                .color(tokens.ok_fg)
                .w_full()
                .wrap(),
        );
    }

    let body_scroll = col()
        .key(CLIENT_IMPORT_BODY_SCROLL_KEY)
        .w_full()
        .min_w(0.0)
        .shrink()
        .min_h(0.0)
        .scroll(ScrollSpec {
            stick_bottom: false,
        })
        .child(body_content);

    let can_confirm = !state.busy && state.has_importable_hosts();
    let confirm_label = if let Some(report) = state.report.as_ref() {
        format!("确认导入（{} 台）", report.hosts.len())
    } else {
        "确认导入".to_owned()
    };

    let card = col()
        .key(CLIENT_IMPORT_MODAL_KEY)
        .w_full()
        .max_w(640.0)
        .shrink()
        .min_h(0.0)
        .radius(12.0)
        .fill(tokens.elevated_bg)
        .border(1.0, tokens.border_strong)
        .clip_soft(12.0)
        .child(header)
        .child(el().w_full().h(1.0).fill(tokens.border_hairline))
        .child(body_scroll)
        .child(el().w_full().h(1.0).fill(tokens.border_hairline))
        .child(
            row()
                .w_full()
                .px(20.0)
                .py(12.0)
                .gap(8.0)
                .items_center()
                .fill(tokens.chrome_bg)
                .child(spacer())
                .child(
                    el().key(CLIENT_IMPORT_CANCEL_BTN_KEY)
                        .role("button")
                        .label("取消导入")
                        .h(30.0)
                        .px(14.0)
                        .radius(6.0)
                        .items_center()
                        .justify_center()
                        .fill(tokens.hover_bg)
                        .border(1.0, tokens.border_hairline)
                        .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                            on_cancel(app, tx);
                        })
                        .child(
                            text("取消")
                                .font(TextStyle::new(11.5, 500.0))
                                .color(tokens.fg_secondary)
                                .single_line(),
                        ),
                )
                .child(
                    el().key(CLIENT_IMPORT_CONFIRM_BTN_KEY)
                        .role("button")
                        .label("确认导入到凭据库")
                        .disabled(!can_confirm)
                        .h(30.0)
                        .px(14.0)
                        .radius(6.0)
                        .items_center()
                        .justify_center()
                        .fill(tokens.btn_primary_bg)
                        .opacity(if can_confirm { 1.0 } else { 0.45 })
                        .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                            if can_confirm {
                                on_confirm(app, tx);
                            }
                        })
                        .child(
                            text(confirm_label)
                                .font(TextStyle::new(11.5, 600.0))
                                .color(tokens.btn_primary_fg)
                                .single_line(),
                        ),
                ),
        );

    crate::ui_overlays::push_centered_modal_opts(
        "vard-client-import",
        card,
        tokens,
        false,
        on_cancel,
        overlays,
    );
}

/// Settings → Vault & Security card entry for opening the local client importer.
pub fn build_client_import_settings_card(
    tokens: &EnvironmentTokens,
    on_import_xshell: impl Fn(&mut DesktopApp, &mut Tx) + Copy + 'static,
    on_import_finalshell: impl Fn(&mut DesktopApp, &mut Tx) + Copy + 'static,
) -> El {
    el().key(SETTINGS_CLIENT_IMPORT_CARD_KEY)
        .w_full()
        .min_w(0.0)
        .px(12.0)
        .py(10.0)
        .gap(8.0)
        .radius(8.0)
        .fill(tokens.surface_bg)
        .border(1.0, tokens.border_hairline)
        .child(
            col()
                .w_full()
                .min_w(0.0)
                .gap(4.0)
                .child(
                    text("从其他客户端导入（Xshell / FinalShell）")
                        .font(TextStyle::new(12.0, 600.0))
                        .color(tokens.terminal_fg)
                        .single_line(),
                )
                .child(
                    text("离线解析本地会话配置，预览分组、主机与隧道后一次性合并到凭据库；不会修改 ~/.ssh/config。")
                        .font(TextStyle::new(10.5, 400.0).lh(15.0))
                        .color(tokens.fg_muted)
                        .w_full()
                        .wrap(),
                ),
        )
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .items_center()
                .child(
                    el().key(SETTINGS_CLIENT_IMPORT_XSHELL_BTN_KEY)
                        .role("button")
                        .label("选择 Xshell 会话目录")
                        .h(26.0)
                        .px(10.0)
                        .radius(5.0)
                        .items_center()
                        .justify_center()
                        .fill(tokens.chrome_bg)
                        .border(1.0, tokens.border_strong)
                        .hover_fill(tokens.hover_bg)
                        .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                            on_import_xshell(app, tx);
                        })
                        .child(
                            text("选择 Xshell 目录")
                                .font(TextStyle::new(10.5, 500.0))
                                .color(tokens.terminal_fg)
                                .single_line(),
                        ),
                )
                .child(
                    el().key(SETTINGS_CLIENT_IMPORT_FINALSHELL_BTN_KEY)
                        .role("button")
                        .label("选择 FinalShell 连接目录")
                        .h(26.0)
                        .px(10.0)
                        .radius(5.0)
                        .items_center()
                        .justify_center()
                        .fill(tokens.chrome_bg)
                        .border(1.0, tokens.border_strong)
                        .hover_fill(tokens.hover_bg)
                        .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                            on_import_finalshell(app, tx);
                        })
                        .child(
                            text("选择 FinalShell 目录")
                                .font(TextStyle::new(10.5, 500.0))
                                .color(tokens.terminal_fg)
                                .single_line(),
                        ),
                ),
        )
}

/// Returns a concise Chinese summary line for a completed import apply.
pub fn format_import_summary(
    source: ClientImportSource,
    summary: ClientImportApplySummary,
) -> String {
    format!(
        "已从 {} 导入：新增 {} 台主机、更新 {} 台主机、跳过 {} 台重复主机、新建 {} 个分组、新增 {} 条隧道。",
        source.label(),
        summary.added_hosts,
        summary.updated_hosts,
        summary.skipped_hosts,
        summary.added_groups,
        summary.added_tunnels
    )
}

/// Short source-specific default directory hint for the settings card tooltip.
pub fn source_directory_hint(source: ClientImportSource) -> &'static str {
    match source {
        ClientImportSource::Xshell => "Xshell 会话目录（包含 .xsh 文件）",
        ClientImportSource::FinalShell => "FinalShell 连接目录（包含 conn/*.json）",
    }
}

/// Returns true if a tunnel is a local forward (used by preview/tests).
pub fn is_local_tunnel(tunnel: &vault_core::ImportedTunnel) -> bool {
    matches!(tunnel.kind, TunnelKind::Local { .. })
}
