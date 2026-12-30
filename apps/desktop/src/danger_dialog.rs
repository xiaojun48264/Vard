//! Non-blocking modal **Danger Guard** confirmation dialog (`ADR-0004`, Red Line #6).
//!
//! - Displays the matched rule, severity, command preview, and ALL affected target **Panes**
//!   (highlighting `prod` **Environment** badges prominently).
//! - Defaults safely to `Cancel` (sending ZERO bytes to any target **Pane**); accidental `Enter`
//!   presses while the modal is open NEVER confirm execution.
//! - Traps keyboard, paste, and IME input while open so nothing leaks into remote PTYs.

use app_kernel::{CommandBatchSource, Environment, HostId, PaneId};
use app_kit::EnvironmentTokens;
use bytes::Bytes;
use plugin_runtime::DangerSeverity;
use rune::{El, TextStyle, col, el, row, spacer, text};
use rune_kit::{Button, ButtonVariant, Dialog};
use vt_core::{TerminalKey, TerminalModifiers};

pub const DANGER_DIALOG_KEY: &str = "danger-guard";
pub const DANGER_DIALOG_PANEL_KEY: &str = "danger-guard-dialog";
pub const DANGER_DIALOG_COMMAND_KEY: &str = "danger-guard-command-preview";
pub const DANGER_DIALOG_TARGETS_KEY: &str = "danger-guard-targets";
pub const DANGER_DIALOG_CANCEL_BTN_KEY: &str = "danger-guard-cancel-btn";
pub const DANGER_DIALOG_CONFIRM_BTN_KEY: &str = "danger-guard-confirm-btn";

pub fn danger_dialog_target_key(pane_id: PaneId) -> String {
    format!("danger-guard-target-{}", pane_id.0)
}

/// Summary of one affected target **Pane** displayed in the **Danger Guard** confirmation dialog.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DangerTargetPane {
    pub pane_id: PaneId,
    pub host_id: HostId,
    pub host_label: String,
    pub environment: Environment,
    /// Whether this specific **Pane** matched the triggering rule.
    pub triggered: bool,
}

/// Outgoing single-**Pane** or multi-**Pane** broadcast batch held pending explicit human approval.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockedCommandBatch {
    pub targets: Vec<PaneId>,
    pub skipped_targets: Vec<PaneId>,
    pub payload: Bytes,
    pub source: CommandBatchSource,
    pub command_preview: String,
    pub rule_id: String,
    pub severity: DangerSeverity,
    pub reason: String,
    pub matched_text: String,
    pub affected_panes: Vec<DangerTargetPane>,
}

impl BlockedCommandBatch {
    pub fn prod_pane_count(&self) -> usize {
        self.affected_panes
            .iter()
            .filter(|p| p.environment == Environment::Prod)
            .count()
    }
}

/// User actions dispatched from the **Danger Guard** modal dialog during `React`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DangerDialogAction {
    /// Safe default: cancel execution and send ZERO bytes to any target **Pane**.
    Cancel,
    /// Explicit human confirmation: dispatch the previously blocked command/paste/broadcast.
    ConfirmExecute,
}

/// Modal state slice held in `AppState` for the active **Danger Guard** interception prompt.
#[derive(Debug, Default)]
pub struct DangerGuardDialogState {
    active: Option<BlockedCommandBatch>,
}

impl DangerGuardDialogState {
    pub fn is_open(&self) -> bool {
        self.active.is_some()
    }

    pub fn active(&self) -> Option<&BlockedCommandBatch> {
        self.active.as_ref()
    }

    /// Opens the modal for a newly blocked outgoing command batch.
    ///
    /// Never silently overwrites an already-open **Danger Guard** dialog (`CODING_STANDARDS.md` §4):
    /// returns `false` if a confirmation dialog is already active.
    pub fn open(&mut self, batch: BlockedCommandBatch) -> bool {
        if self.active.is_some() {
            return false;
        }
        self.active = Some(batch);
        true
    }

    /// Resolves and closes the active modal, returning the held [`BlockedCommandBatch`] if open.
    pub fn take_active(&mut self) -> Option<BlockedCommandBatch> {
        self.active.take()
    }

    /// Traps keyboard events while the modal is open:
    /// - `Escape` triggers safe cancellation (`Some(DangerDialogAction::Cancel)`).
    /// - `Enter` and all other keys are consumed without confirming so double-Enter never bypasses
    ///   **Danger Guard** and zero keystrokes leak into any PTY.
    pub fn handle_key(
        &self,
        key: &TerminalKey,
        _mods: TerminalModifiers,
    ) -> Option<DangerDialogAction> {
        if !self.is_open() {
            return None;
        }
        match key {
            TerminalKey::Escape => Some(DangerDialogAction::Cancel),
            _ => None,
        }
    }
}

/// Builds the `rune-kit` modal alert `Dialog` for the active **Danger Guard** block into `layer`.
pub fn build_danger_dialog<S: 'static>(
    state: &DangerGuardDialogState,
    tokens: &EnvironmentTokens,
    on_action: impl Fn(&mut S, DangerDialogAction) + Copy + 'static,
    layer: &mut Vec<El>,
) {
    let Some(batch) = state.active() else {
        return;
    };

    let kit = &tokens.kit;
    let prod_b = EnvironmentTokens::badge_for(Environment::Prod, tokens.dark);
    let danger_border = prod_b.dot.alpha(0.35);

    let title_style = TextStyle::new(11.0, 500.0).mono().lh(16.0);
    let body_style = TextStyle::new(12.0, 400.0).lh(17.0);
    let label_style = TextStyle::new(10.5, 500.0).lh(15.0);
    let mono_style = TextStyle::new(12.0, 500.0).mono().lh(18.0);
    let badge_style = TextStyle::new(9.5, 600.0).mono().lh(13.0);

    let source_label = match batch.source {
        CommandBatchSource::TerminalEnter => "高危防护 · 回车拦截",
        CommandBatchSource::TerminalPaste => "高危防护 · 粘贴拦截",
        CommandBatchSource::SnippetSingle => "高危防护 · 片段拦截",
        CommandBatchSource::SnippetBroadcast => "高危防护 · 广播拦截",
        CommandBatchSource::AutoExpect => "高危防护 · 自动应答",
        CommandBatchSource::AiFill => "高危防护 · AI 填入命令行",
        CommandBatchSource::SftpTailFollow => "高危防护 · 文件跟踪",
        CommandBatchSource::SftpCd => "高危防护 · 终端切换目录",
        CommandBatchSource::FleetBatch => "高危防护 · 批量执行",
    };

    let prod_count = batch.prod_pane_count();
    let description = if batch.affected_panes.len() > 1 {
        if prod_count > 0 {
            format!(
                "已在全部 {} 个目标窗格（含 {prod_count} 台 PROD 生产主机）原子拦截，未发送任何字节。",
                batch.affected_panes.len()
            )
        } else {
            format!(
                "已在全部 {} 个目标窗格原子拦截，未发送任何字节。",
                batch.affected_panes.len()
            )
        }
    } else if prod_count > 0 {
        "已在 PROD 生产主机发送前拦截，未发送任何字节。".to_owned()
    } else {
        "已被高危防护发送前拦截，未发送任何字节。".to_owned()
    };

    let top_accent = el().w_full().h(3.0).radius(2.0).fill(prod_b.dot);

    let severity_badge = el()
        .px(6.0)
        .py(2.0)
        .radius(4.0)
        .fill(prod_b.bg)
        .child(text(source_label).font(badge_style).color(prod_b.fg));

    let rule_banner = col()
        .key("danger-guard-rule-banner")
        .w_full()
        .gap(5.0)
        .child(
            row()
                .w_full()
                .gap(8.0)
                .items_center()
                .child(severity_badge)
                .child(
                    text(format!("规则：{}", batch.rule_id))
                        .font(title_style)
                        .color(tokens.fg_muted)
                        .truncate()
                        .shrink(),
                ),
        )
        .child(
            text(batch.reason.clone())
                .font(body_style)
                .color(tokens.fg_secondary)
                .wrap(),
        );

    let preview_text = truncate_preview(&batch.command_preview, 220);
    let command_box = row()
        .key(DANGER_DIALOG_COMMAND_KEY)
        .w_full()
        .px(12.0)
        .py(10.0)
        .gap(6.0)
        .items_center()
        .radius(8.0)
        .fill(tokens.surface_bg)
        .border(1.0, danger_border)
        .child(text("$").font(mono_style).color(tokens.fg_muted))
        .child(
            el().px(5.0)
                .py(1.5)
                .radius(4.0)
                .fill(prod_b.dot.alpha(0.22))
                .child(
                    text(preview_text)
                        .font(mono_style)
                        .color(tokens.err_fg)
                        .truncate(),
                ),
        );

    let mut targets_list = col()
        .key(DANGER_DIALOG_TARGETS_KEY)
        .w_full()
        .gap(5.0)
        .child(
            text(format!("受影响目标窗格 ({})", batch.affected_panes.len()))
                .font(label_style)
                .color(tokens.fg_muted),
        );

    for target in &batch.affected_panes {
        let is_prod = target.environment == Environment::Prod;
        let eb = EnvironmentTokens::badge_for(target.environment, tokens.dark);
        let (row_fill, row_border) = if is_prod {
            (prod_b.dot.alpha(0.08), prod_b.dot.alpha(0.32))
        } else {
            (tokens.surface_bg, tokens.border_hairline)
        };

        let trigger_tag = if target.triggered {
            "命中拦截"
        } else {
            "同步暂停"
        };
        let pane_row = row()
            .key(danger_dialog_target_key(target.pane_id))
            .w_full()
            .px(11.0)
            .py(7.0)
            .gap(8.0)
            .items_center()
            .radius(8.0)
            .fill(row_fill)
            .border(1.0, row_border)
            .child(el().size(6.0, 6.0).radius(3.0).fill(eb.dot))
            .child(
                text(target.host_label.clone())
                    .font(TextStyle::new(11.5, 500.0).mono())
                    .color(tokens.terminal_fg)
                    .truncate()
                    .shrink(),
            )
            .child(
                el().px(5.0)
                    .py(1.5)
                    .radius(3.0)
                    .fill(eb.bg)
                    .child(text(eb.label).font(badge_style).color(eb.fg)),
            )
            .child(spacer())
            .child(
                text(trigger_tag)
                    .font(TextStyle::new(10.5, 400.0).mono())
                    .color(if target.triggered {
                        prod_b.fg
                    } else {
                        tokens.fg_muted
                    }),
            );
        targets_list = targets_list.child(pane_row);
    }

    let cancel_btn = el().key(DANGER_DIALOG_CANCEL_BTN_KEY).child(
        Button::new("取消发送 (Esc)")
            .variant(ButtonVariant::Contrast)
            .on_press(move |s: &mut S| on_action(s, DangerDialogAction::Cancel))
            .build(kit),
    );

    let confirm_btn = el().key(DANGER_DIALOG_CONFIRM_BTN_KEY).child(
        Button::new("确认放行")
            .variant(ButtonVariant::Danger)
            .on_press(move |s: &mut S| on_action(s, DangerDialogAction::ConfirmExecute))
            .build(kit),
    );

    let footer = row()
        .w_full()
        .gap(8.0)
        .items_center()
        .child(spacer())
        .child(cancel_btn)
        .child(confirm_btn);

    let dialog_title = if prod_count > 0 {
        "已阻断生产环境高危命令"
    } else {
        "已阻断高危命令"
    };

    Dialog::alert(DANGER_DIALOG_KEY, dialog_title)
        .open(true)
        .click_outside(false)
        .fit()
        .width(540.0)
        .body_padded(true)
        .body_scrollable(true)
        .description(description)
        .child(
            col()
                .w_full()
                .gap(11.0)
                .child(top_accent)
                .child(rule_banner)
                .child(command_box)
                .child(targets_list),
        )
        .footer(footer)
        .on_close(move |s: &mut S| on_action(s, DangerDialogAction::Cancel))
        .build(kit, layer);
}

fn truncate_preview(raw: &str, max_chars: usize) -> String {
    let single_line = raw.replace("\r\n", " ↵ ").replace(['\r', '\n'], " ↵ ");
    let trimmed = single_line.trim();
    let count = trimmed.chars().count();
    if count <= max_chars {
        trimmed.to_owned()
    } else {
        let prefix: String = trimmed.chars().take(max_chars.saturating_sub(1)).collect();
        format!("{prefix}…")
    }
}
