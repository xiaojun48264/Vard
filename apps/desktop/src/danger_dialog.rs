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
use rune::{Color, El, TextStyle, col, el, row, spacer, text};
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
    pub fn open(&mut self, batch: BlockedCommandBatch) -> bool {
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
    let danger_border = Color::srgb(0xEF4444);
    let danger_bg = Color::srgb(0x450A0A);
    let danger_fg = Color::srgb(0xFECACA);
    let prod_badge_bg = Color::srgb(0xDC2626);
    let prod_badge_fg = Color::srgb(0xFFFFFF);

    let title_style = TextStyle::new(12.5, 700.0).lh(18.0);
    let body_style = TextStyle::new(12.5, 400.0).lh(18.0);
    let label_style = TextStyle::new(11.0, 600.0).lh(15.0);
    let mono_style = TextStyle::new(12.0, 500.0).mono().lh(17.0);
    let badge_style = TextStyle::new(10.0, 700.0).mono().lh(14.0);

    let source_label = match batch.source {
        CommandBatchSource::TerminalEnter => "Terminal Enter",
        CommandBatchSource::TerminalPaste => "Terminal Paste",
        CommandBatchSource::SnippetSingle => "Snippet Dispatch",
        CommandBatchSource::SnippetBroadcast => "Multi-Pane Snippet Broadcast",
        CommandBatchSource::AutoExpect => "Auto-Expect Response",
    };

    let prod_count = batch.prod_pane_count();
    let description = if batch.affected_panes.len() > 1 {
        if prod_count > 0 {
            format!(
                "{source_label} blocked atomically across {} target Panes ({prod_count} PROD). Zero bytes have been sent.",
                batch.affected_panes.len()
            )
        } else {
            format!(
                "{source_label} blocked atomically across {} target Panes. Zero bytes have been sent.",
                batch.affected_panes.len()
            )
        }
    } else if prod_count > 0 {
        format!("{source_label} blocked on a PROD Host. Zero bytes have been sent.")
    } else {
        format!("{source_label} blocked by Danger Guard. Zero bytes have been sent.")
    };

    let severity_badge = el().px(6.0).py(2.0).radius(4.0).fill(prod_badge_bg).child(
        text(batch.severity.badge_label())
            .font(badge_style)
            .color(prod_badge_fg),
    );

    let rule_banner = col()
        .key("danger-guard-rule-banner")
        .w_full()
        .px(10.0)
        .py(8.0)
        .gap(4.0)
        .radius(6.0)
        .fill(danger_bg)
        .border(1.5, danger_border)
        .child(
            row()
                .w_full()
                .gap(8.0)
                .items_center()
                .child(severity_badge)
                .child(
                    text(format!("Rule: {}", batch.rule_id))
                        .font(title_style)
                        .color(danger_fg)
                        .truncate()
                        .shrink(),
                ),
        )
        .child(text(batch.reason.clone()).font(body_style).color(danger_fg));

    let preview_text = truncate_preview(&batch.command_preview, 220);
    let command_box = col()
        .key(DANGER_DIALOG_COMMAND_KEY)
        .w_full()
        .px(10.0)
        .py(8.0)
        .gap(4.0)
        .radius(6.0)
        .fill(tokens.terminal_bg)
        .border(1.0, danger_border)
        .child(
            text("Blocked Command Preview")
                .font(label_style)
                .color(tokens.status_fg),
        )
        .child(
            text(preview_text)
                .font(mono_style)
                .color(tokens.terminal_fg)
                .truncate(),
        );

    let mut targets_list = col()
        .key(DANGER_DIALOG_TARGETS_KEY)
        .w_full()
        .gap(4.0)
        .child(
            text(format!(
                "Affected Target Panes ({})",
                batch.affected_panes.len()
            ))
            .font(label_style)
            .color(tokens.status_fg),
        );

    for target in &batch.affected_panes {
        let is_prod = target.environment == Environment::Prod;
        let (env_label, env_bg, env_fg, row_fill, row_border) = match target.environment {
            Environment::Prod => (
                "PROD",
                prod_badge_bg,
                prod_badge_fg,
                danger_bg.alpha(0.65),
                danger_border,
            ),
            Environment::Staging => (
                "STAGING",
                Color::srgb(0xD97706),
                Color::srgb(0xFFFFFF),
                tokens.header_bg,
                Color::srgb(0xD97706).alpha(0.6),
            ),
            Environment::Dev => (
                "DEV",
                tokens.badge_bg,
                tokens.badge_fg,
                tokens.header_bg,
                tokens.accent_border.alpha(0.35),
            ),
        };

        let trigger_tag = if target.triggered { " · MATCHED" } else { "" };
        let pane_row = row()
            .key(danger_dialog_target_key(target.pane_id))
            .w_full()
            .px(8.0)
            .py(5.0)
            .gap(8.0)
            .items_center()
            .radius(5.0)
            .fill(row_fill)
            .border(if is_prod { 1.5 } else { 1.0 }, row_border)
            .child(
                el().px(6.0)
                    .py(1.5)
                    .radius(4.0)
                    .fill(env_bg)
                    .child(text(env_label).font(badge_style).color(env_fg)),
            )
            .child(
                text(format!(
                    "{} (Pane #{}{trigger_tag})",
                    target.host_label, target.pane_id.0
                ))
                .font(TextStyle::new(12.0, if is_prod { 700.0 } else { 500.0 }).mono())
                .color(if is_prod {
                    danger_fg
                } else {
                    tokens.terminal_fg
                })
                .truncate()
                .shrink(),
            );
        targets_list = targets_list.child(pane_row);
    }

    let cancel_btn = el().key(DANGER_DIALOG_CANCEL_BTN_KEY).child(
        Button::new("Cancel (Safe)")
            .variant(ButtonVariant::Contrast)
            .on_press(move |s: &mut S| on_action(s, DangerDialogAction::Cancel))
            .build(kit),
    );

    let confirm_btn = el().key(DANGER_DIALOG_CONFIRM_BTN_KEY).child(
        Button::new("Confirm & Execute")
            .variant(ButtonVariant::Danger)
            .on_press(move |s: &mut S| on_action(s, DangerDialogAction::ConfirmExecute))
            .build(kit),
    );

    let footer = row()
        .w_full()
        .gap(8.0)
        .items_center()
        .child(confirm_btn)
        .child(spacer())
        .child(cancel_btn);

    let dialog_title = if prod_count > 0 {
        "Danger Guard — High-Risk PROD Command Blocked"
    } else {
        "Danger Guard — High-Risk Command Blocked"
    };

    Dialog::alert(DANGER_DIALOG_KEY, dialog_title)
        .open(true)
        .fit()
        .width(560.0)
        .body_padded(true)
        .description(description)
        .child(
            col()
                .w_full()
                .gap(10.0)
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
