//! **审计日志与回放** modal: local redacted audit viewer, JSON/CSV export, recorded `.cast`
//! discovery, and isolated offline asciinema v2 session replay with OSC 133 marker jumps.

use std::path::{Path, PathBuf};
use std::time::Duration;

use app_kernel::Environment;
use app_kernel::audit::{AuditFilter, AuditKind, AuditRow};
use app_kit::{EnvironmentTokens, icons};
use crossbeam_channel::Receiver;
use rune::{
    Color, El, Phase, ScrollSpec, TextEdit, TextStyle, Tx, col, el, icon, row, spacer, text,
};
use rune_kit::{Spinner, TextInput};
use vt_core::replay::{Control, Frame, MarkerKind, Replay, Speed, next_marker, prev_marker};

use crate::DesktopApp;
use crate::audit::{AuditLog, Format, PAGE_SIZE, RecordingEntry, Reply, Request, Response};

pub const AUDIT_TRIGGER_BTN_KEY: &str = "vard-audit-trigger-btn";
pub const AUDIT_MODAL_KEY: &str = "vard-audit-modal";
pub const AUDIT_TAB_LOG_KEY: &str = "vard-audit-tab-log";
pub const AUDIT_TAB_REPLAY_KEY: &str = "vard-audit-tab-replay";
pub const AUDIT_OPEN_CAST_BTN_KEY: &str = "vard-audit-open-cast-btn";
pub const AUDIT_CLOSE_BTN_KEY: &str = "vard-audit-close-btn";
pub const AUDIT_HOST_FILTER_KEY: &str = "vard-audit-host-filter";
pub const AUDIT_ENV_ALL_KEY: &str = "vard-audit-env-all";
pub const AUDIT_ENV_DEV_KEY: &str = "vard-audit-env-dev";
pub const AUDIT_ENV_STAGING_KEY: &str = "vard-audit-env-staging";
pub const AUDIT_ENV_PROD_KEY: &str = "vard-audit-env-prod";
pub const AUDIT_KIND_ALL_KEY: &str = "vard-audit-kind-all";
pub const AUDIT_EXPORT_JSON_BTN_KEY: &str = "vard-audit-export-json-btn";
pub const AUDIT_EXPORT_CSV_BTN_KEY: &str = "vard-audit-export-csv-btn";
pub const AUDIT_REFRESH_BTN_KEY: &str = "vard-audit-refresh-btn";
pub const AUDIT_PREV_PAGE_BTN_KEY: &str = "vard-audit-prev-page-btn";
pub const AUDIT_NEXT_PAGE_BTN_KEY: &str = "vard-audit-next-page-btn";
pub const AUDIT_TABLE_KEY: &str = "vard-audit-table";
pub const AUDIT_STATUS_BANNER_KEY: &str = "vard-audit-status-banner";
pub const REPLAY_PLAY_BTN_KEY: &str = "vard-replay-play-btn";
pub const REPLAY_PREV_MARKER_BTN_KEY: &str = "vard-replay-prev-marker-btn";
pub const REPLAY_NEXT_MARKER_BTN_KEY: &str = "vard-replay-next-marker-btn";
pub const REPLAY_SCRUBBER_KEY: &str = "vard-replay-scrubber";
pub const REPLAY_TIME_LABEL_KEY: &str = "vard-replay-time-label";
pub const REPLAY_CANVAS_KEY: &str = "vard-replay-canvas";
pub const REPLAY_ZOOM_BTN_KEY: &str = "vard-replay-zoom-btn";

pub fn audit_kind_btn_key(kind: AuditKind) -> &'static str {
    match kind {
        AuditKind::DangerBlocked => "vard-audit-kind-danger-blocked",
        AuditKind::DangerCancelled => "vard-audit-kind-danger-cancelled",
        AuditKind::DangerOverride => "vard-audit-kind-danger-override",
        AuditKind::SftpUpload => "vard-audit-kind-sftp-upload",
        AuditKind::SftpOverwrite => "vard-audit-kind-sftp-overwrite",
        AuditKind::SftpDelete => "vard-audit-kind-sftp-delete",
        AuditKind::TunnelStarted => "vard-audit-kind-tunnel-started",
        AuditKind::TunnelStopped => "vard-audit-kind-tunnel-stopped",
        AuditKind::KnownHostApproved => "vard-audit-kind-known-host-approved",
        AuditKind::KnownHostOverride => "vard-audit-kind-known-host-override",
        AuditKind::AgentForwardApproved => "vard-audit-kind-agent-forward-approved",
        AuditKind::AgentForwardRejected => "vard-audit-kind-agent-forward-rejected",
        AuditKind::FleetBatchRun => "vard-audit-kind-fleet-batch-run",
    }
}

pub fn replay_speed_btn_key(speed: Speed) -> &'static str {
    match speed {
        Speed::Half => "vard-replay-speed-0.5x",
        Speed::Normal => "vard-replay-speed-1x",
        Speed::Double => "vard-replay-speed-2x",
        Speed::Quadruple => "vard-replay-speed-4x",
    }
}

pub fn replay_marker_chip_key(idx: usize) -> String {
    format!("vard-replay-marker-chip-{idx}")
}

pub fn replay_recording_btn_key(idx: usize) -> String {
    format!("vard-replay-recording-btn-{idx}")
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AuditViewTab {
    #[default]
    AuditLog,
    Replay,
}

#[derive(Debug, Default)]
pub struct AuditViewState {
    pub open: bool,
    pub tab: AuditViewTab,
    pub filter: AuditFilter,
    pub host_edit: TextEdit,
    pub page: usize,
    pub rows: Vec<AuditRow>,
    pub total: usize,
    pub loading: bool,
    pub exporting: bool,
    pub notice: Option<String>,
    pub error: Option<String>,
    pub recordings: Vec<RecordingEntry>,
    pending_page: Option<Receiver<Response>>,
    pending_export: Option<Receiver<Response>>,
    pending_recordings: Option<Receiver<Response>>,
    replay: Option<Replay>,
    pub replay_path: Option<PathBuf>,
    pub replay_label: Option<String>,
    pub replay_frame: Option<Frame>,
    pub replay_loading: bool,
    pub replay_error: Option<String>,
    /// When `false` (default), auto-fit the `.cast` terminal grid inside the modal stage;
    /// when `true`, render at 1:1 native font size with bounded clipping and scrolling.
    pub replay_actual_size: bool,
    replay_stage_size: [f32; 2],
    scrubber_origin_x: f32,
    scrubber_width: f32,
}

impl AuditViewState {
    pub fn close(&mut self) {
        self.open = false;
        self.replay = None;
        self.replay_loading = false;
    }

    /// Fully clears audit viewer state and stops any active replay worker on Vault lock.
    pub fn reset_on_lock(&mut self) {
        self.close();
        self.rows.clear();
        self.recordings.clear();
        self.replay_frame = None;
        self.replay_error = None;
        self.pending_page = None;
        self.pending_export = None;
        self.pending_recordings = None;
        self.loading = false;
        self.exporting = false;
        self.error = None;
        self.notice = None;
    }

    pub(crate) fn request_page(&mut self, audit: &AuditLog, page: usize) {
        self.page = page;
        self.error = None;
        match audit.request(Request::Page(self.filter.clone(), page)) {
            Ok(rx) => {
                self.pending_page = Some(rx);
                self.loading = true;
            }
            Err(err) => {
                self.error = Some(err.to_owned());
                self.loading = false;
            }
        }
    }

    pub(crate) fn request_recordings(&mut self, audit: &AuditLog, recording_dir: PathBuf) {
        if let Ok(rx) = audit.request(Request::ListRecordings(recording_dir)) {
            self.pending_recordings = Some(rx);
        }
    }

    pub(crate) fn request_export(&mut self, audit: &AuditLog, path: PathBuf, format: Format) {
        if self.exporting {
            return;
        }
        self.error = None;
        self.notice = None;
        match audit.request(Request::Export(self.filter.clone(), path, format)) {
            Ok(rx) => {
                self.pending_export = Some(rx);
                self.exporting = true;
            }
            Err(err) => {
                self.error = Some(err.to_owned());
                self.exporting = false;
            }
        }
    }

    pub fn open_replay_file(&mut self, path: PathBuf, wake: impl Fn() + Send + 'static) {
        self.open = true;
        self.tab = AuditViewTab::Replay;
        self.replay = None;
        self.replay_frame = None;
        self.replay_error = None;
        self.replay_label = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .or_else(|| Some("会话录制.cast".to_owned()));
        self.replay_path = Some(path.clone());
        match Replay::open(path, wake) {
            Ok(handle) => {
                self.replay = Some(handle);
                self.replay_loading = true;
            }
            Err(err) => {
                self.replay_error = Some(err.to_owned());
                self.replay_loading = false;
            }
        }
    }

    pub fn replay_toggle(&mut self) -> bool {
        self.replay
            .as_ref()
            .is_some_and(|r| r.control(Control::Toggle))
    }

    pub fn replay_set_speed(&mut self, speed: Speed) -> bool {
        self.replay
            .as_ref()
            .is_some_and(|r| r.control(Control::Speed(speed)))
    }

    pub fn replay_seek(&mut self, at: Duration) -> bool {
        self.replay
            .as_ref()
            .is_some_and(|r| r.control(Control::Seek(at)))
    }

    pub fn replay_jump_prev_marker(&mut self) -> bool {
        let Some(frame) = self.replay_frame.as_ref() else {
            return false;
        };
        let target = prev_marker(&frame.markers, frame.position)
            .map(|m| m.at)
            .unwrap_or_else(|| frame.position.saturating_sub(Duration::from_secs(2)));
        self.replay_seek(target)
    }

    pub fn replay_jump_next_marker(&mut self) -> bool {
        let Some(frame) = self.replay_frame.as_ref() else {
            return false;
        };
        let target = next_marker(&frame.markers, frame.position)
            .map(|m| m.at)
            .unwrap_or_else(|| (frame.position + Duration::from_secs(2)).min(frame.duration));
        self.replay_seek(target)
    }

    /// Non-blocking drain of completed audit queries, exports, recording listings, and replay frames.
    pub fn poll(&mut self) -> bool {
        let mut changed = false;

        if let Some(rx) = self.pending_page.as_ref()
            && let Ok(res) = rx.try_recv()
        {
            self.pending_page = None;
            self.loading = false;
            match res {
                Ok(Reply::Page(rows, total)) => {
                    self.rows = rows;
                    self.total = total;
                }
                Ok(_) => {}
                Err(err) => {
                    self.error = Some(err.to_owned());
                }
            }
            changed = true;
        }

        if let Some(rx) = self.pending_export.as_ref()
            && let Ok(res) = rx.try_recv()
        {
            self.pending_export = None;
            self.exporting = false;
            match res {
                Ok(Reply::Exported(count)) => {
                    self.notice = Some(format!("已导出 {count} 条脱敏审计记录。"));
                    self.error = None;
                }
                Ok(_) => {}
                Err(err) => {
                    self.error = Some(err.to_owned());
                }
            }
            changed = true;
        }

        if let Some(rx) = self.pending_recordings.as_ref()
            && let Ok(res) = rx.try_recv()
        {
            self.pending_recordings = None;
            if let Ok(Reply::Recordings(list)) = res {
                self.recordings = list;
                changed = true;
            }
        }

        if let Some(replay) = self.replay.as_ref()
            && let Some(update) = replay.take_update()
        {
            self.replay_loading = false;
            match update {
                Ok(frame) => {
                    self.replay_frame = Some(frame);
                    self.replay_error = None;
                }
                Err(err) => {
                    self.replay_error = Some(err.to_owned());
                    self.replay = None;
                }
            }
            changed = true;
        }

        changed
    }

    pub fn has_pending_work(&self) -> bool {
        self.pending_page.is_some()
            || self.pending_export.is_some()
            || self.pending_recordings.is_some()
            || self.replay_loading
    }
}

pub(crate) fn open_viewer(app: &mut DesktopApp, tab: AuditViewTab) {
    app.app_state.shell_ui.close_all_popovers();
    app.app_state.shell_ui.close_settings();
    app.app_state.audit_view.open = true;
    app.app_state.audit_view.tab = tab;
    app.app_state.audit_view.notice = None;
    app.app_state.audit_view.error = None;
    let audit = app.host.audit.clone();
    let rec_dir = app.host.recording_dir();
    app.app_state.audit_view.request_page(&audit, 0);
    app.app_state.audit_view.request_recordings(&audit, rec_dir);
}

pub(crate) fn trigger(app: &DesktopApp, tokens: &EnvironmentTokens) -> El {
    let failed = app.host.audit.failed();
    let open = app.app_state.audit_view.open;
    let color = if failed {
        tokens.err_fg
    } else if open {
        tokens.terminal_fg
    } else {
        tokens.fg_secondary
    };
    el().key(AUDIT_TRIGGER_BTN_KEY)
        .role("button")
        .label("打开审计日志与回放")
        .h(20.0)
        .px(6.0)
        .radius(4.0)
        .items_center()
        .justify_center()
        .fill(if open {
            tokens.active_bg
        } else {
            Color::TRANSPARENT
        })
        .hover_fill(tokens.hover_bg)
        .on_press(|app: &mut DesktopApp, tx: &mut Tx| {
            if app.app_state.audit_view.open {
                app.app_state.audit_view.close();
            } else {
                open_viewer(app, AuditViewTab::AuditLog);
            }
            tx.instant();
        })
        .child(
            row()
                .gap(4.0)
                .items_center()
                .child(icon(&icons::AUDIT_LOG, 11.5).color(color))
                .child(
                    text(if failed {
                        "审计异常"
                    } else {
                        "审计与回放"
                    })
                    .font(TextStyle::new(10.5, 500.0))
                    .color(color)
                    .single_line(),
                ),
        )
}

pub(crate) fn build(app: &DesktopApp, tokens: &EnvironmentTokens, overlays: &mut Vec<El>) {
    let state = &app.app_state.audit_view;
    let active_tab = state.tab;

    let tab_btn = |tab: AuditViewTab, key: &'static str, label: &'static str| {
        let active = active_tab == tab;
        el().key(key)
            .role("tab")
            .label(label)
            .h(24.0)
            .px(10.0)
            .radius(5.0)
            .items_center()
            .justify_center()
            .fill(if active {
                tokens.active_bg
            } else {
                Color::TRANSPARENT
            })
            .hover_fill(if active {
                tokens.active_bg
            } else {
                tokens.hover_bg
            })
            .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                app.app_state.audit_view.tab = tab;
                if tab == AuditViewTab::AuditLog {
                    let audit = app.host.audit.clone();
                    let page = app.app_state.audit_view.page;
                    app.app_state.audit_view.request_page(&audit, page);
                } else {
                    let audit = app.host.audit.clone();
                    let dir = app.host.recording_dir();
                    app.app_state.audit_view.request_recordings(&audit, dir);
                }
                tx.instant();
            })
            .child(
                text(label)
                    .font(TextStyle::new(11.5, if active { 600.0 } else { 400.0 }))
                    .color(if active {
                        tokens.terminal_fg
                    } else {
                        tokens.fg_secondary
                    })
                    .single_line(),
            )
    };

    let tab_bar = row()
        .h(28.0)
        .px(2.0)
        .py(2.0)
        .gap(2.0)
        .radius(6.0)
        .fill(tokens.chrome_bg)
        .border(1.0, tokens.border_hairline)
        .items_center()
        .child(tab_btn(
            AuditViewTab::AuditLog,
            AUDIT_TAB_LOG_KEY,
            "审计日志",
        ))
        .child(tab_btn(
            AuditViewTab::Replay,
            AUDIT_TAB_REPLAY_KEY,
            "会话回放",
        ));

    let open_cast_btn = el()
        .key(AUDIT_OPEN_CAST_BTN_KEY)
        .role("button")
        .label("选择 .cast 文件回放")
        .h(26.0)
        .px(10.0)
        .radius(6.0)
        .items_center()
        .justify_center()
        .fill(tokens.chrome_bg)
        .hover_fill(tokens.hover_bg)
        .border(1.0, tokens.border_strong)
        .on_press(|app: &mut DesktopApp, tx: &mut Tx| {
            open_cast_file_picker(app, tx);
        })
        .child(
            row()
                .gap(5.0)
                .items_center()
                .child(icon(&icons::PLAY, 10.5).color(tokens.terminal_fg))
                .child(
                    text("打开 .cast 文件…")
                        .font(TextStyle::new(11.0, 500.0))
                        .color(tokens.terminal_fg)
                        .single_line(),
                ),
        );

    let header = row()
        .key("vard-audit-header")
        .w_full()
        .px(18.0)
        .py(11.0)
        .gap(12.0)
        .items_center()
        .child(
            row()
                .gap(7.0)
                .items_center()
                .child(icon(&icons::AUDIT_LOG, 15.0).color(tokens.terminal_fg))
                .child(
                    text("审计日志与回放")
                        .font(TextStyle::new(13.5, 600.0))
                        .color(tokens.terminal_fg)
                        .single_line(),
                ),
        )
        .child(tab_bar)
        .child(spacer())
        .child(open_cast_btn)
        .child(
            el().key(AUDIT_CLOSE_BTN_KEY)
                .role("button")
                .label("关闭审计日志与回放")
                .size(26.0, 26.0)
                .radius(5.0)
                .items_center()
                .justify_center()
                .hover_fill(tokens.hover_bg)
                .on_press(|app: &mut DesktopApp, tx: &mut Tx| {
                    app.app_state.audit_view.close();
                    tx.instant();
                })
                .child(icon(&icons::CLOSE, 12.0).color(tokens.fg_muted)),
        );

    let (body, footer) = match active_tab {
        AuditViewTab::AuditLog => build_audit_log_tab(app, tokens),
        AuditViewTab::Replay => build_replay_tab(app, tokens),
    };

    let card = col()
        .key(AUDIT_MODAL_KEY)
        .w_full()
        .max_w(940.0)
        .h(620.0)
        .shrink()
        .min_h(0.0)
        .radius(12.0)
        .fill(tokens.elevated_bg)
        .border(1.0, tokens.border_strong)
        .clip_soft(12.0)
        .child(header)
        .child(el().w_full().h(1.0).fill(tokens.border_hairline))
        .child(body)
        .child(el().w_full().h(1.0).fill(tokens.border_hairline))
        .child(footer);

    crate::ui_overlays::push_centered_modal_opts(
        "vard-audit-view",
        card,
        tokens,
        true,
        |app: &mut DesktopApp, tx: &mut Tx| {
            app.app_state.audit_view.close();
            tx.instant();
        },
        overlays,
    );
}

fn build_audit_log_tab(app: &DesktopApp, tokens: &EnvironmentTokens) -> (El, El) {
    let state = &app.app_state.audit_view;
    let total_pages = state.total.div_ceil(PAGE_SIZE).max(1);
    let current_page = state.page.min(total_pages.saturating_sub(1));

    let host_input = row()
        .key(AUDIT_HOST_FILTER_KEY)
        .w(210.0)
        .h(26.0)
        .px(8.0)
        .gap(6.0)
        .items_center()
        .radius(6.0)
        .fill(tokens.elevated_bg)
        .border(1.0, tokens.border_strong)
        .child(icon(&icons::SEARCH, 11.5).color(tokens.fg_muted))
        .child(
            el().w(0.0).grow(1.0).min_w(0.0).child(
                TextInput::new(&state.host_edit)
                    .label("按主机别名筛选")
                    .placeholder("按主机别名筛选…")
                    .plain()
                    .width(None)
                    .height(22.0)
                    .text_style(TextStyle::new(11.0, 400.0).mono().lh(16.0))
                    .on_edit(|app: &mut DesktopApp| &mut app.app_state.audit_view.host_edit)
                    .on_change(|app: &mut DesktopApp, tx: &mut Tx| {
                        let value = app.app_state.audit_view.host_edit.text.clone();
                        app.app_state.audit_view.filter.host = value;
                        let audit = app.host.audit.clone();
                        app.app_state.audit_view.request_page(&audit, 0);
                        tx.instant();
                    })
                    .build(&tokens.kit),
            ),
        );

    let env_pill = |target: Option<Environment>, key: &'static str, label: &'static str| {
        let active = state.filter.environment == target;
        let (bg, fg, border) = if active {
            if let Some(env) = target {
                let b = EnvironmentTokens::badge_for(env, tokens.dark);
                (b.bg, b.fg, b.border)
            } else {
                (tokens.active_bg, tokens.terminal_fg, tokens.border_strong)
            }
        } else {
            (
                tokens.chrome_bg,
                tokens.fg_secondary,
                tokens.border_hairline,
            )
        };
        el().key(key)
            .role("button")
            .label(format!("环境筛选：{label}"))
            .h(26.0)
            .px(9.0)
            .radius(5.0)
            .items_center()
            .justify_center()
            .fill(bg)
            .hover_fill(if active { bg } else { tokens.hover_bg })
            .border(1.0, border)
            .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                app.app_state.audit_view.filter.environment = target;
                let audit = app.host.audit.clone();
                app.app_state.audit_view.request_page(&audit, 0);
                tx.instant();
            })
            .child(
                text(label)
                    .font(TextStyle::new(10.5, if active { 600.0 } else { 500.0 }).mono())
                    .color(fg)
                    .single_line(),
            )
    };

    let env_row = row()
        .gap(5.0)
        .items_center()
        .child(env_pill(None, AUDIT_ENV_ALL_KEY, "全部环境"))
        .child(env_pill(Some(Environment::Dev), AUDIT_ENV_DEV_KEY, "DEV"))
        .child(env_pill(
            Some(Environment::Staging),
            AUDIT_ENV_STAGING_KEY,
            "STAGING",
        ))
        .child(env_pill(
            Some(Environment::Prod),
            AUDIT_ENV_PROD_KEY,
            "PROD",
        ));

    let mut kind_row = row().w_full().gap(4.0).items_center();
    let all_kind_active = state.filter.kind.is_none();
    kind_row = kind_row.child(
        el().key(AUDIT_KIND_ALL_KEY)
            .role("button")
            .label("事件类型：全部")
            .h(22.0)
            .px(7.0)
            .radius(4.0)
            .items_center()
            .justify_center()
            .fill(if all_kind_active {
                tokens.active_bg
            } else {
                tokens.chrome_bg
            })
            .hover_fill(tokens.hover_bg)
            .border(
                1.0,
                if all_kind_active {
                    tokens.border_strong
                } else {
                    tokens.border_hairline
                },
            )
            .on_press(|app: &mut DesktopApp, tx: &mut Tx| {
                app.app_state.audit_view.filter.kind = None;
                let audit = app.host.audit.clone();
                app.app_state.audit_view.request_page(&audit, 0);
                tx.instant();
            })
            .child(
                text("全部类型")
                    .font(TextStyle::new(
                        10.0,
                        if all_kind_active { 600.0 } else { 400.0 },
                    ))
                    .color(if all_kind_active {
                        tokens.terminal_fg
                    } else {
                        tokens.fg_secondary
                    })
                    .single_line(),
            ),
    );
    for kind in AuditKind::ALL {
        let active = state.filter.kind == Some(kind);
        let (pill_bg, pill_fg) = if active {
            kind_badge_colors(kind, tokens)
        } else {
            (tokens.chrome_bg, tokens.fg_secondary)
        };
        kind_row = kind_row.child(
            el().key(audit_kind_btn_key(kind))
                .role("button")
                .label(format!("事件筛选：{}", kind.label()))
                .h(22.0)
                .px(6.0)
                .radius(4.0)
                .items_center()
                .justify_center()
                .fill(pill_bg)
                .hover_fill(if active { pill_bg } else { tokens.hover_bg })
                .border(
                    1.0,
                    if active {
                        pill_fg.alpha(0.45)
                    } else {
                        tokens.border_hairline
                    },
                )
                .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                    let next = if app.app_state.audit_view.filter.kind == Some(kind) {
                        None
                    } else {
                        Some(kind)
                    };
                    app.app_state.audit_view.filter.kind = next;
                    let audit = app.host.audit.clone();
                    app.app_state.audit_view.request_page(&audit, 0);
                    tx.instant();
                })
                .child(
                    text(kind.label())
                        .font(TextStyle::new(10.0, if active { 600.0 } else { 400.0 }))
                        .color(pill_fg)
                        .single_line(),
                ),
        );
    }

    let mut filter_panel = col()
        .key("vard-audit-filter-panel")
        .w_full()
        .px(18.0)
        .py(10.0)
        .gap(8.0)
        .fill(tokens.chrome_bg)
        .child(
            row()
                .w_full()
                .gap(10.0)
                .items_center()
                .child(host_input)
                .child(env_row)
                .child(spacer())
                .child(
                    text("自动脱敏：密码、验证码、私钥与令牌")
                        .font(TextStyle::new(10.0, 400.0))
                        .color(tokens.fg_muted)
                        .single_line(),
                ),
        )
        .child(kind_row);

    if let Some(err) = state.error.as_deref() {
        filter_panel = filter_panel.child(status_banner(err, true, tokens));
    } else if app.host.audit.failed() {
        filter_panel = filter_panel.child(status_banner(
            "本地审计日志写入曾发生异常，请检查存储目录权限。",
            true,
            tokens,
        ));
    } else if let Some(notice) = state.notice.as_deref() {
        filter_panel = filter_panel.child(status_banner(notice, false, tokens));
    }

    let table_header = row()
        .w_full()
        .h(28.0)
        .px(12.0)
        .gap(10.0)
        .items_center()
        .fill(tokens.chrome_bg)
        .border(1.0, tokens.border_hairline)
        .radius(6.0)
        .child(table_head_cell("时间 (UTC)", 138.0, tokens))
        .child(table_head_cell("环境", 74.0, tokens))
        .child(table_head_cell("主机", 176.0, tokens))
        .child(table_head_cell("事件类型", 96.0, tokens))
        .child(
            el().w(0.0).grow(1.0).min_w(0.0).child(
                text("摘要")
                    .font(TextStyle::new(10.5, 600.0))
                    .color(tokens.fg_muted)
                    .single_line(),
            ),
        );

    let mut table_rows = col().key(AUDIT_TABLE_KEY).w_full().gap(4.0);
    if state.loading && state.rows.is_empty() {
        table_rows = table_rows.child(
            row()
                .w_full()
                .py(24.0)
                .gap(8.0)
                .items_center()
                .justify_center()
                .child(Spinner::new().size(14.0).build(&tokens.kit))
                .child(
                    text("正在加载审计日志…")
                        .font(TextStyle::new(11.5, 400.0))
                        .color(tokens.fg_secondary)
                        .single_line(),
                ),
        );
    } else if state.rows.is_empty() {
        table_rows = table_rows.child(
            el().w_full()
                .py(28.0)
                .radius(8.0)
                .fill(tokens.chrome_bg)
                .border(1.0, tokens.border_hairline)
                .items_center()
                .justify_center()
                .child(
                    text("暂无匹配的审计记录")
                        .font(TextStyle::new(12.0, 400.0))
                        .color(tokens.fg_muted)
                        .single_line(),
                ),
        );
    } else {
        for (idx, item) in state.rows.iter().enumerate() {
            let env_badge = EnvironmentTokens::badge_for(item.environment, tokens.dark);
            let (kind_bg, kind_fg) = kind_badge_colors(item.kind, tokens);
            table_rows = table_rows.child(
                row()
                    .key(format!("vard-audit-row-{idx}"))
                    .w_full()
                    .min_h(32.0)
                    .px(12.0)
                    .py(5.0)
                    .gap(10.0)
                    .items_center()
                    .radius(6.0)
                    .fill(if idx % 2 == 0 {
                        Color::TRANSPARENT
                    } else {
                        tokens.chrome_bg.alpha(0.65)
                    })
                    .hover_fill(tokens.hover_bg)
                    .child(
                        el().w(138.0).child(
                            text(format_unix_timestamp(item.timestamp))
                                .font(TextStyle::new(10.5, 400.0).mono())
                                .color(tokens.fg_secondary)
                                .single_line(),
                        ),
                    )
                    .child(
                        el().w(74.0).items_start().child(
                            el().px(6.0)
                                .py(2.0)
                                .radius(4.0)
                                .fill(env_badge.bg)
                                .border(1.0, env_badge.border)
                                .child(
                                    text(env_badge.label)
                                        .font(TextStyle::new(9.5, 600.0).mono())
                                        .color(env_badge.fg)
                                        .single_line(),
                                ),
                        ),
                    )
                    .child(
                        el().w(176.0).min_w(0.0).child(
                            text(item.host())
                                .font(TextStyle::new(11.0, 500.0).mono())
                                .color(if item.host() == "[已隐藏]" {
                                    tokens.warn_fg
                                } else {
                                    tokens.terminal_fg
                                })
                                .truncate(),
                        ),
                    )
                    .child(
                        el().w(96.0).items_start().child(
                            el().px(6.0).py(2.0).radius(4.0).fill(kind_bg).child(
                                text(item.kind.label())
                                    .font(TextStyle::new(10.0, 600.0))
                                    .color(kind_fg)
                                    .single_line(),
                            ),
                        ),
                    )
                    .child(
                        el().w(0.0).grow(1.0).min_w(0.0).child(
                            text(item.summary())
                                .font(TextStyle::new(11.0, 400.0))
                                .color(tokens.fg_secondary)
                                .w_full()
                                .wrap(),
                        ),
                    ),
            );
        }
    }

    let mut scroll_content = col()
        .w_full()
        .min_w(0.0)
        .px(18.0)
        .py(12.0)
        .gap(8.0)
        .child(table_header)
        .child(table_rows);

    if !state.recordings.is_empty() {
        scroll_content = scroll_content.child(build_recordings_section(&state.recordings, tokens));
    }

    let body = col()
        .key("vard-audit-log-body")
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .min_w(0.0)
        .child(filter_panel)
        .child(el().w_full().h(1.0).fill(tokens.border_hairline))
        .child(
            col()
                .key("vard-audit-log-scroll")
                .w_full()
                .grow(1.0)
                .min_h(0.0)
                .min_w(0.0)
                .scroll(ScrollSpec {
                    stick_bottom: false,
                })
                .child(scroll_content),
        );

    let can_prev = current_page > 0;
    let can_next = current_page + 1 < total_pages;

    let footer = row()
        .key("vard-audit-log-footer")
        .w_full()
        .px(18.0)
        .py(10.0)
        .gap(8.0)
        .items_center()
        .fill(tokens.chrome_bg)
        .child(
            text(format!(
                "共 {} 条 · 第 {}/{} 页",
                state.total,
                current_page + 1,
                total_pages
            ))
            .font(TextStyle::new(11.0, 400.0).mono())
            .color(tokens.fg_secondary)
            .single_line(),
        )
        .child(small_action_btn(
            AUDIT_PREV_PAGE_BTN_KEY,
            "上一页",
            can_prev,
            tokens,
            move |app: &mut DesktopApp, tx: &mut Tx| {
                let page = app.app_state.audit_view.page.saturating_sub(1);
                let audit = app.host.audit.clone();
                app.app_state.audit_view.request_page(&audit, page);
                tx.instant();
            },
        ))
        .child(small_action_btn(
            AUDIT_NEXT_PAGE_BTN_KEY,
            "下一页",
            can_next,
            tokens,
            move |app: &mut DesktopApp, tx: &mut Tx| {
                let page = app.app_state.audit_view.page + 1;
                let audit = app.host.audit.clone();
                app.app_state.audit_view.request_page(&audit, page);
                tx.instant();
            },
        ))
        .child(small_action_btn(
            AUDIT_REFRESH_BTN_KEY,
            "刷新",
            true,
            tokens,
            |app: &mut DesktopApp, tx: &mut Tx| {
                let audit = app.host.audit.clone();
                let page = app.app_state.audit_view.page;
                let dir = app.host.recording_dir();
                app.app_state.audit_view.request_page(&audit, page);
                app.app_state.audit_view.request_recordings(&audit, dir);
                tx.instant();
            },
        ))
        .child(spacer())
        .child(export_btn(
            AUDIT_EXPORT_JSON_BTN_KEY,
            "导出 JSON",
            Format::Json,
            !state.exporting,
            tokens,
        ))
        .child(export_btn(
            AUDIT_EXPORT_CSV_BTN_KEY,
            "导出 CSV",
            Format::Csv,
            !state.exporting,
            tokens,
        ));

    (body, footer)
}

fn build_replay_tab(app: &DesktopApp, tokens: &EnvironmentTokens) -> (El, El) {
    let state = &app.app_state.audit_view;
    let frame = state.replay_frame.as_ref();

    let file_title = state
        .replay_label
        .as_deref()
        .unwrap_or("尚未加载 .cast 会话录制");
    let meta_text = if let Some(frame) = frame {
        let mut parts = vec![format!("{}×{}", frame.snapshot.cols, frame.snapshot.rows)];
        if let Some(ts) = frame.timestamp {
            parts.push(format!("录制时间 {} UTC", format_unix_timestamp(ts)));
        }
        parts.push(format!("{} 个标记", frame.markers.len()));
        parts.join(" · ")
    } else {
        "支持 asciinema v2 离线回放与 OSC 133 命令标记跳转".to_owned()
    };

    let zoom_btn = small_action_btn(
        REPLAY_ZOOM_BTN_KEY,
        if state.replay_actual_size {
            "1:1 原始"
        } else {
            "自适应"
        },
        frame.is_some(),
        tokens,
        |app: &mut DesktopApp, tx: &mut Tx| {
            app.app_state.audit_view.replay_actual_size =
                !app.app_state.audit_view.replay_actual_size;
            tx.instant();
        },
    );

    let info_bar = row()
        .key("vard-replay-info-bar")
        .w_full()
        .px(18.0)
        .py(8.0)
        .gap(10.0)
        .items_center()
        .fill(tokens.chrome_bg)
        .child(
            col()
                .w(0.0)
                .grow(1.0)
                .min_w(0.0)
                .gap(2.0)
                .child(
                    text(file_title)
                        .font(TextStyle::new(11.5, 600.0).mono())
                        .color(tokens.terminal_fg)
                        .truncate(),
                )
                .child(
                    text(meta_text)
                        .font(TextStyle::new(10.0, 400.0).mono())
                        .color(tokens.fg_muted)
                        .truncate(),
                ),
        )
        .child(zoom_btn);

    let mut stage_content = col().w_full().min_w(0.0).px(18.0).py(12.0).gap(10.0);

    if state.replay_loading {
        stage_content = stage_content.child(
            row()
                .w_full()
                .py(36.0)
                .gap(8.0)
                .items_center()
                .justify_center()
                .child(Spinner::new().size(15.0).build(&tokens.kit))
                .child(
                    text("正在后台解析录制文件…")
                        .font(TextStyle::new(12.0, 500.0))
                        .color(tokens.fg_secondary)
                        .single_line(),
                ),
        );
    } else if let Some(err) = state.replay_error.as_deref() {
        stage_content = stage_content.child(status_banner(err, true, tokens));
    } else if let Some(frame) = frame {
        let [stage_w, stage_h] = state.replay_stage_size;
        let effective_w = if stage_w > 120.0 { stage_w } else { 904.0 };
        let effective_h = if stage_h > 120.0 { stage_h } else { 420.0 };
        let marker_reserve = if frame.markers.is_empty() { 0.0 } else { 52.0 };
        let max_frame_size = if state.replay_actual_size {
            None
        } else {
            Some((
                (effective_w - 36.0).max(200.0),
                (effective_h - 24.0 - marker_reserve).max(160.0),
            ))
        };
        let terminal_el = feature_terminal_surface::render_readonly_snapshot_fitted(
            &frame.snapshot,
            &app.app_state.terminal_appearance,
            tokens,
            max_frame_size,
        );
        let canvas_wrapper = if state.replay_actual_size {
            el().key(REPLAY_CANVAS_KEY)
                .w_full()
                .h((effective_h - 24.0 - marker_reserve).max(160.0))
                .min_w(0.0)
                .min_h(0.0)
                .clip_soft(8.0)
                .scroll_xy()
                .child(terminal_el)
        } else {
            el().key(REPLAY_CANVAS_KEY)
                .w_full()
                .min_w(0.0)
                .clip_soft(8.0)
                .items_center()
                .justify_center()
                .child(terminal_el)
        };
        stage_content = stage_content.child(canvas_wrapper);

        if !frame.markers.is_empty() {
            stage_content = stage_content.child(build_marker_jump_strip(frame, tokens));
        }
    } else {
        stage_content = stage_content.child(
            col()
                .w_full()
                .py(28.0)
                .px(20.0)
                .gap(10.0)
                .radius(8.0)
                .fill(tokens.chrome_bg)
                .border(1.0, tokens.border_hairline)
                .items_center()
                .justify_center()
                .child(
                    text("选择任意本地 .cast 会话录制文件开始离线回放")
                        .font(TextStyle::new(12.0, 500.0))
                        .color(tokens.terminal_fg)
                        .single_line(),
                )
                .child(
                    text("回放仅在隔离的本地终端视图中执行，不会发起网络连接或执行命令。")
                        .font(TextStyle::new(11.0, 400.0))
                        .color(tokens.fg_muted)
                        .single_line(),
                ),
        );
        if !state.recordings.is_empty() {
            stage_content =
                stage_content.child(build_recordings_section(&state.recordings, tokens));
        }
    }

    let body = col()
        .key("vard-replay-body")
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .min_w(0.0)
        .child(info_bar)
        .child(el().w_full().h(1.0).fill(tokens.border_hairline))
        .child(
            col()
                .key("vard-replay-scroll")
                .w_full()
                .grow(1.0)
                .min_h(0.0)
                .min_w(0.0)
                .clip_soft(0.0)
                .on_layout(|app: &mut DesktopApp, [_x, _y, w, h]| {
                    if w > 0.0 && h > 0.0 {
                        app.app_state.audit_view.replay_stage_size = [w, h];
                    }
                })
                .scroll(ScrollSpec {
                    stick_bottom: false,
                })
                .child(stage_content),
        );

    let footer = build_replay_controls_footer(state, tokens);
    (body, footer)
}

fn build_replay_controls_footer(state: &AuditViewState, tokens: &EnvironmentTokens) -> El {
    let frame = state.replay_frame.as_ref();
    let has_frame = frame.is_some();
    let playing = frame.is_some_and(|f| f.playing);
    let speed = frame.map(|f| f.speed).unwrap_or(Speed::Normal);
    let position = frame.map(|f| f.position).unwrap_or(Duration::ZERO);
    let duration = frame.map(|f| f.duration).unwrap_or(Duration::ZERO);
    let progress = if duration.is_zero() {
        0.0
    } else {
        (position.as_secs_f64() / duration.as_secs_f64()).clamp(0.0, 1.0) as f32
    };
    let track_w = state.scrubber_width.max(200.0);

    let mut scrubber = el()
        .key(REPLAY_SCRUBBER_KEY)
        .role("slider")
        .label("回放时间轴")
        .w(0.0)
        .grow(1.0)
        .min_w(120.0)
        .h(22.0)
        .items_center()
        .on_layout(|app: &mut DesktopApp, [x, _y, w, _h]| {
            app.app_state.audit_view.scrubber_origin_x = x;
            app.app_state.audit_view.scrubber_width = w;
        })
        .on_drag(|app: &mut DesktopApp, drag, tx: &mut Tx| {
            if matches!(drag.phase, Phase::Down | Phase::Move) {
                let width = app.app_state.audit_view.scrubber_width;
                let origin_x = app.app_state.audit_view.scrubber_origin_x;
                if width > 1.0
                    && let Some(duration) = app
                        .app_state
                        .audit_view
                        .replay_frame
                        .as_ref()
                        .map(|f| f.duration)
                    && !duration.is_zero()
                {
                    let ratio = ((drag.x - origin_x) / width).clamp(0.0, 1.0) as f64;
                    let target = Duration::from_secs_f64(duration.as_secs_f64() * ratio);
                    app.app_state.audit_view.replay_seek(target);
                    tx.instant();
                }
            }
        })
        .child(
            el().absolute(0.0, 8.0)
                .w_full()
                .h(6.0)
                .radius(3.0)
                .fill(tokens.border_strong)
                .inert(),
        )
        .child(
            el().absolute(0.0, 8.0)
                .size((track_w * progress).clamp(0.0, track_w), 6.0)
                .radius(3.0)
                .fill(tokens.switch_on_bg)
                .inert(),
        );

    if let Some(frame) = frame
        && !duration.is_zero()
    {
        for (idx, marker) in frame.markers.iter().take(64).enumerate() {
            let frac = (marker.at.as_secs_f64() / duration.as_secs_f64()).clamp(0.0, 1.0) as f32;
            let x = (track_w * frac - 2.0).clamp(0.0, (track_w - 4.0).max(0.0));
            scrubber = scrubber.child(
                el().key(format!("vard-replay-tick-{idx}"))
                    .absolute(x, 4.0)
                    .size(4.0, 14.0)
                    .radius(2.0)
                    .fill(marker_color(marker.kind, tokens))
                    .inert(),
            );
        }
    }

    let thumb_x = (track_w * progress - 6.0).clamp(0.0, (track_w - 12.0).max(0.0));
    scrubber = scrubber.child(
        el().key("vard-replay-thumb")
            .absolute(thumb_x, 5.0)
            .size(12.0, 12.0)
            .radius(6.0)
            .fill(tokens.btn_primary_bg)
            .border(1.5, tokens.elevated_bg)
            .inert(),
    );

    let timeline_row = row()
        .w_full()
        .gap(10.0)
        .items_center()
        .child(
            text(format_duration(position))
                .key(REPLAY_TIME_LABEL_KEY)
                .font(TextStyle::new(10.5, 500.0).mono())
                .color(tokens.terminal_fg)
                .single_line(),
        )
        .child(scrubber)
        .child(
            text(format_duration(duration))
                .font(TextStyle::new(10.5, 400.0).mono())
                .color(tokens.fg_muted)
                .single_line(),
        );

    let play_btn = el()
        .key(REPLAY_PLAY_BTN_KEY)
        .role("button")
        .label(if playing {
            "暂停回放"
        } else {
            "开始回放"
        })
        .h(28.0)
        .px(12.0)
        .radius(6.0)
        .items_center()
        .justify_center()
        .fill(if has_frame {
            tokens.btn_primary_bg
        } else {
            tokens.active_bg
        })
        .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
            if app.app_state.audit_view.replay_toggle() {
                tx.instant();
            }
        })
        .child(
            row()
                .gap(5.0)
                .items_center()
                .child(
                    icon(if playing { &icons::PAUSE } else { &icons::PLAY }, 11.5).color(
                        if has_frame {
                            tokens.btn_primary_fg
                        } else {
                            tokens.fg_muted
                        },
                    ),
                )
                .child(
                    text(if playing { "暂停" } else { "播放" })
                        .font(TextStyle::new(11.5, 600.0))
                        .color(if has_frame {
                            tokens.btn_primary_fg
                        } else {
                            tokens.fg_muted
                        })
                        .single_line(),
                ),
        );

    let mut speed_group = row()
        .h(28.0)
        .px(2.0)
        .py(2.0)
        .gap(2.0)
        .radius(6.0)
        .fill(tokens.elevated_bg)
        .border(1.0, tokens.border_hairline)
        .items_center();
    for sp in Speed::ALL {
        let active = speed == sp;
        speed_group = speed_group.child(
            el().key(replay_speed_btn_key(sp))
                .role("button")
                .label(format!("倍速 {}", sp.label()))
                .h(22.0)
                .px(8.0)
                .radius(4.0)
                .items_center()
                .justify_center()
                .fill(if active {
                    tokens.active_bg
                } else {
                    Color::TRANSPARENT
                })
                .hover_fill(if active {
                    tokens.active_bg
                } else {
                    tokens.hover_bg
                })
                .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                    if app.app_state.audit_view.replay_set_speed(sp) {
                        tx.instant();
                    }
                })
                .child(
                    text(sp.label())
                        .font(TextStyle::new(10.5, if active { 600.0 } else { 400.0 }).mono())
                        .color(if active {
                            tokens.terminal_fg
                        } else {
                            tokens.fg_secondary
                        })
                        .single_line(),
                ),
        );
    }

    let marker_prev_btn = el()
        .key(REPLAY_PREV_MARKER_BTN_KEY)
        .role("button")
        .label("跳转到上一标记")
        .h(28.0)
        .px(9.0)
        .radius(6.0)
        .items_center()
        .justify_center()
        .fill(tokens.elevated_bg)
        .hover_fill(tokens.hover_bg)
        .border(1.0, tokens.border_strong)
        .on_press(|app: &mut DesktopApp, tx: &mut Tx| {
            if app.app_state.audit_view.replay_jump_prev_marker() {
                tx.instant();
            }
        })
        .child(
            row()
                .gap(4.0)
                .items_center()
                .child(icon(&icons::SKIP_BACK, 11.5).color(tokens.fg_secondary))
                .child(
                    text("上一标记")
                        .font(TextStyle::new(11.0, 500.0))
                        .color(tokens.terminal_fg)
                        .single_line(),
                ),
        );

    let marker_next_btn = el()
        .key(REPLAY_NEXT_MARKER_BTN_KEY)
        .role("button")
        .label("跳转到下一标记")
        .h(28.0)
        .px(9.0)
        .radius(6.0)
        .items_center()
        .justify_center()
        .fill(tokens.elevated_bg)
        .hover_fill(tokens.hover_bg)
        .border(1.0, tokens.border_strong)
        .on_press(|app: &mut DesktopApp, tx: &mut Tx| {
            if app.app_state.audit_view.replay_jump_next_marker() {
                tx.instant();
            }
        })
        .child(
            row()
                .gap(4.0)
                .items_center()
                .child(
                    text("下一标记")
                        .font(TextStyle::new(11.0, 500.0))
                        .color(tokens.terminal_fg)
                        .single_line(),
                )
                .child(icon(&icons::SKIP_FORWARD, 11.5).color(tokens.fg_secondary)),
        );

    col()
        .key("vard-replay-footer")
        .w_full()
        .px(18.0)
        .py(10.0)
        .gap(8.0)
        .fill(tokens.chrome_bg)
        .child(timeline_row)
        .child(
            row()
                .w_full()
                .gap(8.0)
                .items_center()
                .child(play_btn)
                .child(speed_group)
                .child(spacer())
                .child(marker_prev_btn)
                .child(marker_next_btn),
        )
}

fn build_marker_jump_strip(frame: &Frame, tokens: &EnvironmentTokens) -> El {
    let mut rows_col = col().w_full().gap(6.0);
    let visible: Vec<(usize, vt_core::replay::Marker)> =
        frame.markers.iter().copied().enumerate().take(15).collect();
    for (row_idx, chunk) in visible.chunks(5).enumerate() {
        let mut chips = row()
            .key(format!("vard-replay-marker-row-{row_idx}"))
            .w_full()
            .gap(6.0)
            .items_center();
        for &(idx, marker) in chunk {
            let active = frame.position == marker.at;
            let dot_color = marker_color(marker.kind, tokens);
            let target_at = marker.at;
            chips = chips.child(
                el().key(replay_marker_chip_key(idx))
                    .role("button")
                    .label(format!(
                        "跳转标记 {} {}",
                        format_duration(marker.at),
                        marker.kind.label()
                    ))
                    .h(24.0)
                    .px(8.0)
                    .radius(5.0)
                    .items_center()
                    .justify_center()
                    .fill(if active {
                        tokens.active_bg
                    } else {
                        tokens.chrome_bg
                    })
                    .hover_fill(tokens.hover_bg)
                    .border(
                        1.0,
                        if active {
                            dot_color.alpha(0.65)
                        } else {
                            tokens.border_hairline
                        },
                    )
                    .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                        if app.app_state.audit_view.replay_seek(target_at) {
                            tx.instant();
                        }
                    })
                    .child(
                        row()
                            .gap(5.0)
                            .items_center()
                            .child(el().size(6.0, 6.0).radius(3.0).fill(dot_color))
                            .child(
                                text(format!(
                                    "{} {}",
                                    format_duration(marker.at),
                                    marker.kind.label()
                                ))
                                .font(
                                    TextStyle::new(10.0, if active { 600.0 } else { 400.0 }).mono(),
                                )
                                .color(if active {
                                    tokens.terminal_fg
                                } else {
                                    tokens.fg_secondary
                                })
                                .single_line(),
                            ),
                    ),
            );
        }
        rows_col = rows_col.child(chips);
    }

    col()
        .key("vard-replay-marker-strip")
        .w_full()
        .gap(6.0)
        .child(
            text(format!(
                "OSC 133 命令与时间标记（共 {} 个，点击直接跳转）",
                frame.markers.len()
            ))
            .font(TextStyle::new(10.5, 600.0))
            .color(tokens.fg_muted)
            .single_line(),
        )
        .child(rows_col)
}

fn build_recordings_section(recordings: &[RecordingEntry], tokens: &EnvironmentTokens) -> El {
    let mut list = col()
        .key("vard-audit-recordings-section")
        .w_full()
        .pt(8.0)
        .gap(6.0)
        .child(
            text("本地会话录制（一键回放）")
                .font(TextStyle::new(11.0, 600.0))
                .color(tokens.fg_secondary)
                .single_line(),
        );

    for (idx, rec) in recordings.iter().take(6).enumerate() {
        let path = rec.path.clone();
        list = list.child(
            row()
                .key(format!("vard-audit-recording-row-{idx}"))
                .w_full()
                .h(32.0)
                .px(10.0)
                .gap(10.0)
                .items_center()
                .radius(6.0)
                .fill(tokens.chrome_bg)
                .border(1.0, tokens.border_hairline)
                .child(
                    el().w(0.0).grow(1.0).min_w(0.0).child(
                        text(&rec.file_name)
                            .font(TextStyle::new(11.0, 500.0).mono())
                            .color(tokens.terminal_fg)
                            .truncate(),
                    ),
                )
                .child(
                    text(format_byte_size(rec.size_bytes))
                        .font(TextStyle::new(10.0, 400.0).mono())
                        .color(tokens.fg_muted)
                        .single_line(),
                )
                .child(
                    el().key(replay_recording_btn_key(idx))
                        .role("button")
                        .label(format!("回放 {}", rec.file_name))
                        .h(22.0)
                        .px(8.0)
                        .radius(4.0)
                        .items_center()
                        .justify_center()
                        .fill(tokens.active_bg)
                        .hover_fill(tokens.hover_bg)
                        .border(1.0, tokens.border_strong)
                        .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                            let wake = app.host.audit.waker();
                            app.app_state
                                .audit_view
                                .open_replay_file(path.clone(), wake);
                            tx.instant();
                        })
                        .child(
                            row()
                                .gap(4.0)
                                .items_center()
                                .child(icon(&icons::PLAY, 9.5).color(tokens.terminal_fg))
                                .child(
                                    text("回放")
                                        .font(TextStyle::new(10.5, 500.0))
                                        .color(tokens.terminal_fg)
                                        .single_line(),
                                ),
                        ),
                ),
        );
    }

    list
}

fn export_btn(
    key: &'static str,
    label: &'static str,
    format: Format,
    enabled: bool,
    tokens: &EnvironmentTokens,
) -> El {
    el().key(key)
        .role("button")
        .label(label)
        .h(26.0)
        .px(10.0)
        .radius(6.0)
        .items_center()
        .justify_center()
        .fill(if enabled {
            tokens.btn_primary_bg
        } else {
            tokens.active_bg
        })
        .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
            if enabled {
                open_export_save_dialog(app, format, tx);
            }
        })
        .child(
            row()
                .gap(5.0)
                .items_center()
                .child(icon(&icons::DOWNLOAD, 11.0).color(if enabled {
                    tokens.btn_primary_fg
                } else {
                    tokens.fg_muted
                }))
                .child(
                    text(label)
                        .font(TextStyle::new(11.0, 600.0))
                        .color(if enabled {
                            tokens.btn_primary_fg
                        } else {
                            tokens.fg_muted
                        })
                        .single_line(),
                ),
        )
}

fn small_action_btn(
    key: &'static str,
    label: &'static str,
    enabled: bool,
    tokens: &EnvironmentTokens,
    on_press: impl Fn(&mut DesktopApp, &mut Tx) + Copy + 'static,
) -> El {
    el().key(key)
        .role("button")
        .label(label)
        .h(24.0)
        .px(8.0)
        .radius(5.0)
        .items_center()
        .justify_center()
        .fill(tokens.elevated_bg)
        .hover_fill(if enabled {
            tokens.hover_bg
        } else {
            tokens.elevated_bg
        })
        .border(1.0, tokens.border_hairline)
        .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
            if enabled {
                on_press(app, tx);
            }
        })
        .child(
            text(label)
                .font(TextStyle::new(10.5, 500.0))
                .color(if enabled {
                    tokens.terminal_fg
                } else {
                    tokens.fg_muted
                })
                .single_line(),
        )
}

fn table_head_cell(label: &'static str, width: f32, tokens: &EnvironmentTokens) -> El {
    el().w(width).child(
        text(label)
            .font(TextStyle::new(10.5, 600.0))
            .color(tokens.fg_muted)
            .single_line(),
    )
}

fn status_banner(message: &str, is_error: bool, tokens: &EnvironmentTokens) -> El {
    el().key(AUDIT_STATUS_BANNER_KEY)
        .w_full()
        .px(10.0)
        .py(6.0)
        .radius(6.0)
        .fill(if is_error {
            tokens.err_bg
        } else {
            tokens.ok_bg
        })
        .child(
            text(message)
                .font(TextStyle::new(11.0, 500.0))
                .color(if is_error {
                    tokens.err_fg
                } else {
                    tokens.ok_fg
                })
                .w_full()
                .wrap(),
        )
}

fn kind_badge_colors(kind: AuditKind, tokens: &EnvironmentTokens) -> (Color, Color) {
    match kind {
        AuditKind::DangerBlocked | AuditKind::DangerOverride | AuditKind::KnownHostOverride => {
            (tokens.err_bg, tokens.err_fg)
        }
        AuditKind::DangerCancelled
        | AuditKind::SftpDelete
        | AuditKind::SftpOverwrite
        | AuditKind::AgentForwardRejected => (tokens.warn_bg, tokens.warn_fg),
        AuditKind::SftpUpload | AuditKind::KnownHostApproved | AuditKind::AgentForwardApproved => {
            (tokens.switch_on_bg.alpha(0.14), tokens.switch_on_bg)
        }
        AuditKind::TunnelStarted => (tokens.ok_bg, tokens.ok_fg),
        AuditKind::TunnelStopped => (tokens.active_bg, tokens.fg_secondary),
        AuditKind::FleetBatchRun => (tokens.active_bg, tokens.fg_secondary),
    }
}

fn marker_color(kind: MarkerKind, tokens: &EnvironmentTokens) -> Color {
    match kind {
        MarkerKind::Prompt | MarkerKind::Input => tokens.switch_on_bg,
        MarkerKind::Output => tokens.warn_fg,
        MarkerKind::Finished => tokens.ok_fg,
        MarkerKind::Bookmark => tokens.err_fg,
    }
}

fn open_cast_file_picker(app: &mut DesktopApp, tx: &mut Tx) {
    let dir = app.host.recording_dir();
    let mut options = rune::FileDialogOptions {
        title: "选择会话录制文件（.cast）".to_owned(),
        ..Default::default()
    }
    .filter("asciinema 录制", &["cast"])
    .add_to_recent(false);
    if !dir.as_os_str().is_empty() {
        options.directory = Some(dir);
    }
    tx.open_file::<DesktopApp>(options, |app: &mut DesktopApp, result, tx| match result {
        Ok(Some(path)) => {
            if app.app_state.vault_status.lock_state.is_unlocked() {
                let wake = app.host.audit.waker();
                app.app_state.audit_view.open_replay_file(path, wake);
                tx.instant();
            }
        }
        Ok(None) => {}
        Err(_) => {
            if app.app_state.vault_status.lock_state.is_unlocked() {
                app.app_state.audit_view.replay_error =
                    Some("无法打开文件选择框，请稍后重试。".to_owned());
                tx.instant();
            }
        }
    });
}

fn open_export_save_dialog(_app: &mut DesktopApp, format: Format, tx: &mut Tx) {
    let ext = format.extension();
    let options = rune::FileDialogOptions {
        title: match format {
            Format::Json => "导出脱敏审计日志 (JSON)".to_owned(),
            Format::Csv => "导出脱敏审计日志 (CSV)".to_owned(),
        },
        file_name: Some(format!("vard-audit-report.{ext}")),
        ..Default::default()
    }
    .filter(
        match format {
            Format::Json => "JSON 审计报告",
            Format::Csv => "CSV 审计报告",
        },
        &[ext],
    )
    .add_to_recent(false);
    tx.save_file::<DesktopApp>(
        options,
        move |app: &mut DesktopApp, result, tx| match result {
            Ok(Some(mut path)) => {
                if app.app_state.vault_status.lock_state.is_unlocked() {
                    if !has_extension(&path, ext) {
                        path.set_extension(ext);
                    }
                    let audit = app.host.audit.clone();
                    app.app_state
                        .audit_view
                        .request_export(&audit, path, format);
                    tx.instant();
                }
            }
            Ok(None) => {}
            Err(_) => {
                if app.app_state.vault_status.lock_state.is_unlocked() {
                    app.app_state.audit_view.error =
                        Some("无法打开保存对话框，请稍后重试。".to_owned());
                    tx.instant();
                }
            }
        },
    );
}

fn has_extension(path: &Path, ext: &str) -> bool {
    path.extension()
        .is_some_and(|e| e.eq_ignore_ascii_case(ext))
}

fn format_duration(d: Duration) -> String {
    let total_tenths = d.as_millis() / 100;
    let tenths = total_tenths % 10;
    let total_secs = total_tenths / 10;
    let mins = total_secs / 60;
    let secs = total_secs % 60;
    format!("{mins:02}:{secs:02}.{tenths}")
}

fn format_byte_size(bytes: u64) -> String {
    if bytes >= 1024 * 1024 {
        format!("{:.1} MiB", bytes as f64 / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{:.1} KiB", bytes as f64 / 1024.0)
    } else {
        format!("{bytes} B")
    }
}

/// Formats a Unix epoch timestamp (seconds) as `YYYY-MM-DD HH:MM:SS` in UTC without extra crates.
fn format_unix_timestamp(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;

    // Howard Hinnant's civil_from_days algorithm.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);

    format!("{year:04}-{m:02}-{d:02} {hour:02}:{minute:02}:{second:02}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamp_and_duration_formatting_is_deterministic() {
        assert_eq!(format_unix_timestamp(0), "1970-01-01 00:00:00");
        assert_eq!(format_unix_timestamp(1_700_000_000), "2023-11-14 22:13:20");
        assert_eq!(format_duration(Duration::from_millis(0)), "00:00.0");
        assert_eq!(format_duration(Duration::from_millis(65_400)), "01:05.4");
    }
}
